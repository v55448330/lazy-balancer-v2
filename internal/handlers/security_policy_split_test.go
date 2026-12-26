package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/services"
)

// 混合策略一键拆分迁移（2026-09-20 约定）：POST /security/policies/:id/split
// 仅 mixed 策略可用——按特征组生成「原名（阶段 N）」单职子策略（空组不生成），
// 全量重映射绑定（合并后超绑定上限的规则进 skipped 并保留原绑定），无 skipped
// 才删除原策略；单事务单渲染；响应 {created, remapped, skipped, deleted_original}。
// 绑定上限 2026-11-18 约定 8→10（maxBindingsPerRule）。

func splitRouter(t *testing.T) *gin.Engine {
	t.Helper()
	fakeCaddy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(fakeCaddy.Close)
	gin.SetMode(gin.TestMode)
	h := &Handlers{caddyService: services.NewCaddyService(fakeCaddy.URL)}
	router := gin.New()
	router.POST("/security/policies/:id/split", h.SplitSecurityPolicy)
	return router
}

func seedSplitFixture(t *testing.T) (mixedID int) {
	t.Helper()
	// mixed：blocking + ACL + CC 挑战（三阶段全特征）
	res, err := db.DB.Exec(`INSERT INTO security_policies (name,mode,ip_acl_enabled,ip_acl_mode,ip_acl_list,human_verify_mode,human_verify_type,block_page_id,block_status_code,policy_type,enabled)
		VALUES ('legacy-mix','blocking',1,'deny','["203.0.113.0/24"]','force','slider',0,403,'mixed',1)`)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	// 两条绑定规则
	for _, rule := range []string{"lb_s1", "lb_s2"} {
		if _, err := db.DB.Exec(`INSERT INTO lb_rules (caddy_id,name,protocol,domain,listen_port,enabled) VALUES (?,?, 'http', ?, 8080, 1)`, rule, rule, rule+".test"); err != nil {
			t.Fatal(err)
		}
		if _, err := db.DB.Exec(`INSERT INTO security_policy_bindings (rule_caddy_id,policy_id) VALUES (?,?)`, rule, id); err != nil {
			t.Fatal(err)
		}
	}
	return int(id)
}

func postSplit(t *testing.T, router *gin.Engine, id int) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequest(http.MethodPost, "/security/policies/"+strconv.Itoa(id)+"/split", nil)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	return response
}

type splitPayload struct {
	Code int `json:"code"`
	Data struct {
		Created []struct {
			ID         int    `json:"id"`
			Name       string `json:"name"`
			PolicyType string `json:"policy_type"`
		} `json:"created"`
		Remapped        int              `json:"remapped"`
		Skipped         []map[string]any `json:"skipped"`
		DeletedOriginal bool             `json:"deleted_original"`
	} `json:"data"`
}

func TestSplitSecurityPolicy_threeChildrenAndRemap(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	router := splitRouter(t)
	mixedID := seedSplitFixture(t)

	response := postSplit(t, router, mixedID)
	if response.Code != http.StatusOK {
		t.Fatalf("split status=%d body=%s, want 200", response.Code, response.Body.String())
	}
	var payload splitPayload
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode: %v (body=%s)", err, response.Body.String())
	}
	if len(payload.Data.Created) != 3 || payload.Data.Remapped != 2 || len(payload.Data.Skipped) != 0 || !payload.Data.DeletedOriginal {
		t.Fatalf("split result=%+v, want created=3 remapped=2 skipped=0 deleted=true", payload.Data)
	}
	// 子策略按阶段携带字段
	byType := map[string]int{}
	for _, child := range payload.Data.Created {
		byType[child.PolicyType] = child.ID
	}
	var mode, aclList, humanMode string
	if err := db.DB.QueryRow(`SELECT COALESCE(mode,''), COALESCE(ip_acl_list,'[]') FROM security_policies WHERE id=?`, byType["stage1"]).Scan(&mode, &aclList); err != nil {
		t.Fatal(err)
	}
	if mode != "off" || aclList != `["203.0.113.0/24"]` {
		t.Fatalf("stage1 child mode=%q acl=%q, want off + ACL preserved", mode, aclList)
	}
	if err := db.DB.QueryRow(`SELECT COALESCE(mode,''), COALESCE(human_verify_mode,'off') FROM security_policies WHERE id=?`, byType["stage2"]).Scan(&mode, &humanMode); err != nil {
		t.Fatal(err)
	}
	if mode != "off" || humanMode != "force" {
		t.Fatalf("stage2 child mode=%q human=%q, want off + force", mode, humanMode)
	}
	if err := db.DB.QueryRow(`SELECT COALESCE(mode,'') FROM security_policies WHERE id=?`, byType["stage3"]).Scan(&mode); err != nil {
		t.Fatal(err)
	}
	if mode != "blocking" {
		t.Fatalf("stage3 child mode=%q, want blocking", mode)
	}
	// 绑定重映射：原策略绑定消失、子策略绑定在位
	for _, rule := range []string{"lb_s1", "lb_s2"} {
		var pids string
		if err := db.DB.QueryRow(`SELECT COALESCE(GROUP_CONCAT(policy_id),'') FROM security_policy_bindings WHERE rule_caddy_id=? ORDER BY policy_id`, rule).Scan(&pids); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(pids, strconv.Itoa(mixedID)) {
			t.Fatalf("%s still bound to original %d: [%s]", rule, mixedID, pids)
		}
		for _, childID := range byType {
			if !strings.Contains(pids, strconv.Itoa(childID)) {
				t.Fatalf("%s missing child %d binding: [%s]", rule, childID, pids)
			}
		}
	}
	// 原策略已删
	var count int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_policies WHERE id=?`, mixedID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatal("original mixed policy must be deleted")
	}
}

// 协议门（与四个绑定写路径同一单源判定 loadRuleBindingTarget）：拆分重映射
// 不得把 legacy TCP 绑定复制到含限流/WAF（G2/G3）特征的子策略——TCP 渲染链
// 只消费阶段 0/1 特征（buildTCPSecurityRoutes），复制即「UI 宣称受保护、
// 运行态零强制」+ 挤占 maxBindingsPerRule 额度。带外形态：正常写路径已有
// 协议门，TCP 绑定行只能来自旧版本遗留/带外直写。
func TestSplitSecurityPolicy_tcpBindingSkippedAndOriginalKept(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	router := splitRouter(t)
	mixedID := seedSplitFixture(t) // lb_s1/lb_s2（http）已绑定
	// legacy TCP 绑定（带外直写形状）
	if _, err := db.DB.Exec(`INSERT INTO lb_rules (caddy_id,name,protocol,listen_port,enabled) VALUES ('lb_s3_tcp','s3','tcp',9000,1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`INSERT INTO security_policy_bindings (rule_caddy_id,policy_id) VALUES ('lb_s3_tcp',?)`, mixedID); err != nil {
		t.Fatal(err)
	}

	response := postSplit(t, router, mixedID)
	if response.Code != http.StatusOK {
		t.Fatalf("split status=%d body=%s, want 200", response.Code, response.Body.String())
	}
	var payload splitPayload
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode: %v (body=%s)", err, response.Body.String())
	}
	// http 规则照常重映射（回归形状）；TCP 规则进 skipped 保留原绑定
	if payload.Data.Remapped != 2 {
		t.Fatalf("remapped=%d, want 2（仅 http 规则重映射）", payload.Data.Remapped)
	}
	skippedTCP := false
	for _, s := range payload.Data.Skipped {
		rid, _ := s["rule_id"].(string)
		if rid == "lb_s3_tcp" {
			skippedTCP = true
			if reason, _ := s["reason"].(string); !strings.Contains(reason, "TCP 不支持的能力") {
				t.Fatalf("tcp skipped reason=%q, want 含“TCP 不支持的能力”（G2/G3 特征绑定拒绝，L4 阶段 0/1 门）", reason)
			}
		}
	}
	if !skippedTCP {
		t.Fatalf("TCP 规则未进 skipped: %+v", payload.Data.Skipped)
	}
	if payload.Data.DeletedOriginal {
		t.Fatal("原 mixed 策略必须保留（skipped 规则的原绑定仍在生效）")
	}
	// 子策略不得绑定 TCP 规则；原绑定仍在
	if bound := queryBoundPolicyIDs(t, "lb_s3_tcp"); len(bound) != 1 || bound[0] != mixedID {
		t.Fatalf("tcp 绑定=%v, want 仅原 mixed 策略 %d", bound, mixedID)
	}
	// http 规则三个子策略绑定照常
	if bound := queryBoundPolicyIDs(t, "lb_s1"); len(bound) != 3 {
		t.Fatalf("http 规则绑定数=%d, want 3（三个子策略）", len(bound))
	}
}

func TestSplitSecurityPolicy_partialGroups(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	router := splitRouter(t)
	// 两特征组混合（detection + GeoIP → g1+g3）
	res, err := db.DB.Exec(`INSERT INTO security_policies (name,mode,geoip_mode,geoip_countries,policy_type,enabled) VALUES ('mix-two','detection','deny','["海外"]','mixed',1)`)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	if _, err := db.DB.Exec(`INSERT INTO lb_rules (caddy_id,name,protocol,domain,listen_port,enabled) VALUES ('lb_s3','lb_s3','http','s3.test',8080,1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`INSERT INTO security_policy_bindings (rule_caddy_id,policy_id) VALUES ('lb_s3',?)`, id); err != nil {
		t.Fatal(err)
	}

	response := postSplit(t, router, int(id))
	if response.Code != http.StatusOK {
		t.Fatalf("split status=%d body=%s, want 200", response.Code, response.Body.String())
	}
	var payload splitPayload
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if len(payload.Data.Created) != 2 || !payload.Data.DeletedOriginal {
		t.Fatalf("split result=%+v, want created=2 deleted=true", payload.Data)
	}
	for _, child := range payload.Data.Created {
		if child.PolicyType == "stage2" {
			t.Fatalf("empty stage2 group must not produce a child: %+v", payload.Data.Created)
		}
	}
}
func TestSplitSecurityPolicy_disabledTrustStillSplitsToStage0(t *testing.T) {
	// Given: mixed 策略携带信任名单条目但信任开关关闭（ip_whitelist_enabled=0）
	// ——信任名单属阶段 0 能力，拆分必须保留配置生成 stage0 子策略（禁用态），
	// 不得因开关关闭静默丢条目（2026-09-21 约定：信任恒归独立阶段 0）。
	setupSecurityPolicyTestDB(t)
	router := splitRouter(t)
	res, err := db.DB.Exec(`INSERT INTO security_policies (name,mode,ip_whitelist,ip_whitelist_enabled,policy_type,enabled)
		VALUES ('mix-disabled-trust','detection','["198.51.100.7"]',0,'mixed',1)`)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()

	// When
	response := postSplit(t, router, int(id))

	// Then: stage0 子策略照常生成，条目与禁用态原样保留
	if response.Code != http.StatusOK {
		t.Fatalf("split status=%d body=%s, want 200", response.Code, response.Body.String())
	}
	var payload splitPayload
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode: %v (body=%s)", err, response.Body.String())
	}
	byType := map[string]int{}
	for _, child := range payload.Data.Created {
		byType[child.PolicyType] = child.ID
	}
	stage0ID, ok := byType["stage0"]
	if !ok {
		t.Fatalf("created=%+v, want stage0 child for disabled-trust entries", payload.Data.Created)
	}
	var whitelist string
	var wlEnabled bool
	if err := db.DB.QueryRow(`SELECT COALESCE(ip_whitelist,'[]'), COALESCE(ip_whitelist_enabled,0) FROM security_policies WHERE id=?`, stage0ID).Scan(&whitelist, &wlEnabled); err != nil {
		t.Fatal(err)
	}
	if whitelist != `["198.51.100.7"]` {
		t.Fatalf("stage0 whitelist=%q, want entries preserved", whitelist)
	}
	if wlEnabled {
		t.Fatal("stage0 ip_whitelist_enabled=true, want disabled state preserved (false)")
	}
}

func TestSplitSecurityPolicy_overflowRuleSkippedAndOriginalKept(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	router := splitRouter(t)
	mixedID := seedSplitFixture(t)
	// lb_s1 再绑 14 条其他策略（含原混合共 15 条）——拆分后 14+3=17 超上限 → skipped
	for i := range 14 {
		res, err := db.DB.Exec(`INSERT INTO security_policies (name,mode,policy_type,enabled) VALUES (?, 'off', 'stage3', 1)`, "other-"+strconv.Itoa(i))
		if err != nil {
			t.Fatal(err)
		}
		oid, _ := res.LastInsertId()
		if _, err := db.DB.Exec(`INSERT INTO security_policy_bindings (rule_caddy_id,policy_id) VALUES ('lb_s1',?)`, oid); err != nil {
			t.Fatal(err)
		}
	}

	response := postSplit(t, router, mixedID)
	if response.Code != http.StatusOK {
		t.Fatalf("split status=%d body=%s, want 200", response.Code, response.Body.String())
	}
	var payload splitPayload
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Data.Remapped != 1 || len(payload.Data.Skipped) != 1 || payload.Data.Skipped[0]["rule_id"] != "lb_s1" {
		t.Fatalf("split result=%+v, want remapped=1 skipped=[lb_s1]", payload.Data)
	}
	if payload.Data.DeletedOriginal {
		t.Fatal("original must be kept while a rule still references it")
	}
	// lb_s1 原绑定保留不动
	var count int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_policy_bindings WHERE rule_caddy_id='lb_s1' AND policy_id=?`, mixedID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatal("skipped rule must keep its original binding")
	}
	var original int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_policies WHERE id=?`, mixedID).Scan(&original); err != nil {
		t.Fatal(err)
	}
	if original != 1 {
		t.Fatal("original mixed policy must be kept while in use")
	}
}

// 上限边界与双门共存（2026-11-18 上限 8→10）：lb_s3 现存 7 条其他绑定+原混合，
// 拆分后 7+3=10 恰达上限 → 照常重映射；lb_s1 现存 9 条其他（含原混合共 10）→
// 10+3=13 超上限 skipped（上限门）；lb_s2 现存 4 条其他+1 条 stage2 并存
// （5+3=9 不超上限门、命中限流唯一门）——两门在同一次拆分事务内同时生效，
// 任一命中即保留原绑定，原策略因 skipped 保留。
func TestSplitSecurityPolicy_capBoundaryAndStage2GateCoexist(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	router := splitRouter(t)
	mixedID := seedSplitFixture(t)
	// stage2 存量策略（与 lb_s2 并存绑定，触发限流唯一门）
	res, err := db.DB.Exec(`INSERT INTO security_policies (name,mode,human_verify_mode,human_verify_type,policy_type,enabled)
		VALUES ('cap-cc-live','off','force','slider','stage2',1)`)
	if err != nil {
		t.Fatal(err)
	}
	stage2ID, _ := res.LastInsertId()
	addOtherBindings := func(rule string, n int) {
		t.Helper()
		for i := range n {
			res, err := db.DB.Exec(`INSERT INTO security_policies (name,mode,policy_type,enabled) VALUES (?, 'off', 'stage3', 1)`, rule+"-other-"+strconv.Itoa(i))
			if err != nil {
				t.Fatal(err)
			}
			oid, _ := res.LastInsertId()
			if _, err := db.DB.Exec(`INSERT INTO security_policy_bindings (rule_caddy_id,policy_id) VALUES (?,?)`, rule, oid); err != nil {
				t.Fatal(err)
			}
		}
	}
	addOtherBindings("lb_s1", 14) // 现存 15（14+原混合）→ 14+3=17 超上限
	addOtherBindings("lb_s2", 4)  // 现存 4 其他+1 stage2+原混合=6 → 6+3=9 不超上限门、中限流门
	if _, err := db.DB.Exec(`INSERT INTO security_policy_bindings (rule_caddy_id,policy_id) VALUES ('lb_s2',?)`, stage2ID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`INSERT INTO lb_rules (caddy_id,name,protocol,domain,listen_port,enabled) VALUES ('lb_s3','lb_s3','http','s3.test',8080,1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`INSERT INTO security_policy_bindings (rule_caddy_id,policy_id) VALUES ('lb_s3',?)`, mixedID); err != nil {
		t.Fatal(err)
	}
	addOtherBindings("lb_s3", 13) // 现存 13 其他+原混合 → 13+3=16 恰达上限

	response := postSplit(t, router, mixedID)
	if response.Code != http.StatusOK {
		t.Fatalf("split status=%d body=%s, want 200", response.Code, response.Body.String())
	}
	var payload splitPayload
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Data.Remapped != 1 || len(payload.Data.Skipped) != 2 || payload.Data.DeletedOriginal {
		t.Fatalf("split result=%+v, want remapped=1 skipped=2 deleted=false", payload.Data)
	}
	reasons := map[string]string{}
	for _, s := range payload.Data.Skipped {
		id, _ := s["rule_id"].(string)
		reasons[id], _ = s["reason"].(string)
	}
	if !strings.Contains(reasons["lb_s1"], "合并后超过 16 条策略上限") {
		t.Fatalf("lb_s1 reason=%q, want containing 合并后超过 16 条策略上限", reasons["lb_s1"])
	}
	if !strings.Contains(reasons["lb_s2"], "CC 防护") {
		t.Fatalf("lb_s2 reason=%q, want CC 防护 uniqueness message", reasons["lb_s2"])
	}
	// lb_s3 重映射后恰 16 条绑定（13 其他+3 子策略），原混合绑定消失
	var count int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_policy_bindings WHERE rule_caddy_id='lb_s3'`).Scan(&count); err != nil || count != 16 {
		t.Fatalf("lb_s3 binding count=%d (err=%v), want 16", count, err)
	}
	var mixedBound int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_policy_bindings WHERE rule_caddy_id='lb_s3' AND policy_id=?`, mixedID).Scan(&mixedBound); err != nil || mixedBound != 0 {
		t.Fatalf("lb_s3 must drop original mixed binding (count=%d, err=%v)", mixedBound, err)
	}
}

func TestSplitSecurityPolicy_rejectsChildNameOverLimit(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	router := splitRouter(t)
	name := strings.Repeat("界", 96)
	res, err := db.DB.Exec(`INSERT INTO security_policies (name,mode,policy_type,enabled) VALUES (?,'blocking','mixed',1)`, name)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	if _, err := db.DB.Exec(`INSERT INTO lb_rules (caddy_id,name,protocol,domain,listen_port,enabled) VALUES ('lb_long','long','http','long.test',8080,1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`INSERT INTO security_policy_bindings (rule_caddy_id,policy_id) VALUES ('lb_long',?)`, id); err != nil {
		t.Fatal(err)
	}
	response := postSplit(t, router, int(id))
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "100") {
		t.Fatalf("over-limit child name status=%d body=%s, want named 400", response.Code, response.Body.String())
	}
	var policies, bindings int
	_ = db.DB.QueryRow(`SELECT COUNT(*) FROM security_policies`).Scan(&policies)
	_ = db.DB.QueryRow(`SELECT COUNT(*) FROM security_policy_bindings`).Scan(&bindings)
	if policies != 1 || bindings != 1 {
		t.Fatalf("rejected split must leave original policy/binding unchanged: policies=%d bindings=%d", policies, bindings)
	}
}

func TestSplitSecurityPolicy_rejectsZeroFeatureMixed(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	router := splitRouter(t)
	res, err := db.DB.Exec(`INSERT INTO security_policies (name,mode,policy_type,enabled) VALUES ('empty-mixed','off','mixed',1)`)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	if _, err := db.DB.Exec(`INSERT INTO lb_rules (caddy_id,name,protocol,domain,listen_port,enabled) VALUES ('lb_empty','empty','http','empty.test',8080,1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`INSERT INTO security_policy_bindings (rule_caddy_id,policy_id) VALUES ('lb_empty',?)`, id); err != nil {
		t.Fatal(err)
	}
	response := postSplit(t, router, int(id))
	if response.Code != http.StatusBadRequest {
		t.Fatalf("zero-feature split status=%d body=%s, want 400", response.Code, response.Body.String())
	}
	var policies, bindings int
	_ = db.DB.QueryRow(`SELECT COUNT(*) FROM security_policies`).Scan(&policies)
	_ = db.DB.QueryRow(`SELECT COUNT(*) FROM security_policy_bindings`).Scan(&bindings)
	if policies != 1 || bindings != 1 {
		t.Fatalf("zero-feature split must not delete original protection: policies=%d bindings=%d", policies, bindings)
	}
}

func TestSplitSecurityPolicy_nonMixedRejected(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	router := splitRouter(t)
	res, err := db.DB.Exec(`INSERT INTO security_policies (name,mode,policy_type,enabled) VALUES ('typed','blocking','stage3',1)`)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()

	if response := postSplit(t, router, int(id)); response.Code != http.StatusBadRequest {
		t.Fatalf("non-mixed split status=%d, want 400", response.Code)
	}
	if response := postSplit(t, router, 99999); response.Code != http.StatusNotFound {
		t.Fatalf("missing policy split status=%d, want 404", response.Code)
	}
}

// 限流策略唯一门：mixed 存量形态可合法与 stage2 并存绑定（[mixed,
// stage2]——BindRuleToPolicy 唯一门不追溯存量），拆分产出 stage2 子策略后
// 若直接重映射会出现单规则双限流——冲突规则必须进 skipped 保留原绑定
// （与 >5 上限同口径），无冲突规则照常重映射，原策略因 skipped 保留。
func TestSplitSecurityPolicy_skipsRuleWithExistingStage2(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	router := splitRouter(t)
	// Given：mixed 仅限流特征——拆分产出单个 stage2 子策略；
	// 两条规则已并存绑定 [mixed, stage2]，一条规则仅绑 mixed
	res, err := db.DB.Exec(`INSERT INTO security_policies (name,mode,human_verify_mode,human_verify_type,policy_type,enabled)
		VALUES ('legacy-rl','off','force','slider','mixed',1)`)
	if err != nil {
		t.Fatal(err)
	}
	mixedID, err := res.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	res, err = db.DB.Exec(`INSERT INTO security_policies (name,mode,human_verify_mode,human_verify_type,policy_type,enabled)
		VALUES ('rl-live','off','force','slider','stage2',1)`)
	if err != nil {
		t.Fatal(err)
	}
	stage2ID, err := res.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range []string{"lb_dual", "lb_dual2"} {
		for _, pid := range []int64{mixedID, stage2ID} {
			if _, err := db.DB.Exec(`INSERT INTO security_policy_bindings (rule_caddy_id,policy_id) VALUES (?,?)`, rule, pid); err != nil {
				t.Fatalf("seed binding %s->%d: %v", rule, pid, err)
			}
		}
	}
	if _, err := db.DB.Exec(`INSERT INTO security_policy_bindings (rule_caddy_id,policy_id) VALUES ('lb_clean',?)`, mixedID); err != nil {
		t.Fatal(err)
	}
	// 协议门前置：重映射目标必须是真实存在的 HTTP 规则（正常写路径的绑定
	// 恒满足；缺行=悬挂绑定，会被协议门判「规则不存在」进 skipped）。
	for _, rule := range []string{"lb_dual", "lb_dual2", "lb_clean"} {
		if _, err := db.DB.Exec(`INSERT INTO lb_rules (caddy_id,name,protocol,listen_port,enabled) VALUES (?,?, 'http', 8080, 1)`, rule, rule); err != nil {
			t.Fatalf("seed http rule %s: %v", rule, err)
		}
	}

	// When
	response := postSplit(t, router, int(mixedID))

	// Then：冲突规则进 skipped（限流原因），无冲突规则重映射，原策略保留
	if response.Code != http.StatusOK {
		t.Fatalf("split status=%d body=%s, want 200", response.Code, response.Body.String())
	}
	var payload splitPayload
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode: %v (body=%s)", err, response.Body.String())
	}
	if payload.Data.Remapped != 1 || len(payload.Data.Skipped) != 2 || payload.Data.DeletedOriginal {
		t.Fatalf("split result=%+v, want remapped=1 skipped=2 deleted=false", payload.Data)
	}
	skippedIDs := map[string]bool{}
	for _, s := range payload.Data.Skipped {
		skippedIDs[s["rule_id"].(string)] = true
		if reason, _ := s["reason"].(string); !strings.Contains(reason, "CC 防护") {
			t.Fatalf("skip reason=%q, want CC 防护 uniqueness message", reason)
		}
	}
	if !skippedIDs["lb_dual"] || !skippedIDs["lb_dual2"] {
		t.Fatalf("skipped rules=%v, want lb_dual+lb_dual2", skippedIDs)
	}
	if len(payload.Data.Created) != 1 || payload.Data.Created[0].PolicyType != "stage2" {
		t.Fatalf("created=%+v, want single stage2 child", payload.Data.Created)
	}
	childID := payload.Data.Created[0].ID
	// 冲突规则原绑定不动：仍为 {mixed, stage2}，无 stage2 子策略混入
	for _, rule := range []string{"lb_dual", "lb_dual2"} {
		var mixedBound, total int
		if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_policy_bindings WHERE rule_caddy_id=? AND policy_id=?`, rule, mixedID).Scan(&mixedBound); err != nil {
			t.Fatal(err)
		}
		if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_policy_bindings WHERE rule_caddy_id=?`, rule).Scan(&total); err != nil {
			t.Fatal(err)
		}
		if mixedBound != 1 || total != 2 {
			t.Fatalf("rule %s bindings mixed=%d total=%d, want original [mixed,stage2] kept", rule, mixedBound, total)
		}
		var childBound int
		if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_policy_bindings WHERE rule_caddy_id=? AND policy_id=?`, rule, childID).Scan(&childBound); err != nil {
			t.Fatal(err)
		}
		if childBound != 0 {
			t.Fatalf("rule %s must not gain the stage2 child binding", rule)
		}
	}
	// 无冲突规则正常重映射：mixed 绑定删除、stage2 子策略绑定在位
	var cleanMixed, cleanTotal, cleanChild int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_policy_bindings WHERE rule_caddy_id='lb_clean' AND policy_id=?`, mixedID).Scan(&cleanMixed); err != nil {
		t.Fatal(err)
	}
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_policy_bindings WHERE rule_caddy_id='lb_clean'`).Scan(&cleanTotal); err != nil {
		t.Fatal(err)
	}
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_policy_bindings WHERE rule_caddy_id='lb_clean' AND policy_id=?`, childID).Scan(&cleanChild); err != nil {
		t.Fatal(err)
	}
	if cleanMixed != 0 || cleanTotal != 1 || cleanChild != 1 {
		t.Fatalf("lb_clean remap mixed=%d total=%d child=%d, want [stage2 child] only", cleanMixed, cleanTotal, cleanChild)
	}
	// skipped 非空 → 原 mixed 策略保留
	var original int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_policies WHERE id=?`, mixedID).Scan(&original); err != nil {
		t.Fatal(err)
	}
	if original != 1 {
		t.Fatal("original mixed policy must be kept while a skipped rule still references it")
	}
}

// fillSecurityPolicies 补足策略行到 total 条（上限判定的种子辅助）。
func fillSecurityPolicies(t *testing.T, total int) {
	t.Helper()
	var current int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_policies`).Scan(&current); err != nil {
		t.Fatal(err)
	}
	for i := current; i < total; i++ {
		if _, err := db.DB.Exec(`INSERT INTO security_policies (name, mode) VALUES (?, 'off')`, "filler-"+strconv.Itoa(i)); err != nil {
			t.Fatalf("fill policy %d: %v", i, err)
		}
	}
}

// 拆分是「新建策略」路径：子策略同样受全局 200 条上限约束。上限检查必须在
// 事务内按「当前条数 + 本次子策略数」fail-closed——否则 200 条混合策略一次
// 拆成 800 条子策略，逐行消费的列表/导入面被批量绕开。
func TestSplitSecurityPolicy_respectsGlobalPolicyLimit(t *testing.T) {
	t.Run("over limit rejects without partial children", func(t *testing.T) {
		setupSecurityPolicyTestDB(t)
		mixedID := seedSplitFixture(t) // 1 行；本次将产出 3 条子策略（阶段 1/2/3）
		fillSecurityPolicies(t, securityPolicyMaxGlobalCount-2)
		router := splitRouter(t)
		recorder := postSplit(t, router, mixedID)
		if recorder.Code != http.StatusBadRequest {
			t.Fatalf("status=%d body=%s, want 400（%d 条 + 3 子策略触顶）", recorder.Code, recorder.Body.String(), securityPolicyMaxGlobalCount-2)
		}
		var total int
		if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_policies`).Scan(&total); err != nil {
			t.Fatal(err)
		}
		if total != securityPolicyMaxGlobalCount-2 {
			t.Fatalf("策略总数=%d, want %d（拒绝时不得留下半截子策略）", total, securityPolicyMaxGlobalCount-2)
		}
		var childCount int
		if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_policies WHERE name LIKE 'legacy-mix（%'`).Scan(&childCount); err != nil {
			t.Fatal(err)
		}
		if childCount != 0 {
			t.Fatalf("子策略落库 %d 条, want 0", childCount)
		}
	})

	t.Run("at boundary accepts", func(t *testing.T) {
		setupSecurityPolicyTestDB(t)
		mixedID := seedSplitFixture(t)
		fillSecurityPolicies(t, securityPolicyMaxGlobalCount-3)
		recorder := postSplit(t, splitRouter(t), mixedID)
		if recorder.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s, want 200（%d 条 + 3 子策略恰好到顶）", recorder.Code, recorder.Body.String(), securityPolicyMaxGlobalCount-3)
		}
		var total int
		if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_policies`).Scan(&total); err != nil {
			t.Fatal(err)
		}
		// 无 skipped 时原策略被删除：197 + 3 子策略 - 1 原策略 = 199。
		if total != securityPolicyMaxGlobalCount-1 {
			t.Fatalf("策略总数=%d, want %d", total, securityPolicyMaxGlobalCount-1)
		}
	})
}

// 空 ip_acl_mode 是存量脏值：拆出的阶段 1 子策略落库必须用归一后的 deny
// （与 Create 缺省口径一致），而校验与落库共用同一归一值。
func TestSplitSecurityPolicy_normalizesEmptyACLMode(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	res, err := db.DB.Exec(`INSERT INTO security_policies (name,mode,ip_acl_enabled,ip_acl_mode,ip_acl_list,policy_type,enabled)
		VALUES ('legacy-empty-acl','blocking',1,'','["203.0.113.0/24"]','mixed',0)`)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	recorder := postSplit(t, splitRouter(t), int(id))
	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s, want 200", recorder.Code, recorder.Body.String())
	}
	var mode string
	if err := db.DB.QueryRow(`SELECT COALESCE(ip_acl_mode,'') FROM security_policies WHERE name='legacy-empty-acl（阶段 1）'`).Scan(&mode); err != nil {
		t.Fatalf("read stage1 child: %v", err)
	}
	if mode != "deny" {
		t.Fatalf("stage1 子策略 ip_acl_mode=%q, want 归一后的 deny", mode)
	}
}

// 拆分必须可重入：首轮因绑定上限跳过部分规则时原策略被保留（明确的恢复
// 契约），管理员腾出位置后再次拆分应复用首轮创建的同名同阶段子策略，而不是
// 再复制一整套——否则策略额度被重复行挤占、列表/绑定出现同名歧义，迁移状态
// 永不收敛。
func TestSplitSecurityPolicy_retryReusesExistingChildren(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	router := splitRouter(t)
	mixedID := seedSplitFixture(t)
	// lb_s1 再绑 14 条其他策略（含原混合共 15 条）→ 首轮 14+3=17 超上限被跳过
	for i := range 14 {
		res, err := db.DB.Exec(`INSERT INTO security_policies (name,mode,policy_type,enabled) VALUES (?, 'off', 'stage3', 1)`, "retry-other-"+strconv.Itoa(i))
		if err != nil {
			t.Fatal(err)
		}
		oid, _ := res.LastInsertId()
		if _, err := db.DB.Exec(`INSERT INTO security_policy_bindings (rule_caddy_id,policy_id) VALUES ('lb_s1',?)`, oid); err != nil {
			t.Fatal(err)
		}
	}

	first := postSplit(t, router, mixedID)
	if first.Code != http.StatusOK {
		t.Fatalf("first split status=%d body=%s, want 200", first.Code, first.Body.String())
	}
	var firstPayload splitPayload
	if err := json.Unmarshal(first.Body.Bytes(), &firstPayload); err != nil {
		t.Fatal(err)
	}
	if firstPayload.Data.Remapped != 1 || len(firstPayload.Data.Skipped) != 1 || firstPayload.Data.DeletedOriginal {
		t.Fatalf("first split=%+v, want remapped=1 skipped=1 deleted=false", firstPayload.Data)
	}
	if len(firstPayload.Data.Created) != 3 {
		t.Fatalf("first split created=%d, want 3", len(firstPayload.Data.Created))
	}
	firstChildIDs := make(map[string]int, 3)
	for _, child := range firstPayload.Data.Created {
		firstChildIDs[child.PolicyType] = child.ID
	}
	var policiesAfterFirst int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_policies`).Scan(&policiesAfterFirst); err != nil {
		t.Fatal(err)
	}

	// 管理员给受阻规则解绑腾出位置（只解绑，不删除策略行）
	if _, err := db.DB.Exec(`DELETE FROM security_policy_bindings WHERE rule_caddy_id='lb_s1' AND policy_id != ?`, mixedID); err != nil {
		t.Fatal(err)
	}

	// When：同一混合策略再次拆分
	second := postSplit(t, router, mixedID)
	if second.Code != http.StatusOK {
		t.Fatalf("second split status=%d body=%s, want 200", second.Code, second.Body.String())
	}
	var secondPayload splitPayload
	if err := json.Unmarshal(second.Body.Bytes(), &secondPayload); err != nil {
		t.Fatal(err)
	}

	// Then：不新增策略行，子策略 ID 与首轮完全一致
	var policiesAfterSecond int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_policies`).Scan(&policiesAfterSecond); err != nil {
		t.Fatal(err)
	}
	if policiesAfterSecond != policiesAfterFirst-1 {
		t.Fatalf("策略总数 %d → %d, want 仅删除原混合策略（-1）", policiesAfterFirst, policiesAfterSecond)
	}
	if len(secondPayload.Data.Created) != 3 {
		t.Fatalf("second split created=%d, want 3（复用首轮子策略）", len(secondPayload.Data.Created))
	}
	for _, child := range secondPayload.Data.Created {
		if firstChildIDs[child.PolicyType] != child.ID {
			t.Fatalf("second split %s child id=%d, want 首轮 %d（不得新建）", child.PolicyType, child.ID, firstChildIDs[child.PolicyType])
		}
	}
	if len(secondPayload.Data.Skipped) != 0 || !secondPayload.Data.DeletedOriginal {
		t.Fatalf("second split=%+v, want skipped=0 deleted=true", secondPayload.Data)
	}
	// 重映射完成后该规则只引用三套单职子策略
	var bound int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_policy_bindings WHERE rule_caddy_id='lb_s1'`).Scan(&bound); err != nil {
		t.Fatal(err)
	}
	if bound != 3 {
		t.Fatalf("lb_s1 bindings=%d, want 3", bound)
	}
	var staleOriginal int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_policy_bindings WHERE policy_id=?`, mixedID).Scan(&staleOriginal); err != nil {
		t.Fatal(err)
	}
	if staleOriginal != 0 {
		t.Fatalf("原混合策略残留绑定=%d, want 0", staleOriginal)
	}
}

// 同名同阶段但配置不同 → 显式冲突（409），既不新建子策略也不静默复用他人的
// 同名策略，原策略与其绑定原样保留。
func TestSplitSecurityPolicy_retryConflictsOnSameNameDifferentConfig(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	router := splitRouter(t)
	mixedID := seedSplitFixture(t)
	// 与首轮会产出的 stage3 子策略同名，但 mode 不同（原策略 blocking）
	if _, err := db.DB.Exec(`INSERT INTO security_policies (name,mode,policy_type,enabled) VALUES ('legacy-mix（阶段 3）','off','stage3',1)`); err != nil {
		t.Fatal(err)
	}

	response := postSplit(t, router, mixedID)
	if response.Code != http.StatusConflict {
		t.Fatalf("status=%d body=%s, want 409 同名冲突", response.Code, response.Body.String())
	}
	if body := response.Body.String(); !strings.Contains(body, "同名") || !strings.Contains(body, "legacy-mix（阶段 3）") {
		t.Fatalf("body=%s, want 点名同名冲突策略", body)
	}
	// 冲突在中止整套拆分的插入之前判定 → 不得留下任何半截子策略
	var childCount int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_policies WHERE name LIKE 'legacy-mix（阶段 %'`).Scan(&childCount); err != nil {
		t.Fatal(err)
	}
	if childCount != 1 {
		t.Fatalf("同名子策略行数=%d, want 1（只有预先存在的那条）", childCount)
	}
	var originalBindings int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_policy_bindings WHERE policy_id=?`, mixedID).Scan(&originalBindings); err != nil {
		t.Fatal(err)
	}
	if originalBindings != 2 {
		t.Fatalf("原策略绑定=%d, want 2（冲突不得改动绑定）", originalBindings)
	}
}
