package handlers

// 省略策略类型创建（按内容推断类型）与显式类型路径同口径归零阶段外字段；存量带休眠字段的
// 行在更新时，「回带值 = 库内现值」的阶段外字段视为惰性（随保存归零，而不是 400）。

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/db"
)

type policyStageRow struct {
	PolicyType, Mode, CRSGroups, CRSExcluded, CustomRules string
	ACLEnabled, WLEnabled, WAFResp, LogBody, TrustDetect  bool
}

func loadPolicyStageRow(t *testing.T, id int64) policyStageRow {
	t.Helper()
	var row policyStageRow
	err := db.DB.QueryRow(`SELECT COALESCE(policy_type,''), COALESCE(mode,''), COALESCE(crs_rule_groups,'[]'), COALESCE(crs_excluded_rules,'[]'), COALESCE(custom_rules,'[]'),
		ip_acl_enabled, ip_whitelist_enabled, waf_check_response, log_request_body, COALESCE(trust_detection,0) FROM security_policies WHERE id=?`, id).
		Scan(&row.PolicyType, &row.Mode, &row.CRSGroups, &row.CRSExcluded, &row.CustomRules, &row.ACLEnabled, &row.WLEnabled, &row.WAFResp, &row.LogBody, &row.TrustDetect)
	if err != nil {
		t.Fatalf("读取策略行: %v", err)
	}
	return row
}

// stageRow 一条阶段外字段已归零的策略行（三个清单列按库里的 COALESCE 口径是 "[]"）。
func stageRow(policyType string, aclEnabled bool) policyStageRow {
	return policyStageRow{PolicyType: policyType, Mode: "off", CRSGroups: "[]", CRSExcluded: "[]", CustomRules: "[]", ACLEnabled: aclEnabled}
}

func createPolicyID(t *testing.T, router *gin.Engine, body map[string]any) int64 {
	t.Helper()
	rec := postJSON(t, router, "/security/policies", body)
	var resp struct {
		Data struct {
			ID int64 `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || (rec.Code != http.StatusOK && rec.Code != http.StatusCreated) {
		t.Fatalf("创建策略: status=%d body=%s", rec.Code, rec.Body.String())
	}
	return resp.Data.ID
}

func policyPath(id int64) string {
	return "/security/policies/" + strconv.FormatInt(id, 10)
}

// 省略类型创建时按内容推断类型，阶段外字段要与显式类型路径同口径归零——此前只归一了状态码，
// CRS 组 / WAF 开关 / 默认为开的信任名单开关原样落库。这类策略在面板编辑向导里保存时被更新
// 的矛盾载荷门 400 拒绝（面板回带的正是这些库内休眠值），面板里没有控件能清掉，改不了。
func TestCreateSecurityPolicy_inferredTypeZeroesOutOfStageFields(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	useCRSRuleIndexFixture(t)
	router := newSecurityRouter(t)
	acl := map[string]any{"ip_acl_enabled": true, "ip_acl_mode": "deny", "ip_acl_list": `["203.0.113.0/24"]`}
	merge := func(base, extra map[string]any) map[string]any {
		out := map[string]any{}
		for k, v := range base {
			out[k] = v
		}
		for k, v := range extra {
			out[k] = v
		}
		return out
	}
	stage1 := stageRow("stage1", true)
	cases := []struct {
		name string
		body map[string]any
		want policyStageRow
	}{
		{"IP 访问控制 + 规则组", merge(acl, map[string]any{"crs_rule_groups": `["42"]`}), stage1},
		{"仅 IP 访问控制", acl, stage1},
		{"零能力（推断为内容防护）", map[string]any{}, stageRow("stage3", false)},
		{"强制人机验证（推断为 CC 防护）", map[string]any{"human_verify_mode": "force"}, stageRow("stage2", false)},
		{"IP 访问控制 + WAF 开关", merge(acl, map[string]any{"waf_check_response": true}), stage1},
	}
	for _, c := range cases {
		c.body["name"] = c.name
		if got := loadPolicyStageRow(t, createPolicyID(t, router, c.body)); got != c.want {
			t.Errorf("%s：落库=%+v，应为 %+v（阶段外字段归零）", c.name, got, c.want)
		}
	}
	// 对照：显式类型的归零不变
	explicit := merge(acl, map[string]any{"name": "显式类型", "policy_type": "stage1", "crs_rule_groups": `["42"]`})
	if got := loadPolicyStageRow(t, createPolicyID(t, router, explicit)); got != stage1 {
		t.Fatalf("显式类型路径：落库=%+v，应为 %+v", got, stage1)
	}
}

// 存量行救援：修复前省略类型创建出来的行带着休眠的阶段外字段，面板保存时原样回带这些
// 库内现值——更新把其中的休眠值视为惰性（随保存归零）而不是按矛盾载荷 400；库内这个值
// 若仍在产生效果（在役的防护），回带也不放行。真要改阶段外字段（与库内现值不同）同样 400。
func TestUpdateSecurityPolicy_echoedOutOfStageValuesAreInert(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	useCRSRuleIndexFixture(t)
	router := newSecurityRouter(t)
	dormant := stageRow("stage1", true)
	dormant.CRSGroups, dormant.WLEnabled, dormant.WAFResp = `["42"]`, true, true
	zeroed := stageRow("stage1", true)
	seed := func(name string) int64 {
		t.Helper()
		res, err := db.DB.Exec(`INSERT INTO security_policies (name, mode, policy_type, enabled, ip_acl_enabled, ip_acl_mode, ip_acl_list, crs_rule_groups, ip_whitelist_enabled, waf_check_response)
			VALUES (?,'off','stage1',1,1,'deny','["203.0.113.0/24"]','["42"]',1,1)`, name)
		if err != nil {
			t.Fatal(err)
		}
		id, _ := res.LastInsertId()
		return id
	}
	if got := loadPolicyStageRow(t, seed("夹具自检")); got != dormant {
		t.Fatalf("夹具不是「阶段 1 带休眠字段」的形态: %+v", got)
	}
	// 面板保存载荷：阶段外字段回带的正是库内休眠值
	panelPayload := func(mut map[string]any) map[string]any {
		body := map[string]any{
			"name": "存量休眠行", "description": "只改描述", "policy_type": "stage1",
			"mode": "off", "crs_rule_groups": `["42"]`, "crs_excluded_rules": "[]", "custom_rules": "[]",
			"ip_whitelist_enabled": true, "ip_acl_enabled": true, "ip_acl_mode": "deny", "ip_acl_list": `["203.0.113.0/24"]`,
			"waf_check_response": true, "log_request_body": false, "trust_detection": false,
		}
		for k, v := range mut {
			body[k] = v
		}
		return body
	}

	// 面板载荷（回带库内休眠值）可保存，休眠值随这次保存归零
	id := seed("存量休眠行")
	if rec := putJSON(t, router, policyPath(id), panelPayload(nil)); rec.Code != http.StatusOK {
		t.Fatalf("面板载荷（回带库内休眠值）应可保存: status=%d body=%s", rec.Code, rec.Body.String())
	}
	if got := loadPolicyStageRow(t, id); got != zeroed {
		t.Fatalf("面板保存后: 落库=%+v，应为 %+v（休眠值归零、阶段内字段保留）", got, zeroed)
	}

	// 机器客户端 GET → PUT 原样回写同样可保存
	id2 := seed("机器回写行")
	detail := getRequest(t, router, policyPath(id2))
	var out struct {
		Data struct {
			Policy map[string]any `json:"policy"`
		} `json:"data"`
	}
	if err := json.Unmarshal(detail.Body.Bytes(), &out); err != nil || detail.Code != http.StatusOK {
		t.Fatalf("读取详情: status=%d body=%s", detail.Code, detail.Body.String())
	}
	if rec := putJSON(t, router, policyPath(id2), out.Data.Policy); rec.Code != http.StatusOK {
		t.Fatalf("GET → PUT 原样回写应可保存: status=%d body=%s", rec.Code, rec.Body.String())
	}
	if got := loadPolicyStageRow(t, id2); got != zeroed {
		t.Fatalf("原样回写后: 落库=%+v，应为 %+v", got, zeroed)
	}

	// 真要改阶段外字段（与库内现值不同）仍然 400，落库不变
	id3 := seed("真改阶段外字段行")
	for name, mut := range map[string]map[string]any{
		"换规则组":    {"crs_rule_groups": `["43"]`},
		"新开请求体记录": {"log_request_body": true},
		"新开保留检测":  {"trust_detection": true},
	} {
		rec := putJSON(t, router, policyPath(id3), panelPayload(mut))
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "阶段 1 策略不支持") {
			t.Errorf("%s：status=%d body=%s，应为 400 并点名阶段外字段", name, rec.Code, rec.Body.String())
		}
	}
	if got := loadPolicyStageRow(t, id3); got != dormant {
		t.Fatalf("被拒的请求不得改动落库: %+v", got)
	}

	// 在役的防护不是休眠值：即使回带的正是库内现值也不放行，落库不变。
	// 形态一：阶段 3 行上「允许模式 + 空名单」的访问控制正在恒拒全部来源。
	res, err := db.DB.Exec(`INSERT INTO security_policies (name, mode, policy_type, enabled, ip_acl_enabled, ip_acl_mode, ip_acl_list) VALUES ('恒拒在役','off','stage3',1,1,'allow','[]')`)
	if err != nil {
		t.Fatal(err)
	}
	id4, _ := res.LastInsertId()
	rec := putJSON(t, router, policyPath(id4), map[string]any{"description": "只改描述", "policy_type": "stage3", "ip_acl_enabled": true, "ip_acl_mode": "allow", "ip_acl_list": "[]"})
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "阶段 3 策略不支持") {
		t.Errorf("恒拒在役的访问控制：status=%d body=%s，回带也不得放行", rec.Code, rec.Body.String())
	}
	var aclEnabled int
	if err := db.DB.QueryRow(`SELECT ip_acl_enabled FROM security_policies WHERE id=?`, id4).Scan(&aclEnabled); err != nil || aclEnabled != 1 {
		t.Fatalf("恒拒在役的访问控制被改动: enabled=%d err=%v", aclEnabled, err)
	}
	// 形态二：阶段 3 行上带条目的信任名单
	res, err = db.DB.Exec(`INSERT INTO security_policies (name, mode, policy_type, enabled, ip_whitelist_enabled, ip_whitelist) VALUES ('信任名单在役','off','stage3',1,1,'["203.0.113.0/24"]')`)
	if err != nil {
		t.Fatal(err)
	}
	id5, _ := res.LastInsertId()
	rec = putJSON(t, router, policyPath(id5), map[string]any{"description": "只改描述", "policy_type": "stage3", "ip_whitelist_enabled": true, "ip_whitelist": `["203.0.113.0/24"]`})
	if rec.Code != http.StatusBadRequest {
		t.Errorf("带条目的信任名单：status=%d body=%s，回带也不得放行", rec.Code, rec.Body.String())
	}
	// 形态三：阶段 1 行上 WAF 模式为拦截、规则组随行（内置规则集在役）
	res, err = db.DB.Exec(`INSERT INTO security_policies (name, mode, policy_type, enabled, crs_rule_groups) VALUES ('内置规则集在役','blocking','stage1',1,'["42"]')`)
	if err != nil {
		t.Fatal(err)
	}
	id6, _ := res.LastInsertId()
	rec = putJSON(t, router, policyPath(id6), map[string]any{"description": "只改描述", "policy_type": "stage1", "mode": "blocking", "crs_rule_groups": `["42"]`})
	if rec.Code != http.StatusBadRequest {
		t.Errorf("在役的 WAF 模式：status=%d body=%s，回带也不得放行", rec.Code, rec.Body.String())
	}
}

// 「允许模式 + 空名单」的访问控制线上恒拒全部来源，而内容特征判定不把它算作阶段 1 能力
// （名单为空）：省略类型时推断会落到别的阶段，阶段外归零就会把这道恒拒静默丢掉。这种
// 形状必须显式按阶段 1 提交——省略类型回 400 并带稳定键。名单载荷畸形时不抢答，留给后面
// 的解析报真实原因。显式阶段 1 同载荷照常创建并保留。
func TestCreateSecurityPolicy_aclAllowEmptyWithoutExplicitTypeRejected(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	router := newSecurityRouter(t)
	body := map[string]any{"name": "空白名单", "ip_acl_enabled": true, "ip_acl_mode": "allow", "ip_acl_list": "[]"}
	rejected := func(name string, payload map[string]any) {
		t.Helper()
		payload["name"] = name
		rec := postJSON(t, router, "/security/policies", payload)
		var out keyedResponse
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		if rec.Code != http.StatusBadRequest || out.MessageKey != "security.policyAclAllowEmptyNeedsStage1" {
			t.Errorf("%s：status=%d key=%q body=%s，应为 400 / security.policyAclAllowEmptyNeedsStage1", name, rec.Code, out.MessageKey, rec.Body.String())
		}
	}
	rejected("空的内联名单", body)
	rejected("空的名单引用", map[string]any{"ip_acl_enabled": true, "ip_acl_mode": "allow", "ip_acl_list_refs": "[]"})
	// Given 名单载荷畸形：不是「空名单」这个形状，400 的原因应是解析错误
	for name, payload := range map[string]map[string]any{
		"内联名单不是合法 JSON": {"ip_acl_list": "not-json"},
		"名单引用不是合法 JSON": {"ip_acl_list_refs": "not-json"},
	} {
		payload["ip_acl_enabled"], payload["ip_acl_mode"] = true, "allow"
		payload["name"] = name
		rec := postJSON(t, router, "/security/policies", payload)
		var out keyedResponse
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		if rec.Code != http.StatusBadRequest || out.MessageKey == "security.policyAclAllowEmptyNeedsStage1" {
			t.Errorf("%s：status=%d key=%q body=%s，应报解析错误而不是要求显式类型", name, rec.Code, out.MessageKey, rec.Body.String())
		}
	}
	// Then 被拒的策略不得落库
	var count int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_policies`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("被拒的策略不得落库: count=%d err=%v", count, err)
	}
	// 对照：显式阶段 1 同载荷照常创建，恒拒保留
	body["policy_type"] = "stage1"
	var aclEnabled int
	var mode, list string
	if err := db.DB.QueryRow(`SELECT ip_acl_enabled, COALESCE(ip_acl_mode,''), COALESCE(ip_acl_list,'[]') FROM security_policies WHERE id=?`, createPolicyID(t, router, body)).Scan(&aclEnabled, &mode, &list); err != nil {
		t.Fatal(err)
	}
	if aclEnabled != 1 || mode != "allow" || list != "[]" {
		t.Fatalf("显式阶段 1 的空白名单访问控制应原样保留: enabled=%d mode=%s list=%s", aclEnabled, mode, list)
	}
}

// 休眠值按库内现值逐族看「引擎会不会因为它而拦截」：deny 模式配空生效名单的访问控制、
// 地域模式开着但名单为空、人机与 CC 检测都关时的触发动作和阈值——开关与数值都在，线上零
// 强制。这类值被面板或 GET → PUT 原样回带时同样视为惰性（随保存归零）。同族里在役的形态
// （名单带条目、人机开着）回带仍然 400，落库不变。
func TestUpdateSecurityPolicy_echoedDormantControlsAreRescued(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	router := newSecurityRouter(t)
	seed := func(name, set string) int64 {
		t.Helper()
		res, err := db.DB.Exec(`INSERT INTO security_policies (name, mode, policy_type, enabled) VALUES (?,'off','stage3',1)`, name)
		if err != nil {
			t.Fatalf("夹具 %s: %v", name, err)
		}
		id, _ := res.LastInsertId()
		if _, err := db.DB.Exec(`UPDATE security_policies SET `+set+` WHERE id=?`, id); err != nil {
			t.Fatalf("夹具 %s: %v", name, err)
		}
		return id
	}
	echo := func(id int64, fields map[string]any) *httptest.ResponseRecorder {
		t.Helper()
		body := map[string]any{"description": "只改描述", "policy_type": "stage3"}
		for k, v := range fields {
			body[k] = v
		}
		return putJSON(t, router, policyPath(id), body)
	}

	dormant := []struct {
		name    string
		columns string
		echo    map[string]any
		zeroed  string
	}{
		{"deny 配空名单的访问控制", `ip_acl_enabled=1, ip_acl_mode='deny', ip_acl_list='[]'`,
			map[string]any{"ip_acl_enabled": true, "ip_acl_mode": "deny", "ip_acl_list": "[]"},
			`SELECT ip_acl_enabled=0 FROM security_policies WHERE id=?`},
		{"地域模式开着但名单为空", `geoip_mode='deny', geoip_countries='[]'`,
			map[string]any{"geoip_mode": "deny", "geoip_countries": "[]"},
			`SELECT geoip_mode='off' FROM security_policies WHERE id=?`},
		{"人机与 CC 检测都关时的触发动作与阈值", `cc_trigger_action='reject', cc_rps_limit=200`,
			map[string]any{"cc_trigger_action": "reject", "cc_rps_limit": 200},
			`SELECT cc_trigger_action='challenge' AND cc_rps_limit<>200 FROM security_policies WHERE id=?`},
	}
	for _, c := range dormant {
		id := seed(c.name, c.columns)
		if rec := echo(id, c.echo); rec.Code != http.StatusOK {
			t.Errorf("%s：回带休眠值应可保存: status=%d body=%s", c.name, rec.Code, rec.Body.String())
			continue
		}
		var ok bool
		if err := db.DB.QueryRow(c.zeroed, id).Scan(&ok); err != nil || !ok {
			t.Errorf("%s：保存后休眠值应归零（ok=%v err=%v）", c.name, ok, err)
		}
	}
	inService := []struct {
		name    string
		columns string
		echo    map[string]any
	}{
		{"deny 配带条目的名单", `ip_acl_enabled=1, ip_acl_mode='deny', ip_acl_list='["203.0.113.9"]'`,
			map[string]any{"ip_acl_enabled": true, "ip_acl_mode": "deny", "ip_acl_list": `["203.0.113.9"]`}},
		{"地域名单带条目", `geoip_mode='deny', geoip_countries='["美国"]'`,
			map[string]any{"geoip_mode": "deny", "geoip_countries": `["美国"]`}},
		{"人机验证开着", `human_verify_mode='force'`, map[string]any{"human_verify_mode": "force"}},
	}
	for _, c := range inService {
		if rec := echo(seed(c.name, c.columns), c.echo); rec.Code != http.StatusBadRequest {
			t.Errorf("%s：在役的防护回带也不得放行: status=%d body=%s", c.name, rec.Code, rec.Body.String())
		}
	}
}
