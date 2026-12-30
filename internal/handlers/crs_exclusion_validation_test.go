package handlers

// crs_excluded_rules 双格式 / crs_rule_groups 混合选择的保存侧校验矩阵与
// 端到端（listRefs 存在性、列表删除引用拦截、rule-index 端点）测试。

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
	"lazy-balancer-v2/internal/services"
)

// useCRSRuleIndexFixture 写入 920/942 两组最小索引夹具并覆盖导出测试缝
// services.CRSRuleIndexDir（942 组含 942100、942550）。
func useCRSRuleIndexFixture(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{
		"REQUEST-920-PROTOCOL-ANOMALY.conf": `SecRule &REQUEST_HEADERS:Accept "@eq 0" "id:920100,phase:1,log,deny,status:406,msg:'Request Missing an Accept Header'"
`,
		"REQUEST-942-APPLICATION-ATTACK-SQLI.conf": `SecRule ARGS "@rx (?i)union.*select" "id:942100,phase:2,block,msg:'SQLi'"
SecRule ARGS_NAMES "@rx ^id$" "id:942550,phase:2,pass,msg:'SQLi benchmark'"
`,
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatalf("seed %s: %v", name, err)
		}
	}
	old := services.CRSRuleIndexDir
	services.CRSRuleIndexDir = dir
	t.Cleanup(func() { services.CRSRuleIndexDir = old })
}

// seedHandlerIPList 直插一条 IP 地址列表并返回 id。
func seedHandlerIPList(t *testing.T, name, entriesJSON string) int64 {
	t.Helper()
	res, err := db.DB.Exec(`INSERT INTO security_ip_lists (name, entries) VALUES (?, ?)`, name, entriesJSON)
	if err != nil {
		t.Fatalf("seed ip list %s: %v", name, err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestValidateAndNormalizeCRSField_hybridRuleGroups(t *testing.T) {
	useCRSRuleIndexFixture(t)
	cases := []struct {
		payload string
		wantErr string
	}{
		{`["42"]`, ""},
		{`["942100"]`, ""},
		{`["42","942550"]`, ""},
		{`["999999"]`, "规则 ID 不存在于当前 CRS"},
		{`["941"]`, "两位数字组号"},
		{`["9x1"]`, "两位数字组号"},
		{`[" 42"]`, "首尾空白"},
		{`["942100 "]`, "首尾空白"},
		{`["42*"]`, "非法字符"},
		{`not-json`, "JSON 数组"},
	}
	for _, tc := range cases {
		val := tc.payload
		err := validateAndNormalizeCRSField("crs_rule_groups", &val, true)
		if tc.wantErr == "" {
			if err != nil {
				t.Fatalf("groups %s: unexpected error %v", tc.payload, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
			t.Fatalf("groups %s: error = %v, want containing %q", tc.payload, err, tc.wantErr)
		}
	}
}

func TestValidateCRSExcludedRulesPayload_matrix(t *testing.T) {
	useCRSRuleIndexFixture(t)
	cases := []struct {
		name    string
		payload string
		wantErr string
	}{
		// 旧格式：字符集/形状门 + checkIndices 时与新格式同一道索引存在性门
		{"legacy ID", `["942100"]`, ""},
		{"legacy filename", `["REQUEST-942-APPLICATION-ATTACK-SQLI.conf"]`, ""},
		{"legacy stale ID rejected", `["999888"]`, "规则 ID 不存在于当前 CRS"},
		{"legacy illegal form", `["942100L"]`, "必须是 CRS 规则 ID"},
		// 新格式：合法形态
		{"group in index", `[{"target":"42","scope":"all"}]`, ""},
		{"6-digit in index all", `[{"target":"942100"}]`, ""},
		{"scope=ip with ips", `[{"target":"942100","scope":"ip","ips":"1.1.1.1,10.0.0.0/8"}]`, ""},
		{"scope=list with refs", `[{"target":"942550","scope":"list","listRefs":[3,4]}]`, ""},
		{"duplicate entries pass (读侧去重)", `[{"target":"942100"},{"target":"942100"}]`, ""},
		// 新格式：非法形态
		{"stale 6-digit", `[{"target":"999999","scope":"ip","ips":"1.1.1.1"}]`, "规则 ID 不存在于当前 CRS"},
		{"stale group", `[{"target":"99","scope":"ip","ips":"1.1.1.1"}]`, "规则组不存在于当前 CRS"},
		{"bad scope", `[{"target":"942100","scope":"global"}]`, "scope 无效"},
		{"scope=ip empty ips", `[{"target":"942100","scope":"ip"}]`, "必须填写 ips"},
		{"scope=ip bad ip", `[{"target":"942100","scope":"ip","ips":"1.1.1.1,abc"}]`, "无效的 IP/CIDR"},
		{"scope=list empty refs", `[{"target":"942100","scope":"list"}]`, "必须填写 listRefs"},
		{"scope=ip with ips+refs", `[{"target":"42","scope":"ip","ips":"1.1.1.1","listRefs":[3]}]`, "不允许携带 listRefs"},
		{"scope=all with ips", `[{"target":"942100","ips":"1.1.1.1"}]`, "不允许携带 ips/listRefs"},
		{"legacy target scoped", `[{"target":"REQUEST-942-APPLICATION-ATTACK-SQLI.conf","scope":"ip","ips":"1.1.1.1"}]`, "仅支持 scope=all"},
		{"empty target", `[{"target":"  ","scope":"all"}]`, "target 不能为空"},
		{"target whitespace", `[{"target":" 942100"}]`, "首尾空白"},
		{"target charset", `[{"target":"942100*"}`, "JSON 数组"},
		{"73 scenario expanded entries allowed", "[" + strings.TrimSuffix(strings.Repeat(`{"target":"942100"},`, 73), ",") + "]", ""},
		{"over 500 entries", "[" + strings.TrimSuffix(strings.Repeat(`{"target":"942100"},`, 501), ",") + "]", "不能超过 500 条"},
		{"mixed array", `["942100",{"target":"42"}]`, "JSON 数组"},
		{"not json", "oops", "JSON 数组"},
	}
	for _, tc := range cases {
		val := tc.payload
		err := validateCRSExcludedRulesPayload(&val, true)
		if tc.wantErr == "" {
			if err != nil {
				t.Fatalf("%s: unexpected error %v", tc.name, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
			t.Fatalf("%s: error = %v, want containing %q", tc.name, err, tc.wantErr)
		}
	}
}

func TestSecurityPolicyCRSExcludedNewFormatEndToEnd(t *testing.T) {
	useCRSRuleIndexFixture(t)
	setupSecurityPolicyTestDB(t)
	router := newSecurityRouter(t)

	listID := seedHandlerIPList(t, "crs-scoped", `[{"value":"192.0.2.0/24","remark":""}]`)

	// 创建：新格式（scope=ip 带 ips；scope=list 带 listRefs 引用真实列表）→ 200 且原样落库
	// 两个作用域互斥字段不得混在一条里（scope=ip 携带 listRefs 属非法组合，写侧 400）。
	payload := map[string]any{
		"name":               "作用域排除策略",
		"mode":               "blocking",
		"crs_excluded_rules": fmt.Sprintf(`[{"target":"42","scope":"ip","ips":"1.1.1.1"},{"target":"42","scope":"list","listRefs":[%d]}]`, listID),
	}
	id := createTestPolicy(t, router, payload)
	var stored string
	if err := db.DB.QueryRow("SELECT crs_excluded_rules FROM security_policies WHERE id=?", id).Scan(&stored); err != nil {
		t.Fatalf("read stored: %v", err)
	}
	if !strings.Contains(stored, `"scope":"ip"`) || !strings.Contains(stored, fmt.Sprintf(`[%d]`, listID)) {
		t.Fatalf("stored payload = %s", stored)
	}

	// 更新：listRefs 指向不存在列表 → 400 引用了不存在的 IP 列表
	recorder := putJSON(t, router, fmt.Sprintf("/security/policies/%d", id), map[string]any{
		"crs_excluded_rules": `[{"target":"942550","scope":"list","listRefs":[9999]}]`,
	})
	if recorder.Code != http.StatusBadRequest || !strings.Contains(recorder.Body.String(), "引用了不存在的 IP 列表 #9999") {
		t.Fatalf("dangling listRef must 400, got %d body=%s", recorder.Code, recorder.Body.String())
	}

	// 更新：陈旧 6 位 ID → 400 规则 ID 不存在于当前 CRS（PUT 接受新格式的
	// 事件快捷排除支撑面）
	recorder = putJSON(t, router, fmt.Sprintf("/security/policies/%d", id), map[string]any{
		"crs_excluded_rules": `[{"target":"999999","scope":"ip","ips":"1.1.1.1"}]`,
	})
	if recorder.Code != http.StatusBadRequest || !strings.Contains(recorder.Body.String(), "规则 ID 不存在于当前 CRS") {
		t.Fatalf("stale ID must 400, got %d body=%s", recorder.Code, recorder.Body.String())
	}

	// 更新：合法新格式与旧格式仍可落库
	for _, valid := range []string{
		`[{"target":"942100","scope":"ip","ips":"203.0.113.7"}]`,
		`["942100"]`,
	} {
		recorder = putJSON(t, router, fmt.Sprintf("/security/policies/%d", id), map[string]any{"crs_excluded_rules": valid})
		if recorder.Code != http.StatusOK {
			t.Fatalf("valid payload %s must 200, got %d body=%s", valid, recorder.Code, recorder.Body.String())
		}
	}
}

func TestDeleteIPList_blockedByCRSExclusionScopedRef(t *testing.T) {
	useCRSRuleIndexFixture(t)
	setupSecurityPolicyTestDB(t)
	router := newSecurityRouter(t)
	h := &Handlers{}
	router.DELETE("/security/ip-lists/:id", h.DeleteIPList)

	listID := seedHandlerIPList(t, "scoped-ref", `[{"value":"198.51.100.0/24","remark":""}]`)
	createTestPolicy(t, router, map[string]any{
		"name":               "引用列表的作用域排除",
		"mode":               "detection",
		"crs_excluded_rules": fmt.Sprintf(`[{"target":"942550","scope":"list","listRefs":[%d]}]`, listID),
	})

	recorder := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodDelete, fmt.Sprintf("/security/ip-lists/%d", listID), nil)
	router.ServeHTTP(recorder, req)
	if recorder.Code != http.StatusConflict {
		t.Fatalf("list referenced by crs_excluded_rules must block deletion, got %d body=%s", recorder.Code, recorder.Body.String())
	}
}

func TestGetCRSRuleIndex_endpoint(t *testing.T) {
	useCRSRuleIndexFixture(t)
	gin.SetMode(gin.TestMode)
	h := &Handlers{}
	router := gin.New()
	router.GET("/security/crs/rule-index", h.GetCRSRuleIndex)

	recorder := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/security/crs/rule-index", nil)
	router.ServeHTTP(recorder, req)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	var resp struct {
		Code int `json:"code"`
		Data struct {
			Rules []struct {
				ID  string `json:"id"`
				Msg string `json:"msg"`
			} `json:"rules"`
		} `json:"data"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &resp); err != nil {
		t.Fatalf("parse response: %v", err)
	}
	if resp.Code != 0 || len(resp.Data.Rules) != 3 {
		t.Fatalf("rules = %+v, want 3 entries", resp.Data.Rules)
	}
	if resp.Data.Rules[0].ID != "920100" || resp.Data.Rules[2].ID != "942550" {
		t.Fatalf("rules must be id-ascending: %+v", resp.Data.Rules)
	}
	if resp.Data.Rules[1].Msg != "SQLi" {
		t.Fatalf("msg not parsed: %+v", resp.Data.Rules)
	}
}

// 基础设施组（901 初始化 / 949 请求评估 / 959 响应评估）不可排除：排除评估组
// 会让 blocking 策略静默退化为仅记录，与 crs_rule_groups 的剥离口径必须一致。
// 双格式同门：legacy []string 与对象格式都在保存侧 400。
func TestValidateCRSExcludedRulesPayload_rejectsInfraGroups(t *testing.T) {
	targets := []string{
		"01", "49", "59",
		"901100", "949110", "959100",
		"REQUEST-901-INITIALIZATION.conf",
		"REQUEST-949-BLOCKING-EVALUATION.conf",
		"RESPONSE-959-BLOCKING-EVALUATION.conf",
		"900000-902000", "948000-950000", "959500-960000",
	}
	for _, target := range targets {
		t.Run("object-"+target, func(t *testing.T) {
			raw, err := json.Marshal([]map[string]string{{"target": target, "scope": "all"}})
			if err != nil {
				t.Fatal(err)
			}
			payload := string(raw)
			if err := validateCRSExcludedRulesPayload(&payload, false); err == nil {
				t.Fatalf("对象格式排除 %q 必须被拒绝（基础设施组不可排除）", target)
			}
		})
		t.Run("legacy-"+target, func(t *testing.T) {
			raw, err := json.Marshal([]string{target})
			if err != nil {
				t.Fatal(err)
			}
			payload := string(raw)
			if err := validateCRSExcludedRulesPayload(&payload, false); err == nil {
				t.Fatalf("legacy 格式排除 %q 必须被拒绝（基础设施组不可排除）", target)
			}
		})
	}

	// 回归形状：非基础设施排除照常接受（双格式）。
	objectPayload := `[{"target":"942100","scope":"all"}]`
	if err := validateCRSExcludedRulesPayload(&objectPayload, false); err != nil {
		t.Fatalf("非基础设施对象排除不得误拒: %v", err)
	}
	legacyPayload := `["942100"]`
	if err := validateCRSExcludedRulesPayload(&legacyPayload, false); err != nil {
		t.Fatalf("非基础设施 legacy 排除不得误拒: %v", err)
	}
}

// 规则库 / 地址库更新后的失效引用对账（结构化）：规则集页「N 处引用需处理」入口的数据源。
// 两类来源：crs（策略的所选 / 排除 + 场景意图的单条排除）、geo（策略的 geoip_countries）。
// 每条带来源 / 引用方名 / 条目清单；无失效时为空数组（前端直接 .length）。
func TestGetReconcileStale_endpoint(t *testing.T) {
	useCRSRuleIndexFixture(t)
	setupSecurityPolicyTestDB(t)
	gin.SetMode(gin.TestMode)
	h := &Handlers{}
	router := gin.New()
	router.GET("/security/reconcile/stale", h.GetReconcileStale)

	// 策略排除了一条不存在的 CRS 规则；场景意图排除了一条存在的（不应出现）。
	if _, err := db.DB.Exec(`INSERT INTO security_policies (name, enabled, mode, crs_rule_groups, crs_excluded_rules, policy_type) VALUES ('排除了已消失的规则', 1, 'blocking', '["20"]', '[{"target":"999999","scope":"all"}]', '')`); err != nil {
		t.Fatal(err)
	}
	intent := models.DefaultSecurityScenarioIntent()
	intent.Enabled[models.SecurityScenarioWebAttack] = true
	intent.Params[models.SecurityScenarioWebAttack] = json.RawMessage(`{"excluded_rule_ids":["920100"]}`)
	if err := services.SaveSecurityScenarioIntent(intent, 7); err != nil {
		t.Fatal(err)
	}

	recorder := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/security/reconcile/stale", nil)
	router.ServeHTTP(recorder, req)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	var resp struct {
		Code int `json:"code"`
		Data struct {
			CRS []struct {
				Source string   `json:"source"`
				Name   string   `json:"name"`
				Stale  []string `json:"stale"`
			} `json:"crs"`
			Geo []struct {
				Name  string   `json:"name"`
				Stale []string `json:"stale"`
			} `json:"geo"`
			Lists []struct {
				Source string   `json:"source"`
				Name   string   `json:"name"`
				Stale  []string `json:"stale"`
			} `json:"lists"`
		} `json:"data"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v body=%s", err, recorder.Body.String())
	}
	if resp.Code != 0 {
		t.Fatalf("code=%d", resp.Code)
	}
	if resp.Data.Geo == nil {
		t.Fatalf("geo 无失效时必须是空数组而非 null（前端直接 .length）")
	}
	found := false
	for _, item := range resp.Data.CRS {
		if item.Source == "policy" && item.Name == "排除了已消失的规则" {
			found = len(item.Stale) == 1 && item.Stale[0] == "999999"
		}
		if item.Source == "scenario" {
			t.Fatalf("场景只排除了仍存在的规则，不应出现: %+v", item)
		}
	}
	if !found {
		t.Fatalf("crs 应含策略「排除了已消失的规则」→ [999999]，got %+v", resp.Data.CRS)
	}
	if resp.Data.Lists == nil {
		t.Fatal("lists 无失效时必须为空数组而非 null")
	}
}
