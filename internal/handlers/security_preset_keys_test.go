package handlers

// 预置显示键的身份判据（2026-11-25/26 多语言约定，第二轮：apply 之后的列表/
// 绑定面同样必须是英文）。
//
// 关键不变量：只有库内默认行（策略 is_default_policy=1；名单按预置名）才下发
// name_key。用户自建的同名策略（apply 前先建了「信任名单」）属用户内容，键必须
// 为空——否则界面会把用户内容翻译掉，且会与默认行的键混淆。

import (
	"encoding/json"
	"net/http"
	"strconv"
	"testing"

	"lazy-balancer-v2/internal/db"
)

func TestPresetPolicyKeyIdentity(t *testing.T) {
	if got := defaultPresetPolicyKey(false, "信任名单"); got != "" {
		t.Errorf("用户自建同名策略必须不下发显示键，得到 %q", got)
	}
	if got := defaultPresetPolicyKey(true, "信任名单"); got != "default_preset.trust" {
		t.Errorf("默认策略“信任名单”显示键=%q，want default_preset.trust", got)
	}
	if got := defaultPresetPolicyKey(true, "闸阀自建策略"); got != "" {
		t.Errorf("未登记的默认策略名必须返回空键（前端按原文渲染），得到 %q", got)
	}
	if got := defaultPresetIPListKey("信任名单地址列表"); got != "default_preset.trustList" {
		t.Errorf("预置地址列表显示键=%q", got)
	}
	if got := defaultPresetIPListKey("自动封禁名单"); got != "default_preset.systemAutoban" {
		t.Errorf("自动封禁名单显示键=%q", got)
	}
	if got := defaultPresetIPListKey("办公网"); got != "" {
		t.Errorf("用户自建名单必须不下发显示键，得到 %q", got)
	}
}

// 规则库内置源的展示名键按「源注册名」判身份：库内 display_name 不参与判定
// （存量库可拖旧、带外行不得被翻译）。
func TestLibrarySourceDisplayKeyIdentity(t *testing.T) {
	threatWant := map[string]string{
		"ustc":             "default_preset.sourceUstc",
		"firehol_l1":       "default_preset.sourceFirehol",
		"et_compromised":   "default_preset.sourceEt",
		"netapi_attackers": "default_preset.sourceNetapi",
	}
	for source, want := range threatWant {
		if got := threatSourceDisplayKey(source); got != want {
			t.Errorf("威胁源 %s 展示键=%q, want %q", source, got, want)
		}
	}
	if got := threatSourceDisplayKey("acme_threat"); got != "" {
		t.Errorf("未知名威胁源必须不下发显示键，得到 %q", got)
	}
	crawlerWant := map[string]string{
		"googlebot":   "default_preset.crawlerGoogle",
		"gptbot":      "default_preset.crawlerOpenai",
		"bingbot":     "default_preset.crawlerBing",
		"so360spider": "default_preset.crawler360",
	}
	for source, want := range crawlerWant {
		if got := crawlerSourceDisplayKey(source); got != want {
			t.Errorf("爬虫源 %s 展示键=%q, want %q", source, got, want)
		}
	}
	if got := crawlerSourceDisplayKey("acme_bot"); got != "" {
		t.Errorf("未知名爬虫源必须不下发显示键，得到 %q", got)
	}
}

// presetNameKeyByID 把列表/绑定响应解析成 id→name_key。
func policyNameKeysByID(t *testing.T, body []byte, path string) map[int]string {
	t.Helper()
	var resp struct {
		Data []map[string]any `json:"data"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("%s 响应解析失败: %v", path, err)
	}
	keys := map[int]string{}
	for _, row := range resp.Data {
		id, _ := row["id"].(float64)
		key, _ := row["name_key"].(string)
		keys[int(id)] = key
	}
	return keys
}

func TestListSecurityPolicies_presetNameKeyOnlyForDefaultRows(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	router := newSecurityRouter(t)

	// 用户先建了同名策略，随后预置默认行（直插，等价默认策略产物；场景键取种子单源）。
	if _, err := db.DB.Exec(`INSERT INTO security_policies (name, description, mode, policy_type, is_default_policy, scenario_key) VALUES ('信任名单','用户自建同名','off','stage0',0,'')`); err != nil {
		t.Fatalf("insert user policy: %v", err)
	}
	if _, err := db.DB.Exec(`INSERT INTO security_policies (name, description, mode, policy_type, is_default_policy, scenario_key) VALUES ('信任名单', '[默认规则] 引用“信任名单地址列表”，名单内 IP 跳过全部安全阶段；地址可经安全事件页 IP 快捷弹框快速添加/移除', 'off', 'stage0', 1, ?)`, db.DefaultPolicyScenarioKey("信任名单")); err != nil {
		t.Fatalf("insert default policy: %v", err)
	}
	var userID, defaultID int
	if err := db.DB.QueryRow(`SELECT id FROM security_policies WHERE name='信任名单' AND is_default_policy=0`).Scan(&userID); err != nil {
		t.Fatalf("query user policy id: %v", err)
	}
	if err := db.DB.QueryRow(`SELECT id FROM security_policies WHERE name='信任名单' AND is_default_policy=1`).Scan(&defaultID); err != nil {
		t.Fatalf("query default policy id: %v", err)
	}

	recorder := getRequest(t, router, "/security/policies")
	if recorder.Code != http.StatusOK {
		t.Fatalf("list status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	keys := policyNameKeysByID(t, recorder.Body.Bytes(), "/security/policies")
	if got := keys[defaultID]; got != "default_preset.trust" {
		t.Errorf("默认策略行显示键=%q，want default_preset.trust", got)
	}
	if got, ok := keys[userID]; !ok || got != "" {
		t.Errorf("用户自建同名策略必须无显示键（present=%v key=%q）", ok, got)
	}

	// 详情面同口径
	detail := getRequest(t, router, "/security/policies/"+strconv.Itoa(defaultID))
	if detail.Code != http.StatusOK {
		t.Fatalf("detail status=%d body=%s", detail.Code, detail.Body.String())
	}
	var detailResp struct {
		Data struct {
			Policy map[string]any `json:"policy"`
		} `json:"data"`
	}
	if err := json.Unmarshal(detail.Body.Bytes(), &detailResp); err != nil {
		t.Fatalf("detail parse: %v", err)
	}
	if got, _ := detailResp.Data.Policy["name_key"].(string); got != "default_preset.trust" {
		t.Errorf("策略详情 name_key=%q，want default_preset.trust", got)
	}
}

func TestGetAllSecurityBindings_presetNameKeyOnlyForDefaultRows(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	if _, err := db.DB.Exec(`INSERT INTO security_policies (name, description, mode, policy_type, is_default_policy, scenario_key) VALUES ('信任名单','用户自建同名','off','stage0',0,'')`); err != nil {
		t.Fatalf("insert user policy: %v", err)
	}
	if _, err := db.DB.Exec(`INSERT INTO security_policies (name, description, mode, policy_type, is_default_policy, scenario_key) VALUES ('信任名单', '[默认规则] 引用“信任名单地址列表”，名单内 IP 跳过全部安全阶段；地址可经安全事件页 IP 快捷弹框快速添加/移除', 'off', 'stage0', 1, ?)`, db.DefaultPolicyScenarioKey("信任名单")); err != nil {
		t.Fatalf("insert default policy: %v", err)
	}
	var userID, defaultID int
	if err := db.DB.QueryRow(`SELECT id FROM security_policies WHERE name='信任名单' AND is_default_policy=0`).Scan(&userID); err != nil {
		t.Fatalf("query user policy id: %v", err)
	}
	if err := db.DB.QueryRow(`SELECT id FROM security_policies WHERE name='信任名单' AND is_default_policy=1`).Scan(&defaultID); err != nil {
		t.Fatalf("query default policy id: %v", err)
	}
	for rank, id := range []int{userID, defaultID} {
		if _, err := db.DB.Exec(`INSERT INTO security_policy_bindings (rule_caddy_id, policy_id, rank) VALUES ('rule-preset', ?, ?)`, id, rank); err != nil {
			t.Fatalf("insert binding: %v", err)
		}
	}

	router := newSecurityRouter(t)
	router.GET("/security/bindings", (&Handlers{}).GetAllSecurityBindings)
	recorder := getRequest(t, router, "/security/bindings")
	if recorder.Code != http.StatusOK {
		t.Fatalf("bindings status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	var resp struct {
		Data map[string][]map[string]any `json:"data"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &resp); err != nil {
		t.Fatalf("bindings parse: %v", err)
	}
	got := map[int]string{}
	for _, b := range resp.Data["rule-preset"] {
		id, _ := b["policy_id"].(float64)
		key, _ := b["name_key"].(string)
		got[int(id)] = key
	}
	if got[defaultID] != "default_preset.trust" {
		t.Errorf("绑定链默认策略显示键=%q，want default_preset.trust", got[defaultID])
	}
	if key, ok := got[userID]; !ok || key != "" {
		t.Errorf("绑定链用户同名策略必须无显示键（present=%v key=%q）", ok, key)
	}
}
