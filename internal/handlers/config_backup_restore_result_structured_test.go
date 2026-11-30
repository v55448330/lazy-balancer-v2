package handlers

// 还原/导入结果的结构化契约守卫（2026-11-25 项目所有者裁定：后端只下发稳定键与
// 结构化参数，文案只归前端；英文界面不得出现中文）。
//
// 界面（RestoreResultDialog）此前解析后端中文汇总句生成统计徽章，并用「以
// 『规则 』开头」的正则把告警猜进「规则警告」区——英文界面必然全中文。现响应
// 自带三段结构化数据，本文件钉住它们不被回退：
//  1. restored[]：统计徽章（名词词条键 + 计数），键必须已登记；
//  2. notices[]/rule_warnings[]：文案节点树，按词条键分桶（不看文案前缀），
//     嵌套文案（如规则证书质量说明）保持为子节点，前端才能逐层渲染；
//  3. reauth_required：会话已吊销（语言无关的布尔），界面据此换「重新登录」按钮。
// 另钉住中文汇总句（message/summary/warnings 平铺）逐字不变——它是日志与审计
// 口径，结构化改造不得改动它。

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/i18n"
	"lazy-balancer-v2/internal/services"
)

// resultNode 结构化文案节点的解码形态（与 i18n.Node.MarshalJSON 对应）。
type resultNode struct {
	Key    string            `json:"key"`
	Params []json.RawMessage `json:"params"`
	Parts  []json.RawMessage `json:"parts"`
	Sep    string            `json:"sep"`
}

// nodeKeys 递归收集节点树里的词条键（含嵌套参数与拼接子节点）。
func nodeKeys(t *testing.T, raw json.RawMessage) []string {
	t.Helper()
	var node resultNode
	if err := json.Unmarshal(raw, &node); err != nil {
		// 数据参数（规则名/域名/错误原文）是裸字符串，没有键。
		var text string
		if textErr := json.Unmarshal(raw, &text); textErr != nil {
			t.Fatalf("文案节点既不是对象也不是字符串: %s", raw)
		}
		return nil
	}
	if node.Key == "" && node.Parts == nil {
		return nil
	}
	keys := []string{}
	if node.Key != "" {
		keys = append(keys, node.Key)
	}
	for _, param := range node.Params {
		keys = append(keys, nodeKeys(t, param)...)
	}
	for _, part := range node.Parts {
		keys = append(keys, nodeKeys(t, part)...)
	}
	return keys
}

// assertNodesRegistered 结构化文案的每个键都必须已登记：未登记的键前端只能显示
// 键原文（fail-visible），英文界面会露出一串 rule.someKey。
func assertNodesRegistered(t *testing.T, label string, nodes []json.RawMessage) {
	t.Helper()
	for _, raw := range nodes {
		keys := nodeKeys(t, raw)
		if len(keys) == 0 {
			t.Fatalf("%s 的节点没有任何词条键（数据文本不能单独成条）: %s", label, raw)
		}
		for _, key := range keys {
			if !i18n.IsMessageKey(key) {
				t.Fatalf("%s 的键 %q 不是消息键形态", label, key)
			}
			if zh := i18n.T(key); zh == key {
				t.Fatalf("%s 的键 %q 未在 internal/i18n 登记（前端将显示键原文）", label, key)
			}
		}
	}
}

// structuredRulesAndUpstreamsBackup 一份「规则 + 上游 + 系统数据」备份：其中规则带
// 自签手动证书且证书域名不覆盖规则域名——导入必然产出规则级证书警告（含嵌套
// 词条），系统数据分类在场则必然吊销会话（reauth_required=true）。
func structuredRulesAndUpstreamsBackup(t *testing.T) string {
	t.Helper()
	certPEM, keyPEM := selfSignedCertWithExpiry(t, "cert-only.example.test",
		time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
	return buildBackup(t, backupFixtureOptions{
		Sections: []string{"rules", "users"},
		Tables: map[string][]map[string]any{
			"users": {adminUserRowShared()},
			"lb_rules": {{
				"caddy_id": "lb_structured", "name": "结构化规则", "protocol": "http",
				"domain": "rule.example.test", "listen_port": 8443, "enabled": 1,
				"enable_tls": 1, "tls_source": "manual", "tls_cert": certPEM, "tls_key": keyPEM,
			}},
			"upstreams": {{"rule_id": "lb_structured", "host": "127.0.0.1", "port": 8080, "weight": 1, "enabled": 1, "protocol": "http"}},
		},
	})
}

// Given 一份含手动证书规则与系统数据的备份。When 导入。Then 响应必须自带
// restored/notices/rule_warnings/reauth_required，且 warnings 平铺与结构化数组同源。
func TestImportConfigBackup_resultCarriesStructuredFields(t *testing.T) {
	h := newBackupTestHandlers(t)
	// 证书物化目录默认 /app/certs（开发机只读）——不重定向会让导入卡在
	// 「创建证书目录」而不是被测的结果契约。
	t.Cleanup(services.SetCertDirForTest(t.TempDir()))
	if _, err := db.DB.Exec(`INSERT INTO users (id,username,password_hash,role,is_enabled) VALUES (1,'backup-admin','hash','admin',1)`); err != nil {
		t.Fatalf("seed live admin: %v", err)
	}

	response := postBackupImport(t, h, structuredRulesAndUpstreamsBackup(t))
	if response.Code != http.StatusOK {
		t.Fatalf("导入失败 status=%d body=%s", response.Code, response.Body.String())
	}
	var envelope struct {
		Code int                        `json:"code"`
		Data map[string]json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode response: %v (body=%s)", err, response.Body.String())
	}
	if envelope.Code != 0 {
		t.Fatalf("code=%d body=%s", envelope.Code, response.Body.String())
	}
	for _, field := range []string{"restored", "notices", "rule_warnings", "warnings", "reauth_required"} {
		raw, ok := envelope.Data[field]
		if !ok {
			t.Fatalf("响应 data 缺字段 %q（界面只消费结构化字段，缺一即契约破坏）: %s", field, response.Body.String())
		}
		if string(raw) == "null" {
			t.Fatalf("响应 data.%s 为 null（必须是数组/布尔值）", field)
		}
	}

	var restored []importRestoredCount
	if err := json.Unmarshal(envelope.Data["restored"], &restored); err != nil {
		t.Fatalf("decode restored: %v", err)
	}
	counts := map[string]int{}
	for _, item := range restored {
		if zh := i18n.T(item.Key); zh == item.Key {
			t.Fatalf("restored 词条键 %q 未登记", item.Key)
		}
		counts[item.Key] = item.Count
	}
	if counts["backup.restoredRules"] != 1 || counts["backup.restoredUpstreams"] != 1 {
		t.Fatalf("restored=%v，want 规则 1 / 上游 1（与备份实含表同口径）", restored)
	}
	if _, ok := counts["backup.restoredUsers"]; !ok {
		t.Fatalf("restored=%v，want 含用户徽章（备份携带 users 表）", restored)
	}

	var notices, ruleWarnings []json.RawMessage
	_ = json.Unmarshal(envelope.Data["notices"], &notices)
	_ = json.Unmarshal(envelope.Data["rule_warnings"], &ruleWarnings)
	assertNodesRegistered(t, "notices", notices)
	assertNodesRegistered(t, "rule_warnings", ruleWarnings)

	// 证书质量警告必须进「规则警告」桶（按词条键判定，不看文案前缀），且第三个
	// 参数是嵌套词条节点——英文界面里这句也要整句按键渲染。
	var certWarning *resultNode
	for _, raw := range ruleWarnings {
		var node resultNode
		if err := json.Unmarshal(raw, &node); err != nil {
			continue
		}
		if node.Key == "backup.importRuleCertificateWarning" {
			certWarning = &node
			break
		}
	}
	if certWarning == nil {
		t.Fatalf("rule_warnings 缺证书质量警告（rule-level 分桶失效）: %s", envelope.Data["rule_warnings"])
	}
	if len(certWarning.Params) != 3 {
		t.Fatalf("证书警告参数=%d，want 3（规则名/规则 ID/质量说明）", len(certWarning.Params))
	}
	var nested resultNode
	if err := json.Unmarshal(certWarning.Params[2], &nested); err != nil || nested.Key == "" {
		t.Fatalf("证书警告的质量说明必须是嵌套词条节点（否则英文界面夹中文母本）: %s", certWarning.Params[2])
	}
	if !strings.HasPrefix(nested.Key, "cert.") {
		t.Fatalf("证书警告嵌套键=%q，want cert.* 词条", nested.Key)
	}

	// 会话吊销：结构化布尔 + 提示词条（不再是「告警文本包含标记子串」）。
	var reauth bool
	if err := json.Unmarshal(envelope.Data["reauth_required"], &reauth); err != nil {
		t.Fatalf("decode reauth_required: %v", err)
	}
	if !reauth {
		t.Fatalf("reauth_required=false，want true（备份携带 users 表 → 全部会话已吊销）")
	}
	sessionKey := "backup.importSystemDataSessionsRevoked"
	found := false
	for _, raw := range notices {
		var node resultNode
		if err := json.Unmarshal(raw, &node); err == nil && node.Key == sessionKey {
			found = true
		}
	}
	if !found {
		t.Fatalf("notices 缺会话吊销提示 %s: %s", sessionKey, envelope.Data["notices"])
	}

	// warnings 平铺中文母本与结构化数组同源（条数一致、内容一一对应）。
	var flatWarnings []string
	if err := json.Unmarshal(envelope.Data["warnings"], &flatWarnings); err != nil {
		t.Fatalf("decode warnings: %v", err)
	}
	if len(flatWarnings) != len(notices)+len(ruleWarnings) {
		t.Fatalf("warnings=%d 条，结构化数组=%d 条：平铺与结构化必须同源", len(flatWarnings), len(notices)+len(ruleWarnings))
	}
}

// 规则级分桶的判据是词条键：本清单必须恰为 backup 域内「定位到具体规则」的词条
// （中文母本以「规则 」开头）。多一个少一个都红——分桶漂移会让规则级告警落进
// 「重要提示」，或反之。
func TestRuleScopedImportWarningKeysCoverCatalog(t *testing.T) {
	registerLine := regexp.MustCompile(`^\s*Register\("((?:[^"\\]|\\.)*)", "((?:[^"\\]|\\.)*)"\)`)
	expected := map[string]bool{}
	for _, name := range []string{"catalog_gen.go", "catalog_manual.go", "catalog_unkeyed.go", "catalog_audit_detail.go"} {
		source, err := os.ReadFile(filepath.Join("..", "i18n", name))
		if err != nil {
			t.Fatalf("读取词条目录 %s: %v", name, err)
		}
		for _, line := range strings.Split(string(source), "\n") {
			match := registerLine.FindStringSubmatch(line)
			if match == nil || !strings.HasPrefix(match[1], "backup.") {
				continue
			}
			if strings.HasPrefix(match[2], "规则 ") {
				expected[match[1]] = true
			}
		}
	}
	if len(expected) < 10 {
		t.Fatalf("扫描面异常：只找到 %d 条规则级词条", len(expected))
	}
	for key := range expected {
		if !ruleScopedImportWarningKeys[key] {
			t.Errorf("规则级词条 %q 未登记在 ruleScopedImportWarningKeys（会落进“重要提示”）", key)
		}
	}
	for key := range ruleScopedImportWarningKeys {
		if !expected[key] {
			t.Errorf("ruleScopedImportWarningKeys 里的 %q 不是 backup 域内“规则 ”开头的词条（分桶清单漂移）", key)
		}
	}
}

// 导入汇总句是日志/审计口径（界面不再解析它）：词条化后必须逐字不变。
func TestImportCountsDetailKeepsChineseMasterText(t *testing.T) {
	tables := map[string][]map[string]any{
		"lb_rules":  make([]map[string]any, 2),
		"upstreams": make([]map[string]any, 3),
		"nodes":     make([]map[string]any, 1),
	}
	if got, want := importCountsDetail(tables), "规则 2 条；上游 3 个；节点 1 个"; got != want {
		t.Fatalf("importCountsDetail=%q, want %q（中文母本逐字不变）", got, want)
	}
	restored := importRestoredCounts(tables)
	if len(restored) != 3 || restored[0].Key != "backup.restoredRules" || restored[0].Count != 2 {
		t.Fatalf("importRestoredCounts=%v，want 与汇总句同序同口径", restored)
	}
}

// v1 备份导入（/config/import/v1）同样走结构化结果：它此前用 fmt.Sprintf 拼
// 「配置导入成功：规则 N 条、上游 N 个…」让界面解析。转换警告（策略无法映射等）
// 必须按词条键分桶进 rule_warnings。
func TestImportV1Config_resultCarriesStructuredFields(t *testing.T) {
	gin.SetMode(gin.TestMode)
	h := newBackupTestHandlers(t)
	router := gin.New()
	router.POST("/config/import/v1", h.ImportV1Config)
	backup := `{"proxy_config":{"config":[{"pk":1,"fields":{"proxy_name":"v1-rule","protocol":true,"listen":18443,"server_name":"v1.example.test","balancer_type":"mystery_lb","status":true,"upstream_list":[1]}}]},
		"upstream_config":{"config":[{"pk":1,"fields":{"status":true,"address":"127.0.0.1","port":9000,"weight":100}}]}}`
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/config/import/v1", strings.NewReader(backup))
	request.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("v1 导入失败 status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	var envelope struct {
		Data map[string]json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode v1 response: %v (body=%s)", err, recorder.Body.String())
	}
	for _, field := range []string{"restored", "notices", "rule_warnings", "reauth_required"} {
		raw, ok := envelope.Data[field]
		if !ok || string(raw) == "null" {
			t.Fatalf("v1 响应 data.%s 缺失或为 null（界面只消费结构化字段）: %s", field, recorder.Body.String())
		}
	}
	var restored []importRestoredCount
	if err := json.Unmarshal(envelope.Data["restored"], &restored); err != nil {
		t.Fatalf("decode v1 restored: %v", err)
	}
	counts := map[string]int{}
	for _, item := range restored {
		if zh := i18n.T(item.Key); zh == item.Key {
			t.Fatalf("v1 restored 词条键 %q 未登记", item.Key)
		}
		counts[item.Key] = item.Count
	}
	if counts["backup.restoredRules"] != 1 || counts["backup.restoredUpstreams"] != 1 {
		t.Fatalf("v1 restored=%v，want 规则 1 / 上游 1", restored)
	}
	var ruleWarnings []json.RawMessage
	_ = json.Unmarshal(envelope.Data["rule_warnings"], &ruleWarnings)
	assertNodesRegistered(t, "v1 rule_warnings", ruleWarnings)
	foundStrategy := false
	for _, raw := range ruleWarnings {
		var node resultNode
		if err := json.Unmarshal(raw, &node); err == nil && node.Key == "backup.importV1StrategyUnmappableDefaulted" {
			foundStrategy = true
		}
	}
	if !foundStrategy {
		t.Fatalf("v1 rule_warnings 缺策略无法映射告警（规则级分桶）: %s", envelope.Data["rule_warnings"])
	}
}
