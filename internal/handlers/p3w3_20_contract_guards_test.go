package handlers

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"gopkg.in/yaml.v3"

	"lazy-balancer-v2/internal/apimsg"
	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/services"
)

// p3w3_20FuncPinsCertInfoKey 报告指定测试函数体内是否断言了 message_key 与目标稳定键。
func p3w3_20FuncPinsCertInfoKey(src []byte, funcName string) (bool, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "fixture_test.go", src, 0)
	if err != nil {
		return false, err
	}
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != funcName || fn.Body == nil {
			continue
		}
		hasKeyField := false
		hasStableKey := false
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			switch v := n.(type) {
			case *ast.SelectorExpr:
				if v.Sel.Name == "MessageKey" {
					hasKeyField = true
				}
			case *ast.BasicLit:
				if v.Kind == token.STRING {
					if s, uerr := strconv.Unquote(v.Value); uerr == nil {
						if strings.Contains(s, "message_key") {
							hasKeyField = true
						}
						if strings.Contains(s, "cert.batchRuleCertConfigQueryFailed") {
							hasStableKey = true
						}
					}
				}
			}
			return true
		})
		return hasKeyField && hasStableKey, nil
	}
	return false, fmt.Errorf("test func %s not found", funcName)
}

func TestCertInfoNilDBExistingTestPinsMessageKey(t *testing.T) {
	src, err := os.ReadFile("certinfo_nil_db_test.go")
	if err != nil {
		t.Fatalf("read certinfo_nil_db_test.go: %v", err)
	}
	pins, err := p3w3_20FuncPinsCertInfoKey(src, "TestGetRulesCertInfo_returns500WhenDatabaseUnavailable")
	if err != nil {
		t.Fatalf("inspect target test: %v", err)
	}
	if !pins {
		t.Fatal("TestGetRulesCertInfo_returns500WhenDatabaseUnavailable 未断言 message_key=cert.batchRuleCertConfigQueryFailed，仅匹配中文文案无法拦截无键 500 回归")
	}
}

func TestCertInfoNilDBMessageKeyControl(t *testing.T) {
	good := []byte(`package handlers
func TestX(t *testing.T) { if resp.MessageKey != "cert.batchRuleCertConfigQueryFailed" { t.Fatal() } }
`)
	bad := []byte(`package handlers
func TestX(t *testing.T) { if !strings.Contains(body, "批量读取规则证书配置失败") { t.Fatal() } }
`)
	if ok, err := p3w3_20FuncPinsCertInfoKey(good, "TestX"); err != nil || !ok {
		t.Fatalf("predicate misjudged good fixture: ok=%v err=%v", ok, err)
	}
	if ok, err := p3w3_20FuncPinsCertInfoKey(bad, "TestX"); err != nil || ok {
		t.Fatalf("predicate misjudged bad fixture: ok=%v err=%v", ok, err)
	}

	oldDB := db.DB
	db.DB = nil
	db.SetDB(nil)
	t.Cleanup(func() {
		db.DB = oldDB
		db.SetDB(oldDB)
	})
	gin.SetMode(gin.TestMode)
	h := &Handlers{}
	router := gin.New()
	router.POST("/rules/cert-info", h.GetRulesCertInfo)
	req := httptest.NewRequest(http.MethodPost, "/rules/cert-info", strings.NewReader(`{"caddy_ids":["lb_a"]}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status=%d body=%s, want 500", rec.Code, rec.Body.String())
	}
	resp := decodeEnvelope(t, rec)
	if resp.MessageKey != "cert.batchRuleCertConfigQueryFailed" {
		t.Fatalf("live handler message_key=%q, want cert.batchRuleCertConfigQueryFailed", resp.MessageKey)
	}
}

func TestScenarioReloadFailureMessageFillsTemplate(t *testing.T) {
	env := newScenarioEndpointsEnv(t)
	env.mu.Lock()
	env.reloadFn = func() error {
		return fmt.Errorf(`Post "http://127.0.0.1:2019/load": dial tcp 127.0.0.1:2019: connect: connection refused`)
	}
	env.mu.Unlock()

	rec := env.do(t, http.MethodPut, "/security/scenarios/apply", `{"intent":{}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s, want 200 degraded commit", rec.Code, rec.Body.String())
	}
	resp := decodeEnvelope(t, rec)
	if resp.MessageKey != "security.savedButCaddyReloadFailed" {
		t.Fatalf("message_key=%q, want security.savedButCaddyReloadFailed", resp.MessageKey)
	}
	slots := strings.Count(apimsg.T(resp.MessageKey), "%s")
	if strings.Contains(resp.Message, "%s") {
		t.Errorf("退化响应 message 残留未填充的字面 %%s: %q", resp.Message)
	}
	if len(resp.MessageParms) != slots {
		t.Errorf("message_params 长度=%d，词条 %s 槽位数=%d（params=%v message=%q）", len(resp.MessageParms), resp.MessageKey, slots, resp.MessageParms, resp.Message)
	}
	if resp.MessageKey == "security.savedButCaddyReloadFailed" && slots > 0 {
		if len(resp.MessageParms) != 1 || strings.TrimSpace(resp.MessageParms[0]) == "" {
			t.Errorf("重载失败原因参数缺失: params=%v", resp.MessageParms)
		} else if !strings.Contains(resp.Message, resp.MessageParms[0]) {
			t.Errorf("message %q 未填入参数 %q", resp.Message, resp.MessageParms[0])
		}
	}
	if strings.Contains(resp.Message, "127.0.0.1:2019") {
		t.Errorf("退化 message 未脱敏内部 Caddy admin 端点: %q", resp.Message)
	}
}

func TestScenarioApplySuccessEnvelopeControl(t *testing.T) {
	env := newScenarioEndpointsEnv(t)
	rec := env.do(t, http.MethodPut, "/security/scenarios/apply", `{"intent":{}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s, want 200", rec.Code, rec.Body.String())
	}
	resp := decodeEnvelope(t, rec)
	res := applyResultOf(t, resp.Data)
	if !res.Applied || !res.Reloaded {
		t.Fatalf("正常重载结果=%+v, want applied=true reloaded=true", res)
	}
	if strings.Contains(resp.Message, "%s") {
		t.Fatalf("正常响应 message 含 %%s: %q", resp.Message)
	}
	redacted := services.RedactCaddyAdminEndpoint(`Post "http://127.0.0.1:2019/load": dial tcp 127.0.0.1:2019: connect: connection refused`)
	if strings.Contains(redacted, "127.0.0.1:2019") {
		t.Fatalf("RedactCaddyAdminEndpoint 未剥离端点: %q", redacted)
	}
}

type p3w3_20OpenAPIOp struct {
	Parameters []struct {
		Name   string `yaml:"name"`
		In     string `yaml:"in"`
		Schema struct {
			Type string `yaml:"type"`
		} `yaml:"schema"`
	} `yaml:"parameters"`
	Responses map[string]any `yaml:"responses"`
}

type p3w3_20OpenAPIDoc struct {
	Paths map[string]map[string]p3w3_20OpenAPIOp `yaml:"paths"`
}

func p3w3_20LoadOpenAPI(t *testing.T) p3w3_20OpenAPIDoc {
	t.Helper()
	var doc p3w3_20OpenAPIDoc
	if err := yaml.Unmarshal([]byte(buildOpenAPIYAML()), &doc); err != nil {
		t.Fatalf("parse OpenAPI YAML: %v", err)
	}
	return doc
}

func p3w3_20ParamType(doc p3w3_20OpenAPIDoc, path, method, name string) string {
	for _, p := range doc.Paths[path][method].Parameters {
		if p.In == "path" && p.Name == name {
			return p.Schema.Type
		}
	}
	return ""
}

func TestOpenAPICloudRunAndFalsePositiveDeclare202(t *testing.T) {
	doc := p3w3_20LoadOpenAPI(t)
	for _, path := range []string{"/settings/cloud-backup/run", "/security/events/{id}/false-positive"} {
		op, ok := doc.Paths[path]["post"]
		if !ok {
			t.Fatalf("OpenAPI 缺少 POST %s", path)
		}
		if _, has202 := op.Responses["202"]; !has202 {
			t.Errorf("POST %s responses 缺少真实成功码 '202'（实际键: %v）", path, p3w3_20ResponseKeys(op))
		}
		if _, has200 := op.Responses["200"]; has200 {
			t.Errorf("POST %s handler 成功恒返回 202，responses 不应声明 '200'", path)
		}
	}
}

func p3w3_20ResponseKeys(op p3w3_20OpenAPIOp) []string {
	keys := make([]string, 0, len(op.Responses))
	for k := range op.Responses {
		keys = append(keys, k)
	}
	return keys
}

func TestOpenAPIAcceptedSuccessStatusControl(t *testing.T) {
	doc := p3w3_20LoadOpenAPI(t)
	op, ok := doc.Paths["/auto-backup/run"]["post"]
	if !ok {
		t.Fatal("OpenAPI 缺少 POST /auto-backup/run")
	}
	if _, has202 := op.Responses["202"]; !has202 {
		t.Fatalf("同族 POST /auto-backup/run 应声明 '202'，实际键=%v", p3w3_20ResponseKeys(op))
	}
	if _, has200 := op.Responses["200"]; has200 {
		t.Fatal("POST /auto-backup/run 不应声明 '200'")
	}
}

func TestOpenAPICloudBackupDeleteParamIDString(t *testing.T) {
	doc := p3w3_20LoadOpenAPI(t)
	got := p3w3_20ParamType(doc, "/settings/cloud-backup/{id}", "delete", "id")
	if got != "string" {
		t.Fatalf("DELETE /settings/cloud-backup/{id} 路径参数 id schema.type=%q, want string（真实 backup_id 形如 bk-...）", got)
	}
}

func TestOpenAPIPathParamIDTypeControl(t *testing.T) {
	doc := p3w3_20LoadOpenAPI(t)
	if got := p3w3_20ParamType(doc, "/system/tasks/{id}/trigger", "post", "id"); got != "string" {
		t.Fatalf("task id type=%q, want string", got)
	}
	if got := p3w3_20ParamType(doc, "/users/{id}", "put", "id"); got != "integer" {
		t.Fatalf("numeric user id type=%q, want integer", got)
	}
}

var p3w3_20CloudDocPseudoKeys = []string{
	"slave_or_admin_required", "invalid_request", "mfa_step_up_required", "import_in_progress",
	"cloudbackup_not_found", "cloudbackup_settings_invalid", "cloudbackup_not_licensed",
	"cloudbackup_trigger_already_running", "cloudbackup_trigger_unavailable", "cloudbackup_trigger_failed",
	"cloudbackup_recovery_key_shown_once", "cloudbackup_recovery_key_unavailable",
	"cloudbackup_recovery_key_reset_failed", "cloudbackup_restore_invalid_key",
	"cloudbackup_backup_unavailable", "security_false_positive_rule_missing",
	"license_cloud_services_off", "license_cloud_unreachable",
}

func p3w3_20FirstPseudoKey(errors []string) string {
	joined := strings.Join(errors, "\n")
	for _, k := range p3w3_20CloudDocPseudoKeys {
		if strings.Contains(joined, k) {
			return k
		}
	}
	return ""
}

func p3w3_20HasAnyReal403(errors []string) bool {
	real403 := []string{"auth.adminRequired", "cluster.slaveReadOnly", "cluster.masterOnlyOperation"}
	for _, e := range errors {
		if !strings.HasPrefix(e, "403") {
			continue
		}
		for _, k := range real403 {
			if strings.Contains(e, k) {
				return true
			}
		}
	}
	return false
}

func TestCloudBackupDocErrorsUseRealMessageKeys(t *testing.T) {
	routes := make(map[string]apiDocRoute)
	for _, r := range apiDocRoutes {
		if strings.HasPrefix(r.Path, "/settings/cloud-backup") || r.Path == "/security/events/:id/false-positive" {
			routes[r.Method+" "+r.Path] = r
			if bad := p3w3_20FirstPseudoKey(r.Errors); bad != "" {
				t.Errorf("%s %s Errors 含未登记的下划线伪键 %q: %v", r.Method, r.Path, bad, r.Errors)
			}
			if !p3w3_20HasAnyReal403(r.Errors) {
				t.Errorf("%s %s Errors 的 403 未列真实稳定键（auth.adminRequired / cluster.slaveReadOnly / cluster.masterOnlyOperation）: %v", r.Method, r.Path, r.Errors)
			}
		}
	}

	if r, ok := routes["DELETE /settings/cloud-backup/:id"]; ok {
		joined := strings.Join(r.Errors, "\n")
		if !strings.Contains(joined, "cloudbackup.notFound") || !strings.Contains(joined, "404") {
			t.Errorf("删除云备份 Errors 缺 404 cloudbackup.notFound: %v", r.Errors)
		}
	} else {
		t.Error("未找到 DELETE /settings/cloud-backup/:id 文档条目")
	}

	if r, ok := routes["PUT /settings/cloud-backup"]; ok {
		if joined := strings.Join(r.Errors, "\n"); !strings.Contains(joined, "cloudbackup.settingsInvalid") {
			t.Errorf("更新云备份设置 Errors 缺 cloudbackup.settingsInvalid: %v", r.Errors)
		}
	}

	if r, ok := routes["POST /settings/cloud-backup/run"]; ok {
		joined := strings.Join(r.Errors, "\n")
		if !strings.Contains(joined, "system.taskEngineNotInitialized") || !strings.Contains(joined, "503") {
			t.Errorf("立即云备份 Errors 缺 503 system.taskEngineNotInitialized: %v", r.Errors)
		}
		if !strings.Contains(joined, "cloudbackup.triggerFailed") {
			t.Errorf("立即云备份 Errors 缺 cloudbackup.triggerFailed: %v", r.Errors)
		}
	}

	if r, ok := routes["GET /settings/cloud-backup"]; ok {
		var payload struct {
			Data map[string]any `json:"data"`
		}
		if err := json.Unmarshal([]byte(r.Response), &payload); err != nil {
			t.Fatalf("parse GET cloud-backup example JSON: %v", err)
		}
		if _, exists := payload.Data["recovery_key_initialized"]; !exists {
			t.Error("GET /settings/cloud-backup 文档示例 data 缺恒下发字段 recovery_key_initialized")
		}
		if !strings.Contains(r.Description, "recovery_key_initialized") {
			t.Error("GET /settings/cloud-backup 文档说明未解释 recovery_key_initialized")
		}
	}
}

func TestCloudBackupDocRealKeysControl(t *testing.T) {
	if got := p3w3_20FirstPseudoKey([]string{"404 cloudbackup.notFound（云端没有这份备份）", "403 auth.adminRequired"}); got != "" {
		t.Fatalf("clean errors misjudged pseudo key: %q", got)
	}
	if got := p3w3_20FirstPseudoKey([]string{"404 cloudbackup_not_found"}); got != "cloudbackup_not_found" {
		t.Fatalf("dirty errors not caught: %q", got)
	}
	for _, key := range []string{
		"cloudbackup.notFound", "cloudbackup.settingsInvalid", "cloudbackup.triggerFailed",
		"auth.adminRequired", "cluster.slaveReadOnly", "cluster.masterOnlyOperation", "system.taskEngineNotInitialized",
	} {
		if apimsg.T(key) == key {
			t.Errorf("稳定键 %s 未在 i18n 目录登记", key)
		}
	}
	for _, fake := range []string{"cloudbackup_not_found", "slave_or_admin_required"} {
		if apimsg.T(fake) != fake {
			t.Errorf("伪键 %s 不应登记在 i18n 目录", fake)
		}
	}
}
