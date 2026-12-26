package handlers

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/services"
)

// 2026-09-06 约定 ④'（修正）：任意 Caddy 修改三层校验——前端表单 + 后端字段
// + Caddy CLI（真 validate-only：provision 不运行不绑端口）。CLI 层校验的输入
// 是事务视图渲染出的最终全量配置（校验=将应用），拒绝→回滚 400 不落库；
// 校验器不可用（二进制缺失/超时）→ 记日志放行，事务内 apply 仍是最终门控。
func TestRuleWrite_cliRejectionBlocksCommit(t *testing.T) {
	// Given：CLI 校验桩拒绝一切配置
	handler, _, _ := newAuditRuleHandlers(t, 0)
	handler.caddyService.SetCLIValidatorForTest(func(rendered []byte) error {
		if !strings.Contains(string(rendered), "cli-gate.example.test") {
			return errors.New("渲染产物未包含候选规则")
		}
		return errors.New("coraza: invalid directive in candidate config")
	})
	router := gin.New()
	router.POST("/rules", handler.CreateRule)

	// When
	rec := httptest.NewRecorder()
	body := `{"name":"cli-gate","protocol":"http","domain":"cli-gate.example.test","listen_port":8093,"health_check_interval":10,"health_check_timeout":2,"health_check_unhealthy_threshold":3,"health_check_healthy_threshold":2,"upstreams":[{"host":"127.0.0.1","port":9000,"enabled":true}]}`
	request := httptest.NewRequest(http.MethodPost, "/rules", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(rec, request)

	// Then：400 + 未落库 + 失败审计
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("create status=%d body=%s, want 400（CLI 校验拒绝不得落库）", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "coraza: invalid directive") {
		t.Fatalf("body=%s, want CLI rejection detail", rec.Body.String())
	}
	var count int
	if err := db.DB.QueryRow("SELECT COUNT(*) FROM lb_rules WHERE domain='cli-gate.example.test'").Scan(&count); err != nil {
		t.Fatalf("count rules: %v", err)
	}
	if count != 0 {
		t.Fatalf("cli-rejected rule committed rows=%d, want 0", count)
	}
	// 规则路由均为 Explicit（中间件不兜底），apply 失败必须留痕。
	var auditCount int
	if err := db.AuditDB.QueryRow("SELECT COUNT(*) FROM audit_log WHERE action='创建失败' AND resource='负载规则' AND detail LIKE '%coraza: invalid directive%'").Scan(&auditCount); err != nil {
		t.Fatalf("count rule failure audit: %v", err)
	}
	if auditCount == 0 {
		t.Fatalf("规则 apply 失败零审计（Explicit 策略下运维无法追溯）")
	}
}

func TestRuleWrite_cliUnavailableFailsOpen(t *testing.T) {
	// Given：CLI 校验器不可用（二进制缺失/超时语义）
	handler, _, _ := newAuditRuleHandlers(t, 0)
	handler.caddyService.SetCLIValidatorForTest(func(rendered []byte) error {
		return services.ErrCLIValidatorUnavailable
	})
	router := gin.New()
	router.POST("/rules", handler.CreateRule)

	// When
	rec := httptest.NewRecorder()
	body := `{"name":"cli-open","protocol":"http","domain":"cli-open.example.test","listen_port":8094,"health_check_interval":10,"health_check_timeout":2,"health_check_unhealthy_threshold":3,"health_check_healthy_threshold":2,"upstreams":[{"host":"127.0.0.1","port":9000,"enabled":true}]}`
	request := httptest.NewRequest(http.MethodPost, "/rules", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(rec, request)

	// Then：放行（事务内 apply 仍是门控）
	if rec.Code != http.StatusCreated {
		t.Fatalf("create status=%d body=%s, want 201（校验器不可用应放行）", rec.Code, rec.Body.String())
	}
}

func TestSecurityWrite_cliRejectionBlocksCommit(t *testing.T) {
	// Given：安全域写入口（finishTxApply 家族）同样过 CLI 层
	setupSecurityPolicyTestDB(t)
	handler, _, _ := newAuditRuleHandlers(t, 0)
	handler.caddyService.SetCLIValidatorForTest(func(rendered []byte) error {
		return errors.New("cli: block page reference invalid")
	})
	router := gin.New()
	router.POST("/security/custom-rules", handler.CreateSecurityCustomRule)

	// When
	rec := httptest.NewRecorder()
	body := `{"name":"cli 安全层","conditions":[{"target":"uri","operator":"contains","pattern":"/admin"}],"action":"block","score":5,"enabled":true}`
	request := httptest.NewRequest(http.MethodPost, "/security/custom-rules", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(rec, request)

	// Then
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("create status=%d body=%s, want 400", rec.Code, rec.Body.String())
	}
	var count int
	if err := db.DB.QueryRow("SELECT COUNT(*) FROM security_custom_rules WHERE name='cli 安全层'").Scan(&count); err != nil {
		t.Fatalf("count: %v", err)
	}
	if count != 0 {
		t.Fatalf("cli-rejected security rule rows=%d, want 0", count)
	}
}

// 边界补齐（约定 ④'）：逃生口与导入同样过 CLI 校验层。
func TestPutCaddyConfig_cliRejectionBlocksSave(t *testing.T) {
	// Given：CLI 校验桩拒绝
	handler, _, _ := newAuditRuleHandlers(t, 0)
	handler.caddyService.SetCLIValidatorForTest(func(rendered []byte) error {
		return errors.New("cli: tls app directive invalid")
	})
	router := gin.New()
	router.PUT("/caddy/config", handler.PutCaddyConfig)

	// When
	var before string
	if err := db.DB.QueryRow("SELECT COALESCE(caddy_config,'') FROM global_config WHERE id=1").Scan(&before); err != nil {
		t.Fatalf("read caddy_config before: %v", err)
	}
	rec := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPut, "/caddy/config", strings.NewReader(`{"content":"{\"apps\":{}}"}`))
	request.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(rec, request)

	// Then：400 + caddy_config 列未被写入（与请求前一致）
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("put config status=%d body=%s, want 400", rec.Code, rec.Body.String())
	}
	var stored string
	if err := db.DB.QueryRow("SELECT COALESCE(caddy_config,'') FROM global_config WHERE id=1").Scan(&stored); err != nil {
		t.Fatalf("read caddy_config: %v", err)
	}
	if stored != before {
		t.Fatalf("cli-rejected config stored=%q, want unchanged %q", stored, before)
	}
}

func TestImportConfigBackup_cliRejectionAbortsImport(t *testing.T) {
	// Given：CLI 校验桩拒绝 + 一份合法备份（含一条 IP 列表）
	h := newBackupTestHandlers(t)
	h.caddyService.SetCLIValidatorForTest(func(rendered []byte) error {
		return errors.New("cli: import render rejected")
	})
	backup := buildBackup(t, backupFixtureOptions{FillAll: true, Tables: map[string][]map[string]any{
		"security_ip_lists": {{"id": 1, "name": "cli-abort-list", "entries": "[]"}},
	}, EmptyConfigIfNil: true})

	router := gin.New()
	router.POST("/config/import", h.ImportConfigBackup)

	// When
	rec := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/config/import", strings.NewReader(backup))
	request.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(rec, request)

	// Then：导入中止（全有全无）+ 表数据未落库
	if rec.Code < 300 {
		t.Fatalf("import status=%d body=%s, want failure（CLI 拒绝必须中止导入）", rec.Code, rec.Body.String())
	}
	var count int
	if err := db.DB.QueryRow("SELECT COUNT(*) FROM security_ip_lists WHERE name='cli-abort-list'").Scan(&count); err != nil {
		t.Fatalf("count ip lists: %v", err)
	}
	if count != 0 {
		t.Fatalf("cli-aborted import left rows=%d, want 0", count)
	}
}

// 乱填保障闭环（2026-09-06 补充约定）：CLI 校验器不可用 + admin 传输失败 =
// 配置未经任何 Caddy 级校验且无法应用——此情形下不得退化提交（无法排除
// 坏配置），必须回滚并明确报错。传输错误可能发生在 Caddy 已
// 应用候选之后，分支必须回滚到已提交视图运行配置并持久化失败横幅。
func TestSecurityWrite_unvalidatedApplyFailsClosed(t *testing.T) {
	// Given：CLI 校验器不可用 + Caddy 管理接口不可达
	setupSecurityPolicyTestDB(t)
	closed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	url := closed.URL
	closed.Close()
	handler, _, _ := newAuditRuleHandlers(t, 0)
	handler.caddyService = services.NewCaddyService(url) // 零增值包装内联（不可达由死 URL 提供）
	handler.caddyService.SetCLIValidatorForTest(func(rendered []byte) error {
		return services.ErrCLIValidatorUnavailable
	})
	router := gin.New()
	router.POST("/security/custom-rules", handler.CreateSecurityCustomRule)

	// When
	rec := httptest.NewRecorder()
	body := `{"name":"乱填保障","conditions":[{"target":"uri","operator":"contains","pattern":"/x"}],"action":"block","score":5,"enabled":true}`
	request := httptest.NewRequest(http.MethodPost, "/security/custom-rules", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(rec, request)

	// Then：写入失败（不得 200+落库），DB 零行
	if rec.Code < 400 {
		t.Fatalf("create status=%d body=%s, want ≥400（未经校验的应用失败必须回滚）", rec.Code, rec.Body.String())
	}
	var count int
	if err := db.DB.QueryRow("SELECT COUNT(*) FROM security_custom_rules WHERE name='乱填保障'").Scan(&count); err != nil {
		t.Fatalf("count: %v", err)
	}
	if count != 0 {
		t.Fatalf("unvalidated write committed rows=%d, want 0", count)
	}
}

// 约定 2026-09-07：规则×5 apply 错误统一映射——配置拒绝→400（中文），
// ErrUnvalidatedApply/传输失败→500；DisableRule 文案中文化。
func TestRuleWrites_applyErrorStatusMapping(t *testing.T) {
	tests := []struct {
		name     string
		seed     func()
		mount    func(*gin.Engine, *Handlers)
		method   string
		path     string
		body     string
		rejected bool // true=CLI 拒绝(期望400)；false=传输失败(期望500)
		wantMsg  string
	}{
		{name: "create 拒绝400", seed: func() {}, mount: func(r *gin.Engine, h *Handlers) { r.POST("/rules", h.CreateRule) }, method: http.MethodPost, path: "/rules",
			body: `{"name":"d2","protocol":"http","domain":"d2.example.test","listen_port":8095,"health_check_interval":10,"health_check_timeout":2,"health_check_unhealthy_threshold":3,"health_check_healthy_threshold":2,"upstreams":[{"host":"127.0.0.1","port":9000,"enabled":true}]}`, rejected: true, wantMsg: "规则未创建"},
		{name: "create 传输500", seed: func() {}, mount: func(r *gin.Engine, h *Handlers) { r.POST("/rules", h.CreateRule) }, method: http.MethodPost, path: "/rules",
			body: `{"name":"d2t","protocol":"http","domain":"d2t.example.test","listen_port":8096,"health_check_interval":10,"health_check_timeout":2,"health_check_unhealthy_threshold":3,"health_check_healthy_threshold":2,"upstreams":[{"host":"127.0.0.1","port":9000,"enabled":true}]}`, rejected: false, wantMsg: "规则未创建"},
		{name: "update 拒绝400", seed: func() {
			seedAuditRule(t, "lb_d2", "before", "d2u.example.test", 8097, true, "manual", false)
			seedAuditUpstream(t, "lb_d2")
		}, mount: func(r *gin.Engine, h *Handlers) { r.PUT("/rules/:caddy_id", h.UpdateRule) }, method: http.MethodPut, path: "/rules/lb_d2",
			body: `{"name":"after"}`, rejected: true, wantMsg: "规则未更新"},
		{name: "enable 拒绝400", seed: func() {
			seedAuditRule(t, "lb_d2e", "en", "d2e.example.test", 8098, false, "manual", false)
			seedAuditUpstream(t, "lb_d2e")
		}, mount: func(r *gin.Engine, h *Handlers) { r.POST("/rules/:caddy_id/enable", h.EnableRule) }, method: http.MethodPost, path: "/rules/lb_d2e/enable",
			rejected: true, wantMsg: "规则未启用"},
		{name: "disable 拒绝400中文", seed: func() {
			seedAuditRule(t, "lb_d2d", "dis", "d2d.example.test", 8099, true, "manual", false)
			seedAuditUpstream(t, "lb_d2d")
		}, mount: func(r *gin.Engine, h *Handlers) { r.POST("/rules/:caddy_id/disable", h.DisableRule) }, method: http.MethodPost, path: "/rules/lb_d2d/disable",
			rejected: true, wantMsg: "规则未禁用"},
		{name: "delete 传输500", seed: func() {
			seedAuditRule(t, "lb_d2x", "del", "d2x.example.test", 8100, true, "manual", false)
		}, mount: func(r *gin.Engine, h *Handlers) { r.DELETE("/rules/:caddy_id", h.DeleteRule) }, method: http.MethodDelete, path: "/rules/lb_d2x",
			rejected: false, wantMsg: "规则未删除"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			handler, _, _ := newAuditRuleHandlers(t, 0)
			if tt.rejected {
				handler.caddyService.SetCLIValidatorForTest(func([]byte) error { return errors.New("cli: rejected") })
			} else {
				// 传输/系统失败类：CLI 不可用 + admin 对 /load 返回 5xx（非拒绝类）
				handler.caddyService.SetCLIValidatorForTest(func([]byte) error { return services.ErrCLIValidatorUnavailable })
				failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.Method == http.MethodGet && r.URL.Path == "/config/" {
						w.Header().Set("Content-Type", "application/json")
						_, _ = w.Write([]byte("{}"))
						return
					}
					w.WriteHeader(http.StatusInternalServerError)
				}))
				t.Cleanup(failing.Close)
				handler.caddyService = services.NewCaddyService(failing.URL)
			}
			tt.seed()
			router := gin.New()
			tt.mount(router, handler)
			var body io.Reader
			if tt.body != "" {
				body = strings.NewReader(tt.body)
			}
			request := httptest.NewRequest(tt.method, tt.path, body)
			request.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, request)

			wantCode := http.StatusBadRequest
			if !tt.rejected {
				wantCode = http.StatusInternalServerError
			}
			if rec.Code != wantCode {
				t.Fatalf("status=%d body=%s, want %d", rec.Code, rec.Body.String(), wantCode)
			}
			if !strings.Contains(rec.Body.String(), tt.wantMsg) {
				t.Fatalf("body=%s, want contains %q（且须为中文）", rec.Body.String(), tt.wantMsg)
			}
		})
	}
}
