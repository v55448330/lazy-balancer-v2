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

func TestIssueCertificate_rejects_malformed_JSON_and_records_failure(t *testing.T) {
	// Given
	h := newBackupTestHandlers(t)
	router := gin.New()
	router.POST("/certificates/issue", h.IssueCertificate)
	request := httptest.NewRequest(http.MethodPost, "/certificates/issue", strings.NewReader(`{"caddy_id":`))
	request.Header.Set("Content-Type", "application/json")

	// When
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)

	// Then
	if response.Code != http.StatusBadRequest {
		t.Fatalf("status=%d body=%s, want 400", response.Code, response.Body.String())
	}
	assertLatestCertificateAudit(t, "范围：全部 ACME 规则", "请求格式错误")
}

func TestUpdateCertificateConfig_validatesEffectiveCredentials(t *testing.T) {
	h := newBackupTestHandlers(t)
	if _, err := db.DB.Exec(`INSERT INTO certificate_configs (id, name, dns_provider, dns_credentials, enabled) VALUES
		(1, 'valid', 'dnspod', '{"auth_mode":"dnspod","app_id":"old-id","app_token":"old-token"}', 1),
		(2, 'invalid', 'dnspod', '{"auth_mode":"dnspod","app_id":"old-id"}', 1)`); err != nil {
		t.Fatalf("seed certificate configs: %v", err)
	}
	router := gin.New()
	router.PUT("/certificate-configs/:id", h.UpdateCertificateConfig)
	tests := []struct {
		name, path, body string
	}{
		{name: "credentials only", path: "/certificate-configs/1", body: `{"dns_credentials":{"auth_mode":"dnspod","app_id":"new-id","app_token":""}}`},
		{name: "provider only", path: "/certificate-configs/2", body: `{"dns_provider":"dnspod"}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			response := httptest.NewRecorder()
			request := httptest.NewRequest(http.MethodPut, tt.path, strings.NewReader(tt.body))
			request.Header.Set("Content-Type", "application/json")
			router.ServeHTTP(response, request)
			if response.Code != http.StatusBadRequest {
				t.Fatalf("status=%d body=%s, want 400", response.Code, response.Body.String())
			}
		})
	}
}

func TestUpdateCertificateConfig_legacyEmptyCredentialsAllowNonCredentialUpdates(t *testing.T) {
	put := func(h *Handlers, id int64, body string) *httptest.ResponseRecorder {
		t.Helper()
		router := gin.New()
		router.PUT("/certificate-configs/:id", h.UpdateCertificateConfig)
		response := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodPut, "/certificate-configs/"+strconv.FormatInt(id, 10), strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		router.ServeHTTP(response, request)
		return response
	}
	seed := func(t *testing.T, credentials any, enabled int) (*Handlers, int64) {
		t.Helper()
		h := newBackupTestHandlers(t)
		result, err := db.DB.Exec(`INSERT INTO certificate_configs (name,dns_provider,dns_credentials,enabled) VALUES ('legacy','dnspod',?,?)`, credentials, enabled)
		if err != nil {
			t.Fatalf("seed legacy config: %v", err)
		}
		id, err := result.LastInsertId()
		if err != nil {
			t.Fatal(err)
		}
		return h, id
	}

	t.Run("NULL rename", func(t *testing.T) {
		h, id := seed(t, nil, 1)
		response := put(h, id, `{"name":"renamed"}`)
		if response.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s, want rename 200", response.Code, response.Body.String())
		}
		var name string
		var isNull int
		if err := db.DB.QueryRow(`SELECT name, dns_credentials IS NULL FROM certificate_configs WHERE id=?`, id).Scan(&name, &isNull); err != nil {
			t.Fatal(err)
		}
		if name != "renamed" || isNull != 1 {
			t.Fatalf("updated row name=%q credentials_null=%d, want renamed/NULL", name, isNull)
		}
	})

	t.Run("empty string disable", func(t *testing.T) {
		h, id := seed(t, "", 1)
		response := put(h, id, `{"enabled":false}`)
		if response.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s, want disable 200", response.Code, response.Body.String())
		}
		var enabled int
		if err := db.DB.QueryRow(`SELECT enabled FROM certificate_configs WHERE id=?`, id).Scan(&enabled); err != nil {
			t.Fatal(err)
		}
		if enabled != 0 {
			t.Fatalf("enabled=%d, want 0", enabled)
		}
	})

	t.Run("empty credentials cannot be enabled", func(t *testing.T) {
		h, id := seed(t, "", 0)
		response := put(h, id, `{"enabled":true}`)
		if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "请选择认证方式") {
			t.Fatalf("status=%d body=%s, want provider credential validation 400", response.Code, response.Body.String())
		}
		var enabled int
		if err := db.DB.QueryRow(`SELECT enabled FROM certificate_configs WHERE id=?`, id).Scan(&enabled); err != nil {
			t.Fatal(err)
		}
		if enabled != 0 {
			t.Fatalf("invalid empty config was enabled")
		}
	})

	t.Run("malformed stored JSON is storage corruption", func(t *testing.T) {
		h, id := seed(t, "not-json", 1)
		response := put(h, id, `{"name":"renamed"}`)
		// 库内凭证非 JSON 是存储损坏（带外改库/旧版本遗留），与保存前测试端点
		// 的 storage_corrupted 同口径 500——不得报 400 让运维反复重填。
		if response.Code != http.StatusInternalServerError || !strings.Contains(response.Body.String(), "存储的 DNS 凭证已损坏") {
			t.Fatalf("status=%d body=%s, want storage corruption 500", response.Code, response.Body.String())
		}
	})
}

// 前端编辑遗留空凭据配置时按表单形态提交（未编辑任何字段 → 空对象）：
// 空对象与省略等价，不得让「改名/禁用」被旧空值阻断；只含认证方式而无任何
// 凭证值的载荷仍必须过 provider 校验（不得放宽为任意 auth_mode-only 放行）。
func TestUpdateCertificateConfig_legacyEmptyCredentialsEmptyObjectPayload(t *testing.T) {
	put := func(h *Handlers, id int64, body string) *httptest.ResponseRecorder {
		t.Helper()
		router := gin.New()
		router.PUT("/certificate-configs/:id", h.UpdateCertificateConfig)
		response := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodPut, "/certificate-configs/"+strconv.FormatInt(id, 10), strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		router.ServeHTTP(response, request)
		return response
	}
	seed := func(t *testing.T, credentials any) (*Handlers, int64) {
		t.Helper()
		h := newBackupTestHandlers(t)
		result, err := db.DB.Exec(`INSERT INTO certificate_configs (name,dns_provider,dns_credentials,enabled) VALUES ('legacy','dnspod',?,1)`, credentials)
		if err != nil {
			t.Fatalf("seed legacy config: %v", err)
		}
		id, err := result.LastInsertId()
		if err != nil {
			t.Fatal(err)
		}
		return h, id
	}
	readCredentials := func(t *testing.T, id int64) string {
		t.Helper()
		var credentials string
		if err := db.DB.QueryRow(`SELECT COALESCE(dns_credentials,'') FROM certificate_configs WHERE id=?`, id).Scan(&credentials); err != nil {
			t.Fatal(err)
		}
		return credentials
	}

	for _, stored := range []struct {
		name  string
		value any
	}{{"NULL", nil}, {"empty string", ""}} {
		t.Run(stored.name+" rename with empty object", func(t *testing.T) {
			h, id := seed(t, stored.value)
			response := put(h, id, `{"name":"renamed","dns_credentials":{}}`)
			if response.Code != http.StatusOK {
				t.Fatalf("status=%d body=%s, want rename 200", response.Code, response.Body.String())
			}
			var name string
			if err := db.DB.QueryRow(`SELECT name FROM certificate_configs WHERE id=?`, id).Scan(&name); err != nil {
				t.Fatal(err)
			}
			if name != "renamed" || readCredentials(t, id) != "" {
				t.Fatalf("row name=%q credentials=%q, want renamed/empty", name, readCredentials(t, id))
			}
		})
	}

	t.Run("empty object disable", func(t *testing.T) {
		h, id := seed(t, "")
		response := put(h, id, `{"enabled":false,"dns_credentials":{}}`)
		if response.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s, want disable 200", response.Code, response.Body.String())
		}
		var enabled int
		if err := db.DB.QueryRow(`SELECT COALESCE(enabled,1) FROM certificate_configs WHERE id=?`, id).Scan(&enabled); err != nil {
			t.Fatal(err)
		}
		if enabled != 0 {
			t.Fatalf("enabled=%d, want 0", enabled)
		}
	})

	t.Run("auth_mode-only payload still rejected", func(t *testing.T) {
		h, id := seed(t, "")
		response := put(h, id, `{"name":"renamed","dns_credentials":{"auth_mode":"dnspod"}}`)
		if response.Code != http.StatusBadRequest {
			t.Fatalf("status=%d body=%s, want provider validation 400", response.Code, response.Body.String())
		}
		if credentials := readCredentials(t, id); credentials != "" {
			t.Fatalf("credentials=%q, want unchanged empty（被拒载荷不得落库）", credentials)
		}
	})

	t.Run("empty object cannot enable", func(t *testing.T) {
		h, id := seed(t, "")
		if _, err := db.DB.Exec(`UPDATE certificate_configs SET enabled=0 WHERE id=?`, id); err != nil {
			t.Fatal(err)
		}
		response := put(h, id, `{"enabled":true,"dns_credentials":{}}`)
		if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "请选择认证方式") {
			t.Fatalf("status=%d body=%s, want provider validation 400", response.Code, response.Body.String())
		}
	})
}

func TestCertificateConfigReferenceGuards_formatListedReferencesConsistently(t *testing.T) {
	seed := func(t *testing.T) *Handlers {
		t.Helper()
		h := newRuleFeatureTestHandlers(t)
		if _, err := db.DB.Exec(`INSERT INTO certificate_configs (id,name,dns_provider,dns_credentials,enabled) VALUES (1,'refs','dnspod','{"mode":"tencent","secret_id":"id","secret_key":"key"}',1)`); err != nil {
			t.Fatal(err)
		}
		domains := []string{"one.example", "two.example", "", "four.example", "five.example", "six.example"}
		for i, domain := range domains {
			id := "lb_ref" + strconv.Itoa(i+1)
			if _, err := db.DB.Exec(`INSERT INTO lb_rules (caddy_id,name,protocol,domain,listen_port,strategy,enabled,enable_tls,tls_source,acme_config_id)
				VALUES (?,?,'http',?,8443,'weighted_round_robin',1,1,'acme_dns',1)`, id, id, domain); err != nil {
				t.Fatalf("seed reference %s: %v", id, err)
			}
		}
		return h
	}
	const listed = "one.example (lb_ref1)、two.example (lb_ref2)、lb_ref3、four.example (lb_ref4)、five.example (lb_ref5) 等 6 条规则"

	t.Run("disable", func(t *testing.T) {
		h := seed(t)
		router := gin.New()
		router.PUT("/configs/:id", h.UpdateCertificateConfig)
		response := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodPut, "/configs/1", strings.NewReader(`{"enabled":false}`))
		request.Header.Set("Content-Type", "application/json")
		router.ServeHTTP(response, request)
		if response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), "6 条启用中的 ACME 规则引用") || !strings.Contains(response.Body.String(), listed) {
			t.Fatalf("status=%d body=%s, want six-reference disable message", response.Code, response.Body.String())
		}
		if strings.Contains(response.Body.String(), "six.example") {
			t.Fatalf("more than five references listed: %s", response.Body.String())
		}
	})

	t.Run("delete", func(t *testing.T) {
		h := seed(t)
		router := gin.New()
		router.DELETE("/configs/:id", h.DeleteCertificateConfig)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, httptest.NewRequest(http.MethodDelete, "/configs/1", nil))
		if response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), "6 条负载规则引用") || !strings.Contains(response.Body.String(), listed) {
			t.Fatalf("status=%d body=%s, want six-reference delete message", response.Code, response.Body.String())
		}
		if strings.Contains(response.Body.String(), "six.example") {
			t.Fatalf("more than five references listed: %s", response.Body.String())
		}
	})
}

func TestIssueCertificate_records_queue_unavailable_failure(t *testing.T) {
	// Given
	h := newBackupTestHandlers(t)
	router := gin.New()
	router.POST("/certificates/issue", h.IssueCertificate)

	// When
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/certificates/issue", nil))

	// Then
	if response.Code != http.StatusInternalServerError {
		t.Fatalf("status=%d body=%s, want 500", response.Code, response.Body.String())
	}
	assertLatestCertificateAudit(t, "范围：全部 ACME 规则", "失败")
}

func TestIssueCertificate_rejects_partial_rule_selector_without_creating_jobs(t *testing.T) {
	// Given
	h := newBackupTestHandlers(t)
	services.ResetCAQueueManagerForTest()
	services.InitCAQueueManager(func() error { return nil }, t.TempDir())
	services.GetCAQueueManager().Start()
	startCertQueueDispatchForTest(t)
	t.Cleanup(services.ResetCAQueueManagerForTest)
	router := gin.New()
	router.POST("/certificates/issue", h.IssueCertificate)
	tests := []struct {
		name      string
		body      string
		wantScope string
	}{
		{name: "only domain", body: `{"domain":"partial.example"}`, wantScope: "范围：全部 ACME 规则"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// When
			response := httptest.NewRecorder()
			request := httptest.NewRequest(http.MethodPost, "/certificates/issue", strings.NewReader(tt.body))
			request.Header.Set("Content-Type", "application/json")
			router.ServeHTTP(response, request)

			// Then
			if response.Code != http.StatusBadRequest {
				t.Fatalf("status=%d body=%s, want 400", response.Code, response.Body.String())
			}
			var jobs int
			if err := db.DB.QueryRow("SELECT COUNT(*) FROM cert_jobs").Scan(&jobs); err != nil {
				t.Fatalf("count certificate jobs: %v", err)
			}
			if jobs != 0 {
				t.Fatalf("certificate jobs=%d, want 0", jobs)
			}
			assertLatestCertificateAudit(t, tt.wantScope, "请求格式错误")
		})
	}
}

func TestIssueCertificate_records_each_rule_and_batch_failure(t *testing.T) {
	// Given
	h := newBackupTestHandlers(t)
	services.ResetCAQueueManagerForTest()
	services.InitCAQueueManager(func() error { return nil }, t.TempDir())
	services.GetCAQueueManager().Start()
	startCertQueueDispatchForTest(t)
	t.Cleanup(services.ResetCAQueueManagerForTest)
	if _, err := db.DB.Exec(`
		INSERT INTO lb_rules (caddy_id, name, protocol, domain, listen_port, enabled, enable_tls, tls_source)
		VALUES ('lb_disabled', 'disabled', 'http', 'disabled.example', 8443, 0, 1, 'acme_dns'),
		       ('lb_mismatch', 'mismatch', 'http', 'expected.example', 9443, 1, 1, 'acme_dns'),
		       ('lb_job_fail', 'job-fail', 'http', 'job.example', 10443, 1, 1, 'acme_dns');
		CREATE TRIGGER fail_cert_job_insert BEFORE INSERT ON cert_jobs
		BEGIN SELECT RAISE(ABORT, 'cert job insert failed'); END;
	`); err != nil {
		t.Fatalf("seed certificate rules: %v", err)
	}
	router := gin.New()
	router.POST("/certificates/issue", h.IssueCertificate)
	tests := []struct {
		name       string
		body       string
		wantStatus int
		wantScope  string
	}{
		{name: "missing rule", body: `{"caddy_id":"lb_missing","domain":"missing.example"}`, wantStatus: http.StatusNotFound, wantScope: "规则：lb_missing"},
		{name: "invalid state", body: `{"caddy_id":"lb_disabled","domain":"disabled.example"}`, wantStatus: http.StatusBadRequest, wantScope: "规则：lb_disabled"},
		{name: "domain mismatch", body: `{"caddy_id":"lb_mismatch","domain":"other.example"}`, wantStatus: http.StatusBadRequest, wantScope: "规则：lb_mismatch"},
		{name: "single task failure", body: `{"caddy_id":"lb_job_fail","domain":"job.example"}`, wantStatus: http.StatusInternalServerError, wantScope: "规则：lb_job_fail"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// When
			response := httptest.NewRecorder()
			request := httptest.NewRequest(http.MethodPost, "/certificates/issue", strings.NewReader(tt.body))
			request.Header.Set("Content-Type", "application/json")
			router.ServeHTTP(response, request)

			// Then
			if response.Code != tt.wantStatus {
				t.Fatalf("status=%d body=%s, want %d", response.Code, response.Body.String(), tt.wantStatus)
			}
			assertLatestCertificateAudit(t, tt.wantScope, "失败")
		})
	}
	response := httptest.NewRecorder()
	// （2026-09-06 裁定）：批量路径需显式 {"all":true} 确认
	router.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/certificates/issue", strings.NewReader(`{"all":true}`)))
	if response.Code != http.StatusInternalServerError {
		t.Fatalf("all-task failure status=%d body=%s, want 500", response.Code, response.Body.String())
	}
	assertLatestCertificateAudit(t, "范围：全部 ACME 规则", "失败")

	if _, err := db.DB.Exec("DROP TRIGGER fail_cert_job_insert; DROP TABLE lb_rules"); err != nil {
		t.Fatalf("force batch query failure: %v", err)
	}
	response = httptest.NewRecorder()
	// （2026-09-06 裁定）：批量路径需显式 {"all":true} 确认
	router.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/certificates/issue", strings.NewReader(`{"all":true}`)))
	if response.Code != http.StatusInternalServerError {
		t.Fatalf("batch query status=%d body=%s, want 500", response.Code, response.Body.String())
	}
	assertLatestCertificateAudit(t, "范围：全部 ACME 规则", "失败")
}

func TestIssueCertificate_rejects_recent_running_job_without_requeue(t *testing.T) {
	h := newBackupTestHandlers(t)
	services.ResetCAQueueManagerForTest()
	services.InitCAQueueManager(func() error { return nil }, t.TempDir())
	services.GetCAQueueManager().Start()
	startCertQueueDispatchForTest(t)
	t.Cleanup(services.ResetCAQueueManagerForTest)
	if _, err := db.DB.Exec(`
		INSERT INTO lb_rules (caddy_id,name,protocol,domain,listen_port,enabled,enable_tls,tls_source)
		VALUES ('lb_running','running','http','running.example',8443,1,1,'acme_dns');
		INSERT INTO cert_jobs (rule_id,domain,status,message,updated_at)
		VALUES ('lb_running','running.example','creating_order','active message',datetime('now'));
	`); err != nil {
		t.Fatalf("seed running certificate job: %v", err)
	}
	router := gin.New()
	router.POST("/certificates/issue", h.IssueCertificate)
	request := httptest.NewRequest(http.MethodPost, "/certificates/issue", strings.NewReader(`{"caddy_id":"lb_running","domain":"running.example"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()

	router.ServeHTTP(response, request)

	if response.Code != http.StatusTooManyRequests {
		t.Fatalf("status=%d body=%s, want 429", response.Code, response.Body.String())
	}
	var status, message string
	if err := db.DB.QueryRow("SELECT status,message FROM cert_jobs WHERE rule_id='lb_running'").Scan(&status, &message); err != nil {
		t.Fatalf("read running job: %v", err)
	}
	if status != "creating_order" || message != "active message" {
		t.Fatalf("running job=(%q,%q), want unchanged", status, message)
	}
}

func TestIssueCertificate_targeted_dual_domain_rule_queues_complete_domain_set(t *testing.T) {
	// Given
	h := newBackupTestHandlers(t)
	services.ResetCAQueueManagerForTest()
	services.InitCAQueueManager(func() error { return nil }, t.TempDir())
	services.GetCAQueueManager().Start()
	startCertQueueDispatchForTest(t)
	t.Cleanup(services.ResetCAQueueManagerForTest)
	if _, err := db.DB.Exec(`INSERT INTO lb_rules
		(caddy_id,name,protocol,domain,listen_port,enabled,enable_tls,tls_source)
		VALUES ('lb_dual','dual','http','WWW.Example.com, example.com',8443,1,1,'acme_dns')`); err != nil {
		t.Fatalf("seed dual-domain rule: %v", err)
	}
	router := gin.New()
	router.POST("/certificates/issue", h.IssueCertificate)
	request := httptest.NewRequest(http.MethodPost, "/certificates/issue", strings.NewReader(`{"caddy_id":"lb_dual"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()

	// When
	router.ServeHTTP(response, request)

	// Then
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s, want 200", response.Code, response.Body.String())
	}
	var domain string
	if err := db.DB.QueryRow("SELECT domain FROM cert_jobs WHERE rule_id='lb_dual'").Scan(&domain); err != nil {
		t.Fatalf("read dual-domain certificate job: %v", err)
	}
	if domain != "example.com,www.example.com" {
		t.Fatalf("queued domain=%q, want complete normalized set", domain)
	}
}

func TestIssueCertificate_batch_preserves_running_jobs(t *testing.T) {
	h := newBackupTestHandlers(t)
	services.ResetCAQueueManagerForTest()
	services.InitCAQueueManager(func() error { return nil }, t.TempDir())
	services.GetCAQueueManager().Start()
	startCertQueueDispatchForTest(t)
	t.Cleanup(services.ResetCAQueueManagerForTest)
	if _, err := db.DB.Exec(`
		INSERT INTO lb_rules (caddy_id,name,protocol,domain,listen_port,enabled,enable_tls,tls_source) VALUES
			('lb_batch_order','order','http','order.example',8443,1,1,'acme_dns'),
			('lb_batch_download','download','http','download.example',9443,1,1,'acme_dns');
		INSERT INTO cert_jobs (rule_id,domain,status,message,updated_at) VALUES
			('lb_batch_order','order.example','creating_order','active message',datetime('now')),
			-- 批量路径已套用冷却门，已部署任务须回拨越过 2 分钟守卫才重排队。
			('lb_batch_download','download.example','downloaded','active message',datetime('now','-10 minutes'));
	`); err != nil {
		t.Fatalf("seed running jobs: %v", err)
	}
	router := gin.New()
	router.POST("/certificates/issue", h.IssueCertificate)
	response := httptest.NewRecorder()

	// （2026-09-06 裁定）：批量路径需显式 {"all":true} 确认
	router.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/certificates/issue", strings.NewReader(`{"all":true}`)))

	// 执行中的任务（creating_order）保持不变；已部署任务（downloaded）按
	// 重新排队——再次触发签发对已部署证书必须生效，不得静默空转。
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s, want 200", response.Code, response.Body.String())
	}
	if !strings.Contains(response.Body.String(), `"queued":1`) {
		t.Fatalf("body=%s, want downloaded job requeued, running job not counted", response.Body.String())
	}
	// 取消后台签发 worker，使队列状态落定后再断言任务行。
	var jobID int64
	if err := db.DB.QueryRow("SELECT id FROM cert_jobs WHERE rule_id='lb_batch_download'").Scan(&jobID); err != nil {
		t.Fatalf("read downloaded job id: %v", err)
	}
	services.GetCAQueueManager().CancelJob(int(jobID))
	if status, message := readIssueBatchJob(t, "lb_batch_order"); status != "creating_order" || message != "active message" {
		t.Fatalf("running job=(%q,%q), want unchanged", status, message)
	}
	// 重新排队是同步完成的；worker 在无外网环境会随即把任务置为 failed，
	// 两者都是合法的落定状态——唯独不可能回到 downloaded。
	if status, _ := readIssueBatchJob(t, "lb_batch_download"); status != "queued" && status != "failed" {
		t.Fatalf("downloaded job status=%q, want queued or failed（已离开 downloaded 并重新排队）", status)
	}
}

func readIssueBatchJob(t *testing.T, ruleID string) (string, string) {
	t.Helper()
	var status, message string
	if err := db.DB.QueryRow("SELECT status,message FROM cert_jobs WHERE rule_id=?", ruleID).Scan(&status, &message); err != nil {
		t.Fatalf("read %s job: %v", ruleID, err)
	}
	return status, message
}

func assertLatestCertificateAudit(t *testing.T, wantScope, wantResult string) {
	t.Helper()
	var action, detail string
	if err := db.AuditDB.QueryRow("SELECT action, detail FROM audit_log ORDER BY id DESC LIMIT 1").Scan(&action, &detail); err != nil {
		t.Fatalf("read latest certificate audit: %v", err)
	}
	if action != "触发签发" || !strings.Contains(detail, wantScope) || !strings.Contains(detail, wantResult) {
		t.Fatalf("audit action=%q detail=%q, want scope %q result %q", action, detail, wantScope, wantResult)
	}
}

func TestMaskedDNSCredentialsRoundtrip(t *testing.T) {
	// 非 admin GET 到掩码 → 原样回传保存 → 按「未提交」处理；
	// 真实新值正常提交；显式清空语义保留。
	if !isMaskedDNSCredentials(map[string]string{"id": "***", "token": "***"}) {
		t.Fatal("all-sentinel map must be detected as masked")
	}
	if isMaskedDNSCredentials(map[string]string{"id": "***", "token": "real-secret"}) {
		t.Fatal("mixed real value must not be masked roundtrip")
	}
	if isMaskedDNSCredentials(map[string]string{}) {
		t.Fatal("empty map is not a masked roundtrip")
	}
	if isMaskedDNSCredentials(map[string]string{"id": "", "token": ""}) {
		t.Fatal("all-empty is explicit-clear semantics, not masked")
	}
	masked := maskDNSCredentialsJSON(`{"id":"abc","token":"xyz"}`)
	if masked != `{"id":"***","token":"***"}` {
		t.Fatalf("mask shape = %q", masked)
	}
}

// （2026-09-05 证书域审计裁定）：删除 DNS 提供商配置前必须检查
// lb_rules.acme_config_id 引用（全部规则，不限 enabled）——被引用时 409 并列出
// 引用规则，避免删除后下一次续签/首签静默失败（"未选择可用的 DNS 提供商"）。
func TestDeleteCertificateConfig_blocked_when_referenced_by_rules(t *testing.T) {
	// Given：配置 7 同时被一条启用规则与一条停用规则引用
	h := newBackupTestHandlers(t)
	if _, err := db.DB.Exec(`INSERT INTO certificate_configs (id,name,dns_provider,dns_credentials,enabled)
		VALUES (7,'shared','dnspod','{}',1)`); err != nil {
		t.Fatalf("seed certificate config: %v", err)
	}
	if _, err := db.DB.Exec(`INSERT INTO lb_rules (caddy_id,name,protocol,domain,listen_port,enabled,enable_tls,tls_source,acme_config_id) VALUES
		('lb_active','active','http','a.example.com',443,1,1,'acme_dns',7),
		('lb_retired','retired','http','b.example.com',443,0,1,'acme_dns',7)`); err != nil {
		t.Fatalf("seed referencing rules: %v", err)
	}
	router := gin.New()
	router.DELETE("/certificate-configs/:id", h.DeleteCertificateConfig)

	// When
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodDelete, "/certificate-configs/7", nil))

	// Then
	if response.Code != http.StatusConflict {
		t.Fatalf("status=%d body=%s, want 409", response.Code, response.Body.String())
	}
	body := response.Body.String()
	if !strings.Contains(body, "a.example.com") || !strings.Contains(body, "b.example.com") {
		t.Fatalf("409 message must list referencing rules, got %s", body)
	}
	var count int
	if err := db.DB.QueryRow("SELECT COUNT(*) FROM certificate_configs WHERE id=7").Scan(&count); err != nil {
		t.Fatalf("count certificate configs: %v", err)
	}
	if count != 1 {
		t.Fatalf("referenced config must survive deletion attempt, got %d rows", count)
	}
}

func TestDeleteCertificateConfig_deletes_unreferenced_config(t *testing.T) {
	// Given：配置无任何规则引用
	h := newBackupTestHandlers(t)
	if _, err := db.DB.Exec(`INSERT INTO certificate_configs (id,name,dns_provider,dns_credentials,enabled)
		VALUES (8,'orphan','dnspod','{}',1)`); err != nil {
		t.Fatalf("seed certificate config: %v", err)
	}
	router := gin.New()
	router.DELETE("/certificate-configs/:id", h.DeleteCertificateConfig)

	// When
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodDelete, "/certificate-configs/8", nil))

	// Then
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s, want 200", response.Code, response.Body.String())
	}
	var count int
	if err := db.DB.QueryRow("SELECT COUNT(*) FROM certificate_configs WHERE id=8").Scan(&count); err != nil {
		t.Fatalf("count certificate configs: %v", err)
	}
	if count != 0 {
		t.Fatalf("unreferenced config must be deleted, got %d rows", count)
	}
}

// latestDNSConfigTestAudit 读取最新一条 DNS 配置测试审计（action/detail）。
func latestDNSConfigTestAudit(t *testing.T) (string, string) {
	t.Helper()
	var action, detail string
	if err := db.AuditDB.QueryRow("SELECT action, detail FROM audit_log ORDER BY id DESC LIMIT 1").Scan(&action, &detail); err != nil {
		t.Fatalf("read latest DNS config test audit: %v", err)
	}
	return action, detail
}

// （2026-09-05 证书域审计裁定）：无 id 的保存前凭证测试（前端 saveConfig
// 先调 /certificate-configs/test）此前审计 detail 落「配置 0」——改为语义化来源
// 标注「来源：保存前测试」；有 id 路径保留「配置 N」。
func TestCertificateConfigPreSaveTest_audit_marks_source_instead_of_config_zero(t *testing.T) {
	h := newBackupTestHandlers(t)
	router := gin.New()
	router.POST("/certificate-configs/test", h.TestCertificateConfig)
	router.POST("/certificate-configs/:id/test", h.TestCertificateConfig)

	t.Run("missing domain failure uses source annotation", func(t *testing.T) {
		// When：无 id + 空域名（本地校验分支，不触网）
		response := httptest.NewRecorder()
		router.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/certificate-configs/test", strings.NewReader(`{"dns_provider":"dnspod"}`)))

		// Then
		if response.Code != http.StatusBadRequest {
			t.Fatalf("status=%d body=%s, want 400", response.Code, response.Body.String())
		}
		action, detail := latestDNSConfigTestAudit(t)
		if action != "测试失败" {
			t.Fatalf("action=%q, want 测试失败", action)
		}
		if strings.Contains(detail, "配置 0") {
			t.Fatalf("detail=%q, must not contain placeholder 配置 0", detail)
		}
		if !strings.Contains(detail, "来源：保存前测试") {
			t.Fatalf("detail=%q, want source annotation 来源：保存前测试", detail)
		}
	})

	t.Run("credentials invalid failure uses source annotation", func(t *testing.T) {
		// When：无 id + dnspod 凭证缺 app_id/app_token（buildCredentialsJSON 本地报错，不触网）
		response := httptest.NewRecorder()
		router.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/certificate-configs/test", strings.NewReader(`{"domain":"example.com","dns_provider":"dnspod","dns_credentials":{"auth_mode":"dnspod"}}`)))

		// Then
		if response.Code != http.StatusBadRequest {
			t.Fatalf("status=%d body=%s, want 400", response.Code, response.Body.String())
		}
		_, detail := latestDNSConfigTestAudit(t)
		if strings.Contains(detail, "配置 0") {
			t.Fatalf("detail=%q, must not contain placeholder 配置 0", detail)
		}
		if !strings.Contains(detail, "来源：保存前测试") {
			t.Fatalf("detail=%q, want source annotation 来源：保存前测试", detail)
		}
	})

	t.Run("id path keeps 配置 N", func(t *testing.T) {
		// When：带不存在 id 的测试（not_found 分支）
		response := httptest.NewRecorder()
		router.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/certificate-configs/999/test", strings.NewReader(`{"domain":"example.com"}`)))

		// Then：404，审计保留「配置 999」且不含保存前标注
		if response.Code != http.StatusNotFound {
			t.Fatalf("status=%d body=%s, want 404", response.Code, response.Body.String())
		}
		_, detail := latestDNSConfigTestAudit(t)
		if !strings.Contains(detail, "配置 999") {
			t.Fatalf("detail=%q, want 配置 999 kept on id path", detail)
		}
		if strings.Contains(detail, "保存前测试") {
			t.Fatalf("detail=%q, id path must not use pre-save annotation", detail)
		}
	})
}

// Given 测试已保存的 DNS 配置时预查询本身失败（库故障，非「不存在」）。When
// 测试端点。Then 500 且同样留「测试失败」审计（结果=查询失败）——「成功/失败
// 均留痕」的口径覆盖预查询分支，与 CA 提供商测试同口径。
func TestCertificateConfig_testPreQueryFailureRecordsAudit(t *testing.T) {
	h := newBackupTestHandlers(t)
	router := gin.New()
	router.POST("/certificate-configs/:id/test", h.TestCertificateConfig)
	// 故障注入：列被改名 → 预查询 SQL 失败（no such column）。
	if _, err := db.DB.Exec(`ALTER TABLE certificate_configs RENAME COLUMN dns_credentials TO dns_credentials_renamed`); err != nil {
		t.Fatalf("inject fault: %v", err)
	}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/certificate-configs/1/test", strings.NewReader(`{"domain":"example.com"}`)))
	if response.Code != http.StatusInternalServerError || !strings.Contains(response.Body.String(), `"message_key":"common.databaseError"`) {
		t.Fatalf("status=%d body=%s, want 500 + common.databaseError", response.Code, response.Body.String())
	}
	_, detail := latestDNSConfigTestAudit(t)
	if !strings.Contains(detail, "查询失败") || !strings.Contains(detail, "配置 1") {
		t.Fatalf("audit detail=%q, want 配置编号 + query_failed 结果标签（渲染为 查询失败）", detail)
	}
}

// （2026-09-05 证书域审计裁定）：批量签发须显式确认——请求体必填其一
// caddy_id（单规则定向）或 {"all":true}（全量重签，含已签发任务，消耗 CA 配额）；
// 空 body / {} 不再隐式触发全量重签；两者同传以 caddy_id 为准。
func TestIssueCertificate_bulk_requires_explicit_all_confirmation(t *testing.T) {
	// Given：一条启用 ACME 规则 + 可用 CA 提供商 + 队列
	h := newBackupTestHandlers(t)
	services.ResetCAQueueManagerForTest()
	services.InitCAQueueManager(func() error { return nil }, t.TempDir())
	services.GetCAQueueManager().Start()
	startCertQueueDispatchForTest(t)
	t.Cleanup(services.ResetCAQueueManagerForTest)
	if _, err := db.DB.Exec(`
		INSERT INTO lb_rules (caddy_id, name, protocol, domain, listen_port, enabled, enable_tls, tls_source)
		VALUES ('lb_bulk', 'bulk', 'http', 'bulk.example', 8443, 1, 1, 'acme_dns');
	`); err != nil {
		t.Fatalf("seed rule: %v", err)
	}
	router := gin.New()
	router.POST("/certificates/issue", h.IssueCertificate)

	t.Run("empty body and empty object are rejected", func(t *testing.T) {
		for name, body := range map[string]string{"nil body": "", "empty object": `{}`} {
			t.Run(name, func(t *testing.T) {
				// When
				request := httptest.NewRequest(http.MethodPost, "/certificates/issue", strings.NewReader(body))
				request.Header.Set("Content-Type", "application/json")
				response := httptest.NewRecorder()
				router.ServeHTTP(response, request)

				// Then：400 显式确认缺失，不创建任务，审计留痕
				if response.Code != http.StatusBadRequest {
					t.Fatalf("status=%d body=%s, want 400", response.Code, response.Body.String())
				}
				if !strings.Contains(response.Body.String(), "批量签发需要显式确认") {
					t.Fatalf("body=%s, want explicit-confirmation message", response.Body.String())
				}
				var jobs int
				if err := db.DB.QueryRow("SELECT COUNT(*) FROM cert_jobs").Scan(&jobs); err != nil {
					t.Fatalf("count cert jobs: %v", err)
				}
				if jobs != 0 {
					t.Fatalf("cert jobs=%d, want 0（未确认不得入队）", jobs)
				}
				assertLatestCertificateAudit(t, "范围：全部 ACME 规则", "请求格式错误")
			})
		}
	})

	t.Run("all true triggers bulk path", func(t *testing.T) {
		// When
		request := httptest.NewRequest(http.MethodPost, "/certificates/issue", strings.NewReader(`{"all":true}`))
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)

		// Then：批量路径真实入队（queued=1）
		if response.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s, want 200", response.Code, response.Body.String())
		}
		if !strings.Contains(response.Body.String(), `"queued":1`) {
			t.Fatalf("body=%s, want queued=1", response.Body.String())
		}
	})

	t.Run("caddy_id takes precedence over all", func(t *testing.T) {
		// When：caddy_id 与 all 同传——走单规则路径（规则不存在 → 404），不是批量 200
		request := httptest.NewRequest(http.MethodPost, "/certificates/issue", strings.NewReader(`{"caddy_id":"lb_missing","all":true}`))
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)

		// Then
		if response.Code != http.StatusNotFound {
			t.Fatalf("status=%d body=%s, want 404（caddy_id 优先，非批量路径）", response.Code, response.Body.String())
		}
	})
}

// DNS 凭证最小可见性从「属主非 admin」扩为「属主非 admin 或
// Key 只读」——admin 的只读 API Key(机器身份)不得经列表端点读明文凭证;
// admin JWT 路径不受影响(2026-09-05 用户裁定的 CA 凭证明文口径不在本端点)。
func TestListCertificateConfigs_masksCredentials_forReadOnlyAPIKey(t *testing.T) {
	h := newBackupTestHandlers(t)
	if _, err := db.DB.Exec(`INSERT INTO certificate_configs (name, dns_provider, dns_credentials, enabled)
		VALUES ('ro-key', 'dnspod', '{"app_id":"secret-id","app_token":"secret-token"}', 1)`); err != nil {
		t.Fatalf("seed certificate config: %v", err)
	}

	listWithIdentity := func(t *testing.T, setters ...func(*gin.Context)) string {
		t.Helper()
		recorder := httptest.NewRecorder()
		ctx, _ := gin.CreateTestContext(recorder)
		ctx.Request = httptest.NewRequest(http.MethodGet, "/certificate-configs", nil)
		for _, setter := range setters {
			setter(ctx)
		}
		h.ListCertificateConfigs(ctx)
		if recorder.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
		}
		return recorder.Body.String()
	}

	t.Run("admin read-only API key sees masked credentials", func(t *testing.T) {
		// Given/When：apiKeyAuth 对只读 Key 注入 api_key_read_only=true
		// (middleware.go:821),属主角色为 admin 也不得旁路掩码。
		body := listWithIdentity(t,
			func(c *gin.Context) { c.Set("role", "admin") },
			func(c *gin.Context) { c.Set("auth_type", "api_key") },
			func(c *gin.Context) { c.Set("api_key_read_only", true) },
		)

		// Then：凭证字段为掩码 JSON(键形态保留、值全 ***)
		if strings.Contains(body, "secret-id") || strings.Contains(body, "secret-token") {
			t.Fatalf("read-only API key must not see plaintext credentials: %s", body)
		}
		var payload struct {
			Data []struct {
				DNSCredentials string `json:"dns_credentials"`
			} `json:"data"`
		}
		if err := json.Unmarshal([]byte(body), &payload); err != nil || len(payload.Data) != 1 {
			t.Fatalf("decode response err=%v data=%d body=%s", err, len(payload.Data), body)
		}
		if want := `{"app_id":"***","app_token":"***"}`; payload.Data[0].DNSCredentials != want {
			t.Fatalf("masked credential shape=%q, want %q", payload.Data[0].DNSCredentials, want)
		}
	})

	t.Run("admin JWT path keeps plaintext", func(t *testing.T) {
		// Given/When：admin JWT(无 api_key_read_only 标志)
		body := listWithIdentity(t, func(c *gin.Context) { c.Set("role", "admin") })

		// Then：属主为 admin 的 JWT 会话维持明文可读
		if !strings.Contains(body, "secret-id") || strings.Contains(body, `"***"`) {
			t.Fatalf("admin JWT should keep plaintext credentials: %s", body)
		}
	})
}

// （自 apikeys_current_test.go 迁回——本族为证书配置端点
// NULL 凭据主题，此前仅因共用 newBackupTestHandlers 夹具寄居于 API Key 文件。）
func TestCertificateConfigEndpointsHandleNullDNSCredentials(t *testing.T) {
	h := newBackupTestHandlers(t)
	result, err := db.DB.Exec("INSERT INTO certificate_configs (name, dns_provider, dns_credentials, enabled) VALUES ('legacy', 'dnspod', NULL, 1)")
	if err != nil {
		t.Fatalf("seed certificate config: %v", err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		t.Fatalf("read certificate config ID: %v", err)
	}

	t.Run("list", func(t *testing.T) {
		recorder := httptest.NewRecorder()
		ctx, _ := gin.CreateTestContext(recorder)
		ctx.Request = httptest.NewRequest(http.MethodGet, "/certificate-configs", nil)
		h.ListCertificateConfigs(ctx)

		if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), `"dns_credentials":""`) {
			t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
		}
	})

	t.Run("test", func(t *testing.T) {
		recorder := httptest.NewRecorder()
		ctx, _ := gin.CreateTestContext(recorder)
		ctx.Request = httptest.NewRequest(http.MethodPost, "/certificate-configs/"+strconv.FormatInt(id, 10)+"/test", strings.NewReader(`{"domain":"example.com"}`))
		ctx.Request.Header.Set("Content-Type", "application/json")
		ctx.Params = gin.Params{{Key: "id", Value: strconv.FormatInt(id, 10)}}
		h.TestCertificateConfig(ctx)

		if recorder.Code != http.StatusBadRequest {
			t.Fatalf("status=%d body=%s, want credential validation error instead of 404", recorder.Code, recorder.Body.String())
		}
	})
}

// 创建契约：省略 enabled 的 POST 按「配置默认可用」落库 enabled=1（*bool 区分
// 未提交与显式 false）；显式 false 仍落 0。旧 bool 零值让脚本/MCP 通道漏带
// enabled 时静默创建禁用配置。
func TestCreateCertificateConfig_omittedEnabledDefaultsToEnabled(t *testing.T) {
	h := newBackupTestHandlers(t)
	router := gin.New()
	router.POST("/certificate-configs", h.CreateCertificateConfig)

	post := func(t *testing.T, body string) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(http.MethodPost, "/certificate-configs", strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response
	}

	omitResponse := post(t, `{"name":"omit-enabled","dns_provider":"dnspod","dns_credentials":{"api_token":"12345,abcdef"}}`)
	if omitResponse.Code != http.StatusCreated {
		t.Fatalf("omit enabled: status=%d body=%s, want 201", omitResponse.Code, omitResponse.Body.String())
	}
	falseResponse := post(t, `{"name":"explicit-disabled","dns_provider":"dnspod","dns_credentials":{"api_token":"12345,abcdef"},"enabled":false}`)
	if falseResponse.Code != http.StatusCreated {
		t.Fatalf("explicit false: status=%d body=%s, want 201", falseResponse.Code, falseResponse.Body.String())
	}

	var omitEnabled, falseEnabled int
	if err := db.DB.QueryRow(`SELECT enabled FROM certificate_configs WHERE name='omit-enabled'`).Scan(&omitEnabled); err != nil {
		t.Fatal(err)
	}
	if err := db.DB.QueryRow(`SELECT enabled FROM certificate_configs WHERE name='explicit-disabled'`).Scan(&falseEnabled); err != nil {
		t.Fatal(err)
	}
	if omitEnabled != 1 {
		t.Fatalf("省略 enabled 落库 enabled=%d, want 1（默认可用）", omitEnabled)
	}
	if falseEnabled != 0 {
		t.Fatalf("显式 enabled=false 落库 enabled=%d, want 0", falseEnabled)
	}
}
