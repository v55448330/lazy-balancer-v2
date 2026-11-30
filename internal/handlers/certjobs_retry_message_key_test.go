package handlers

// 证书任务「重新排队」写点的消息三列契约（certjob_message.go Apply）：无键
// 形态必须把 message_key/message_params 显式置 NULL，否则行里残留上一状态的
// 旧键，任务列表状态气泡按旧键渲染出与当前「重新排队签发」不符的句子。
// 手工重试（POST /cert-jobs/:id/retry）的重排队 UPDATE 与 services 侧
// upsertQueuedCertJob / jobLogger 同族，三处写点同一口径。

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/services"
)

func TestRetryCertJob_requeueClearsStaleMessageKey(t *testing.T) {
	h := newBackupTestHandlers(t)
	services.ResetCAQueueManagerForTest()
	services.InitCAQueueManager(func() error { return nil }, t.TempDir())
	services.GetCAQueueManager().Start()
	// 不启动派发循环：重排队后行必须停在 queued，终态由本测试直接读库断言
	// （派发会把状态推进到签发中并写入新的进度消息）。
	t.Cleanup(services.ResetCAQueueManagerForTest)
	if _, err := db.DB.Exec(`INSERT INTO lb_rules (caddy_id,name,protocol,domain,listen_port,enabled,enable_tls,tls_source)
		VALUES ('lb_retry_msgkey','retry-msgkey','http','retry-msgkey.example.test',8080,1,1,'acme_dns');
		INSERT INTO cert_jobs (rule_id,domain,status,updated_at,message,message_key,message_params)
		VALUES ('lb_retry_msgkey','retry-msgkey.example.test','failed',datetime('now','-10 minutes'),'签发失败','cert.jobIssuanceFailed','["old-ca-error"]')`); err != nil {
		t.Fatalf("seed rule and job: %v", err)
	}
	router := gin.New()
	router.POST("/jobs/:id/retry", h.RetryCertJob)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/jobs/1/retry", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s, want 200", response.Code, response.Body.String())
	}
	var status, message string
	var key, params *string
	if err := db.DB.QueryRow(`SELECT status, message, message_key, message_params FROM cert_jobs WHERE id=1`).Scan(&status, &message, &key, &params); err != nil {
		t.Fatalf("read job: %v", err)
	}
	if status != "queued" || message != "重新排队签发" {
		t.Fatalf("status=%q message=%q, want queued/重新排队签发", status, message)
	}
	if key != nil || params != nil {
		t.Fatalf("无键写点落库后仍残留旧键：message_key=%v message_params=%v（应置 NULL）", *key, *params)
	}
}
