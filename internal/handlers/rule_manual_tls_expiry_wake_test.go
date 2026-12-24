package handlers

// 规则手动证书落库后的到期检查唤醒钉：面板证书上传与配置导入之外，规则保存
// （POST/PUT /rules 携带 manual 证书材料）是手动证书的主要落库路径，必须同样
// 复位 expiry-check 的节拍——否则新证书的到期巡检要等到下一个整点。可观察口径
// 与 admin_tls_expiry_wake_test.go 相同：task_runs 里 expiry-check 的 auto 轮
// 计数（引擎 tick 1s；1h 间隔下无唤醒时计数恒稳定，不存在自发轮干扰断言）。

import (
	"fmt"
	"net/http"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/services"
)

func TestCreateRule_manualCertUploadWakesExpiryCheck(t *testing.T) {
	// Given：已跑过首轮的到期检查 + 生效中的手动证书
	certPEM, keyPEM, err := generateTestCert("expiry-wake.example.test", time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
	if err != nil {
		t.Fatalf("generate certificate: %v", err)
	}
	handler := newRuleFeatureTestHandlers(t)
	initTaskEngineForTest(t)
	baseline := waitForExpiryCheckRuns(t, 1)

	// When：创建携带手动证书的规则
	payload := createRulePayload("expiry-wake", []map[string]any{
		{"host": "10.0.0.1", "port": 8080, "weight": 1, "enabled": true},
	})
	payload["enable_tls"], payload["tls_cert"], payload["tls_key"] = true, certPEM, keyPEM
	response := postCreateRule(t, handler, payload)
	if response.Code != http.StatusCreated {
		t.Fatalf("create status=%d body=%s, want 201", response.Code, response.Body.String())
	}

	// Then：下一 tick 补跑一轮到期检查
	waitExpiryCheckRunGrowth(t, baseline)
}

func TestCreateRule_withoutManualCertDoesNotWakeExpiryCheck(t *testing.T) {
	// Given：不携带手动证书的普通规则创建不得复位节拍（回归形状：唤醒只属于
	// 新的手动证书落库）。
	handler := newRuleFeatureTestHandlers(t)
	initTaskEngineForTest(t)
	baseline := waitForExpiryCheckRuns(t, 1)

	// When
	response := postCreateRule(t, handler, createRulePayload("plain-rule", []map[string]any{
		{"host": "10.0.0.1", "port": 8080, "weight": 1, "enabled": true},
	}))
	if response.Code != http.StatusCreated {
		t.Fatalf("create status=%d body=%s, want 201", response.Code, response.Body.String())
	}

	// Then：越过两个引擎 tick 后计数不变
	time.Sleep(1500 * time.Millisecond)
	var after int64
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM task_runs WHERE task_id='expiry-check' AND trigger='auto'`).Scan(&after); err != nil {
		t.Fatalf("read expiry-check runs: %v", err)
	}
	if after != baseline {
		t.Fatalf("未携带手动证书的规则创建不应唤醒到期检查：auto 轮数 %d → %d", baseline, after)
	}
}

func TestUpdateRule_manualCertUploadWakesExpiryCheck(t *testing.T) {
	// Given
	t.Cleanup(services.SetCertDirForTest(t.TempDir()))
	certPEM, keyPEM, err := generateTestCert("expiry-wake.example.test", time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
	if err != nil {
		t.Fatalf("generate certificate: %v", err)
	}
	harness := newUpdateAuditRuleHandlers(t, "lb_expiry_wake", 0, false)
	seedAuditRule(t, "lb_expiry_wake", "before", "expiry-wake.example.test", 18443, true, "manual", false)
	seedAuditUpstream(t, "lb_expiry_wake")
	initTaskEngineForTest(t)
	baseline := waitForExpiryCheckRuns(t, 1)

	// When：规则更新为手动证书并携带新材料
	response := putUpdateRule(t, harness, "lb_expiry_wake", fmt.Sprintf(
		`{"name":"after","enable_tls":true,"tls_source":"manual","tls_cert":%q,"tls_key":%q}`, certPEM, keyPEM))
	if response.Code != http.StatusOK {
		t.Fatalf("update status=%d body=%s, want 200", response.Code, response.Body.String())
	}

	// Then
	waitExpiryCheckRunGrowth(t, baseline)
}

func TestUpdateRule_withoutManualCertDoesNotWakeExpiryCheck(t *testing.T) {
	// Given：唤醒只属于「新的手动证书落库」；不携带证书材料的普通更新不得
	// 复位节拍（否则每次改规则名都会多跑一轮四项检查）。
	harness := newUpdateAuditRuleHandlers(t, "lb_expiry_wake", 0, false)
	seedAuditRule(t, "lb_expiry_wake", "before", "expiry-wake.example.test", 18443, true, "manual", false)
	seedAuditUpstream(t, "lb_expiry_wake")
	initTaskEngineForTest(t)
	baseline := waitForExpiryCheckRuns(t, 1)

	// When：只改规则名
	response := putUpdateRule(t, harness, "lb_expiry_wake", `{"name":"renamed-only"}`)
	if response.Code != http.StatusOK {
		t.Fatalf("update status=%d body=%s, want 200", response.Code, response.Body.String())
	}

	// Then：越过两个引擎 tick 后计数不变
	time.Sleep(1500 * time.Millisecond)
	var after int64
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM task_runs WHERE task_id='expiry-check' AND trigger='auto'`).Scan(&after); err != nil {
		t.Fatalf("read expiry-check runs: %v", err)
	}
	if after != baseline {
		t.Fatalf("未携带手动证书的规则更新不应唤醒到期检查：auto 轮数 %d → %d", baseline, after)
	}
}
