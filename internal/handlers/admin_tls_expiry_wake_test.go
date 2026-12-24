package handlers

// 到期检查唤醒钉：手动证书上传/导入后必须复位 expiry-check 的节拍（无参
// RearmLoop），新证书的到期巡检不等整点。可观察口径=task_runs 里
// expiry-check 的 auto 轮计数推进（引擎 tick 1s，唤醒后下一 tick 即跑；
// 1h 间隔下计数在无唤醒时恒稳定，不存在自发轮干扰断言）。

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/services"
)

// waitForExpiryCheckRuns 等待 expiry-check 的 auto 轮数达到 wantMin 并返回当前计数。
func waitForExpiryCheckRuns(t *testing.T, wantMin int64) int64 {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	for {
		var n int64
		if err := db.DB.QueryRow(`SELECT COUNT(*) FROM task_runs WHERE task_id='expiry-check' AND trigger='auto'`).Scan(&n); err != nil {
			t.Fatalf("read expiry-check runs: %v", err)
		}
		if n >= wantMin {
			return n
		}
		if time.Now().After(deadline) {
			t.Fatalf("expiry-check auto 轮数=%d, want ≥%d（首轮未在 tick 窗口内落定）", n, wantMin)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// waitExpiryCheckRunGrowth 等待计数越过 before（唤醒生效=新轮落库）。
func waitExpiryCheckRunGrowth(t *testing.T, before int64) {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	for {
		var n int64
		if err := db.DB.QueryRow(`SELECT COUNT(*) FROM task_runs WHERE task_id='expiry-check' AND trigger='auto'`).Scan(&n); err != nil {
			t.Fatalf("read expiry-check runs: %v", err)
		}
		if n > before {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("唤醒后 expiry-check 未在 tick 窗口内补跑（计数 %d 未越过 %d）——证书上传/导入后巡检将等待至多 1 小时", n, before)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestUpdateAdminTLS_uploadWakesExpiryCheck(t *testing.T) {
	withIsolatedGlobal(t) // 改写 exitProcess seam：泄漏须归因到本用例
	newBackupTestHandlers(t)
	initTaskEngineForTest(t)
	baseline := waitForExpiryCheckRuns(t, 1)

	oldExit := exitProcess
	exited := make(chan struct{}, 1)
	exitProcess = func(int) { exited <- struct{}{} }
	t.Cleanup(func() { exitProcess = oldExit })

	certPEM, keyPEM, err := generateTestCert("expiry-wake.example.test", time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
	if err != nil {
		t.Fatalf("generate cert pair: %v", err)
	}
	handler := newAdminTLSHandlers(t)
	router := gin.New()
	router.POST("/admin-tls", handler.UpdateAdminTLS)
	request := httptest.NewRequest(http.MethodPost, "/admin-tls", strings.NewReader(`{"enabled":true,"mode":"upload","cert_file":"`+jsonEscape(certPEM)+`","key_file":"`+jsonEscape(keyPEM)+`"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("upload status=%d body=%s, want 200", response.Code, response.Body.String())
	}

	waitExpiryCheckRunGrowth(t, baseline)
}

func TestMaterializeImportCertificates_wakesExpiryCheck(t *testing.T) {
	newBackupTestHandlers(t)
	initTaskEngineForTest(t)
	baseline := waitForExpiryCheckRuns(t, 1)

	certPEM, keyPEM, err := generateTestCert("import-wake.example.test", time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
	if err != nil {
		t.Fatalf("generate cert pair: %v", err)
	}
	t.Cleanup(services.SetCertDirForTest(t.TempDir()))
	certs, _ := collectImportCertificates([]map[string]any{
		{"caddy_id": "lb_import_wake", "name": "import-wake", "protocol": "http",
			"enabled": int64(1), "enable_tls": int64(1), "tls_source": "manual",
			"tls_cert": certPEM, "tls_key": keyPEM},
	})
	if len(certs) != 1 {
		t.Fatalf("certs=%d, want 1（manual 正例物化）", len(certs))
	}
	if err := materializeImportCertificates(certs); err != nil {
		t.Fatalf("materialize: %v", err)
	}

	waitExpiryCheckRunGrowth(t, baseline)
}

// jsonEscape 把 PEM 塞进 JSON 字符串字面量（\n 转义）。
func jsonEscape(s string) string {
	return strings.NewReplacer("\\", "\\\\", "\n", "\\n", "\r", "\\r", "\"", "\\\"").Replace(s)
}
