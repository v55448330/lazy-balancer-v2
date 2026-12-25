package handlers

// 到期检查唤醒钉：手动证书上传/导入后必须唤醒证书到期类步骤（原独立任务
// expiry-check 的无参 RearmLoop；归位后是证书签发泵的子步骤），新证书的到期
// 巡检不等整点。可观察口径=证书步骤的「下次到期」被拉到当前
//（services.CertExpiryStepsNextDueForTest）：1h 节奏下无唤醒时该值恒不变，
// 不存在自发干扰断言。

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/services"
)

// waitForCertExpiryStepsArmed 等证书步骤的「下次到期」对齐到一小时后（泵已启动
// 并跑过首轮），返回该值作为基线。
func waitForCertExpiryStepsArmed(t *testing.T) int64 {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	for {
		due := services.CertExpiryStepsNextDueForTest()
		// 对齐后：下次到期在「现在 + 1h」附近（允许tick 抖动）；未对齐时为 0 或已过期。
		if due > time.Now().Add(55*time.Minute).UnixNano() {
			return due
		}
		if time.Now().After(deadline) {
			t.Fatalf("证书到期类步骤未在一小时节奏上对齐（nextDue=%d）", due)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// waitCertExpiryStepsWoken 等待「下次到期」被拉到当前（唤醒生效）。
func waitCertExpiryStepsWoken(t *testing.T, baseline int64) {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	for {
		due := services.CertExpiryStepsNextDueForTest()
		if due < baseline && due <= time.Now().Add(time.Minute).UnixNano() {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("唤醒后证书到期类步骤的下次到期未被拉到当前（nextDue=%d 基线=%d）——证书上传/导入后巡检将等待至多 1 小时", due, baseline)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestUpdateAdminTLS_uploadWakesExpiryCheck(t *testing.T) {
	withIsolatedGlobal(t) // 改写 exitProcess seam：泄漏须归因到本用例
	newBackupTestHandlers(t)
	initTaskEngineForTest(t)
	baseline := waitForCertExpiryStepsArmed(t)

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

	waitCertExpiryStepsWoken(t, baseline)

	// 保存面板 TLS 会调度「500ms 后退出」的进程重启：必须在桩还生效时等到这次
	// 退出信号——否则延迟退出会落在 Cleanup 还原 exitProcess 之后，变成真实的
	// os.Exit 打死后面 unrelated 的用例（本用例提速后暴露）。
	select {
	case <-exited:
	case <-time.After(3 * time.Second):
		t.Fatal("保存面板 TLS 后未调度进程重启")
	}
}

func TestMaterializeImportCertificates_wakesExpiryCheck(t *testing.T) {
	newBackupTestHandlers(t)
	initTaskEngineForTest(t)
	baseline := waitForCertExpiryStepsArmed(t)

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

	waitCertExpiryStepsWoken(t, baseline)
}

// jsonEscape 把 PEM 塞进 JSON 字符串字面量（\n 转义）。
func jsonEscape(s string) string {
	return strings.NewReplacer("\\", "\\\\", "\n", "\\n", "\r", "\\r", "\"", "\\\"").Replace(s)
}
