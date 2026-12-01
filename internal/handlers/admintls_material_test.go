package handlers

import (
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/db"
)

// 启用 upload 模式但不携带证书材料（JSON/MCP 通道可达，面板按钮已挡住）必须报
// 「缺少 cert_file/key_file 字段」的键化 400，而不是把空 PEM 交给 X509KeyPair
// 报「证书与私钥不匹配: failed to find any PEM data」（非真错配却落到「不匹配」，
// 与大小超限同族的误导性材料错误）；零写入、不调度重启。
func TestUpdateAdminTLSJSONBody_uploadEnabledWithoutMaterialsReportsFieldMissing(t *testing.T) {
	withIsolatedGlobal(t)
	initializeRuleFeatureTestDB(t)
	if _, err := db.DB.Exec(`UPDATE global_config SET admin_tls_enabled=0,admin_tls_mode='selfsigned',
		admin_tls_cert='',admin_tls_key='' WHERE id=1`); err != nil {
		t.Fatalf("seed admin TLS config: %v", err)
	}
	oldExit := exitProcess
	exitProcess = func(int) { t.Error("restart must not be scheduled for rejected update") }
	t.Cleanup(func() { exitProcess = oldExit })
	h := newAdminTLSHandlers(t)
	router := gin.New()
	router.PUT("/admin-tls", h.UpdateAdminTLS)
	send := func(body string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPut, "/admin-tls", strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		recorder := httptest.NewRecorder()
		router.ServeHTTP(recorder, request)
		return recorder
	}
	wantKeyed := func(label string, recorder *httptest.ResponseRecorder, field string) {
		t.Helper()
		body := recorder.Body.String()
		if recorder.Code != http.StatusBadRequest {
			t.Fatalf("%s: status=%d body=%s, want 400", label, recorder.Code, body)
		}
		if !strings.Contains(body, `"message_key":"system.adminTlsPemFieldMissing"`) || !strings.Contains(body, field) {
			t.Fatalf("%s: body=%s, want keyed field-missing naming %s", label, body, field)
		}
		if strings.Contains(body, "证书与私钥不匹配") {
			t.Fatalf("%s: empty material misreported as pair mismatch: %s", label, body)
		}
	}

	// When 两字段都缺（E1 形态）
	wantKeyed("both missing", send(`{"enabled":true,"mode":"upload"}`), "cert_file")
	// When 材料仅空白（不是「携带材料」）
	wantKeyed("both blank", send(`{"enabled":true,"mode":"upload","cert_file":"   ","key_file":"\n"}`), "cert_file")
	// When 证书有内容、私钥空白
	wantKeyed("blank key", send(`{"enabled":true,"mode":"upload","cert_file":"-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----\n","key_file":" "}`), "key_file")

	// Then 零写入
	var cert, key string
	if err := db.DB.QueryRow("SELECT admin_tls_cert,admin_tls_key FROM global_config WHERE id=1").Scan(&cert, &key); err != nil {
		t.Fatalf("read admin TLS config: %v", err)
	}
	if cert != "" || key != "" {
		t.Fatalf("saved cert/key non-empty (cert=%v,key=%v), want unchanged", cert != "", key != "")
	}
}

// 同族（评审 R-12 残留）：禁用态 + multipart 空白文件——「上传了材料」但内容为空，
// 同样不得落「证书与私钥不匹配」，应键化缺字段（启用门与禁用态上传分支共用同一门）。
func TestUpdateAdminTLSMultipart_disabledUploadWithBlankFilesReportsFieldMissing(t *testing.T) {
	withIsolatedGlobal(t)
	initializeRuleFeatureTestDB(t)
	if _, err := db.DB.Exec(`UPDATE global_config SET admin_tls_enabled=0,admin_tls_mode='selfsigned',
		admin_tls_cert='',admin_tls_key='' WHERE id=1`); err != nil {
		t.Fatalf("seed admin TLS config: %v", err)
	}
	oldExit := exitProcess
	exitProcess = func(int) { t.Error("restart must not be scheduled for rejected update") }
	t.Cleanup(func() { exitProcess = oldExit })

	// Given multipart：禁用 + upload 模式 + 空白证书/私钥文件
	var body strings.Builder
	writer := multipart.NewWriter(&body)
	for field, value := range map[string]string{"enabled": "false", "mode": "upload"} {
		if err := writer.WriteField(field, value); err != nil {
			t.Fatalf("write %s field: %v", field, err)
		}
	}
	for field, content := range map[string]string{"cert_file": "   \n", "key_file": ""} {
		part, err := writer.CreateFormFile(field, field+".pem")
		if err != nil {
			t.Fatalf("create %s file: %v", field, err)
		}
		if _, err := part.Write([]byte(content)); err != nil {
			t.Fatalf("write %s content: %v", field, err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close multipart writer: %v", err)
	}
	request := httptest.NewRequest(http.MethodPost, "/admin-tls", strings.NewReader(body.String()))
	request.Header.Set("Content-Type", writer.FormDataContentType())
	recorder := httptest.NewRecorder()
	router := gin.New()
	router.POST("/admin-tls", newAdminTLSHandlers(t).UpdateAdminTLS)

	// When
	router.ServeHTTP(recorder, request)

	// Then 键化缺字段 400，不是「不匹配」
	response := recorder.Body.String()
	if recorder.Code != http.StatusBadRequest || !strings.Contains(response, `"message_key":"system.adminTlsPemFieldMissing"`) || !strings.Contains(response, "cert_file") {
		t.Fatalf("status=%d body=%s, want keyed field-missing naming cert_file", recorder.Code, response)
	}
	if strings.Contains(response, "证书与私钥不匹配") {
		t.Fatalf("blank multipart material misreported as pair mismatch: %s", response)
	}
}
