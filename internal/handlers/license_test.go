package handlers

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/entitlement"
)

// 授权端点：节点侧只做三件事——校验输入、把在线激活的云端应答原样交给授权能力、
// 如实报告结果。签名与指纹校验属于授权能力，云端应答一个字节都不改。

type recordingEntitlement struct {
	entitledEntitlementForTests
	fingerprint    string
	activateErr    error
	importErr      error
	deactivateErr  error
	applied        json.RawMessage
	imported       json.RawMessage
	deactivated    int
	inactive       bool
	token          string
	installedPacks [][]byte
	catalog        []entitlement.RulePackInfo
}

func (r *recordingEntitlement) AgentToken() string { return r.token }

func (r *recordingEntitlement) InstallRulePack(pack []byte) (entitlement.RulePackInfo, error) {
	r.installedPacks = append(r.installedPacks, append([]byte(nil), pack...))
	// 与真实授权能力同形：安装后目录即反映新版本（下次同步据此判定「未变化」）。
	info := entitlement.RulePackInfo{PackID: "pack-a", Version: "2026.12.14"}
	for index := range r.catalog {
		if r.catalog[index].PackID == info.PackID {
			r.catalog[index] = info
			return info, nil
		}
	}
	r.catalog = append(r.catalog, info)
	return info, nil
}

func (r *recordingEntitlement) RulePackCatalog() []entitlement.RulePackInfo { return r.catalog }

func (r *recordingEntitlement) Fingerprint() string { return r.fingerprint }

// CommercialContentKey 已激活的授权替身携带商业内容密钥（与真实 Provider 同形：密钥
// 随签名授权下发）；未激活时为 nil。商业地址库的同步与加密落盘都以它为前提，在线同步
// 在拿不到密钥时于下载前拒绝。
func (r *recordingEntitlement) CommercialContentKey() []byte {
	if r.inactive {
		return nil
	}
	sum := sha256.Sum256([]byte("handlers-lazy-tier-test-key"))
	return sum[:]
}

// Status 带上全部可选字段，使文档示例的键集对账覆盖完整形状；inactive 时如实报告
// 社区版（未激活），用于「未激活」与「离线授权（已激活、无云端凭据）」的区分。
func (r *recordingEntitlement) Status() entitlement.Status {
	if r.inactive {
		// 真实 Pro Provider 的未激活态仍支持激活；activation_supported 的公钥校验
		// 由 Handler 投影补齐，不能由这个零值替实现掩盖问题。
		return entitlement.Status{Edition: "community", ActivationSupported: true}
	}
	status := r.entitledEntitlementForTests.Status()
	expires := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	status.LicenseKey = "LBPRO-****-VRXC"
	status.Customer = "Acme Edge"
	status.ExpiresAt = &expires
	status.Fingerprint = r.fingerprint
	return status
}

func (r *recordingEntitlement) Activate(activation json.RawMessage) (entitlement.Status, error) {
	r.applied = append([]byte(nil), activation...)
	if r.activateErr != nil {
		return entitlement.Status{}, r.activateErr
	}
	r.inactive = false
	return r.Status(), nil
}

func (r *recordingEntitlement) ImportOffline(pack json.RawMessage) (entitlement.OfflineSummary, error) {
	r.imported = append([]byte(nil), pack...)
	if r.importErr != nil {
		return entitlement.OfflineSummary{}, r.importErr
	}
	r.inactive = false
	return entitlement.OfflineSummary{LicenseKey: "LBPRO-OFF", ExpiresAt: "2030-01-01T00:00:00Z", RulePacks: []string{"pack-a"}, IPFeedVersion: "2026.12.14"}, nil
}

func (r *recordingEntitlement) Deactivate() error {
	r.deactivated++
	return r.deactivateErr
}

func setupLicenseTest(t *testing.T) (*gin.Engine, *Handlers, *recordingEntitlement) {
	t.Helper()
	h := newBackupTestHandlers(t)
	rec := &recordingEntitlement{fingerprint: "fp:test"}
	entitlement.SetProvider(rec)
	t.Cleanup(func() { entitlement.SetProvider(entitledEntitlementForTests{}) })
	h.cfg.NodeName = "edge-1"
	h.cfg.Version = "v9.9.9-test"
	// 合法形态的隔离测试信任锚（32 字节 Ed25519 公钥的 base64）。
	h.cfg.LazySoftPublicKeyB64 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

	router := gin.New()
	router.GET("/api/v1/license", h.LicenseStatus)
	router.POST("/api/v1/license/activate", h.LicenseActivate)
	router.POST("/api/v1/license/offline", h.LicenseImportOffline)
	router.POST("/api/v1/license/deactivate", h.LicenseDeactivate)
	router.PUT("/api/v1/license/cloud-opt-in", h.LicenseCloudOptIn)
	router.POST("/api/v1/license/sync", h.LicenseSync)
	router.PUT("/api/v1/license/crowd-telemetry", h.LicenseCrowdTelemetry)
	return router, h, rec
}

// fakeCloud 起一个云端替身：记录收到的请求，按给定状态与应答回复。
type fakeCloud struct {
	server *httptest.Server
	hits   atomic.Int32
	mu     sync.Mutex
	path   string
	auth   string
	body   string
}

func (c *fakeCloud) lastRequest() (path, auth, body string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.path, c.auth, c.body
}

func newFakeCloud(t *testing.T, status int, body string) *fakeCloud {
	t.Helper()
	cloud := &fakeCloud{}
	cloud.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cloud.hits.Add(1)
		raw, _ := io.ReadAll(r.Body)
		cloud.mu.Lock()
		cloud.path, cloud.auth, cloud.body = r.URL.Path, r.Header.Get("Authorization"), string(raw)
		cloud.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(cloud.server.Close)
	return cloud
}

func licenseCall(t *testing.T, router http.Handler, method, path, body string) (int, map[string]any, []string) {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	var resp struct {
		Data         json.RawMessage `json:"data"`
		MessageKey   string          `json:"message_key"`
		MessageParam []string        `json:"message_params"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("%s %s: 响应不是信封: %v %s", method, path, err, rec.Body.String())
	}
	data := map[string]any{}
	if len(resp.Data) > 0 {
		if err := json.Unmarshal(resp.Data, &data); err != nil {
			t.Fatalf("%s %s: 解析 data: %v", method, path, err)
		}
	}
	return rec.Code, data, append([]string{resp.MessageKey}, resp.MessageParam...)
}

func nested(t *testing.T, data map[string]any, key string) map[string]any {
	t.Helper()
	value, ok := data[key].(map[string]any)
	if !ok {
		t.Fatalf("data.%s 不是对象: %v", key, data[key])
	}
	return value
}

func TestLicense_statusReportsEntitlement(t *testing.T) {
	router, _, _ := setupLicenseTest(t)

	code, data, _ := licenseCall(t, router, http.MethodGet, "/api/v1/license", "")
	status := nested(t, data, "status")
	if code != http.StatusOK || status["edition"] != "pro" || status["activation_supported"] != true || status["fingerprint"] != "fp:test" {
		t.Fatalf("状态应原样来自授权能力: %d %v", code, status)
	}
	managed := nested(t, data, "managed_defense")
	if _, ok := managed["policy_version"].(string); !ok {
		t.Fatalf("managed_defense.policy_version must be visible: %v", managed)
	}
	for _, content := range []string{"rule_packs", "ip_feed"} {
		view := nested(t, managed, content)
		for _, field := range []string{"version", "last_known_good_version"} {
			if _, ok := view[field].(string); !ok {
				t.Fatalf("managed_defense.%s.%s missing: %v", content, field, view)
			}
		}
	}
}

// 接口文档示例与实现同形：GET /license 的状态字段集必须与文档示例逐键一致
// （新增或改名状态字段时，文档与前端类型不会各自停留在旧形状）。
func TestAPIDocs_licenseStatusExampleMatchesImplementation(t *testing.T) {
	router, _, _ := setupLicenseTest(t)

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/license", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /license: %d %s", rec.Code, rec.Body.String())
	}
	status := nested(t, responseData(t, rec), "status")

	documented := nested(t, docResponseExample(t, "GET /license"), "status")
	assertKeySetsEqual(t, "GET /license status", mapKeysOf(documented), mapKeysOf(status))
}

func TestLicense_activate_requiresLicenseKey(t *testing.T) {
	router, h, _ := setupLicenseTest(t)
	cloud := newFakeCloud(t, http.StatusOK, `{}`)
	h.cfg.LazySoftCloudURL = cloud.server.URL

	code, _, message := licenseCall(t, router, http.MethodPost, "/api/v1/license/activate", `{"license_key":"   "}`)
	if code != http.StatusBadRequest || message[0] != "license.licenseKeyRequired" {
		t.Fatalf("空白密钥应 400 license.licenseKeyRequired，实际 %d %v", code, message)
	}
	if cloud.hits.Load() != 0 {
		t.Fatal("输入不合法时不得请求云端")
	}
}

func TestLicense_activate_unavailableWithoutActivationSupport(t *testing.T) {
	router, h, _ := setupLicenseTest(t)
	cloud := newFakeCloud(t, http.StatusOK, `{}`)
	h.cfg.LazySoftCloudURL = cloud.server.URL
	useCommunityEntitlement(t)

	code, _, message := licenseCall(t, router, http.MethodPost, "/api/v1/license/activate", `{"license_key":"LBPRO-KEY"}`)
	if code != http.StatusConflict || message[0] != "license.activationUnavailable" {
		t.Fatalf("社区版权限下应 409 license.activationUnavailable，实际 %d %v", code, message)
	}
	if cloud.hits.Load() != 0 {
		t.Fatal("不可激活时不得请求云端")
	}
}

func TestLicense_activate_unavailableWithoutManifestKey(t *testing.T) {
	router, h, _ := setupLicenseTest(t)
	cloud := newFakeCloud(t, http.StatusOK, `{}`)
	h.cfg.LazySoftCloudURL = cloud.server.URL
	h.cfg.LazySoftPublicKeyB64 = ""

	code, _, message := licenseCall(t, router, http.MethodPost, "/api/v1/license/activate", `{"license_key":"LBPRO-KEY"}`)
	if code != http.StatusConflict || message[0] != "license.activationUnavailable" {
		t.Fatalf("未配置签名公钥时应 409 license.activationUnavailable，实际 %d %v", code, message)
	}
	if cloud.hits.Load() != 0 {
		t.Fatal("未配置签名公钥时不得请求云端（应答注定无法校验）")
	}
}

func TestLicense_malformedManifestKeyDisablesActivationBeforeIO(t *testing.T) {
	// Given 运行期 Provider 正常，但隔离覆盖的信任锚不是合法 Ed25519 公钥。
	router, h, rec := setupLicenseTest(t)
	cloud := newFakeCloud(t, http.StatusOK, `{}`)
	h.cfg.LazySoftCloudURL = cloud.server.URL
	h.cfg.LazySoftPublicKeyB64 = "not-base64!"

	// When 读取状态并尝试在线激活/离线导入。
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/license", nil))
	status := nested(t, responseData(t, response), "status")
	code, _, _ := licenseCall(t, router, http.MethodPost, "/api/v1/license/activate", `{"license_key":"LBPRO-KEY"}`)
	offlineCode, _, _ := licenseCall(t, router, http.MethodPost, "/api/v1/license/offline", `{"format_version":1}`)

	// Then 状态预先如实报不可用，两种入口均 fail-closed，且在线入口零云端请求。
	if supported, ok := status["activation_supported"].(bool); !ok || supported {
		t.Fatalf("畸形信任锚必须令 activation_supported=false，实际 %#v", status["activation_supported"])
	}
	if code != http.StatusConflict || offlineCode != http.StatusConflict {
		t.Fatalf("畸形信任锚的在线/离线入口均应 409，实际 %d/%d", code, offlineCode)
	}
	if cloud.hits.Load() != 0 || rec.applied != nil || rec.imported != nil {
		t.Fatalf("畸形信任锚不得触达云端或 Provider: hits=%d applied=%v imported=%v", cloud.hits.Load(), rec.applied, rec.imported)
	}
}

// setLicenseCloud 让被测处理器把云端替身当作授权云端。
func setLicenseCloud(t *testing.T, h *Handlers, cloud *fakeCloud) {
	t.Helper()
	h.cfg.LazySoftCloudURL = cloud.server.URL
}

func TestLicense_activate_forwardsCloudAnswerUntouched(t *testing.T) {
	router, h, rec := setupLicenseTest(t)
	answer := `{"license":{"format_version":1,"signature_b64":"sig"},"agent_token":"tok-1","node_id":"node_1"}`
	cloud := newFakeCloud(t, http.StatusOK, answer)
	setLicenseCloud(t, h, cloud)

	code, data, message := licenseCall(t, router, http.MethodPost, "/api/v1/license/activate", `{"license_key":"LBPRO-KEY"}`)
	if code != http.StatusOK {
		t.Fatalf("激活应成功: %d %v", code, message)
	}
	path, _, sentBody := cloud.lastRequest()
	if path != "/api/v1/edge/activate" {
		t.Fatalf("应调用云端激活接口，实际 %s", path)
	}
	var sent map[string]string
	if err := json.Unmarshal([]byte(sentBody), &sent); err != nil {
		t.Fatalf("发给云端的请求体: %v", err)
	}
	if sent["license_key"] != "LBPRO-KEY" || sent["machine_fingerprint"] != "fp:test" || sent["node_name"] != "edge-1" || sent["lb_version"] != "v9.9.9-test" {
		t.Fatalf("激活请求应带密钥、本机指纹、节点名与版本: %v", sent)
	}
	if string(rec.applied) != answer {
		t.Fatalf("云端应答必须原样交给授权能力，实际 %s", rec.applied)
	}
	if status := nested(t, data, "status"); status["edition"] != "pro" {
		t.Fatalf("激活后应返回新状态: %v", status)
	}
	if _, ok := data["config_reloaded"].(bool); !ok {
		t.Fatalf("应如实报告配置是否已重新下发: %v", data)
	}
}

func TestLicense_activate_reportsCloudRejectionWithReason(t *testing.T) {
	router, h, rec := setupLicenseTest(t)
	cloud := newFakeCloud(t, http.StatusUnauthorized, `{"error":{"code":"activation_failed","message":"invalid license key"}}`)
	setLicenseCloud(t, h, cloud)

	code, _, message := licenseCall(t, router, http.MethodPost, "/api/v1/license/activate", `{"license_key":"LBPRO-BAD"}`)
	if code != http.StatusBadRequest || message[0] != "license.activationFailed" {
		t.Fatalf("云端拒绝应 400 license.activationFailed，实际 %d %v", code, message)
	}
	if !licenseMessageHas(message[1:], "invalid license key") {
		t.Fatalf("拒绝原因应作为参数回传: %v", message)
	}
	if rec.applied != nil {
		t.Fatal("云端拒绝时不得把任何内容交给授权能力")
	}
}

func TestLicense_activate_reportsUnreachableCloud(t *testing.T) {
	router, h, rec := setupLicenseTest(t)
	cloud := newFakeCloud(t, http.StatusOK, `{}`)
	url := cloud.server.URL
	cloud.server.Close()
	h.cfg.LazySoftCloudURL = url

	code, _, message := licenseCall(t, router, http.MethodPost, "/api/v1/license/activate", `{"license_key":"LBPRO-KEY"}`)
	if code != http.StatusBadGateway || message[0] != "license.cloudUnreachable" {
		t.Fatalf("云端不可达应 502 license.cloudUnreachable，实际 %d %v", code, message)
	}
	if rec.applied != nil {
		t.Fatal("云端不可达时授权状态不得改变")
	}
}

// Given 云端应答的是网关的 5xx（不是云端对这把密钥的判断）
// When  在线激活
// Then  报「云端不可用」而不是「授权被拒」，授权状态不变
func TestLicense_activate_reportsGatewayFailureAsUnavailable(t *testing.T) {
	router, h, rec := setupLicenseTest(t)
	cloud := newFakeCloud(t, http.StatusBadGateway, `<html>502</html>`)
	setLicenseCloud(t, h, cloud)

	code, _, message := licenseCall(t, router, http.MethodPost, "/api/v1/license/activate", `{"license_key":"LBPRO-KEY"}`)
	if code != http.StatusBadGateway || message[0] != "license.cloudUnreachable" || rec.applied != nil {
		t.Fatalf("网关 5xx 应 502 license.cloudUnreachable 且不改授权状态，实际 %d %v", code, message)
	}
}

func TestLicense_activate_reportsProviderRejection(t *testing.T) {
	router, h, rec := setupLicenseTest(t)
	cloud := newFakeCloud(t, http.StatusOK, `{"license":{}}`)
	setLicenseCloud(t, h, cloud)
	rec.activateErr = errors.New("license signature verification failed")

	code, _, message := licenseCall(t, router, http.MethodPost, "/api/v1/license/activate", `{"license_key":"LBPRO-KEY"}`)
	if code != http.StatusBadRequest || message[0] != "license.activationFailed" || !licenseMessageHas(message[1:], "license signature verification failed") {
		t.Fatalf("授权能力拒绝应 400 并带原因，实际 %d %v", code, message)
	}
}

func TestLicense_offlineImport_forwardsDocumentUntouched(t *testing.T) {
	router, _, rec := setupLicenseTest(t)
	document := `{"format_version":1,"license":{"signature_b64":"sig"},"rule_packs":[],"ip_feed":{"version":"x"}}`

	code, data, message := licenseCall(t, router, http.MethodPost, "/api/v1/license/offline", document)
	if code != http.StatusOK {
		t.Fatalf("离线导入应成功: %d %v", code, message)
	}
	if string(rec.imported) != document {
		t.Fatalf("离线授权包必须原样交给授权能力，实际 %s", rec.imported)
	}
	summary := nested(t, data, "summary")
	if summary["license_key"] != "LBPRO-OFF" || summary["ip_feed_version"] != "2026.12.14" {
		t.Fatalf("应返回导入摘要: %v", summary)
	}
}

func TestLicense_offlineImport_rejectsDocumentsThatAreNotObjects(t *testing.T) {
	router, _, rec := setupLicenseTest(t)
	for _, body := range []string{`[]`, `"text"`, `{"a":1} trailing`, ``, `{`} {
		code, _, message := licenseCall(t, router, http.MethodPost, "/api/v1/license/offline", body)
		if code != http.StatusBadRequest || message[0] != "license.invalidOfflinePack" {
			t.Fatalf("非对象文档 %q 应 400 license.invalidOfflinePack，实际 %d %v", body, code, message)
		}
	}
	if rec.imported != nil {
		t.Fatal("非法文档不得交给授权能力")
	}
}

func TestLicense_offlineImport_rejectsOversizedDocument(t *testing.T) {
	router, _, rec := setupLicenseTest(t)
	oversized := `{"pad":"` + strings.Repeat("a", 9<<20) + `"}`

	code, _, message := licenseCall(t, router, http.MethodPost, "/api/v1/license/offline", oversized)
	if code != http.StatusRequestEntityTooLarge || message[0] != "license.offlinePackTooLarge" {
		t.Fatalf("超大离线包应 413 license.offlinePackTooLarge，实际 %d %v", code, message)
	}
	if rec.imported != nil {
		t.Fatal("超大离线包不得交给授权能力")
	}
}

func TestLicense_offlineImport_reportsProviderRejection(t *testing.T) {
	router, _, rec := setupLicenseTest(t)
	rec.importErr = errors.New("offline pack signature verification failed")

	code, _, message := licenseCall(t, router, http.MethodPost, "/api/v1/license/offline", `{"format_version":1}`)
	if code != http.StatusBadRequest || message[0] != "license.offlineImportFailed" || !licenseMessageHas(message[1:], "offline pack signature verification failed") {
		t.Fatalf("授权能力拒绝应 400 license.offlineImportFailed 并带原因，实际 %d %v", code, message)
	}
}

func TestLicense_offlineImport_unavailableWithoutActivationSupport(t *testing.T) {
	router, _, rec := setupLicenseTest(t)
	useCommunityEntitlement(t)

	code, _, message := licenseCall(t, router, http.MethodPost, "/api/v1/license/offline", `{"format_version":1}`)
	if code != http.StatusConflict || message[0] != "license.activationUnavailable" || rec.imported != nil {
		t.Fatalf("社区版权限下应 409 license.activationUnavailable，实际 %d %v", code, message)
	}
}

func TestLicense_deactivate_clearsAndReturnsProviderStatus(t *testing.T) {
	router, h, rec := setupLicenseTest(t)
	cloud := newFakeCloud(t, http.StatusOK, `{}`)
	setLicenseCloud(t, h, cloud)

	code, data, message := licenseCall(t, router, http.MethodPost, "/api/v1/license/deactivate", "")
	if code != http.StatusOK || rec.deactivated != 1 {
		t.Fatalf("应调用授权能力清除授权: %d %v calls=%d", code, message, rec.deactivated)
	}
	if status := nested(t, data, "status"); status["edition"] != "pro" {
		t.Fatalf("应返回清除后的状态（由授权能力给出）: %v", status)
	}
}

func TestLicense_deactivate_malformedManifestKeyReportsActivationUnsupported(t *testing.T) {
	// Given Pro Provider 已清除授权，但隔离测试把信任锚覆盖成畸形值。
	router, h, rec := setupLicenseTest(t)
	h.cfg.LazySoftPublicKeyB64 = "not-base64!"
	rec.inactive = true

	// When 清除授权接口返回状态。
	code, data, message := licenseCall(t, router, http.MethodPost, "/api/v1/license/deactivate", "")

	// Then 与 GET /license 使用同一校验投影，不得广告可激活。
	if code != http.StatusOK || rec.deactivated != 1 {
		t.Fatalf("清除授权应成功: code=%d calls=%d message=%v", code, rec.deactivated, message)
	}
	status := nested(t, data, "status")
	if supported, ok := status["activation_supported"].(bool); !ok || supported {
		t.Fatalf("畸形信任锚下 activation_supported=false，实际 %#v", status["activation_supported"])
	}
}

func TestLicense_deactivate_reportsProviderFailure(t *testing.T) {
	router, _, rec := setupLicenseTest(t)
	rec.deactivateErr = errors.New("license store is read-only")

	code, _, message := licenseCall(t, router, http.MethodPost, "/api/v1/license/deactivate", "")
	if code != http.StatusInternalServerError || message[0] != "license.deactivateFailed" || !licenseMessageHas(message[1:], "license store is read-only") {
		t.Fatalf("清除失败应 500 license.deactivateFailed 并带原因，实际 %d %v", code, message)
	}
}

func licenseMessageHas(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
