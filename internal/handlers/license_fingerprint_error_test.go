package handlers

import (
	"net/http"
	"testing"
)

// Given 云端返回细分稳定码 fingerprint_bound_other_license；When 节点在线激活失败；Then 返回无英文参数的稳定语义键供前端按语言渲染。
func TestLicense_activate_fingerprintBoundOtherLicenseKey(t *testing.T) {
	router, h, _ := setupLicenseTest(t)
	cloud := newFakeCloud(t, http.StatusForbidden, `{"error":{"code":"fingerprint_bound_other_license","message":"machine fingerprint is already bound to another license"}}`)
	setLicenseCloud(t, h, cloud)

	code, _, message := licenseCall(t, router, http.MethodPost, "/api/v1/license/activate", `{"license_key":"LBPRO-NEW"}`)
	if code != http.StatusBadRequest {
		t.Fatalf("状态码 = %d，want 400", code)
	}
	if len(message) == 0 || message[0] != "license.fingerprintBoundOtherLicense" {
		t.Fatalf("消息键 = %v，want license.fingerprintBoundOtherLicense", message)
	}
	if len(message) != 1 {
		t.Fatalf("消息参数 = %v，want 无参数（不把云端英文整句塞进 %s 槽位）", message[1:], "%s")
	}
}
