package cloudflare

import (
	"net/http"
	"strings"
	"testing"
)

// 账户级回退中逐账户验证全部被限流（429）时，终态错误必须保留最后一次
// 非认证类诊断——此前逐账户失败被静默丢弃，终态只报「Token 无效」类指引，
// 把限流/服务端/网络故障误读成 Token 值无效，误导排障方向。
func TestProvider_VerifyToken_rateLimitedAccountVerifiesKeepDiagnostic(t *testing.T) {
	s := newCloudflareTestServer(t)
	s.verifyStatus = http.StatusBadRequest
	s.verifyErrorCode = 1000
	s.accounts = []string{"acc1", "acc2"}
	s.accountVerifyStatus = map[string]int{
		"acc1": http.StatusTooManyRequests,
		"acc2": http.StatusTooManyRequests,
	}
	s.accountVerifyErrorMessages = map[string]string{
		"acc1": "rate limited",
		"acc2": "rate limited",
	}
	p := newCloudflareTestProvider(t, "cfat_"+strings.Repeat("a", 40), s)
	err := p.VerifyToken(t.Context())
	if err == nil {
		t.Fatal("全部账户验证失败必须报错")
	}
	msg := err.Error()
	if !strings.Contains(msg, "rate limited") {
		t.Fatalf("终态错误必须附带最后一次限流诊断原文，got: %v", err)
	}
	if !strings.Contains(msg, "非认证类") {
		t.Fatalf("限流诊断必须明确标注非认证类语义（不得读成 Token 无效）: %v", err)
	}
}

// 回归守卫：所有账户均给出确定性认证类回答（403 invalid / HTTP 200 但状态
// 非 active）时保持原语义——终态只有账户自有 Token 指引，不掺非认证类诊断。
func TestProvider_VerifyToken_allAccountsAuthInvalidKeepsGuidance(t *testing.T) {
	s := newCloudflareTestServer(t)
	s.verifyStatus = http.StatusBadRequest
	s.verifyErrorCode = 1000
	s.accounts = []string{"acc1", "acc2"}
	s.accountVerifyStatus = map[string]int{"acc1": http.StatusForbidden}
	s.accountVerify = map[string]string{"acc2": "disabled"}
	p := newCloudflareTestProvider(t, "cfat_"+strings.Repeat("a", 40), s)
	err := p.VerifyToken(t.Context())
	if err == nil {
		t.Fatal("全部账户验证未通过必须报错")
	}
	msg := err.Error()
	if !strings.Contains(msg, accountTokenGuidance) {
		t.Fatalf("纯认证类失败须保持原指引文案, got: %v", err)
	}
	if strings.Contains(msg, "非认证类") {
		t.Fatalf("纯认证类失败不得掺入非认证类诊断: %v", err)
	}
}
