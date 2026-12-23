package dnsproviders

import (
	"context"
	"errors"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/dnsprovider"
)

type stubFailingAPIProvider struct {
	presentErr error
	cleanupErr error
}

func (s *stubFailingAPIProvider) Present(context.Context, string, string, string, int) error {
	return s.presentErr
}

func (s *stubFailingAPIProvider) CleanUp(context.Context, string, string) error {
	return s.cleanupErr
}

// 错误文案必须点名手动清理路径（含记录名 _acme-challenge.lb-test），避免运维
// 误判为纯连通性问题；返回错误语义不变（验证仍判失败）。
func TestDNSPod_Validate_cleanupFailureAdvisesManualCleanup(t *testing.T) {
	// Given a provider whose present succeeds but cleanup fails
	old := newDNSProviderFromCredentials
	newDNSProviderFromCredentials = func(string) (dnsprovider.Provider, error) {
		return &stubFailingAPIProvider{cleanupErr: errors.New("Record.Remove failed: timeout")}, nil
	}
	t.Cleanup(func() { newDNSProviderFromCredentials = old })
	provider := &DNSPod{}
	creds := map[string]string{"auth_mode": "dnspod", "app_id": "123", "app_token": "abc"}

	// When validation runs
	err := provider.Validate(context.Background(), creds, "example.com")

	// Then it still fails, and the message names the manual cleanup path
	if err == nil {
		t.Fatal("want error（验证仍判失败）, got nil")
	}
	if !strings.Contains(err.Error(), "手动清理") {
		t.Fatalf("error=%q, want 手动清理提示", err.Error())
	}
	if !strings.Contains(err.Error(), "_acme-challenge.lb-test") {
		t.Fatalf("error=%q, want 残留记录名 _acme-challenge.lb-test", err.Error())
	}
}

// 回归形状：Present 失败不属于清理残留场景，文案不得出现手动清理提示。
func TestDNSPod_Validate_presentFailureKeepsOriginalMessage(t *testing.T) {
	// Given a provider whose present fails
	old := newDNSProviderFromCredentials
	newDNSProviderFromCredentials = func(string) (dnsprovider.Provider, error) {
		return &stubFailingAPIProvider{presentErr: errors.New("Domain.List failed: no auth")}, nil
	}
	t.Cleanup(func() { newDNSProviderFromCredentials = old })
	provider := &DNSPod{}
	creds := map[string]string{"auth_mode": "dnspod", "app_id": "123", "app_token": "abc"}

	// When validation runs
	err := provider.Validate(context.Background(), creds, "example.com")

	// Then the write-test error is returned unchanged
	if err == nil || !strings.Contains(err.Error(), "DNS 写入测试失败") {
		t.Fatalf("error=%v, want DNS 写入测试失败", err)
	}
	if strings.Contains(err.Error(), "手动清理") {
		t.Fatalf("error=%q, must not mention 手动清理 for present failure", err.Error())
	}
}

// stubPresentTimeoutProvider 模拟「服务端已建记录但客户端响应失败」的
// 传输层：Record.Create 已被服务端接受，响应超时/解码失败走 Present 错误
// 返回；CleanUp 按值删除并记录调用次数（探针残留面）。
type stubPresentTimeoutProvider struct {
	cleanupErr   error
	cleanupCalls int
}

func (s *stubPresentTimeoutProvider) Present(context.Context, string, string, string, int) error {
	return errors.New("Record.Create: 响应超时（服务端可能已建记录）")
}

func (s *stubPresentTimeoutProvider) CleanUp(context.Context, string, string) error {
	s.cleanupCalls++
	return s.cleanupErr
}

// Given 服务端已建测试 TXT（Record.Create 成功）但客户端响应超时 → Present 报错。
// When runValidateProbe 走 Present 错误分支。
// Then 必须执行按值清理（CleanUp ≥1 次）；清理成功时错误文案保持原样
// （不含手动清理提示——残留已被本次清理回收）。
func TestDNSPod_Validate_presentErrorAfterServerCreate_cleansUpByValue(t *testing.T) {
	stub := &stubPresentTimeoutProvider{}
	old := newDNSProviderFromCredentials
	newDNSProviderFromCredentials = func(string) (dnsprovider.Provider, error) {
		return stub, nil
	}
	t.Cleanup(func() { newDNSProviderFromCredentials = old })
	provider := &DNSPod{}
	creds := map[string]string{"auth_mode": "dnspod", "app_id": "123", "app_token": "abc"}

	err := provider.Validate(context.Background(), creds, "example.com")

	if err == nil || !strings.Contains(err.Error(), "DNS 写入测试失败") {
		t.Fatalf("error=%v, want DNS 写入测试失败", err)
	}
	if stub.cleanupCalls == 0 {
		t.Fatal("Present 报错（服务端可能已落记录）后必须执行按值清理，实际 CleanUp=0 次（测试 TXT 残留）")
	}
	if strings.Contains(err.Error(), "手动清理") {
		t.Fatalf("error=%q, 清理成功时不得出现手动清理提示（残留已回收）", err.Error())
	}
}

// Given 同上且按值清理也失败（限流/瞬断）。
// When runValidateProbe 走 Present 错误分支 + 清理失败分支。
// Then 错误文案保留原写入错误并附加残留提示（手动清理路径 + 记录名），
// 返回错误语义不变（验证仍判失败）。
func TestDNSPod_Validate_presentErrorAndCleanupFailure_namesResidual(t *testing.T) {
	stub := &stubPresentTimeoutProvider{cleanupErr: errors.New("Record.Remove failed: timeout")}
	old := newDNSProviderFromCredentials
	newDNSProviderFromCredentials = func(string) (dnsprovider.Provider, error) {
		return stub, nil
	}
	t.Cleanup(func() { newDNSProviderFromCredentials = old })
	provider := &DNSPod{}
	creds := map[string]string{"auth_mode": "dnspod", "app_id": "123", "app_token": "abc"}

	err := provider.Validate(context.Background(), creds, "example.com")

	if err == nil || !strings.Contains(err.Error(), "DNS 写入测试失败") {
		t.Fatalf("error=%v, want DNS 写入测试失败", err)
	}
	if !strings.Contains(err.Error(), "手动清理") {
		t.Fatalf("error=%q, 清理失败必须点名手动清理路径", err.Error())
	}
	if !strings.Contains(err.Error(), "_acme-challenge.lb-test") {
		t.Fatalf("error=%q, want 残留记录名 _acme-challenge.lb-test", err.Error())
	}
	if stub.cleanupCalls == 0 {
		t.Fatal("清理失败用例同样要求先执行按值清理，实际 CleanUp=0 次")
	}
}
