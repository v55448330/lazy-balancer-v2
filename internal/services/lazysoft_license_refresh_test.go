package services

// 授权刷新：云端续期后版本号递增，节点经心跳发现不一致即向云端取回新的签名
// 声明（与在线激活同一应答形态），交给授权能力持久化并重连云端代理。

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"lazy-balancer-v2/internal/entitlement"
)

func TestRefreshLazySoftLicense_appliesFreshActivationAndWakesAgent(t *testing.T) {
	setupIsolatedDBWithMetrics(t)
	var hits atomic.Int32
	cloud := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path != "/api/v1/edge/refresh" || r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer tok-1" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"license":{"format_version":1},"public_key_b64":"pk","agent_token":"tok-2","revision":2}`))
	}))
	t.Cleanup(cloud.Close)
	ConfigureLazySoftCloud(cloud.URL, "")
	t.Cleanup(func() { ConfigureLazySoftCloud("", "") })
	provider := &lazysoftFakeProvider{token: "tok-1"}
	useLazySoftFakeProvider(t, provider)

	if err := RefreshLazySoftLicense(context.Background()); err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("应请求一次刷新接口，实际 %d", hits.Load())
	}
	if len(provider.activated) != 1 || string(provider.activated[0]) == "" {
		t.Fatal("刷新应答应交给授权能力持久化")
	}
	select {
	case <-cloudAgentWake:
	default:
		t.Fatal("刷新后应唤醒云端代理以新凭据重连")
	}

	// 社区版（没有节点凭据）：不请求、报不可用
	entitlement.SetProvider(nil)
	t.Cleanup(func() { entitlement.SetProvider(nil) })
	if err := RefreshLazySoftLicense(context.Background()); err == nil {
		t.Fatal("社区版应报不可用")
	}
	if hits.Load() != 1 {
		t.Fatal("社区版不得请求云端")
	}
}

func TestRefreshLazySoftLicense_reportsCloudRejection(t *testing.T) {
	setupIsolatedDBWithMetrics(t)
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
	cloud := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"error":{"code":"license_revoked","message":"revoked"}}`)
	}))
	t.Cleanup(cloud.Close)
	ConfigureLazySoftCloud(cloud.URL, "")
	t.Cleanup(func() { ConfigureLazySoftCloud("", "") })

	err := RefreshLazySoftLicense(context.Background())
	var cloudErr *LazySoftCloudError
	if err == nil || !errors.As(err, &cloudErr) || cloudErr.Code != "license_revoked" {
		t.Fatalf("云端拒绝应带稳定码返回: %v", err)
	}
}
