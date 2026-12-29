package services

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"

	"lazy-balancer-v2/internal/notify"
)

func TestR6CloudNotifyUpload_ClosedLoopAndErrorKeys(t *testing.T) {
	setupIsolatedDB(t)
	setR6NodeRole(t, true)
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-cloud"})

	var mu sync.Mutex
	var bodies []map[string]any
	var auths []string
	var hits atomic.Int32
	statusCode := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		mu.Lock()
		auths = append(auths, r.Header.Get("Authorization"))
		var m map[string]any
		_ = json.NewDecoder(r.Body).Decode(&m)
		bodies = append(bodies, m)
		code := statusCode
		mu.Unlock()
		if r.URL.Path != "/api/v1/edge/notifications" {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		if code == http.StatusOK {
			_, _ = w.Write([]byte(`{"status":"ok","delivered_to":1}`))
		} else {
			_, _ = w.Write([]byte(`{"error":{"code":"credential_rejected","message":"rejected"}}`))
		}
	}))
	defer srv.Close()

	prevSettings := lazySoftCloud.Load()
	t.Cleanup(func() { lazySoftCloud.Store(prevSettings) })
	ConfigureLazySoftCloud(srv.URL, "")

	ctx := context.Background()
	// PostCloudNotification 直接走带凭据的 client.do。
	client, err := lazySoftNodeClient()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := client.PostCloudNotification(ctx, map[string]any{"event_type": "ping", "title": "t"})
	if err != nil || len(raw) == 0 {
		t.Fatalf("PostCloudNotification failed: raw=%s err=%v", raw, err)
	}
	mu.Lock()
	if auths[0] != "Bearer tok-cloud" {
		t.Fatalf("Authorization header = %q", auths[0])
	}
	mu.Unlock()

	// 云服务未开启：uploader 直接拒绝且不发 HTTP 请求。
	beforeHits := hits.Load()
	if err := notify.TestChannel(ctx, notify.ChannelTypeCloud, `{"scope":"tenant"}`, false); err == nil ||
		!errors.Is(err, notify.ErrCloudChannelNotReady) || notify.SendFailureKey(err) != "notify.cloudChannelNotConnected" {
		t.Fatalf("disabled service must fail with not-ready key, got %v (SendFailureKey=%q)", err, notify.SendFailureKey(err))
	}
	if hits.Load() != beforeHits {
		t.Fatal("disabled service must not send HTTP request")
	}

	// 开启云服务后：通过 notify 通道完整闭环 POST 到 /api/v1/edge/notifications。
	if _, err := dbExecForR6(`UPDATE lazysoft_crowd_state SET cloud_opt_in=1, cloud_consent_version=? WHERE id=1`, CloudConsentTextVersion); err != nil {
		t.Fatal(err)
	}
	if err := notify.TestChannel(ctx, notify.ChannelTypeCloud, `{"scope":"tenant"}`, false); err != nil {
		t.Fatalf("enabled cloud channel test failed: %v", err)
	}
	mu.Lock()
	lastBody := bodies[len(bodies)-1]
	mu.Unlock()
	if lastBody["template_style"] != "cloud_v1" || lastBody["event_type"] != "cloud.channel_test" {
		t.Fatalf("channel test payload wrong: %v", lastBody)
	}

	// 云端 401：返回可识别的未连接稳定键。
	mu.Lock()
	statusCode = http.StatusUnauthorized
	mu.Unlock()
	err = notify.TestChannel(ctx, notify.ChannelTypeCloud, `{"scope":"tenant"}`, false)
	if err == nil || !errors.Is(err, notify.ErrCloudChannelNotReady) || notify.SendFailureKey(err) != "notify.cloudChannelNotConnected" {
		t.Fatalf("401 must map to ErrCloudChannelNotReady, got %v (key=%q)", err, notify.SendFailureKey(err))
	}
}
