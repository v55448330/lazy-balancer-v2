package services

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestCRSMsgZhRefreshSkipsEgressWhenOfflineOrCloudDisabled(t *testing.T) {
	setupIsolatedDB(t)
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"code":0,"data":{"messages":{}}}`))
	}))
	defer srv.Close()

	prevCloudSettings := lazySoftCloud.Load()
	lazySoftCloud.Store(&lazySoftCloudSettings{URL: srv.URL})
	t.Cleanup(func() { lazySoftCloud.Store(prevCloudSettings) })

	crsI18nMu.Lock()
	prevLastFetch := crsI18nLastFetch
	crsI18nLastFetch = time.Time{}
	crsI18nMu.Unlock()
	t.Cleanup(func() {
		crsI18nMu.Lock()
		crsI18nLastFetch = prevLastFetch
		crsI18nMu.Unlock()
	})

	// Case A: offline licensed node without cloud credentials (cloudServicesUsable()==true due to offline fallback,
	// but CloudOutboundAllowed()==false must forbid any outbound fetch and must not advance throttle timestamp).
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{})
	if cloudCredentialsPresent() || CloudOutboundAllowed() {
		t.Fatal("precondition: offline fixture must have no cloud credentials and outbound disallowed")
	}
	MaybeRefreshCRSI18nZhAsync("v4.28.0")
	time.Sleep(200 * time.Millisecond)
	crsI18nMu.Lock()
	lastAfterOffline := crsI18nLastFetch
	crsI18nMu.Unlock()
	if hits.Load() != 0 || !lastAfterOffline.IsZero() {
		t.Fatalf("offline node without credentials must make 0 requests and not advance throttle timestamp: hits=%d lastFetch=%v", hits.Load(), lastAfterOffline)
	}

	// Case B: online node with credentials but cloud services switch turned off -> also 0 egress and no throttle advance.
	if err := useLazySoftOnlineNodeOK(t, &lazysoftFakeProvider{token: "tok-1", clusterID: "c1", enrollmentToken: "enr-1"}); err != nil {
		t.Fatalf("enable online cloud: %v", err)
	}
	if _, err := dbExecForR6(`UPDATE lazysoft_crowd_state SET cloud_opt_in=0 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	cloudOptInChanged()
	if CloudOutboundAllowed() {
		t.Fatal("precondition: cloud_opt_in=0 must disable outbound")
	}
	MaybeRefreshCRSI18nZhAsync("v4.28.0")
	time.Sleep(200 * time.Millisecond)
	crsI18nMu.Lock()
	lastAfterOff := crsI18nLastFetch
	crsI18nMu.Unlock()
	if hits.Load() != 0 || !lastAfterOff.IsZero() {
		t.Fatalf("cloud-disabled node must make 0 requests and not advance throttle timestamp: hits=%d lastFetch=%v", hits.Load(), lastAfterOff)
	}
}

func useLazySoftOnlineNodeOK(t *testing.T, p *lazysoftFakeProvider) error {
	t.Helper()
	useLazySoftOnlineNode(t, p)
	return ConsentCloudOptIn(CloudConsentTextVersion, "zh-CN")
}
