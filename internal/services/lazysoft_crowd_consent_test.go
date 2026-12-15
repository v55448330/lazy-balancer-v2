package services

// 众包隐私授权：开启必须携带当前版本的授权文本（文本本身只在前端词条），
// 节点记录同意时间、文本版本与界面语言；上报体带同意信息，云端回报区域；
// 关闭后可请求删除已上报记录。

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"lazy-balancer-v2/internal/entitlement"
)

type consentCapture struct {
	mu      sync.Mutex
	bodies  []map[string]json.RawMessage
	deleted int
}

func (c *consentCapture) handler(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	var body map[string]json.RawMessage
	_ = json.Unmarshal(raw, &body)
	c.mu.Lock()
	c.bodies = append(c.bodies, body)
	deleted := c.deleted
	c.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	if r.URL.Path != "/api/v1/crowd/report" {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if json.Valid(body["delete_reported"]) {
		_, _ = w.Write([]byte(`{"deleted":` + itoaForTest(deleted) + `}`))
		return
	}
	w.WriteHeader(http.StatusAccepted)
	_, _ = w.Write([]byte(`{"accepted":1,"skipped":0,"promoted":0,"region":"cn"}`))
}

func itoaForTest(n int) string {
	raw, _ := json.Marshal(n)
	return string(raw)
}

func (c *consentCapture) raw(index int, key string) json.RawMessage {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.bodies[index][key]
}

func TestConsentCrowdTelemetry_recordsVersionTimeAndLocale(t *testing.T) {
	setupIsolatedDBWithMetrics(t)
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})

	// Given: 尚未同意
	if view := CrowdConsentStatus(); view.Consented != nil {
		t.Fatalf("前置：不应有同意记录: %+v", view)
	}
	if enabled, _ := crowdTelemetryScheduleState(); enabled {
		t.Fatal("前置：未同意时调度门应为关")
	}

	// When: 用户同意
	if err := ConsentCrowdTelemetry("zh-CN"); err != nil {
		t.Fatalf("同意: %v", err)
	}
	view := CrowdConsentStatus()
	if view.TextVersion != CrowdConsentTextVersion || view.Consented == nil {
		t.Fatalf("应能读到当前文本版本与同意记录: %+v", view)
	}
	if consent := view.Consented; consent.Version != CrowdConsentTextVersion || consent.ConsentedAt == "" || consent.Locale != "zh-CN" {
		t.Fatalf("应记录文本版本、时间与语言: %+v", consent)
	}
	if enabled, known := crowdTelemetryScheduleState(); !known || !enabled {
		t.Fatalf("同意后调度门应开: enabled=%v known=%v", enabled, known)
	}
}

func TestConsentCrowdTelemetry_requiresEligibility(t *testing.T) {
	setupIsolatedDBWithMetrics(t)
	entitlement.SetProvider(nil)
	t.Cleanup(func() { entitlement.SetProvider(nil) })

	// When: 社区版尝试同意
	err := ConsentCrowdTelemetry("zh-CN")
	if err == nil {
		t.Fatal("无资格时不得开启")
	}
	if state := CrowdTelemetryStatus(); state.OptIn || state.Consent.Version != "" {
		t.Fatalf("无资格时不得留下同意记录: %+v", state)
	}
}

func TestRunCrowdTelemetryReport_sendsConsentAndStoresRegion(t *testing.T) {
	setupIsolatedDBWithMetrics(t)
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
	capture := &consentCapture{}
	server := httptest.NewServer(http.HandlerFunc(capture.handler))
	defer server.Close()
	ConfigureLazySoftCloud(server.URL, "")
	t.Cleanup(func() { ConfigureLazySoftCloud("", "") })

	if err := ConsentCrowdTelemetry("en"); err != nil {
		t.Fatal(err)
	}
	insertSecurityEventForCrowd(t, "203.0.113.7", "waf", "blocked", "98011", "/x")
	if err := runCrowdTelemetryReport(context.Background()); err != nil {
		t.Fatalf("上报: %v", err)
	}

	var consent struct {
		TextVersion string `json:"text_version"`
		ConsentedAt string `json:"consented_at"`
		Locale      string `json:"locale"`
	}
	if err := json.Unmarshal(capture.raw(0, "consent"), &consent); err != nil {
		t.Fatalf("上报体缺少 consent: %v", err)
	}
	if consent.TextVersion != CrowdConsentTextVersion || consent.ConsentedAt == "" || consent.Locale != "en" {
		t.Fatalf("上报体应带同意信息: %+v", consent)
	}
	if state := CrowdTelemetryStatus(); state.Region != "cn" {
		t.Fatalf("应保存云端回报的区域: %+v", state)
	}
}

func TestWithdrawCrowdTelemetry_requestsDeletionAndStopsReporting(t *testing.T) {
	setupIsolatedDBWithMetrics(t)
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
	capture := &consentCapture{deleted: 3}
	server := httptest.NewServer(http.HandlerFunc(capture.handler))
	defer server.Close()
	ConfigureLazySoftCloud(server.URL, "")
	t.Cleanup(func() { ConfigureLazySoftCloud("", "") })
	if err := ConsentCrowdTelemetry("zh-CN"); err != nil {
		t.Fatal(err)
	}

	// When: 关闭并请求删除
	deleted, err := WithdrawCrowdTelemetry(true)
	if err != nil {
		t.Fatalf("关闭并请求删除: %v", err)
	}
	if deleted != 3 {
		t.Fatalf("应返回云端删除条数 3，实际 %d", deleted)
	}
	var flag bool
	if err := json.Unmarshal(capture.raw(0, "delete_reported"), &flag); err != nil || !flag {
		t.Fatalf("删除请求应带 delete_reported=true: %v %v", flag, err)
	}
	if len(capture.bodies) != 1 || string(capture.raw(0, "items")) != "[]" {
		t.Fatalf("删除请求不得携带观测项: %s", capture.raw(0, "items"))
	}
	if state := CrowdTelemetryStatus(); state.OptIn {
		t.Fatalf("关闭后不得再上报: %+v", state)
	}
	if enabled, _ := crowdTelemetryScheduleState(); enabled {
		t.Fatal("关闭后调度门应关")
	}

	// 仅关闭：不请求删除
	if err := ConsentCrowdTelemetry("zh-CN"); err != nil {
		t.Fatal(err)
	}
	if _, err := WithdrawCrowdTelemetry(false); err != nil {
		t.Fatalf("仅关闭: %v", err)
	}
	if capture.count() != 1 {
		t.Fatalf("仅关闭不得请求删除，实际请求 %d 次", capture.count())
	}
}

func (c *consentCapture) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.bodies)
}
