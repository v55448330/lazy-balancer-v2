package services

// LazySoft 云端客户端：节点侧只认三件事——把凭据送到配置的源、原样带回签名应答、
// 把云端错误整理成带状态码与稳定码的错误。

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestLazySoftCloudClient_activatePostsCredentialsAndReturnsRawBody(t *testing.T) {
	var gotPath, gotAuth, gotBody string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		raw, _ := io.ReadAll(r.Body)
		gotBody = string(raw)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"license":{"format_version":1},"agent_token":"tok-1","node_id":"node_1"}`))
	}))
	defer server.Close()

	client := NewLazySoftCloudClient(server.URL, func() string { return "" })
	raw, err := client.Activate(context.Background(), LazySoftActivateRequest{
		LicenseKey: "LBPRO-KEY", MachineFingerprint: "fp:1", NodeName: "edge-1", LBVersion: "v2.4.6",
	})
	if err != nil {
		t.Fatalf("activate: %v", err)
	}
	if gotPath != "/api/v1/edge/activate" || gotAuth != "" {
		t.Fatalf("path=%q auth=%q", gotPath, gotAuth)
	}
	var sent map[string]string
	if err := json.Unmarshal([]byte(gotBody), &sent); err != nil {
		t.Fatalf("sent body: %v", err)
	}
	if sent["license_key"] != "LBPRO-KEY" || sent["machine_fingerprint"] != "fp:1" || sent["node_name"] != "edge-1" || sent["lb_version"] != "v2.4.6" {
		t.Fatalf("激活请求字段不符: %v", sent)
	}
	if string(raw) != `{"license":{"format_version":1},"agent_token":"tok-1","node_id":"node_1"}` {
		t.Fatalf("应答必须原样返回（签名内容由授权能力校验），实际 %s", raw)
	}
}

func TestLazySoftCloudClient_errorEnvelopeBecomesCloudError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":{"code":"activation_failed","message":"invalid license key"}}`))
	}))
	defer server.Close()

	client := NewLazySoftCloudClient(server.URL, func() string { return "" })
	_, err := client.Activate(context.Background(), LazySoftActivateRequest{LicenseKey: "bad"})
	var cloudErr *LazySoftCloudError
	if !errors.As(err, &cloudErr) {
		t.Fatalf("应为 LazySoftCloudError，实际 %T %v", err, err)
	}
	if cloudErr.Status != http.StatusUnauthorized || cloudErr.Code != "activation_failed" || cloudErr.Message != "invalid license key" {
		t.Fatalf("错误内容不符: %+v", cloudErr)
	}
}

func TestLazySoftCloudClient_nonJSONErrorCarriesStatusAndGeneratedCode(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte("<html>502</html>"))
	}))
	defer server.Close()

	client := NewLazySoftCloudClient(server.URL, func() string { return "" })
	_, err := client.Activate(context.Background(), LazySoftActivateRequest{})
	var cloudErr *LazySoftCloudError
	if !errors.As(err, &cloudErr) || cloudErr.Status != http.StatusBadGateway || cloudErr.Code != "http_502" {
		t.Fatalf("非 JSON 失败应按状态码命名: %v", err)
	}
}

func TestLazySoftCloudClient_networkFailureIsReported(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	url := server.URL
	server.Close()

	client := NewLazySoftCloudClient(url, func() string { return "" })
	if _, err := client.Activate(context.Background(), LazySoftActivateRequest{}); err == nil {
		t.Fatal("连接失败必须报错")
	}
}

func TestLazySoftCloudClient_authenticatedCallsCarryAgentToken(t *testing.T) {
	var auth atomic.Value
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth.Store(r.Header.Get("Authorization"))
		if strings.HasSuffix(r.URL.Path, "/download") {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-LazySoft-SHA256", "abc123")
			_, _ = w.Write([]byte(`{"pack":"raw-bytes"}`))
			return
		}
		_, _ = w.Write([]byte(`{"items":[{"id":"pack-cve-virtual-patches","version":"2026.12.1","rule_count":9}]}`))
	}))
	defer server.Close()

	client := NewLazySoftCloudClient(server.URL, func() string { return "agent-token" })
	packs, err := client.ListRulePacks(context.Background())
	if err != nil || len(packs) != 1 || packs[0].ID != "pack-cve-virtual-patches" || packs[0].RuleCount != 9 {
		t.Fatalf("ListRulePacks=%+v err=%v", packs, err)
	}
	if auth.Load() != "Bearer agent-token" {
		t.Fatalf("带凭据的调用应携带节点令牌，实际 %q", auth.Load())
	}

	raw, digest, err := client.DownloadRulePack(context.Background(), "pack-cve-virtual-patches")
	if err != nil || string(raw) != `{"pack":"raw-bytes"}` || digest != "abc123" {
		t.Fatalf("DownloadRulePack raw=%s digest=%q err=%v", raw, digest, err)
	}
}

func TestLazySoftCloudClient_basePathAndTrailingSlashAreNormalised(t *testing.T) {
	var paths []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer server.Close()

	client := NewLazySoftCloudClient(server.URL+"/", func() string { return "" })
	_, _ = client.Activate(context.Background(), LazySoftActivateRequest{})
	if len(paths) != 1 || paths[0] != "/api/v1/edge/activate" {
		t.Fatalf("路径拼接不符: %v", paths)
	}
}

func TestLazySoftCloudClient_requestsGiveUpAfterTheDeadline(t *testing.T) {
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer server.Close()
	defer close(release)

	client := NewLazySoftCloudClient(server.URL, func() string { return "" })
	client.HTTPClient = &http.Client{Timeout: 150 * time.Millisecond}
	started := time.Now()
	if _, err := client.Activate(context.Background(), LazySoftActivateRequest{}); err == nil {
		t.Fatal("超时必须报错")
	}
	if time.Since(started) > 5*time.Second {
		t.Fatalf("应在超时后尽快返回，实际 %v", time.Since(started))
	}
}

// Given 一批已脱敏的拦截观测（来源 IP、类别、规则号、命中数、观测时间）
// When  上报到云端
// Then  POST /api/v1/crowd/report 带节点凭据，请求体只有 reporter_hash 与 items 两个字段，
//
//	应答摘要原样解析
func TestLazySoftCloudClient_reportCrowdSendsReporterHashAndItems(t *testing.T) {
	var gotPath, gotAuth string
	var gotBody map[string]json.RawMessage
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotAuth = r.URL.Path, r.Header.Get("Authorization")
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &gotBody)
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"accepted":3,"skipped":1,"promoted":0,"promoted_ips":[]}`))
	}))
	defer server.Close()

	client := NewLazySoftCloudClient(server.URL, func() string { return "tok-1" })
	summary, err := client.ReportCrowd(context.Background(), "hash-1", []LazySoftCrowdReportItem{
		{SourceIP: "203.0.113.7", Category: "waf-block", RuleID: "949110", HitCount: 4, ObservedAt: "2026-12-14 09:00:00"},
	})
	if err != nil {
		t.Fatalf("report crowd: %v", err)
	}
	if gotPath != "/api/v1/crowd/report" || gotAuth != "Bearer tok-1" {
		t.Fatalf("path=%q auth=%q", gotPath, gotAuth)
	}
	if len(gotBody) != 2 || string(gotBody["reporter_hash"]) != `"hash-1"` {
		t.Fatalf("请求体只应含 reporter_hash 与 items，实际 %v", gotBody)
	}
	var items []map[string]any
	if err := json.Unmarshal(gotBody["items"], &items); err != nil || len(items) != 1 {
		t.Fatalf("items 解析失败: %v %s", err, gotBody["items"])
	}
	// JSON 解码后数字是 float64——与实际解码类型比较，避免 4 != 4 的类型假红。
	want := map[string]any{"source_ip": "203.0.113.7", "category": "waf-block", "rule_id": "949110", "hit_count": float64(4), "observed_at": "2026-12-14 09:00:00"}
	for key, value := range want {
		if items[0][key] != value {
			t.Errorf("items[0].%s=%v, want %v", key, items[0][key], value)
		}
	}
	if summary.Accepted != 3 || summary.Skipped != 1 || summary.Promoted != 0 {
		t.Fatalf("应答摘要解析不符: %+v", summary)
	}
}

// 规则号为空的观测不带 rule_id 键（云端把空串与缺省同等对待，这里只保证
// 不发送无意义的空字段）。
func TestLazySoftCloudClient_reportCrowdOmitsEmptyRuleID(t *testing.T) {
	var gotBody map[string]json.RawMessage
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &gotBody)
		_, _ = w.Write([]byte(`{"accepted":0,"skipped":0,"promoted":0}`))
	}))
	defer server.Close()

	client := NewLazySoftCloudClient(server.URL, func() string { return "tok-1" })
	if _, err := client.ReportCrowd(context.Background(), "hash-1", []LazySoftCrowdReportItem{{SourceIP: "203.0.113.7", Category: "cc-block", HitCount: 1}}); err != nil {
		t.Fatalf("report crowd: %v", err)
	}
	if strings.Contains(string(gotBody["items"]), "rule_id") {
		t.Fatalf("空规则号不应出现在请求体: %s", gotBody["items"])
	}
}

// Given 云端拒绝节点凭据
// When  上报
// Then  得到带状态码与稳定码的 LazySoftCloudError，由任务体决定是否重试
func TestLazySoftCloudClient_reportCrowdRejectionBecomesCloudError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":{"code":"unauthorized","message":"invalid or revoked agent token"}}`))
	}))
	defer server.Close()

	client := NewLazySoftCloudClient(server.URL, func() string { return "stale" })
	_, err := client.ReportCrowd(context.Background(), "hash-1", []LazySoftCrowdReportItem{{SourceIP: "203.0.113.7", Category: "waf-block", HitCount: 1}})
	var cloudErr *LazySoftCloudError
	if !errors.As(err, &cloudErr) || cloudErr.Status != http.StatusUnauthorized || cloudErr.Code != "unauthorized" {
		t.Fatalf("应为带稳定码的 LazySoftCloudError，实际 %T %v", err, err)
	}
}
