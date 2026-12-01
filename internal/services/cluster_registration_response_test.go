package services

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/config"
	"lazy-balancer-v2/internal/models"
)

// 注册链：主节点前置反代/网关的 ≥400 非 JSON 错误页必须以真实 HTTP 状态码报错，
// 不得先落进 JSON 解析报「解析主节点注册响应: invalid character」（同文件 Pull /
// 状态轮询已是先判状态码，注册链路漏改）。
func TestSyncService_RegisterWithMaster_nonJSONErrorPageReportsStatus(t *testing.T) {
	// Given 主节点前置代理返回 502 HTML 错误页
	master := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte("<html><body><h1>502 Bad Gateway</h1></body></html>"))
	}))
	defer master.Close()
	service := NewSyncService(nil, &config.Config{DataDir: t.TempDir()}, nil)

	// When
	_, err := service.RegisterWithMaster(context.Background(), master.URL, models.ClusterRegisterRequest{})

	// Then 报真实状态码与响应体片段
	if err == nil {
		t.Fatal("registration unexpectedly succeeded on 502 HTML response")
	}
	if !strings.Contains(err.Error(), "502") || !strings.Contains(err.Error(), "Bad Gateway") {
		t.Fatalf("registration error=%q, want HTTP status and body excerpt", err)
	}
	if strings.Contains(err.Error(), "解析主节点注册响应") {
		t.Fatalf("registration error=%q misreports an HTTP failure as a parse failure", err)
	}
}

// 回归形状：≥400 的 JSON 信封仍透传主节点 message（业务拒绝，如「节点已被注册」）。
func TestSyncService_RegisterWithMaster_jsonErrorEnvelopeKeepsMessage(t *testing.T) {
	master := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"message":"节点已被注册","data":{}}`))
	}))
	defer master.Close()
	service := NewSyncService(nil, &config.Config{DataDir: t.TempDir()}, nil)

	_, err := service.RegisterWithMaster(context.Background(), master.URL, models.ClusterRegisterRequest{})

	if err == nil || err.Error() != "节点已被注册" {
		t.Fatalf("registration error=%v, want master envelope message passthrough", err)
	}
}
