package services

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func securityHeaderFreePort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	_ = listener.Close()
	return port
}

// 真实引擎证明 deferred set/delete 发生在上游响应复制之后，且关闭规则不改写上游。
func TestSecurityHeadersEngineEndToEnd(t *testing.T) {
	binary := caddyBinaryForAcceptance(t)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "upstream")
		w.Header().Set("Referrer-Policy", "origin")
		w.Header().Set("X-Frame-Options", "ALLOWALL")
		w.Header().Set("Strict-Transport-Security", "max-age=123")
		w.Header().Set("Content-Security-Policy", "default-src 'unsafe-inline'")
		w.Header().Set("Server", "upstream-server")
		w.Header().Set("X-Upstream-Preserved", "yes")
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte("bad gateway"))
	}))
	defer backend.Close()
	backendHost, backendPortText, err := net.SplitHostPort(trimSchemeHostPort(backend.URL))
	if err != nil {
		t.Fatalf("split backend: %v", err)
	}
	backendPort, err := strconv.Atoi(backendPortText)
	if err != nil {
		t.Fatalf("backend port: %v", err)
	}
	upstreams := []UpstreamConfig{{Host: backendHost, Port: backendPort, Weight: 1, Protocol: "http", Enabled: true}}

	configured := configuredSecurityHeadersRule()
	// 两个代理共享上游地址；启动探测也返回 502。避免被动健康计数在
	// off 子请求前耗尽上游，掩蔽本用例只关心的响应头语义。
	configured.HealthCheckUnhealthyThreshold = 100
	configured.Upstreams = upstreams
	configuredChain, err := buildHTTPHandleChain(configured, upstreams)
	if err != nil {
		t.Fatalf("configured chain: %v", err)
	}
	off := baseHTTPRule()
	off.HealthCheckUnhealthyThreshold = 100
	off.Upstreams = upstreams
	offChain, err := buildHTTPHandleChain(off, upstreams)
	if err != nil {
		t.Fatalf("off chain: %v", err)
	}

	configuredPort := securityHeaderFreePort(t)
	offPort := securityHeaderFreePort(t)
	config := map[string]interface{}{
		"admin": map[string]interface{}{"disabled": true},
		"apps": map[string]interface{}{"http": map[string]interface{}{"servers": map[string]interface{}{
			"configured": map[string]interface{}{"listen": []string{"127.0.0.1:" + strconv.Itoa(configuredPort)}, "routes": []interface{}{map[string]interface{}{"handle": configuredChain}}},
			"off":        map[string]interface{}{"listen": []string{"127.0.0.1:" + strconv.Itoa(offPort)}, "routes": []interface{}{map[string]interface{}{"handle": offChain}}},
		}}},
	}
	rendered, err := json.Marshal(config)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	configPath := filepath.Join(t.TempDir(), "security-headers-e2e.json")
	if err := os.WriteFile(configPath, rendered, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	if output, err := exec.CommandContext(t.Context(), binary, "validate", "--config", configPath).CombinedOutput(); err != nil {
		t.Fatalf("caddy validate: %v\n%s", err, output)
	}
	cmd := exec.CommandContext(t.Context(), binary, "run", "--config", configPath)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start caddy: %v", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}()
	configuredBase := "http://127.0.0.1:" + strconv.Itoa(configuredPort)
	offBase := "http://127.0.0.1:" + strconv.Itoa(offPort)
	waitForListener(t, configuredBase)
	waitForListener(t, offBase)
	client := &http.Client{Timeout: 5 * time.Second}

	t.Run("configured overrides upstream after proxy", func(t *testing.T) {
		resp, err := client.Get(configuredBase + "/")
		if err != nil {
			t.Fatalf("request: %v", err)
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
		if resp.StatusCode != http.StatusBadGateway {
			t.Fatalf("upstream status changed: %d", resp.StatusCode)
		}
		want := map[string]string{
			"X-Content-Type-Options":    "nosniff",
			"Referrer-Policy":           "strict-origin-when-cross-origin",
			"X-Frame-Options":           "SAMEORIGIN",
			"Strict-Transport-Security": "max-age=31536000; includeSubDomains",
			"Content-Security-Policy":   "default-src 'self'; object-src 'none'",
			"X-Upstream-Preserved":      "yes",
			"Server":                    "",
		}
		for name, value := range want {
			if got := resp.Header.Get(name); got != value {
				t.Errorf("%s=%q, want %q (all headers=%v)", name, got, value, resp.Header)
			}
		}
	})

	t.Run("off preserves upstream", func(t *testing.T) {
		resp, err := client.Get(offBase + "/")
		if err != nil {
			t.Fatalf("request: %v", err)
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
		if resp.StatusCode != http.StatusBadGateway {
			t.Fatalf("upstream status changed: %d", resp.StatusCode)
		}
		want := map[string]string{
			"X-Content-Type-Options":    "upstream",
			"Referrer-Policy":           "origin",
			"X-Frame-Options":           "ALLOWALL",
			"Strict-Transport-Security": "max-age=123",
			"Content-Security-Policy":   "default-src 'unsafe-inline'",
			"Server":                    "upstream-server",
		}
		for name, value := range want {
			if got := resp.Header.Get(name); got != value {
				t.Errorf("%s=%q, want %q (all headers=%v)", name, got, value, resp.Header)
			}
		}
	})
}
