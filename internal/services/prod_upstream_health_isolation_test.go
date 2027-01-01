package services

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

// 两条规则共用同一上游 dial 但主动健康检查配置不同：面板后端聚合不得把
// 另一 handler 覆盖写入的裸 dial gauge 当成每条规则各自精确的健康结论。
func TestUpstreamHealthSharedDialRuleIsolation(t *testing.T) {
	const sharedDial = "10.0.0.1:9000"

	newServers := func(dialA, dialB string) map[string]any {
		mkServer := func(port int, dial, probe string) map[string]any {
			return map[string]any{
				"listen": []string{fmt.Sprintf("0.0.0.0:%d", port)},
				"routes": []any{
					map[string]any{
						"match": []any{map[string]any{"host": []string{"rule.local"}}},
						"handle": []any{
							map[string]any{
								"handler":   "reverse_proxy",
								"upstreams": []any{map[string]any{"dial": dial}},
								"health_checks": map[string]any{
									"active": map[string]any{"path": probe, "interval": "1s"},
								},
							},
						},
					},
				},
			}
		}
		return map[string]any{
			"http_18083": mkServer(18083, dialA, "/probe-bad"),
			"http_18084": mkServer(18084, dialB, "/probe-ok"),
		}
	}

	t.Run("healthy shared gauge must not mark failing probe rule healthy", func(t *testing.T) {
		metricsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// 健康 handler 的周期更新器把同 dial 序列覆盖成 1；规则 A 的 /probe-bad 实际持续 503。
			_, _ = w.Write([]byte("caddy_reverse_proxy_upstreams_healthy{upstream=\"" + sharedDial + "\"} 1\n"))
		}))
		defer metricsSrv.Close()
		cfg := map[string]any{"apps": map[string]any{"http": map[string]any{"servers": newServers(sharedDial, sharedDial)}}}
		adminSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/reverse_proxy/upstreams" {
				_, _ = w.Write([]byte(`[]`))
				return
			}
			_ = json.NewEncoder(w).Encode(cfg)
		}))
		defer adminSrv.Close()

		svc := NewCaddyServiceWithMetricsURL(adminSrv.URL, metricsSrv.URL+"/metrics")
		health, err := svc.GetUpstreamHealthDetailed()
		if err != nil {
			t.Fatalf("GetUpstreamHealthDetailed: %v", err)
		}
		dA := health["http_18083"][sharedDial]
		dB := health["http_18084"][sharedDial]
		t.Logf("server A (/probe-bad failing) detail=%+v; server B (/probe-ok passing) detail=%+v", dA, dB)
		if dA == nil || dB == nil {
			t.Fatalf("expected health entries for both servers, got A=%v B=%v", dA, dB)
		}
		// Rules.vue 把 !unknown && healthy 显示为「健康正常」。
		if dA.Healthy && !dA.Unknown {
			t.Errorf("rule A upstream shown healthy-normal (healthy=%v unknown=%v) from cross-rule shared dial gauge, while its own active probe fails; want isolated per-rule health or shared/unknown disclosure (detailA=%+v detailB=%+v)", dA.Healthy, dA.Unknown, dA, dB)
		}
	})

	t.Run("distinct dials keep independent gauge health control", func(t *testing.T) {
		otherDial := "10.0.0.2:9000"
		metricsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("caddy_reverse_proxy_upstreams_healthy{upstream=\"" + sharedDial + "\"} 1\ncaddy_reverse_proxy_upstreams_healthy{upstream=\"" + otherDial + "\"} 0\n"))
		}))
		defer metricsSrv.Close()
		cfg := map[string]any{"apps": map[string]any{"http": map[string]any{"servers": newServers(sharedDial, otherDial)}}}
		adminSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/reverse_proxy/upstreams" {
				_, _ = w.Write([]byte(`[]`))
				return
			}
			_ = json.NewEncoder(w).Encode(cfg)
		}))
		defer adminSrv.Close()

		svc := NewCaddyServiceWithMetricsURL(adminSrv.URL, metricsSrv.URL+"/metrics")
		health, err := svc.GetUpstreamHealthDetailed()
		if err != nil {
			t.Fatalf("GetUpstreamHealthDetailed: %v", err)
		}
		dA := health["http_18083"][sharedDial]
		dB := health["http_18084"][otherDial]
		if dA == nil || dB == nil || !dA.Healthy || dA.Unknown || dB.Healthy {
			t.Fatalf("distinct dial control mismatch: dA=%+v dB=%+v", dA, dB)
		}
	})
}
