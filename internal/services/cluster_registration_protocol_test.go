package services

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/config"
)

func TestPollRegistration_invalidSuccessEnvelopeSurfacesRetryableError(t *testing.T) {
	for _, tc := range []struct {
		name, body string
	}{
		{name: "empty object", body: `{}`},
		{name: "unrelated success", body: `{"code":0,"message":"ok"}`},
		{name: "unknown status", body: `{"data":{"status":"waiting"}}`},
		{name: "html", body: `<html>maintenance</html>`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, database := newClusterTestService(t)
			master := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(tc.body))
			}))
			defer master.Close()
			if _, err := database.Exec(`UPDATE global_config SET is_master=0, master_url=?, registration_id=7,
				registration_secret='pending-secret', cluster_token='', last_sync_error='', registration_confirm_failures=0 WHERE id=1`, master.URL); err != nil {
				t.Fatal(err)
			}
			service := NewSyncService(database, &config.Config{DataDir: t.TempDir()}, nil)
			t.Cleanup(func() { unregisterSyncDrainer(service) })

			service.pollRegistration(context.Background())

			var stored, secret, token string
			var failures int
			if err := database.QueryRow(`SELECT COALESCE(last_sync_error,''), COALESCE(registration_secret,''),
				COALESCE(cluster_token,''), COALESCE(registration_confirm_failures,0) FROM global_config WHERE id=1`).
				Scan(&stored, &secret, &token, &failures); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(stored, "注册状态") {
				t.Fatalf("last_sync_error=%q, want explicit registration protocol error", stored)
			}
			if secret != "pending-secret" || token != "" || failures != 0 {
				t.Fatalf("registration state changed: secret=%q token=%q failures=%d", secret, token, failures)
			}
		})
	}
}

// Given 主节点返回 200、status=approved 但未携带 cluster_token（前置代理替换/
// 异常兼容层载荷）。
// When 状态轮询第一轮。
// Then 落显式可重试错误（last_sync_error 非空）且注册态保留（密钥不清空、
// 不落令牌、不进 confirm、不推进五连败终止轨道）；第二轮恢复合法 approved
// 响应时令牌落库并完成 confirm（自愈，错误由下轮成功拉取通道清空）。
func TestPollRegistration_approvedWithoutTokenSurfacesRetryableErrorThenSelfHeals(t *testing.T) {
	_, database := newClusterTestService(t)
	var confirmCalls int
	var round int
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/cluster/register/7/status", func(w http.ResponseWriter, _ *http.Request) {
		round++
		w.Header().Set("Content-Type", "application/json")
		if round == 1 {
			_, _ = w.Write([]byte(`{"code":0,"data":{"status":"approved"}}`))
			return
		}
		_, _ = w.Write([]byte(`{"code":0,"data":{"status":"approved","cluster_token":"lb_cluster_approved"}}`))
	})
	mux.HandleFunc("/api/v1/cluster/registration/confirm", func(w http.ResponseWriter, _ *http.Request) {
		confirmCalls++
		w.WriteHeader(http.StatusOK)
	})
	master := httptest.NewServer(mux)
	defer master.Close()
	if _, err := database.Exec(`UPDATE global_config SET is_master=0, master_url=?, registration_id=7,
		registration_secret='pending-secret', cluster_token='', last_sync_error='', registration_confirm_failures=0 WHERE id=1`, master.URL); err != nil {
		t.Fatal(err)
	}
	service := NewSyncService(database, &config.Config{DataDir: t.TempDir()}, nil)
	t.Cleanup(func() { unregisterSyncDrainer(service) })

	service.pollRegistration(context.Background())

	var stored, secret, token string
	var failures int
	if err := database.QueryRow(`SELECT COALESCE(last_sync_error,''), COALESCE(registration_secret,''),
		COALESCE(cluster_token,''), COALESCE(registration_confirm_failures,0) FROM global_config WHERE id=1`).
		Scan(&stored, &secret, &token, &failures); err != nil {
		t.Fatal(err)
	}
	if stored == "" {
		t.Fatal("approved 但缺令牌的响应必须落显式错误（last_sync_error 非空），不得静默空转")
	}
	if secret != "pending-secret" || token != "" || failures != 0 {
		t.Fatalf("registration state changed: secret=%q token=%q failures=%d（不推进终止轨道）", secret, token, failures)
	}
	if confirmCalls != 0 {
		t.Fatal("缺令牌响应不得进入 confirm 流程")
	}

	// When 第二轮恢复合法 approved+token 响应。
	service.pollRegistration(context.Background())

	if err := database.QueryRow(`SELECT COALESCE(cluster_token,''), COALESCE(registration_secret,'') FROM global_config WHERE id=1`).
		Scan(&token, &secret); err != nil {
		t.Fatal(err)
	}
	if token != "lb_cluster_approved" || secret != "" {
		t.Fatalf("self-heal failed: token=%q secret=%q, want 令牌落库且注册密钥随 confirm 成功清空", token, secret)
	}
	if confirmCalls != 1 {
		t.Fatalf("confirmCalls=%d, want 1（第二轮完成注册确认）", confirmCalls)
	}
}

func TestPollRegistration_pendingEnvelopeRemainsValid(t *testing.T) {
	_, database := newClusterTestService(t)
	master := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"code":0,"data":{"status":"pending"}}`))
	}))
	defer master.Close()
	if _, err := database.Exec(`UPDATE global_config SET is_master=0, master_url=?, registration_id=7,
		registration_secret='pending-secret', cluster_token='', last_sync_error='' WHERE id=1`, master.URL); err != nil {
		t.Fatal(err)
	}
	service := NewSyncService(database, &config.Config{DataDir: t.TempDir()}, nil)
	t.Cleanup(func() { unregisterSyncDrainer(service) })
	service.pollRegistration(context.Background())
	var stored string
	if err := database.QueryRow(`SELECT COALESCE(last_sync_error,'') FROM global_config WHERE id=1`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != "" {
		t.Fatalf("valid pending response produced error %q", stored)
	}
}
