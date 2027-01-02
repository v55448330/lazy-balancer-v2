package services

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"lazy-balancer-v2/internal/entitlement"
)

type refreshRetryEntitlementProvider struct {
	*lazysoftFakeProvider
	mu sync.Mutex
}

func (p *refreshRetryEntitlementProvider) AgentToken() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.token
}

func (p *refreshRetryEntitlementProvider) Activate(raw json.RawMessage) (entitlement.Status, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	var env struct {
		AgentToken string `json:"agent_token"`
	}
	if err := json.Unmarshal(raw, &env); err != nil || env.AgentToken == "" {
		return p.Status(), context.Canceled
	}
	p.activated = append(p.activated, append([]byte(nil), raw...))
	p.token = env.AgentToken
	return p.Status(), nil
}

func setupRefreshRetryProvider(t *testing.T, initialToken string) *refreshRetryEntitlementProvider {
	t.Helper()
	p := &refreshRetryEntitlementProvider{lazysoftFakeProvider: &lazysoftFakeProvider{token: initialToken}}
	entitlement.SetProvider(p)
	t.Cleanup(func() { entitlement.SetProvider(nil) })
	return p
}

func TestRefreshLazySoftLicense_RetriesNetworkAnd5xxThenPersistsNewToken(t *testing.T) {
	p := setupRefreshRetryProvider(t, "tok_old_t1")
	var attempts atomic.Int32
	var mu sync.Mutex
	var seenAuth []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		mu.Lock()
		seenAuth = append(seenAuth, r.Header.Get("Authorization"))
		mu.Unlock()
		switch n {
		case 1:
			// Network drop after the request reached the server (response lost).
			hj, ok := w.(http.Hijacker)
			if !ok {
				t.Errorf("response writer cannot hijack")
				return
			}
			conn, _, err := hj.Hijack()
			if err == nil {
				_ = conn.Close()
			}
		case 2:
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte(`{"error":{"code":"bad_gateway","message":"upstream restart"}}`))
		default:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"license":{},"agent_token":"tok_new_t2","node_id":"node_1","cluster_id":"clu_1"}`))
		}
	}))
	defer srv.Close()
	ConfigureLazySoftCloud(srv.URL, "")
	t.Cleanup(func() { ConfigureLazySoftCloud("", "") })

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := RefreshLazySoftLicense(ctx); err != nil {
		t.Fatalf("refresh must recover after transient network drop and 5xx: %v", err)
	}
	if got := attempts.Load(); got != 3 {
		t.Fatalf("expected 3 attempts (drop + 502 + success), got %d", got)
	}
	if got := entitlement.AgentToken(); got != "tok_new_t2" {
		t.Fatalf("persisted token must be the refreshed T2, got %q", got)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.activated) != 1 {
		t.Fatalf("Activate must persist exactly once on success, got %d calls", len(p.activated))
	}
	for i, auth := range seenAuth {
		if auth != "Bearer tok_old_t1" {
			t.Fatalf("retry %d must still authenticate with T1, got %q", i+1, auth)
		}
	}
}

func TestRefreshLazySoftLicense_DoesNotRetry4xxAndKeepsToken(t *testing.T) {
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			p := setupRefreshRetryProvider(t, "tok_keep_me")
			var attempts atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				attempts.Add(1)
				w.WriteHeader(status)
				_, _ = w.Write([]byte(`{"error":{"code":"unauthorized","message":"refused"}}`))
			}))
			defer srv.Close()
			ConfigureLazySoftCloud(srv.URL, "")
			t.Cleanup(func() { ConfigureLazySoftCloud("", "") })

			err := RefreshLazySoftLicense(context.Background())
			if err == nil {
				t.Fatalf("HTTP %d must return an error", status)
			}
			if got := attempts.Load(); got != 1 {
				t.Fatalf("HTTP %d must not be retried blindly, got %d attempts", status, got)
			}
			if got := entitlement.AgentToken(); got != "tok_keep_me" {
				t.Fatalf("existing persisted token must survive failed refresh, got %q", got)
			}
			p.mu.Lock()
			defer p.mu.Unlock()
			if len(p.activated) != 0 {
				t.Fatalf("failed refresh must not call Activate, got %d", len(p.activated))
			}
		})
	}
}

func TestRefreshLazySoftLicense_BoundedRetryExhaustionKeepsToken(t *testing.T) {
	p := setupRefreshRetryProvider(t, "tok_survives_outage")
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":{"code":"unavailable","message":"cloud down"}}`))
	}))
	defer srv.Close()
	ConfigureLazySoftCloud(srv.URL, "")
	t.Cleanup(func() { ConfigureLazySoftCloud("", "") })

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err := RefreshLazySoftLicense(ctx)
	if err == nil {
		t.Fatal("persistent 503 must return error after bounded retries")
	}
	if got := attempts.Load(); got != 3 {
		t.Fatalf("expected bounded 3 attempts on persistent 5xx, got %d", got)
	}
	if got := entitlement.AgentToken(); got != "tok_survives_outage" {
		t.Fatalf("persisted token must survive exhausted retries, got %q", got)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.activated) != 0 {
		t.Fatalf("exhausted retries must not call Activate, got %d", len(p.activated))
	}
}
