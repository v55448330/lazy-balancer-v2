package services

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"lazy-balancer-v2/internal/entitlement"
)

func TestSyncLazySoftContent_retriesPendingRulePackReload(t *testing.T) {
	setupIsolatedDB(t)
	restore := OverrideThreatWafDirForTest(t.TempDir())
	defer restore()
	provider := &lazysoftFakeProvider{token: "tok-1"}
	useLazySoftFakeProvider(t, provider)
	private, public := lazySoftSigningKeyForTest(t)
	feed := sampleIPFeed()
	signed := signedIPFeedForTest(t, private, feed)
	cloud := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/edge/rule-packs":
			_, _ = w.Write([]byte(`{"items":[{"id":"pack-a","version":"2026.12.17"}],"public_key_b64":""}`))
		case "/api/v1/edge/rule-packs/pack-a/download":
			body := []byte("new-pack")
			sum := sha256.Sum256(body)
			w.Header().Set("X-LazySoft-SHA256", hex.EncodeToString(sum[:]))
			_, _ = w.Write(body)
		case "/api/v1/edge/ip-feed/download":
			_, _ = w.Write(signed)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer cloud.Close()
	ConfigureLazySoftCloud(cloud.URL, public)
	t.Cleanup(func() { ConfigureLazySoftCloud("", "") })

	var reloads atomic.Int32
	SetLazySoftReloader(func() error {
		reloads.Add(1)
		return errors.New("caddy rejected candidate")
	})
	t.Cleanup(func() { SetLazySoftReloader(nil) })
	if _, err := SyncLazySoftContent(context.Background()); err == nil {
		t.Fatal("the first rejected reload must be visible")
	}
	if got := ManagedDefenseStatus().RulePacks.ErrorCode; got != "reload_failed" {
		t.Fatalf("reload error code=%q, want reload_failed", got)
	}

	provider.catalog = []entitlement.RulePackInfo{{PackID: "pack-a", Version: "2026.12.17"}}
	SetLazySoftReloader(func() error {
		reloads.Add(1)
		return nil
	})
	if _, err := SyncLazySoftContent(context.Background()); err != nil {
		t.Fatalf("pending reload must be retried after the engine recovers: %v", err)
	}
	if got := reloads.Load(); got != 2 {
		t.Fatalf("unchanged pack catalog must not suppress a pending reload: reloads=%d, want 2", got)
	}
	if got := ManagedDefenseStatus().RulePacks.ErrorCode; got != "" {
		t.Fatalf("successful retry must clear the reload error: %q", got)
	}
}

// 统一同步必须让两类内容各自推进、各自报错：规则包失败不得阻止 IP 情报更新，
// 也不得把规则包的 last-known-good 改成未安装成功的版本。
func TestSyncLazySoftContent_independentErrorsAndLastKnownGood(t *testing.T) {
	setupIsolatedDB(t)
	restore := OverrideThreatWafDirForTest(t.TempDir())
	defer restore()
	provider := &lazysoftFakeProvider{
		token: "tok-1", instErr: errors.New("invalid new pack"),
		catalog: []entitlement.RulePackInfo{{PackID: "pack-a", Version: "2026.12.01"}},
	}
	useLazySoftFakeProvider(t, provider)
	feedV1 := sampleIPFeed()
	if _, err := applyCommercialIPFeed(&feedV1); err != nil {
		t.Fatal(err)
	}
	before := ManagedDefenseStatus()
	if before.RulePacks.Version != "pack-a@2026.12.01" || before.RulePacks.LastKnownGoodVersion != before.RulePacks.Version {
		t.Fatalf("initial rule-pack last-known-good is wrong: %+v", before.RulePacks)
	}

	private, public := lazySoftSigningKeyForTest(t)
	feedV2 := sampleIPFeed()
	feedV2.Version = "2026.12.17.0900"
	signedFeedV2 := signedIPFeedForTest(t, private, feedV2)
	cloud := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/edge/rule-packs":
			_, _ = w.Write([]byte(`{"items":[{"id":"pack-a","version":"2026.12.17"}],"public_key_b64":""}`))
		case "/api/v1/edge/rule-packs/pack-a/download":
			body := []byte("new-pack")
			sum := sha256.Sum256(body)
			w.Header().Set("X-LazySoft-SHA256", hex.EncodeToString(sum[:]))
			_, _ = w.Write(body)
		case "/api/v1/edge/ip-feed/download":
			_, _ = w.Write(signedFeedV2)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer cloud.Close()
	ConfigureLazySoftCloud(cloud.URL, public)
	t.Cleanup(func() { ConfigureLazySoftCloud("", "") })

	result, err := SyncLazySoftContent(context.Background())
	if err == nil {
		t.Fatal("the rejected rule pack must remain visible as a synchronization error")
	}
	if result.IPFeed.Version != feedV2.Version {
		t.Fatalf("rule-pack failure must not prevent the IP feed update: %+v", result.IPFeed)
	}
	after := ManagedDefenseStatus()
	if after.RulePacks.Version != before.RulePacks.Version || after.RulePacks.LastKnownGoodVersion != before.RulePacks.Version {
		t.Fatalf("failed pack replaced last-known-good: before=%+v after=%+v", before.RulePacks, after.RulePacks)
	}
	if after.RulePacks.ErrorCode == "" {
		t.Fatal("rule-pack status must carry a stable error code")
	}
	if after.IPFeed.Version != feedV2.Version || after.IPFeed.LastKnownGoodVersion != feedV2.Version || after.IPFeed.ErrorCode != "" {
		t.Fatalf("IP feed status did not retain its own successful result: %+v", after.IPFeed)
	}
	if after.PolicyVersion == "" || after.PolicyVersion == before.PolicyVersion {
		t.Fatalf("one policy version must change with either content: before=%q after=%q", before.PolicyVersion, after.PolicyVersion)
	}
	if got := fmt.Sprint(after.RulePacks.Version); got != "pack-a@2026.12.01" {
		t.Fatalf("stable pack identity/version changed: %q", got)
	}
}
