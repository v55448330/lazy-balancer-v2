package services

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/taskengine"
)

func TestManagedDefenseAutoUpdate_scheduledTaskSkipsDisabledSources(t *testing.T) {
	setupIsolatedDB(t)
	restore := OverrideThreatWafDirForTest(t.TempDir())
	defer restore()
	provider := &lazysoftFakeProvider{token: "tok-1"}
	useLazySoftOnlineNode(t, provider)
	private, public := lazySoftSigningKeyForTest(t)
	signed := signedIPFeedForTest(t, private, sampleIPFeed())
	var packRequests atomic.Int32
	var feedRequests atomic.Int32
	cloud := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/edge/rule-packs":
			packRequests.Add(1)
			_, _ = w.Write([]byte(`{"items":[{"id":"pack-a","version":"1"}]}`))
		case "/api/v1/edge/rule-packs/pack-a/download":
			body := []byte("pack-a")
			sum := sha256.Sum256(body)
			w.Header().Set("X-LazySoft-SHA256", hex.EncodeToString(sum[:]))
			_, _ = w.Write(body)
		case "/api/v1/edge/ip-feed/download":
			feedRequests.Add(1)
			_, _ = w.Write(signed)
		default:
			http.NotFound(w, r)
		}
	}))
	defer cloud.Close()
	ConfigureLazySoftCloud(cloud.URL, public)
	t.Cleanup(func() { ConfigureLazySoftCloud("", "") })

	// Given WAF auto-update disabled and IP auto-update enabled.
	if err := SetManagedDefenseAutoUpdate("rule_packs", false); err != nil {
		t.Fatal(err)
	}
	if err := SetManagedDefenseAutoUpdate("ip_feed", true); err != nil {
		t.Fatal(err)
	}
	// When the shared scheduled task runs. Then only the enabled IP source reaches the cloud.
	if err := runRulePackUpdateTask(taskengine.RunContext{Ctx: context.Background(), Trigger: "auto"}); err != nil {
		t.Fatal(err)
	}
	if got := packRequests.Load(); got != 0 {
		t.Fatalf("disabled WAF source made %d requests", got)
	}
	if got := feedRequests.Load(); got != 1 {
		t.Fatalf("enabled IP source requests=%d, want 1", got)
	}
	status := ManagedDefenseStatus()
	if status.RulePacks.AutoUpdate || !status.IPFeed.AutoUpdate {
		t.Fatalf("persisted source flags not exposed truthfully: %+v", status)
	}

	// Given the inverse selection. When the same task runs again.
	// Then WAF advances without another IP request, preserving independent source state.
	if err := SetManagedDefenseAutoUpdate("rule_packs", true); err != nil {
		t.Fatal(err)
	}
	if err := SetManagedDefenseAutoUpdate("ip_feed", false); err != nil {
		t.Fatal(err)
	}
	if err := runRulePackUpdateTask(taskengine.RunContext{Ctx: context.Background(), Trigger: "auto"}); err != nil {
		t.Fatal(err)
	}
	if got := packRequests.Load(); got == 0 {
		t.Fatal("enabled WAF source did not reach its cloud catalog")
	}
	wafRequestsAfterScheduledRun := packRequests.Load()
	if got := feedRequests.Load(); got != 1 {
		t.Fatalf("disabled IP source made another request: %d", got)
	}
	if got := ManagedDefenseStatus().IPFeed.Version; got != sampleIPFeed().Version {
		t.Fatalf("disabling later updates must preserve last-known-good, version=%q", got)
	}

	// Per-source flags govern automatic runs only; the single footer action remains
	// an explicit immediate update of all licensed content.
	if err := SetManagedDefenseAutoUpdate("rule_packs", false); err != nil {
		t.Fatal(err)
	}
	if _, err := SyncLazySoftContent(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := packRequests.Load(); got <= wafRequestsAfterScheduledRun {
		t.Fatalf("immediate update did not refresh WAF: requests=%d previous=%d", got, wafRequestsAfterScheduledRun)
	}
	if got := feedRequests.Load(); got != 2 {
		t.Fatalf("immediate update did not refresh IP feed: requests=%d", got)
	}
}

func TestSetManagedDefenseAutoUpdate_rejectsUnknownSource(t *testing.T) {
	setupIsolatedDB(t)
	if err := SetManagedDefenseAutoUpdate("unknown", true); err == nil {
		t.Fatal("unknown managed content source must be rejected")
	}
}

func TestRulePackUpdateTask_manualTriggerBypassesSourceFlags(t *testing.T) {
	te := newWireTestEngine(t)
	restore := OverrideThreatWafDirForTest(t.TempDir())
	defer restore()
	useLazySoftOnlineNode(t, &lazysoftFakeProvider{token: "tok-1"})
	private, public := lazySoftSigningKeyForTest(t)
	signed := signedIPFeedForTest(t, private, sampleIPFeed())
	var packRequests atomic.Int32
	var feedRequests atomic.Int32
	cloud := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/edge/rule-packs":
			packRequests.Add(1)
			_, _ = w.Write([]byte(`{"items":[]}`))
		case "/api/v1/edge/ip-feed/download":
			feedRequests.Add(1)
			_, _ = w.Write(signed)
		default:
			http.NotFound(w, r)
		}
	}))
	defer cloud.Close()
	ConfigureLazySoftCloud(cloud.URL, public)
	t.Cleanup(func() { ConfigureLazySoftCloud("", "") })
	if err := SetManagedDefenseAutoUpdate("rule_packs", false); err != nil {
		t.Fatal(err)
	}
	if err := SetManagedDefenseAutoUpdate("ip_feed", false); err != nil {
		t.Fatal(err)
	}

	// Given both automatic source flags are off. When Task Monitor uses the real
	// TriggerTaskAsync entry point. Then its manual run still refreshes both sources.
	if err := TriggerTaskAsync(te, RulePackUpdateTaskID, TriggerAuditContext{Operator: "tester", Family: "任务监控", Name: "Lazy threat library"}); err != nil {
		t.Fatal(err)
	}
	waitForCond(t, 2*time.Second, func() bool {
		run := te.LatestRun(RulePackUpdateTaskID)
		return run != nil && run.Status == "success" && run.Trigger == "manual"
	})
	if packRequests.Load() != 1 || feedRequests.Load() != 1 {
		t.Fatalf("manual trigger was filtered by automatic flags: packs=%d feed=%d", packRequests.Load(), feedRequests.Load())
	}
}

func TestRulePackUpdateTask_scheduledRunPropagatesFlagReadFailure(t *testing.T) {
	setupIsolatedDB(t)
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
	var cloudRequests atomic.Int32
	cloud := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cloudRequests.Add(1)
		http.Error(w, "must not be reached", http.StatusInternalServerError)
	}))
	defer cloud.Close()
	ConfigureLazySoftCloud(cloud.URL, "unused")
	t.Cleanup(func() { ConfigureLazySoftCloud("", "") })
	// 开关已迁 global_config 同步列（lazysoft_rule_packs_auto_update /
	// lazysoft_ip_feed_auto_update）：同手法破坏新存储位制造「不可读」。
	if _, err := db.DB.Exec(`ALTER TABLE global_config DROP COLUMN lazysoft_rule_packs_auto_update`); err != nil {
		t.Fatal(err)
	}

	// Given a damaged node-local flag store. When the scheduled task runs.
	// Then the read error is returned and no source is silently disabled or contacted.
	if err := runRulePackUpdateTask(taskengine.RunContext{Ctx: context.Background(), Trigger: "auto"}); err == nil {
		t.Fatal("scheduled run must propagate managed-defense flag read failure")
	}
	if got := cloudRequests.Load(); got != 0 {
		t.Fatalf("flag read failure reached cloud %d times", got)
	}
	status := ManagedDefenseStatus()
	if status.RulePacks.AutoUpdateKnown || status.IPFeed.AutoUpdateKnown {
		t.Fatalf("flag read failure must remain unknown, not disabled: %+v", status)
	}
}

func TestSyncLazySoftContent_skippedSourcesPreserveErrors(t *testing.T) {
	setupIsolatedDB(t)
	useLazySoftOnlineNode(t, &lazysoftFakeProvider{token: "tok-1"})
	if err := SetManagedDefenseAutoUpdate("rule_packs", false); err != nil {
		t.Fatal(err)
	}
	if err := SetManagedDefenseAutoUpdate("ip_feed", false); err != nil {
		t.Fatal(err)
	}
	managedDefenseRunErrors.Lock()
	managedDefenseRunErrors.rulePacks = "sync_failed"
	managedDefenseRunErrors.ipFeed = "cloud_unreachable"
	managedDefenseRunErrors.Unlock()
	t.Cleanup(func() {
		managedDefenseRunErrors.Lock()
		managedDefenseRunErrors.rulePacks = ""
		managedDefenseRunErrors.ipFeed = ""
		managedDefenseRunErrors.Unlock()
	})

	// Given prior independent source errors. When both automatic sources are skipped.
	// Then no successful no-op erases their last real synchronization outcome.
	result, err := syncLazySoftContent(context.Background(), true)
	if err != nil {
		t.Fatal(err)
	}
	if !result.RulePacksSkipped || !result.IPFeedSkipped {
		t.Fatalf("sources should be skipped: %+v", result)
	}
	status := ManagedDefenseStatus()
	if status.RulePacks.ErrorCode != "sync_failed" || status.IPFeed.ErrorCode != "cloud_unreachable" {
		t.Fatalf("skipped sources lost prior errors: %+v", status)
	}
}

func TestSyncLazySoftContent_bothDisabledStillRetriesPendingReload(t *testing.T) {
	setupIsolatedDB(t)
	useLazySoftOnlineNode(t, &lazysoftFakeProvider{token: "tok-1"})
	if err := SetManagedDefenseAutoUpdate("rule_packs", false); err != nil {
		t.Fatal(err)
	}
	if err := SetManagedDefenseAutoUpdate("ip_feed", false); err != nil {
		t.Fatal(err)
	}
	var cloudRequests atomic.Int32
	cloud := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cloudRequests.Add(1)
		http.Error(w, "must not be reached", http.StatusInternalServerError)
	}))
	defer cloud.Close()
	ConfigureLazySoftCloud(cloud.URL, "unused")
	t.Cleanup(func() { ConfigureLazySoftCloud("", "") })
	managedDefenseRunErrors.Lock()
	managedDefenseRunErrors.rulePackReloadPending = true
	managedDefenseRunErrors.rulePacks = "sync_failed"
	managedDefenseRunErrors.ipFeed = "cloud_unreachable"
	managedDefenseRunErrors.Unlock()
	t.Cleanup(func() {
		managedDefenseRunErrors.Lock()
		managedDefenseRunErrors.rulePackReloadPending = false
		managedDefenseRunErrors.rulePacks = ""
		managedDefenseRunErrors.ipFeed = ""
		managedDefenseRunErrors.Unlock()
	})
	var reloads atomic.Int32
	SetLazySoftReloader(func() error { reloads.Add(1); return nil })
	t.Cleanup(func() { SetLazySoftReloader(nil) })

	// Given a pending local config convergence but no enabled cloud source.
	// When the scheduled run executes. Then it performs only the pending local reload.
	result, err := syncLazySoftContent(context.Background(), true)
	if err != nil {
		t.Fatal(err)
	}
	if reloads.Load() != 1 || !result.ConfigReloaded {
		t.Fatalf("pending reload was not processed: reloads=%d result=%+v", reloads.Load(), result)
	}
	if cloudRequests.Load() != 0 {
		t.Fatalf("both-disabled run made %d cloud requests", cloudRequests.Load())
	}
	managedDefenseRunErrors.RLock()
	pending := managedDefenseRunErrors.rulePackReloadPending
	managedDefenseRunErrors.RUnlock()
	if pending {
		t.Fatal("successful local reload must clear the pending marker")
	}
	status := ManagedDefenseStatus()
	if status.RulePacks.ErrorCode != "sync_failed" || status.IPFeed.ErrorCode != "cloud_unreachable" {
		t.Fatalf("local reload must not rewrite skipped sources' prior errors: %+v", status)
	}
}
