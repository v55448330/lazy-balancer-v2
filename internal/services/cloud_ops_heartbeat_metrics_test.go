package services

import (
	"encoding/json"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
)

func dbExecForR6(query string, args ...any) (sqlResultForR6, error) {
	return db.GetDB().Exec(query, args...)
}

// r6OpsHost 在既有 fakeCloudCommandHost 上叠加主审预置的 CloudOpsHost 接口。
type r6OpsHost struct {
	*fakeCloudCommandHost
	inv      CloudInventory
	assets   CloudAssetsPayload
	calls    []string
	payloads []json.RawMessage
	result   any
	err      error
}

func (h *r6OpsHost) CloudHostInventory() CloudInventory    { return h.inv }
func (h *r6OpsHost) CloudAssetSummary() CloudAssetsPayload { return h.assets }
func (h *r6OpsHost) recordOps(cmd string, payload json.RawMessage) (any, error) {
	h.calls = append(h.calls, cmd)
	h.payloads = append(h.payloads, append(json.RawMessage(nil), payload...))
	return h.result, h.err
}
func (h *r6OpsHost) SyncIPListTarget(p json.RawMessage) (any, error) {
	return h.recordOps("sync_ip_list", p)
}
func (h *r6OpsHost) PrecheckSecurityPolicy(p json.RawMessage) (any, error) {
	return h.recordOps("precheck_security_policy", p)
}
func (h *r6OpsHost) ApplySecurityPolicy(p json.RawMessage) (any, error) {
	return h.recordOps("apply_security_policy", p)
}
func (h *r6OpsHost) ProxyRuleAction(p json.RawMessage) (any, error) {
	return h.recordOps("proxy_rule_action", p)
}
func (h *r6OpsHost) CertAction(p json.RawMessage) (any, error) {
	return h.recordOps("cert_action", p)
}
func (h *r6OpsHost) RunCloudBackupNow(p json.RawMessage) (any, error) {
	return h.recordOps("run_cloud_backup", p)
}

type sqlResultForR6 interface{ RowsAffected() (int64, error) }

func setR6NodeRole(t *testing.T, isMaster bool) {
	t.Helper()
	v := 0
	if isMaster {
		v = 1
	}
	if _, err := dbExecForR6(`UPDATE global_config SET is_master=? WHERE id=1`, v); err != nil {
		t.Fatalf("set is_master=%d: %v", v, err)
	}
}

func TestR6ClassifyCloudIPListTarget(t *testing.T) {
	cases := []struct {
		name     string
		in       CloudIPListSummary
		wantCls  string
		wantRisk string
		wantRsn  string
	}{
		{"builtin_readonly", CloudIPListSummary{System: true}, IPListTargetForbidden, IPListRiskNone, IPListReasonBuiltinReadonly},
		{"crawler", CloudIPListSummary{System: true, Category: "爬虫"}, IPListTargetForbidden, IPListRiskNone, IPListReasonCrawlerList},
		{"autoban", CloudIPListSummary{System: true, AutobanPreset: true}, IPListTargetForbidden, IPListRiskNone, IPListReasonAutobanPool},
		{"custom_rule_append_only", CloudIPListSummary{CustomRuleRefCount: 2}, IPListTargetAppendOnly, IPListRiskRuleRefAppend, IPListReasonCustomRuleReferenced},
		{"trust_proxy", CloudIPListSummary{ScenarioKey: "cdn", TrustedProxyRef: true}, IPListTargetScenarioWarn, IPListRiskTrustProxy, IPListReasonScenarioReplaceConfirm},
		{"whitelist", CloudIPListSummary{ScenarioKey: "lan", Category: "内网"}, IPListTargetScenarioWarn, IPListRiskTrustWhitelist, IPListReasonScenarioReplaceConfirm},
		{"blacklist", CloudIPListSummary{ScenarioKey: "threat", Category: "黑名单"}, IPListTargetScenarioWarn, IPListRiskBlacklistBlock, IPListReasonScenarioReplaceConfirm},
		{"scenario_generic", CloudIPListSummary{ScenarioKey: "cc"}, IPListTargetScenarioWarn, IPListRiskScenarioGeneric, IPListReasonScenarioReplaceConfirm},
		{"cloud_managed_normal", CloudIPListSummary{System: true, CloudManaged: true}, IPListTargetNormal, IPListRiskNone, ""},
		{"user_normal", CloudIPListSummary{}, IPListTargetNormal, IPListRiskNone, ""},
	}
	for _, tc := range cases {
		cls, risk, reason := ClassifyCloudIPListTarget(tc.in)
		if cls != tc.wantCls || risk != tc.wantRisk || reason != tc.wantRsn {
			t.Errorf("%s: got (%q,%q,%q), want (%q,%q,%q)", tc.name, cls, risk, reason, tc.wantCls, tc.wantRisk, tc.wantRsn)
		}
	}
}

func resetCloudRuleHitsThrottleForTest() {
	cloudRuleHitsGate.mu.Lock()
	cloudRuleHitsGate.lastSent = time.Time{}
	cloudRuleHitsGate.mu.Unlock()
}

func TestR6CloudHeartbeatMetrics_OpsAssetsAndTopologyIP(t *testing.T) {
	setupIsolatedDB(t)
	resetCloudRuleHitsThrottleForTest()
	t.Cleanup(resetCloudRuleHitsThrottleForTest)
	inv := CloudInventory{
		Hostname: "lb-node", OSVersion: "Alpine Linux v3.21 (linux/arm64)", CaddyVersion: "2.11.6",
		LocalIPs: []string{"10.0.0.5", "fd00::5"}, MemoryPercent: 42.5, Arch: "arm64", CPUCores: 8,
	}
	assets := CloudAssetsPayload{
		IPLists:      []CloudIPListSummary{{ID: 12, Name: "office", TargetClass: IPListTargetNormal, EntryCount: 3}},
		Certs:        []CloudCertSummaryItem{{Domain: "example.com", Status: "valid", DaysRemaining: 40}},
		CertSummary:  map[string]int{"total": 1, "valid": 1},
		ProxyRules:   []CloudProxyRuleSummary{{CaddyID: "r1", Domain: "example.com", Enabled: true}},
		ProxySummary: map[string]int{"total": 1, "enabled": 1},
	}
	host := &r6OpsHost{fakeCloudCommandHost: &fakeCloudCommandHost{snapshot: CloudHostSnapshot{CPUPercent: 11}}, inv: inv, assets: assets}
	SetCloudCommandHost(host)
	t.Cleanup(func() { SetCloudCommandHost(nil) })

	setR6NodeRole(t, true)
	m := CloudHeartbeatMetrics()
	if m.Hostname != "lb-node" || m.MemoryPercent != 42.5 || m.CPUCores != 8 || m.Arch != "arm64" ||
		m.OSVersion != inv.OSVersion || m.CaddyVersion != "2.11.6" || len(m.LocalIPs) != 2 {
		t.Fatalf("inventory not mapped: %+v", m)
	}
	if len(m.IPLists) != 1 || len(m.Certs) != 1 || m.CertSummary["valid"] != 1 || len(m.ProxyRules) != 1 || m.ProxySummary["enabled"] != 1 {
		t.Fatalf("asset summaries not mapped on master: %+v", m)
	}
	raw, err := json.Marshal(m)
	if err != nil || !containsAllJSONKeys(string(raw), []string{"memory_percent", "hostname", "os_version", "caddy_version", "local_ips", "arch", "cpu_cores", "ip_lists", "cert_summary", "certs", "proxy_summary", "proxy_rules"}) {
		t.Fatalf("heartbeat JSON keys mismatch: err=%v json=%s", err, raw)
	}

	// 拓扑：从节点行带 nodes.ip_address，且主节点自身拓扑元素不丢 IPAddress 字段能力。
	if _, err := dbExecForR6(`INSERT INTO nodes (name, ip_address, port, is_approved, last_seen) VALUES ('slave-a','10.0.0.12',8000,1,CURRENT_TIMESTAMP)`); err != nil {
		t.Fatal(err)
	}
	topo := cloudHeartbeatTopology()
	found := false
	for _, n := range topo {
		if n.Name == "slave-a" {
			found = true
			if n.IPAddress != "10.0.0.12" {
				t.Fatalf("topology slave ip_address = %q, want 10.0.0.12", n.IPAddress)
			}
		}
	}
	if !found {
		t.Fatalf("inserted slave not found in topology: %+v", topo)
	}

	// 从节点：不上报 IPLists 摘要，但本机证书/反代资产与主机信息照常上报，拓扑为 nil。
	setR6NodeRole(t, false)
	mSlave := CloudHeartbeatMetrics()
	if mSlave.IPLists != nil {
		t.Fatalf("slave must not report ip_lists, got %v", mSlave.IPLists)
	}
	if mSlave.Hostname != "lb-node" || len(mSlave.Certs) != 1 || len(mSlave.ProxyRules) != 1 {
		t.Fatalf("slave local inventory/certs/proxy should still report: %+v", mSlave)
	}
	if mSlave.Nodes != nil {
		t.Fatalf("slave topology must stay nil, got %+v", mSlave.Nodes)
	}
}

func containsAllJSONKeys(raw string, keys []string) bool {
	for _, k := range keys {
		if !containsJSONKey(raw, k) {
			return false
		}
	}
	return true
}

func containsJSONKey(raw, key string) bool {
	var m map[string]any
	if json.Unmarshal([]byte(raw), &m) != nil {
		return false
	}
	_, ok := m[key]
	return ok
}

func TestR6RuleHitsGate_ThrottlesToFiveMinutes(t *testing.T) {
	gate := ruleHitsGate{interval: 5 * time.Minute}
	calls := 0
	load := func() []CloudRuleHit {
		calls++
		return []CloudRuleHit{{Day: "2026-12-30", RuleID: "R1", Hits: 3}}
	}
	t0 := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	first := gate.sample(t0, load)
	if len(first) != 1 || calls != 1 {
		t.Fatalf("first heartbeat must carry rule hits: hits=%v calls=%d", first, calls)
	}
	if got := gate.sample(t0.Add(4*time.Minute), load); got != nil || calls != 1 {
		t.Fatalf("heartbeat within 5m must omit rule_hits (nil): got=%v calls=%d", got, calls)
	}
	again := gate.sample(t0.Add(5*time.Minute), load)
	if len(again) != 1 || calls != 2 {
		t.Fatalf("heartbeat at >=5m must carry fresh rule hits: hits=%v calls=%d", again, calls)
	}

	// 包级入口同样受 5 分钟节流门约束。
	cloudRuleHitsGate.mu.Lock()
	cloudRuleHitsGate.lastSent = time.Time{}
	cloudRuleHitsGate.mu.Unlock()
	t.Cleanup(func() {
		cloudRuleHitsGate.mu.Lock()
		cloudRuleHitsGate.lastSent = time.Time{}
		cloudRuleHitsGate.mu.Unlock()
	})
	_ = ruleHitsForHeartbeat(time.Now())
	if got := ruleHitsForHeartbeat(time.Now().Add(30 * time.Second)); got != nil {
		t.Fatalf("second heartbeat within 5m must carry nil RuleHits, got %v", got)
	}
}
