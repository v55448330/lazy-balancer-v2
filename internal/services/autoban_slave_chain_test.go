package services

// 从节点被打的全链路端到端钉测（2026-12-20 用户裁定）。
//
//	从节点收到攻击事件 → 从节点证据缓冲（不判定、不落笔）
//	→ 随节点上报上送 → 主节点合并进自己的计数桶
//	→ 主节点 Run 轮写入封禁名单 → security 节快照 → 从节点 apply
//	→ 从节点的名单里出现该 IP。
//
// 这是「集群下自动封禁有盲区」的回归钉测：此前主节点只对自己的事件计数，
// 只打从节点的攻击永远到不了阈值，两边都不封。

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/config"
	"lazy-balancer-v2/internal/db"
)

// Given 阈值 3、classic 计数；攻击只打从节点，主节点本地一条事件都没有。
// When 从节点连续收到 3 条同一 IP 的 WAF 拦截事件并上报。
// Then 从节点自己不封（缓冲里只有证据、名单为空）。
func TestAutobanSlaveChain_slaveDoesNotBanItself(t *testing.T) {
	installAutobanFixture(t, "2026-12-20 12:00:00")
	cfg := AutobanConfig{Enabled: true, Threshold: 3, WindowMinutes: 10, Duration: "1h", Scope: "blocked"}
	if err := SetAutobanConfig(cfg); err != nil {
		t.Fatalf("set config: %v", err)
	}
	oldMaster := autobanIsMaster
	autobanIsMaster = func() bool { return false } // 本节点是从节点
	t.Cleanup(func() { autobanIsMaster = oldMaster })

	for range 3 {
		autobanObserveBatch([]autobanFeedItem{{IP: "45.33.32.70", Action: "blocked", RuleTriggered: "942100", At: autobanNow()}})
	}
	chainRunCycle(t)

	if w := masterBucket("45.33.32.70"); w != nil {
		t.Fatalf("从节点不得在本地计数桶里判定, got %+v", w)
	}
	if got := len(autobanSlaveEvidenceSnapshotForTest()); got != 1 {
		t.Fatalf("从节点应只累积证据（1 个身份）, got %d", got)
	}
	if entries := entryValues(presetEntries(t)); len(entries) != 0 {
		t.Fatalf("从节点不得在本地写封禁名单, got %+v", entries)
	}
}

// Given 同上。
// When 从节点上报 → 主节点合并 → 主节点跑 Run → 快照 → 从节点 apply。
// Then 主节点封了该 IP，且从节点 apply 后名单里出现它。
func TestAutobanSlaveChain_attackOnSlaveGetsBannedViaMaster(t *testing.T) {
	installAutobanFixture(t, "2026-12-20 12:00:00")
	cfg := AutobanConfig{Enabled: true, Threshold: 3, WindowMinutes: 10, Duration: "1h", Scope: "blocked"}
	if err := SetAutobanConfig(cfg); err != nil {
		t.Fatalf("set config: %v", err)
	}
	database := db.GetDB()

	// ---- 从节点：只被打、只累积 ----
	oldMaster := autobanIsMaster
	autobanIsMaster = func() bool { return false }
	for range 3 {
		autobanObserveBatch([]autobanFeedItem{{IP: "45.33.32.71", Action: "blocked", RuleTriggered: "942100", At: autobanNow()}})
	}
	// 走真实的上报取数路径，拿到与线上报文同形的证据。
	evidence, sent, truncated := autobanTakeSlaveEvidence(autobanSlaveEvidenceBudget)
	if len(sent) != 1 || truncated || len(evidence) != 1 || evidence[0].Confirmed != 3 {
		t.Fatalf("从节点应取出 1 个身份、3 条确证、未截断, got evidence=%+v sent=%v truncated=%v", evidence, sent, truncated)
	}

	// ---- 主节点：合并（handler 调用的同一入口）→ 判定 ----
	autobanIsMaster = oldMaster // 回到主节点身份
	if !autobanIsMaster() {
		t.Fatal("夹具前提：主节点身份")
	}
	if err := MergeSlaveAutobanEvidence(0, 0, evidence); err != nil {
		t.Fatalf("merge evidence: %v", err)
	}
	autobanAckSlaveEvidenceBatches(sent)
	chainRunCycle(t)

	// 主节点名单里有它。
	masterEntries := entryValues(presetEntries(t))
	if _, ok := masterEntries["45.33.32.71"]; !ok {
		t.Fatalf("主节点必须封禁只打从节点的 IP, 名单=%+v", masterEntries)
	}

	// ---- 快照 → 从节点 apply：名单到达从节点 ----
	cluster := NewClusterService(database, "")
	t.Cleanup(func() { unregisterClusterService(cluster) })
	caddyStub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	t.Cleanup(caddyStub.Close)
	syncService := NewSyncService(database, &config.Config{CaddyAdminURL: caddyStub.URL}, NewCaddyService(caddyStub.URL))
	ctx := context.Background()
	if _, err := database.Exec("UPDATE global_config SET cluster_version=100 WHERE id=1"); err != nil {
		t.Fatal(err)
	}
	snap := snapshotAsMaster(t, cluster, database)
	// 快照 JSON 不得携带累犯表之外的从节点证据字段（证据只走节点上报通道，不进快照）。
	if raw, err := json.Marshal(snap); err != nil {
		t.Fatal(err)
	} else if want := "autoban_evidence"; strings.Contains(string(raw), want) {
		t.Fatalf("快照不得携带 autoban_evidence（证据只经节点上报上送）")
	}
	// 以从节点形态 apply。
	if err := syncService.applySnapshot(ctx, snap); err != nil {
		t.Fatalf("apply: %v", err)
	}
	slaveEntries := entryValues(presetEntries(t))
	if _, ok := slaveEntries["45.33.32.71"]; !ok {
		t.Fatalf("从节点 apply 后名单里必须出现主节点封禁的 IP, 名单=%+v", slaveEntries)
	}
}
