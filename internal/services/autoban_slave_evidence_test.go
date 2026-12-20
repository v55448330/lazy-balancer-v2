package services

// 从节点自动封禁证据上报钉测（2026-12-20 用户裁定：从节点是主节点的镜像，
// 只执行主节点下发的自动封禁策略、不判定、不落笔。但主节点只对自己的事件
// 计数时，只打从节点的攻击永远到不了阈值——从节点把本地事件作为「证据增量」
// 随节点上报上送，主节点合并主从两侧证据后判定，名单再经快照下发回从节点）。
//
// 协议契约：
//   - ClusterReport.AutobanEvidence 为 omitempty：没有证据时整个键不出现；
//     旧主节点收到未知键按 JSON 解码忽略，不会让整份状态上报失败。
//   - 每条证据带事件发生时间：主节点按自己的固定窗口规则取舍（早于主节点
//     当前窗口的证据丢弃），从节点不上报「窗口起点」。
//   - 身份经 autobanNormalizeIP 归一（IPv6 取 /64），保留地址不计入。
//   - 上报成功后已上送的证据清空，下一周期不重发（增量语义）。

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lazy-balancer-v2/internal/config"
	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
)

// slaveEvidenceReportEnv 从节点上报夹具：假主节点捕获上报载荷，本节点配置为从节点。
type slaveEvidenceReportEnv struct {
	service *SyncService
	take    func(t *testing.T) map[string]json.RawMessage
}

func newSlaveEvidenceReportEnv(t *testing.T) *slaveEvidenceReportEnv {
	t.Helper()
	captured := make(chan []byte, 8)
	master := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		captured <- body
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(master.Close)
	caddy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	t.Cleanup(caddy.Close)
	if _, err := db.DB.Exec("UPDATE global_config SET is_master=0, master_url=?, cluster_token='cluster-token' WHERE id=1", master.URL); err != nil {
		t.Fatal(err)
	}
	take := func(t *testing.T) map[string]json.RawMessage {
		t.Helper()
		var raw []byte
		select {
		case raw = <-captured:
		case <-time.After(5 * time.Second):
			t.Fatal("no report reached the fake master")
		}
		var out map[string]json.RawMessage
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatalf("report payload is not a JSON object: %v\n%s", err, raw)
		}
		return out
	}
	return &slaveEvidenceReportEnv{service: NewSyncService(db.DB, &config.Config{DataDir: t.TempDir()}, NewCaddyService(caddy.URL)), take: take}
}

// reportEvidenceKeys 返回载荷里的顶层键名（失败信息用）。
func reportPayloadKeys(m map[string]json.RawMessage) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	return keys
}

// slaveEvidenceItem 是断言用的证据行投影（只取测试关心的字段）。
// 字段名与 models.ClusterAutobanEvidence 的 JSON 标签一致（identity/earliest）。
type slaveEvidenceItem struct {
	IP        string `json:"identity"`
	Earliest  string `json:"earliest"`
	Confirmed int    `json:"confirmed"`
	Suspicion int    `json:"suspicion"`
}

func decodeSlaveEvidence(t *testing.T, raw json.RawMessage) []slaveEvidenceItem {
	t.Helper()
	var items []slaveEvidenceItem
	if err := json.Unmarshal(raw, &items); err != nil {
		t.Fatalf("autoban_evidence 不是期望的数组形态: %v\n%s", err, raw)
	}
	return items
}

// Given 从节点收到一条 WAF 拦截事件（CRS 拦截，属阶段 3 族；CRS 规则 ID 为
// 纯数字 900000–999999，非数字串过不了阶段 3 族门；来源用公网地址——
// 203.0.113.0/24 这类文档示例段是保留地址，喂入门会直接排除）。
// When 从节点向主节点上报。
// Then 上报携带 autoban_evidence，恰好一条，身份与事件时间正确，归入确证。
func TestSyncService_Report_slaveCarriesAutobanEvidence(t *testing.T) {
	clock := installAutobanFixture(t, "2026-12-20 12:00:00")
	oldMaster := autobanIsMaster
	autobanIsMaster = func() bool { return false } // 本节点是从节点
	t.Cleanup(func() { autobanIsMaster = oldMaster })
	setAutobanConfigRaw(t, true, 100000, 10, "1h", "blocked,logged", false)
	env := newSlaveEvidenceReportEnv(t)

	autobanObserveBatch([]autobanFeedItem{{IP: "45.33.32.9", Action: "blocked", RuleTriggered: "900100", At: clock.Now()}})

	if err := env.service.Report(context.Background()); err != nil {
		t.Fatalf("report: %v", err)
	}
	raw, ok := env.take(t)["autoban_evidence"]
	if !ok {
		t.Fatal("从节点上报必须携带 autoban_evidence")
	}
	items := decodeSlaveEvidence(t, raw)
	if len(items) != 1 || items[0].IP != "45.33.32.9" {
		t.Fatalf("证据应为恰好一条且身份=45.33.32.9, got %+v", items)
	}
	if got, want := items[0].Earliest, clock.Now().UTC().Format(time.RFC3339Nano); got != want {
		t.Fatalf("证据的最早时间必须=事件发生时间, got %q want %q", got, want)
	}
	if items[0].Confirmed != 1 || items[0].Suspicion != 0 {
		t.Fatalf("blocked 事件应归入确证: got %+v", items[0])
	}
}

// Given 从节点已上报过一批证据。
// When 下一周期再次上报且无新事件。
// Then 不携带 autoban_evidence（已上送的证据不重发，增量语义）。
func TestSyncService_Report_slaveEvidenceSentOnce(t *testing.T) {
	clock := installAutobanFixture(t, "2026-12-20 12:00:00")
	oldMaster := autobanIsMaster
	autobanIsMaster = func() bool { return false }
	t.Cleanup(func() { autobanIsMaster = oldMaster })
	setAutobanConfigRaw(t, true, 100000, 10, "1h", "blocked,logged", false)
	env := newSlaveEvidenceReportEnv(t)

	autobanObserveBatch([]autobanFeedItem{{IP: "45.33.32.10", Action: "blocked", RuleTriggered: "900100", At: clock.Now()}})
	if err := env.service.Report(context.Background()); err != nil {
		t.Fatalf("first report: %v", err)
	}
	env.take(t)
	if err := env.service.Report(context.Background()); err != nil {
		t.Fatalf("second report: %v", err)
	}
	if _, ok := env.take(t)["autoban_evidence"]; ok {
		t.Fatal("已上送的证据不得在下一周期重发（增量语义）")
	}
}

// Given 本节点是主节点。
// When 喂入事件。
// Then 主节点自己的计数桶照常计数，从节点证据缓冲恒为空（证据只由从节点上送）。
func TestAutobanSlaveEvidence_masterDoesNotBuffer(t *testing.T) {
	installAutobanFixture(t, "2026-12-20 12:00:00") // 默认主节点
	setAutobanConfigRaw(t, true, 100000, 10, "1h", "blocked,logged", false)

	autobanObserveBatch([]autobanFeedItem{{IP: "45.33.32.11", Action: "blocked", RuleTriggered: "900100", At: autobanNow()}})

	if got := autobanSlaveEvidenceSnapshotForTest(); len(got) != 0 {
		t.Fatalf("主节点不得往从节点证据缓冲写入, got %+v", got)
	}
	autobanMu.Lock()
	defer autobanMu.Unlock()
	if w := autobanWindows["45.33.32.11"]; w == nil || w.Count != 1 {
		t.Fatalf("主节点本地计数桶必须照常计数, got %+v", w)
	}
}

// Given 从节点收到保留地址（内网）的事件。
// When 上报。
// Then 保留地址不计入证据（与主节点喂入门同一判据）。
func TestSyncService_Report_slaveEvidenceExcludesReservedIP(t *testing.T) {
	clock := installAutobanFixture(t, "2026-12-20 12:00:00")
	oldMaster := autobanIsMaster
	autobanIsMaster = func() bool { return false }
	t.Cleanup(func() { autobanIsMaster = oldMaster })
	setAutobanConfigRaw(t, true, 100000, 10, "1h", "blocked,logged", false)
	env := newSlaveEvidenceReportEnv(t)

	autobanObserveBatch([]autobanFeedItem{
		{IP: "192.168.1.10", Action: "blocked", RuleTriggered: "900100", At: clock.Now()},
		{IP: "10.1.2.3", Action: "blocked", RuleTriggered: "900100", At: clock.Now()},
	})

	if err := env.service.Report(context.Background()); err != nil {
		t.Fatalf("report: %v", err)
	}
	if _, ok := env.take(t)["autoban_evidence"]; ok {
		t.Fatal("保留地址不得计入从节点证据")
	}
}

// Given 从节点收到 IPv6 事件（同一 /64 内两个不同地址）。
// When 上报。
// Then 两条证据归并为一个 /64 身份（与主节点计数粒度一致）。
func TestSyncService_Report_slaveEvidenceNormalisesIPv6(t *testing.T) {
	clock := installAutobanFixture(t, "2026-12-20 12:00:00")
	oldMaster := autobanIsMaster
	autobanIsMaster = func() bool { return false }
	t.Cleanup(func() { autobanIsMaster = oldMaster })
	setAutobanConfigRaw(t, true, 100000, 10, "1h", "blocked,logged", false)
	env := newSlaveEvidenceReportEnv(t)

	autobanObserveBatch([]autobanFeedItem{
		{IP: "2606:4700:abcd:1234::1", Action: "blocked", RuleTriggered: "900100", At: clock.Now()},
		{IP: "2606:4700:abcd:1234::ffff", Action: "blocked", RuleTriggered: "900100", At: clock.Now()},
	})

	if err := env.service.Report(context.Background()); err != nil {
		t.Fatalf("report: %v", err)
	}
	raw, ok := env.take(t)["autoban_evidence"]
	if !ok {
		t.Fatal("从节点上报必须携带 autoban_evidence")
	}
	items := decodeSlaveEvidence(t, raw)
	if len(items) != 1 || items[0].IP != "2606:4700:abcd:1234::" {
		t.Fatalf("同一 /64 的两个地址必须归并为一个身份 2606:4700:abcd:1234::, got %+v", items)
	}
	if items[0].Confirmed != 2 {
		t.Fatalf("归并后确证数应为 2, got %+v", items[0])
	}
}

// Given 从节点没有任何事件。
// When 上报。
// Then 载荷不含 autoban_evidence 键（omitempty：没有证据时整个键不出现，
// 旧主节点与不关心该字段的主节点看到的载荷与从前逐字节同形）。
func TestSyncService_Report_slaveWithoutEvidenceOmitsKey(t *testing.T) {
	installAutobanFixture(t, "2026-12-20 12:00:00")
	oldMaster := autobanIsMaster
	autobanIsMaster = func() bool { return false }
	t.Cleanup(func() { autobanIsMaster = oldMaster })
	setAutobanConfigRaw(t, true, 100000, 10, "1h", "blocked,logged", false)
	env := newSlaveEvidenceReportEnv(t)

	if err := env.service.Report(context.Background()); err != nil {
		t.Fatalf("report: %v", err)
	}
	if _, ok := env.take(t)["autoban_evidence"]; ok {
		t.Fatal("没有证据时 autoban_evidence 键不得出现")
	}
}

// Given 从节点有未上送的证据，且主节点此刻拒绝上报（≥400）。
// When 上报失败后主节点恢复，再次上报。
// Then 证据没有丢：恢复后的那次上报仍然携带同一批（失败不清空缓冲）。
func TestSyncService_Report_slaveEvidenceSurvivesFailedReport(t *testing.T) {
	clock := installAutobanFixture(t, "2026-12-20 12:00:00")
	oldMaster := autobanIsMaster
	autobanIsMaster = func() bool { return false }
	t.Cleanup(func() { autobanIsMaster = oldMaster })
	setAutobanConfigRaw(t, true, 100000, 10, "1h", "blocked,logged", false)

	reject := int32(1) // 1 = reject with 503, 0 = accept
	captured := make(chan []byte, 8)
	master := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.LoadInt32(&reject) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		body, _ := io.ReadAll(r.Body)
		captured <- body
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(master.Close)
	caddy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	t.Cleanup(caddy.Close)
	if _, err := db.DB.Exec("UPDATE global_config SET is_master=0, master_url=?, cluster_token='cluster-token' WHERE id=1", master.URL); err != nil {
		t.Fatal(err)
	}
	service := NewSyncService(db.DB, &config.Config{DataDir: t.TempDir()}, NewCaddyService(caddy.URL))

	autobanObserveBatch([]autobanFeedItem{{IP: "45.33.32.20", Action: "blocked", RuleTriggered: "900100", At: clock.Now()}})
	if err := service.Report(context.Background()); err == nil {
		t.Fatal("report must fail while the master rejects")
	}
	atomic.StoreInt32(&reject, 0)
	if err := service.Report(context.Background()); err != nil {
		t.Fatalf("report after master recovered: %v", err)
	}
	select {
	case raw := <-captured:
		var payload map[string]json.RawMessage
		if err := json.Unmarshal(raw, &payload); err != nil {
			t.Fatal(err)
		}
		ev, ok := payload["autoban_evidence"]
		if !ok {
			t.Fatal("上报失败后证据必须保留，恢复后的上报仍须携带 autoban_evidence")
		}
		if items := decodeSlaveEvidence(t, ev); len(items) != 1 || items[0].IP != "45.33.32.20" || items[0].Confirmed != 1 {
			t.Fatalf("恢复后上送的必须是原来那批证据, got %+v", items)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no report reached the fake master after recovery")
	}
}

// decodeEvidenceIdentities 从上报原始字节里取出 autoban_evidence 的身份列表。
func decodeEvidenceIdentities(t *testing.T, raw []byte) []string {
	t.Helper()
	var payload struct {
		Evidence []struct {
			Identity string `json:"identity"`
		} `json:"autoban_evidence"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatalf("report payload: %v", err)
	}
	out := make([]string, 0, len(payload.Evidence))
	for _, e := range payload.Evidence {
		out = append(out, e.Identity)
	}
	return out
}

// Given 从节点攒下远超主节点上报体上限（64 KiB）的身份，且其中一批证据比
// 另一批更旧（更接近主节点窗口过期）；两批都是公网地址。
// When 上报。
// Then ① 每轮载荷不超过上限；② 最旧的证据优先送（按身份字典序送会让排在
// 后面的证据等轮到时已过期、被主节点整批丢弃——盲区在洪峰下重现）；③ 未送出
// 的身份留在缓冲里，每轮带 autoban_evidence_truncated，循环上报后有界轮次内
// 清空。
func TestSyncService_Report_slaveEvidenceRespectsMasterBodyLimit(t *testing.T) {
	clock := installAutobanFixture(t, "2026-12-20 12:00:00")
	oldMaster := autobanIsMaster
	autobanIsMaster = func() bool { return false }
	t.Cleanup(func() { autobanIsMaster = oldMaster })
	setAutobanConfigRaw(t, true, 100000, 10, "1h", "blocked,logged", false)

	type capturedReport struct {
		raw       []byte
		truncated bool
	}
	captured := make(chan capturedReport, 16)
	master := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var probe struct {
			Truncated bool `json:"autoban_evidence_truncated"`
		}
		_ = json.Unmarshal(body, &probe)
		captured <- capturedReport{raw: body, truncated: probe.Truncated}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(master.Close)
	caddy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	t.Cleanup(caddy.Close)
	if _, err := db.DB.Exec("UPDATE global_config SET is_master=0, master_url=?, cluster_token='cluster-token' WHERE id=1", master.URL); err != nil {
		t.Fatal(err)
	}
	service := NewSyncService(db.DB, &config.Config{DataDir: t.TempDir()}, NewCaddyService(caddy.URL))
	take := func(label string) capturedReport {
		t.Helper()
		select {
		case got := <-captured:
			return got
		case <-time.After(5 * time.Second):
			t.Fatalf("no %s report reached the fake master", label)
			return capturedReport{}
		}
	}

	// 两批：旧的 600 个身份（时间 t0，45.33.0.0/16），新的 1400 个身份（时间
	// t0+1min，91.108.0.0/16）。两段都是公网——RFC 5737 文档示例段与 RFC 2544
	// 基准测试段都在保留地址表里，喂入门会直接排除，不能当外部攻击来源用。
	// 单轮预算约能装 550 条——不足以装下旧的 600 个，所以旧批必然跨两轮。
	const oldBatch, newBatch = 600, 1400
	older := clock.Now()
	newer := clock.Now().Add(time.Minute)
	items := make([]autobanFeedItem, 0, oldBatch+newBatch)
	for i := 0; i < oldBatch; i++ {
		items = append(items, autobanFeedItem{IP: fmt.Sprintf("45.33.%d.%d", i/256, i%256), Action: "blocked", RuleTriggered: "900100", At: older})
	}
	for i := 0; i < newBatch; i++ {
		items = append(items, autobanFeedItem{IP: fmt.Sprintf("91.108.%d.%d", i/256, i%256), Action: "blocked", RuleTriggered: "900100", At: newer})
	}
	autobanObserveBatch(items)
	total := oldBatch + newBatch

	// 循环上报直到清空；记录每轮载荷大小与送出的身份。
	seen := make(map[string]bool, total)
	rounds := 0
	var perRound []int
	for len(autobanSlaveEvidenceSnapshotForTest()) > 0 {
		rounds++
		if rounds > 10 {
			t.Fatalf("10 轮仍未清空（每轮 %v）：积压追不上", perRound)
		}
		if err := service.Report(context.Background()); err != nil {
			t.Fatalf("round %d report: %v", rounds, err)
		}
		got := take(fmt.Sprintf("round %d", rounds))
		if len(got.raw) > models.ClusterReportMaxBytes {
			t.Fatalf("第 %d 轮上报体 %d 字节超过主节点上限 %d", rounds, len(got.raw), models.ClusterReportMaxBytes)
		}
		ids := decodeEvidenceIdentities(t, got.raw)
		for _, id := range ids {
			seen[id] = true
		}
		remaining := len(autobanSlaveEvidenceSnapshotForTest())
		if wantTruncated := remaining > 0; got.truncated != wantTruncated {
			t.Fatalf("第 %d 轮 truncated=%v，缓冲剩余 %d（应为 %v）", rounds, got.truncated, remaining, wantTruncated)
		}
		perRound = append(perRound, len(ids))
		// ② 最旧优先：本轮只要送出了新批（91.108.x.x）身份，本轮结束时旧批
		//（45.33.x.x，更接近窗口过期）必须已经全部送出——不允许「旧批还有剩
		// 的、新批却先上了车」。
		oldLeft := 0
		for id := range autobanSlaveEvidenceSnapshotForTest() {
			if strings.HasPrefix(id, "45.33.") {
				oldLeft++
			}
		}
		sentNew := false
		for _, id := range ids {
			if strings.HasPrefix(id, "91.108.") {
				sentNew = true
			}
		}
		if sentNew && oldLeft > 0 {
			t.Fatalf("第 %d 轮送出了新批身份，但旧批（更接近窗口过期）还有 %d 个未送——必须最旧优先", rounds, oldLeft)
		}
	}
	t.Logf("rounds=%d per-round=%v", rounds, perRound)
	if len(seen) != total {
		t.Fatalf("循环上报后应送出全部 %d 个身份，实际 %d（证据丢失）", total, len(seen))
	}
}

// Given 窗口 10 分钟，从节点收到一批事件，其中一条发生在 11 分钟前（积压回放）。
// When 从节点累积证据并上报。
// Then 早于窗口的事件不进证据（与主节点对积压回放同口径）；窗口内的照常。
func TestSyncService_Report_slaveEvidenceDropsStaleEvents(t *testing.T) {
	clock := installAutobanFixture(t, "2026-12-20 12:00:00")
	oldMaster := autobanIsMaster
	autobanIsMaster = func() bool { return false }
	t.Cleanup(func() { autobanIsMaster = oldMaster })
	setAutobanConfigRaw(t, true, 100000, 10, "1h", "blocked,logged", false)
	env := newSlaveEvidenceReportEnv(t)

	autobanObserveBatch([]autobanFeedItem{
		{IP: "45.33.32.40", Action: "blocked", RuleTriggered: "900100", At: clock.Now().Add(-11 * time.Minute)}, // stale
		{IP: "45.33.32.41", Action: "blocked", RuleTriggered: "900100", At: clock.Now().Add(-9 * time.Minute)},  // in window
	})

	if err := env.service.Report(context.Background()); err != nil {
		t.Fatalf("report: %v", err)
	}
	raw, ok := env.take(t)["autoban_evidence"]
	if !ok {
		t.Fatal("窗口内的事件必须作为证据上送")
	}
	items := decodeSlaveEvidence(t, raw)
	if len(items) != 1 || items[0].IP != "45.33.32.41" {
		t.Fatalf("早于窗口的事件不得进证据，窗口内的必须上送；期望恰好 45.33.32.41 一条, got %+v", items)
	}
}
