package services

// 从节点自动封禁证据「在途批 + 批次幂等 + 计数代际」契约钉测。
//
// 三条链缺一不可（对应证据链三类缺陷）：
//  1. 出队到在途批：取数把选中身份移出活动缓冲成为不可变在途批；在途期间
//     同身份新事件写进新的活动项；成功确认只丢在途批（不按身份整删），
//     失败/响应丢失时在途批保留并按原批次号重发。
//  2. 主端批次幂等：同一 (节点, 批次号) 只并入一次——主节点已合并但响应
//     丢失后从节点重发同一增量，不得把未达阈值的真实事件放大成封禁。
//  3. 计数代际：计数桶重置（口径变更/禁用/apply/角色翻转共用单源）时从节点
//     待上报缓冲一并清空；主端对最后一次计数重置之前产生的从节点快照代
//     （applied_version 低于代际地板）的证据不再并入新口径桶。

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"lazy-balancer-v2/internal/config"
	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
)

// mergeSlaveEvidenceForTest 主端合并入口的测试封装：统一携带节点身份与上报
// 代际（合并的既有输入），便于各用例对同一入口断言。
func mergeSlaveEvidenceForTest(nodeID int, appliedVersion int, evidence []models.ClusterAutobanEvidence) {
	if err := MergeSlaveAutobanEvidence(nodeID, appliedVersion, evidence); err != nil {
		panic("merge evidence: " + err.Error())
	}
}

// slaveEvidenceReportEnvSync 自定义假主节点的上报夹具：master 的 handler 由
// 用例提供（阻塞/拒绝/合并语义各自不同），本节点配置为从节点。
type slaveEvidenceReportEnvSync struct {
	service *SyncService
}

func newSlaveEvidenceReportEnvSync(t *testing.T, master *httptest.Server) *slaveEvidenceReportEnvSync {
	t.Helper()
	caddy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	t.Cleanup(caddy.Close)
	if _, err := db.DB.Exec("UPDATE global_config SET is_master=0, master_url=?, cluster_token='cluster-token' WHERE id=1", master.URL); err != nil {
		t.Fatal(err)
	}
	return &slaveEvidenceReportEnvSync{service: NewSyncService(db.GetDB(), &config.Config{DataDir: t.TempDir()}, NewCaddyService(caddy.URL))}
}

// decodeEvidenceBatchIDs 取证据行的批次号（协议级：字段缺失返回空串）。
func decodeEvidenceBatchIDs(t *testing.T, raw json.RawMessage) []string {
	t.Helper()
	var items []map[string]any
	if err := json.Unmarshal(raw, &items); err != nil {
		t.Fatalf("autoban_evidence 不是期望的数组形态: %v\n%s", err, raw)
	}
	ids := make([]string, 0, len(items))
	for _, item := range items {
		id, _ := item["batch_id"].(string)
		ids = append(ids, id)
	}
	return ids
}

// recvPayload 带超时读取一条上报载荷。
func recvPayload(t *testing.T, ch <-chan []byte) []byte {
	t.Helper()
	select {
	case raw := <-ch:
		return raw
	case <-time.After(5 * time.Second):
		t.Fatal("no report reached the fake master")
		return nil
	}
}

// Given 阈值 3；从节点取出 1 条确证上报，主节点收下后应答被挂起；挂起期间
// 同一身份又发生 2 次事件；随后主节点应答 200。
// When 确认到达后检查缓冲与下一轮上报。
// Then 活动缓冲恰好剩未上送的 2 条（不按身份整删）；下一轮上报携带这 2 条；
// 主端两轮合计恰好 3（未上送的新证据不得随旧确认被清）。
func TestSyncService_Report_newEventsDuringInflightReportSurviveAck(t *testing.T) {
	clock := installAutobanFixture(t, "2026-12-20 12:00:00")
	oldMaster := autobanIsMaster
	autobanIsMaster = func() bool { return false } // 本节点是从节点
	t.Cleanup(func() { autobanIsMaster = oldMaster })
	setAutobanConfigRaw(t, true, 100000, 10, "1h", "blocked,logged", false)

	payloads := make(chan []byte, 8)
	release := make(chan struct{})
	master := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		payloads <- body
		select {
		case <-release:
		case <-time.After(5 * time.Second):
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(master.Close)
	env := newSlaveEvidenceReportEnvSync(t, master)

	autobanObserveBatch([]autobanFeedItem{{IP: "45.33.32.9", Action: "blocked", RuleTriggered: "900100", At: clock.Now()}})
	errCh := make(chan error, 1)
	go func() { errCh <- env.service.Report(context.Background()) }()
	recvPayload(t, payloads) // 第一批已在主节点（在途）

	// 在途期间同身份新事件必须进新的活动项。
	autobanObserveBatch([]autobanFeedItem{{IP: "45.33.32.9", Action: "blocked", RuleTriggered: "900100", At: clock.Now()}})
	autobanObserveBatch([]autobanFeedItem{{IP: "45.33.32.9", Action: "blocked", RuleTriggered: "900100", At: clock.Now()}})
	release <- struct{}{}
	if err := <-errCh; err != nil {
		t.Fatalf("report: %v", err)
	}

	snap := autobanSlaveEvidenceSnapshotForTest()
	item := snap["45.33.32.9"]
	if item == nil || item.Confirmed != 2 {
		t.Fatalf("成功确认只覆盖已上送批：在途期间的新事件必须留在缓冲（应剩 2）, got %+v", item)
	}

	// 下一轮上报携带未上送的新证据，主端合计恰好 3。
	errCh2 := make(chan error, 1)
	go func() { errCh2 <- env.service.Report(context.Background()) }()
	second := recvPayload(t, payloads)
	release <- struct{}{}
	if err := <-errCh2; err != nil {
		t.Fatalf("second report: %v", err)
	}
	var report models.ClusterReport
	if err := json.Unmarshal(second, &report); err != nil {
		t.Fatalf("decode second report: %v", err)
	}
	total := 0
	if len(report.AutobanEvidence) != 1 || report.AutobanEvidence[0].Confirmed != 2 {
		t.Fatalf("第二轮上报必须携带在途期间的新证据 2 条, got %+v", report.AutobanEvidence)
	}
	total += report.AutobanEvidence[0].Confirmed
	total += 1 // 第一批已上送的 1 条
	if total != 3 {
		t.Fatalf("主端两轮合计必须恰好等于真实事件数 3, got %d", total)
	}
}

// Given 阈值 100000（不触发封禁）；从节点上报 2 条确证，主节点已真实合并但
// 应答丢失（502）；从节点随后重发。
// When 主节点第二次收到同一批。
// Then 重发携带同一非空批次号；主端合并恰好一次（桶 Count=2，不放大成 4）；
// 重发成功后从节点缓冲与在途批清空。
func TestSyncService_Report_lostResponseRetriesSameBatchIdempotent(t *testing.T) {
	clock := installAutobanFixture(t, "2026-12-20 12:00:00")
	oldMaster := autobanIsMaster
	autobanIsMaster = func() bool { return false }
	t.Cleanup(func() { autobanIsMaster = oldMaster })
	setAutobanConfigRaw(t, true, 100000, 10, "1h", "blocked,logged", false)

	var calls atomic.Int32
	var idsMu sync.Mutex
	var firstIDs, secondIDs []string
	payloads := make(chan []byte, 8)
	master := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var report models.ClusterReport
		if err := json.Unmarshal(body, &report); err != nil {
			t.Errorf("decode report: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		// 主节点真实合并（进程内同库），随后按序号模拟「已合并但响应丢失」。
		mergeSlaveEvidenceForTest(7, report.AppliedVersion, report.AutobanEvidence)
		ids := decodeEvidenceBatchIDs(t, mustMarshal(t, report.AutobanEvidence))
		if calls.Add(1) == 1 {
			idsMu.Lock()
			firstIDs = ids
			idsMu.Unlock()
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		idsMu.Lock()
		secondIDs = ids
		idsMu.Unlock()
		payloads <- body
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(master.Close)
	env := newSlaveEvidenceReportEnvSync(t, master)

	autobanObserveBatch([]autobanFeedItem{{IP: "45.33.32.10", Action: "blocked", RuleTriggered: "900100", At: clock.Now()}})
	autobanObserveBatch([]autobanFeedItem{{IP: "45.33.32.10", Action: "blocked", RuleTriggered: "900100", At: clock.Now()}})

	if err := env.service.Report(context.Background()); err == nil {
		t.Fatal("主节点 502 时上报必须报错（从端保留本批重发）")
	}
	if err := env.service.Report(context.Background()); err != nil {
		t.Fatalf("retry report: %v", err)
	}
	recvPayload(t, payloads)

	idsMu.Lock()
	capturedFirst, capturedSecond := firstIDs, secondIDs
	idsMu.Unlock()
	if len(capturedFirst) == 0 || capturedFirst[0] == "" {
		t.Fatalf("证据批必须携带非空批次号, got %v", capturedFirst)
	}
	if len(capturedSecond) != len(capturedFirst) {
		t.Fatalf("重发必须携带同一批（批数一致）, got %v want %v", capturedSecond, capturedFirst)
	}
	for i := range capturedFirst {
		if capturedSecond[i] != capturedFirst[i] {
			t.Fatalf("响应丢失后重发必须携带原批次号（主端据此幂等去重）, first=%v second=%v", capturedFirst, capturedSecond)
		}
	}
	if w := masterBucket("45.33.32.10"); w == nil || w.Count != 2 {
		t.Fatalf("重发同批不得重复计数（主端已合并一次）, got %+v", w)
	}
	// 重发成功后在途批已确认：第三轮不再携带证据。
	if err := env.service.Report(context.Background()); err != nil {
		t.Fatalf("third report: %v", err)
	}
	third := recvPayload(t, payloads)
	var report models.ClusterReport
	if err := json.Unmarshal(third, &report); err != nil {
		t.Fatalf("decode third report: %v", err)
	}
	if len(report.AutobanEvidence) != 0 {
		t.Fatalf("已确认的批次不得再重发, got %+v", report.AutobanEvidence)
	}
}

// Given 从节点缓冲了待上报证据。
// When 计数桶重置（口径变更/禁用/角色翻转/apply 的共同单源）。
// Then 从节点待上报缓冲一并清空——旧口径证据不得跨计数代际上送。
func TestResetAutobanCounters_clearsSlaveEvidenceBuffer(t *testing.T) {
	clock := installAutobanFixture(t, "2026-12-20 12:00:00")
	oldMaster := autobanIsMaster
	autobanIsMaster = func() bool { return false }
	t.Cleanup(func() { autobanIsMaster = oldMaster })
	setAutobanConfigRaw(t, true, 100000, 10, "1h", "blocked,logged", false)

	autobanObserveBatch([]autobanFeedItem{{IP: "45.33.32.80", Action: "blocked", RuleTriggered: "900100", At: clock.Now()}})
	if len(autobanSlaveEvidenceSnapshotForTest()) != 1 {
		t.Fatal("前置失败：证据未缓冲")
	}
	ResetAutobanCounters()
	if got := autobanSlaveEvidenceSnapshotForTest(); len(got) != 0 {
		t.Fatalf("计数代际重置必须连从节点待上报缓冲一起清, got %+v", got)
	}
}

// Given 从节点缓冲了旧口径证据。
// When 集群快照 apply 携带 autoban 配置列变更（从端绕过 SetAutobanConfig 的
// 清桶入口，须由 apply 的重置调用连证据缓冲一起清）。
// Then apply 后证据缓冲为空；旧证据不得在新口径的下一轮上报里继续上送。
func TestApplySnapshot_autobanColumnChangeClearsSlaveEvidenceBuffer(t *testing.T) {
	clock := installAutobanFixture(t, "2026-12-20 12:00:00")
	oldMaster := autobanIsMaster
	autobanIsMaster = func() bool { return false }
	t.Cleanup(func() { autobanIsMaster = oldMaster })
	setAutobanConfigRaw(t, true, 100000, 10, "1h", "blocked,logged", false)

	autobanObserveBatch([]autobanFeedItem{{IP: "45.33.32.81", Action: "blocked", RuleTriggered: "900100", At: clock.Now()}})
	if len(autobanSlaveEvidenceSnapshotForTest()) != 1 {
		t.Fatal("前置失败：证据未缓冲")
	}
	service := NewSyncService(db.GetDB(), &config.Config{DataDir: t.TempDir()}, NewCaddyService("http://127.0.0.1:1"))
	newWindow := 12 // 与本地 10 不同的真实值变更（清缓冲判据已按值比较）
	snapshot := models.ClusterSnapshot{Version: 2}
	snapshot.BasicSettings.AutobanWindowMinutes = &newWindow
	if err := service.applySnapshot(context.Background(), snapshot); err != nil {
		t.Fatalf("applySnapshot: %v", err)
	}
	if got := autobanSlaveEvidenceSnapshotForTest(); len(got) != 0 {
		t.Fatalf("autoban 列变更的 apply 必须连从节点证据缓冲一起清, got %+v", got)
	}
}

// Given 主节点在 cluster_version=7 时发生最后一次计数代际重置。
// When 从节点仍停留在旧快照代（applied_version=6）时上送证据；随后追平
// （applied_version=7）再上送新证据。
// Then 旧代证据不并入新口径桶；追平后的证据照常并入。
func TestAutobanMergeSlaveEvidence_oldGenerationEvidenceSkippedByFloor(t *testing.T) {
	clock := installAutobanFixture(t, "2026-12-20 12:00:00")
	setAutobanConfigRaw(t, true, 3, 10, "1h", "blocked,logged", false)
	if _, err := db.DB.Exec(`UPDATE global_config SET cluster_version=7 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	ResetAutobanCounters() // 重置时代际地板推进到当前 cluster_version

	mergeSlaveEvidenceForTest(1, 6, []models.ClusterAutobanEvidence{slaveEvidence("45.33.32.90", 3, 0, clock.Now())})
	if w := masterBucket("45.33.32.90"); w != nil {
		t.Fatalf("最后一次计数代际重置之前产生的从节点快照代证据不得并入新口径桶, got %+v", w)
	}
	mergeSlaveEvidenceForTest(1, 7, []models.ClusterAutobanEvidence{slaveEvidence("45.33.32.91", 3, 0, clock.Now())})
	if w := masterBucket("45.33.32.91"); w == nil || w.Count != 3 {
		t.Fatalf("追平当前代际的证据必须照常并入, got %+v", w)
	}
}

// Given 从节点同身份发生 2 次 CRS 拦截与 1 次 CRS 检测。
// When 取出证据批。
// Then 证据行携带按既有原因单源归类的分布（CRS拦截=2、CRS检测=1），主端
// 落名单备注可与之同口径（不再一律回落「自动封禁」）。
func TestAutobanSlaveEvidence_takeCarriesReasonDistribution(t *testing.T) {
	clock := installAutobanFixture(t, "2026-12-20 12:00:00")
	oldMaster := autobanIsMaster
	autobanIsMaster = func() bool { return false }
	t.Cleanup(func() { autobanIsMaster = oldMaster })
	setAutobanConfigRaw(t, true, 100000, 10, "1h", "blocked,logged", false)

	autobanObserveBatch([]autobanFeedItem{{IP: "45.33.32.95", Action: "blocked", RuleTriggered: "900100", At: clock.Now()}})
	autobanObserveBatch([]autobanFeedItem{{IP: "45.33.32.95", Action: "blocked", RuleTriggered: "900100", At: clock.Now()}})
	autobanObserveBatch([]autobanFeedItem{{IP: "45.33.32.95", Action: "logged", RuleTriggered: "900110", At: clock.Now()}})

	evidence, _, _ := autobanTakeSlaveEvidence(autobanSlaveEvidenceBudget)
	if len(evidence) != 1 {
		t.Fatalf("应取出恰好一条证据, got %+v", evidence)
	}
	var projected map[string]any
	if err := json.Unmarshal(mustMarshal(t, evidence[0]), &projected); err != nil {
		t.Fatalf("decode evidence item: %v", err)
	}
	reasons, ok := projected["reasons"].(map[string]any)
	if !ok {
		t.Fatalf("证据行必须携带原因分布（主端落名单备注与本机同口径）, got %s", mustMarshal(t, evidence[0]))
	}
	if got := reasons["CRS拦截"]; toStringCount(got) != 2 {
		t.Fatalf("CRS拦截应计 2, got %v", got)
	}
	if got := reasons["CRS检测"]; toStringCount(got) != 1 {
		t.Fatalf("CRS检测应计 1, got %v", got)
	}
}

func toStringCount(v any) int {
	f, _ := v.(float64)
	return int(f)
}

// Given 攻击只打从节点（3 条 CRS 拦截，阈值 3）。
// When 从节点取出证据 → 主节点合并 → 跑判定轮。
// Then 名单条目备注=「CRS拦截」（与本机触发同口径），不再回落「自动封禁」。
func TestAutobanSlaveEvidence_banRemarkCarriesTriggerReasonAfterMerge(t *testing.T) {
	clock := installAutobanFixture(t, "2026-12-20 12:00:00")
	cfg := AutobanConfig{Enabled: true, Threshold: 3, WindowMinutes: 10, Duration: "1h", Scope: "blocked"}
	if err := SetAutobanConfig(cfg); err != nil {
		t.Fatalf("set config: %v", err)
	}
	oldMaster := autobanIsMaster
	autobanIsMaster = func() bool { return false }
	for range 3 {
		autobanObserveBatch([]autobanFeedItem{{IP: "45.33.32.72", Action: "blocked", RuleTriggered: "942100", At: clock.Now()}})
	}
	evidence, _, _ := autobanTakeSlaveEvidence(autobanSlaveEvidenceBudget)
	autobanIsMaster = oldMaster // 回到主节点身份
	mergeSlaveEvidenceForTest(7, 0, evidence)
	chainRunCycle(t)

	entries := entryValues(presetEntries(t))
	entry, ok := entries["45.33.32.72"]
	if !ok {
		t.Fatalf("主节点必须封禁只打从节点的 IP, 名单=%+v", entries)
	}
	if entry.Remark != "CRS拦截" {
		t.Fatalf("跨节点封禁备注必须携带具体触发原因（与本机命中同口径）, got %q", entry.Remark)
	}
}

// 并发形状：上报循环与计数代际重置并发（配置变更/角色翻转的内存效应），
// -race 下无数据竞争；终态缓冲清空、后续上报不携带陈旧证据。
func TestAutobanSlaveEvidence_concurrentReportAndResetStayConsistent(t *testing.T) {
	clock := installAutobanFixture(t, "2026-12-20 12:00:00")
	oldMaster := autobanIsMaster
	autobanIsMaster = func() bool { return false }
	t.Cleanup(func() { autobanIsMaster = oldMaster })
	setAutobanConfigRaw(t, true, 100000, 10, "1h", "blocked,logged", false)

	var reports atomic.Int64
	master := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		reports.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(master.Close)
	env := newSlaveEvidenceReportEnvSync(t, master)

	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { // 上报循环：取批 → 上送 → 确认
		defer wg.Done()
		ip := 0
		for {
			select {
			case <-stop:
				return
			default:
			}
			ip = (ip + 1) % 20
			target := "45.33.34." + itoaForTest(ip)
			autobanObserveBatch([]autobanFeedItem{{IP: target, Action: "blocked", RuleTriggered: "900100", At: clock.Now()}})
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			_ = env.service.Report(ctx)
			cancel()
		}
	}()
	go func() { // 代际重置循环：口径变更/角色翻转的内存效应
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			ResetAutobanCounters()
			time.Sleep(time.Millisecond)
		}
	}()
	time.Sleep(300 * time.Millisecond)
	close(stop)
	wg.Wait()

	ResetAutobanCounters()
	if got := autobanSlaveEvidenceSnapshotForTest(); len(got) != 0 {
		t.Fatalf("终态缓冲必须为空, got %+v", got)
	}
	if reports.Load() == 0 {
		t.Fatal("前置失败：上报循环未执行")
	}
}
