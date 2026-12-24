package services

// 日志大小缓存失效、taskRun helper nil 库守卫、
// 威胁任务 manager nil 响亮失败、角色读失败 fail-closed、
// 版本表闭包单源、证书任务文案、从节点镜像行过滤
// 异步触发错误分类。

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/taskengine"
)

// initServicesDB 临时目录全套库（含 audit 库），Cleanup 恢复全局句柄。

func auditCount(t *testing.T, action string) int {
	t.Helper()
	var n int
	if err := db.AuditDB.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action=?`, action).Scan(&n); err != nil {
		t.Fatalf("count audit %s: %v", action, err)
	}
	return n
}

// 配置导入提交后重装四族首槽——「enabled 但 next_update 空」的
// 导入行必须武装出非空槽（不依赖重启引擎）。
func TestRearmSecurityLibrarySlots_fillsImportedEmptySlots(t *testing.T) {
	te := newWireTestEngine(t)
	// 模拟导入包体：四表启用但槽空（引擎装配期已过，无人再武装）。
	if _, err := db.DB.Exec(`UPDATE security_crs_version SET auto_update=TRUE, next_update='' WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`UPDATE security_ip2region_version SET auto_update=TRUE, next_update='' WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`UPDATE global_config SET threat_auto_update=1, crawler_auto_update=1 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`UPDATE security_threat_sources SET update_enabled=1, next_update=''`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`INSERT OR IGNORE INTO security_crawler_sources (name, display_name, url, format) VALUES ('googlebot','Google 官方爬虫 IP','https://example.invalid/ips','json')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`UPDATE security_crawler_sources SET update_enabled=1, next_update=''`); err != nil {
		t.Fatal(err)
	}

	RearmSecurityLibrarySlots()

	// 四库合并为一个排程任务：合并任务的槽 = 开启中的库里最早的，四个库都开启且刚武装
	// 出槽 → 合并任务必须有槽（NextSlotFn 永不到期 = 需重启才恢复）。
	m, ok := te.Lookup(SecurityLibraryUpdateTaskID)
	if !ok {
		t.Fatalf("%s 未注册", SecurityLibraryUpdateTaskID)
	}
	if m.NextSlot == "" {
		t.Errorf("导入后合并任务的槽未武装——NextSlotFn 永不到期（需重启才恢复）")
	}
	// 每个库自己的槽也都必须武装出来（逐库读源表），不只是最早的那个。
	wireSecurityLibraryFamilies()
	for _, f := range securityLibraryFamilies {
		if f.nextSlot().IsZero() {
			t.Errorf("%s 导入后空槽未武装", f.id)
		}
	}

	// 幂等：再调一次不得改写已有槽（已有槽的行一律不动）。
	before := versionTableNextUpdate("security_crs_version")
	RearmSecurityLibrarySlots()
	if after := versionTableNextUpdate("security_crs_version"); after != before {
		t.Errorf("重装非幂等：已有槽 %q 被改写为 %q", before, after)
	}
}

// 日志大小缓存必须可失效——改库后下一行写入即用新阈值（曾仅
// 5 分钟 TTL 自然过期，设置保存后仍按旧阈值滚动）。
func TestInvalidateTaskLogSizeCache_usesNewValueImmediately(t *testing.T) {
	initServicesDB(t)
	if _, err := db.DB.Exec(`UPDATE global_config SET task_log_size_mb=10 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	InvalidateTaskLogSizeCache()
	if got := getTaskLogSizeBytes(context.Background()); got != 10<<20 {
		t.Fatalf("初始阈值=%d want 10MB", got)
	}
	if _, err := db.DB.Exec(`UPDATE global_config SET task_log_size_mb=20 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	InvalidateTaskLogSizeCache()
	if got := getTaskLogSizeBytes(context.Background()); got != 20<<20 {
		t.Fatalf("缓存失效后阈值=%d want 20MB（仍命中旧缓存）", got)
	}
}

// taskRun 两 helper 的 nil 库守卫——不得 panic（同族口径
// false / 当前 UTC）。
func TestTaskRunHelpers_nilDBNeitherPanics(t *testing.T) {
	old := db.DB
	db.DB = nil
	t.Cleanup(func() { db.DB = old })

	if master, known := updateRunRole(); known || master {
		t.Fatal("nil 库时角色复核必须 fail-closed 返回 (false,false)（不可判定）")
	}
	got := taskRunStartedAt(nil)
	if _, err := time.Parse(crsTimeLayout, got); err != nil {
		t.Fatalf("nil 库时 startedAt=%q 不是合法 UTC 时间串: %v", got, err)
	}
}

// 威胁任务在 manager 未初始化时必须响亮失败（曾 return nil→success，
// 装配顺序错误被静默吞掉）。
func TestThreatTask_nilManagerFailsLoudly(t *testing.T) {
	te := newWireTestEngine(t)
	ClearThreatUpdateManagerForTest()
	t.Cleanup(ResetThreatUpdateManagerForTest)
	te.SetRole(true)
	// 四库合并为一个任务：关掉其余库，本轮只执行威胁库。
	closeOtherLibraries(t, "threat")

	err := te.Trigger(SecurityLibraryUpdateTaskID, "manual", "")
	if err == nil {
		t.Fatal("manager nil 时威胁任务仍报 success——初始化时序缺陷不可见")
	}
	lr := te.LatestRun(SecurityLibraryUpdateTaskID)
	if lr == nil || lr.Status != "failed" {
		t.Fatalf("nil manager 应落 failed 终态，got %+v", lr)
	}
}

// 角色种子读失败必须 warn + 重试一次，仍失败按从节点启动
// （fail-closed：不得因读错误默认主节点而启动 master-only daemon）。
func TestInitTaskEngine_roleReadFailureFailsClosed(t *testing.T) {
	initServicesDB(t)
	SetConfigLoadRerun(func(string) error { return nil })
	t.Cleanup(func() { SetConfigLoadRerun(nil) })
	t.Cleanup(StopTaskEngine)
	if _, err := db.DB.Exec(`DELETE FROM global_config`); err != nil {
		t.Fatal(err)
	}
	te := InitTaskEngine("", t.TempDir()+"/app.log")
	if te.IsMaster() {
		t.Fatal("角色读取失败时引擎仍按主节点启动（fail-open）")
	}
}

// 规则与情报库的开关 / 槽闭包统一读单源 helper。四个库合并为一个排程任务后，
// 合并任务的调度态与槽由四个库共同决定：
//   - 四个库全关 → 调度停止、不展示槽；
//   - 任一库开启 → 调度开启，槽 = 开启中的库里最早的那个；关闭的库即使槽更早也不参与。
func TestVersionTaskClosures_singleSourceSemantics(t *testing.T) {
	te := newWireTestEngine(t)
	const slot = "2026-12-01 04:00:00"
	closeOtherLibraries(t, "crs")
	if _, err := db.DB.Exec(`UPDATE security_crs_version SET auto_update=0, next_update=? WHERE id=1`, slot); err != nil {
		t.Fatal(err)
	}
	SyncBusinessTaskDrivers()
	m, _ := te.Lookup(SecurityLibraryUpdateTaskID)
	if m.LoopOn {
		t.Fatal("四个库 auto_update 全为 0 时真实调度应为停止")
	}
	if m.NextSlot != "" {
		t.Fatalf("四个库全关时不应展示槽，got %q", m.NextSlot)
	}
	if _, err := db.DB.Exec(`UPDATE security_crs_version SET auto_update=1 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	SyncBusinessTaskDrivers()
	m, _ = te.Lookup(SecurityLibraryUpdateTaskID)
	if !m.LoopOn {
		t.Fatal("crs auto_update=1 时真实调度应为开启")
	}
	if m.NextSlot == "" {
		t.Fatal("crs 开启且槽存在时应展示槽")
	}
	// 关掉 crs、只开威胁库（威胁库槽更晚）：调度仍开，槽取威胁库的——关闭的库不参与。
	if err := SetCRSAutoUpdate(false); err != nil {
		t.Fatal(err)
	}
	if err := SetThreatAutoUpdate(true); err != nil {
		t.Fatal(err)
	}
	SyncBusinessTaskDrivers()
	m, _ = te.Lookup(SecurityLibraryUpdateTaskID)
	if !m.LoopOn {
		t.Fatal("威胁库仍开启时调度不得停止（各库开关互相独立）")
	}
	wireSecurityLibraryFamilies()
	threatSlot := securityLibraryFamilyByID["threat"].nextSlot()
	crsSlot := securityLibraryFamilyByID["crs"].nextSlot()
	if threatSlot.IsZero() {
		t.Fatal("夹具：威胁库开启后应武装出槽")
	}
	if !crsSlot.IsZero() && crsSlot.Before(threatSlot) && m.NextSlot == crsSlot.Format(crsTimeLayout) {
		t.Fatalf("关闭的 crs 槽（%s）早于威胁库槽（%s），不得成为合并任务的槽", crsSlot, threatSlot)
	}
}

// expiry-check 文案必须与执行体一致：手动上传证书到期巡检
// （CertManualCheckOnce）已作为子步骤并入合并轮，描述须点名全部四个子步骤
// 与每小时节奏。
func TestExpiryCheckTask_copyMatchesExecution(t *testing.T) {
	te := newWireTestEngine(t)
	m, ok := te.Lookup(expiryCheckTaskID)
	if !ok {
		t.Fatal("expiry-check 未注册")
	}
	if m.Name != "到期检查" {
		t.Errorf("Name=%q want 到期检查", m.Name)
	}
	if !strings.Contains(m.Description, "每小时") || !strings.Contains(m.Description, "过期") {
		t.Errorf("Description=%q 未描述真实执行语义（每小时检查过期/临期）", m.Description)
	}
	for _, step := range expiryCheckSubStepNames {
		if !strings.Contains(m.Description, step) {
			t.Errorf("Description=%q 未点名子步骤 %q", m.Description, step)
		}
	}
	if !strings.Contains(m.Description, "不可停止") || !strings.Contains(m.Description, "强制安全") {
		t.Errorf("Description=%q 未披露强制安全属性", m.Description)
	}
}

// 从主节点同步的镜像行仅在「本节点当前为从节点」时隐藏——promote 后
// 这些行属于本节点自己的签发工作项，必须可见。
func TestCollectCertJobRows_mirrorFilterOnlyOnSlave(t *testing.T) {
	initServicesDB(t)
	seedCertJobRowForTaskMonitor(t, "lb_mirror", "mirror.example.com", "issued")
	if _, err := db.DB.Exec(`UPDATE cert_jobs SET message='从主节点同步：issued' WHERE rule_id='lb_mirror'`); err != nil {
		t.Fatal(err)
	}
	seedCertJobRowForTaskMonitor(t, "lb_local", "local.example.com", "queued")

	visible := func() map[string]bool {
		out := map[string]bool{}
		rows, _ := collectCertJobRows()
		for _, row := range rows {
			out[strings.TrimPrefix(row.Name, "ACME 签发 · ")] = true
		}
		return out
	}

	// 主节点：镜像行是历史同步残留（promote 后归本节点），必须可见。
	if _, err := db.DB.Exec(`UPDATE global_config SET is_master=1 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	if got := visible(); !got["mirror.example.com"] {
		t.Fatalf("主节点隐藏了从主节点同步行（promote 后永久不可见）: %v", got)
	}
	// 从节点：镜像行非本节点签发任务，保持隐藏。
	if _, err := db.DB.Exec(`UPDATE global_config SET is_master=0 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	got := visible()
	if got["mirror.example.com"] {
		t.Fatalf("从节点应隐藏镜像行: %v", got)
	}
	if !got["local.example.com"] {
		t.Fatalf("从节点不应隐藏本节点任务行: %v", got)
	}
}

// TriggerTaskAsync 统一错误分类——成功记「触发」；ErrAlreadyRunning/
// ErrTaskSkipped 静默（非故障）；其它错误记「触发失败」。
func TestTriggerTaskAsync_errorClassification(t *testing.T) {
	te := newWireTestEngine(t)
	for _, d := range []struct {
		id  string
		err error
	}{
		{"probe-ok", nil},
		{"probe-skip", taskengine.ErrTaskSkipped},
		{"probe-fail", errors.New("注入失败")},
	} {
		errValue := d.err
		if err := te.Register(taskengine.Descriptor{ID: d.id, Family: "probe", Name: d.id,
			Kind: taskengine.KindOneshot, RunsOn: taskengine.RoleAny,
			Run: func(taskengine.RunContext) error { return errValue }}); err != nil {
			t.Fatal(err)
		}
	}

	TriggerTaskAsync(te, "probe-ok", TriggerAuditContext{Operator: "tester", Family: "任务监控", Name: "probe-ok"})
	waitForCond(t, 2*time.Second, func() bool { return auditCount(t, "触发") == 1 })
	TriggerTaskAsync(te, "probe-skip", TriggerAuditContext{Operator: "tester", Family: "任务监控", Name: "probe-skip"})
	waitForCond(t, 2*time.Second, func() bool {
		lr := te.LatestRun("probe-skip")
		return lr != nil && lr.Status == "skipped"
	})
	TriggerTaskAsync(te, "probe-fail", TriggerAuditContext{Operator: "tester", Family: "任务监控", Name: "probe-fail"})
	waitForCond(t, 2*time.Second, func() bool { return auditCount(t, "触发失败") == 1 })

	if got := auditCount(t, "触发"); got != 1 {
		t.Errorf("“触发”审计=%d want 1（仅成功触发一次）", got)
	}
	if got := auditCount(t, "触发失败"); got != 1 {
		t.Errorf("“触发失败”审计=%d want 1（skipped 属非故障放弃，不得补偿记账）", got)
	}
}

// 并发触发同一任务时，只有 CAS 胜者成功——「触发」审计必须只在
// Trigger 成功后记录（败者不得留孤儿审计行）。
func TestTriggerTaskAsync_concurrentOnlyWinnerAudits(t *testing.T) {
	te := newWireTestEngine(t)
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	if err := te.Register(taskengine.Descriptor{ID: "probe-concurrent", Family: "probe", Name: "并发探针",
		Kind: taskengine.KindOneshot, RunsOn: taskengine.RoleAny,
		Run: func(taskengine.RunContext) error {
			select {
			case entered <- struct{}{}:
			default:
			}
			<-release
			return nil
		}}); err != nil {
		t.Fatal(err)
	}
	before := auditCount(t, "触发")
	TriggerTaskAsync(te, "probe-concurrent", TriggerAuditContext{Operator: "tester", Family: "任务监控", Name: "并发探针"})
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("胜者优先进入 Run")
	}
	TriggerTaskAsync(te, "probe-concurrent", TriggerAuditContext{Operator: "tester", Family: "任务监控", Name: "并发探针"})
	close(release)
	waitForCond(t, 2*time.Second, func() bool {
		lr := te.LatestRun("probe-concurrent")
		return lr != nil && lr.Status == "success" && auditCount(t, "触发")-before == 1
	})

	var runs int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM task_runs WHERE task_id='probe-concurrent' AND trigger='manual'`).Scan(&runs); err != nil {
		t.Fatal(err)
	}
	if got := auditCount(t, "触发") - before; got != runs || got != 1 {
		t.Fatalf("并发触发“触发”审计=%d, manual task_runs=%d（want 各 1：败者不得留孤儿审计）", got, runs)
	}
}
