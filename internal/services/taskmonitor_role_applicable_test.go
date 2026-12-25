package services

// 任务视图的角色适用性由服务端派生：从节点上 master-only 族照常展示调度
// 开关与下次执行会误导排障（永不投递），视图需要「仅主节点运行」的显性结论。

import (
	"strings"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/taskengine"
)

func TestCollectEngineFamilies_roleApplicability(t *testing.T) {
	te := newWireTestEngine(t)
	// 四个规则 / 情报库合并为一个排程任务（RunsOn=RoleMasterOnly 不变）；
	// 授权到期检查已并入运行态巡检（强制安全任务，两种角色都运行）；证书到期两步
	// 挂仅主节点的证书签发泵（巡检内部本就只有主节点投递告警）。
	masterOnly := []string{SecurityLibraryUpdateTaskID, "cloud-backup", "autoban", "auto-backup"}
	roleAny := []string{"cluster-sync", RuntimeConfigRefreshTaskID, securityEventsIngestionTaskID}

	check := func(wantApplicable bool, label string) {
		t.Helper()
		rows := collectEngineFamilies(te)
		for _, id := range masterOnly {
			ti := findTaskInfo(t, rows, id)
			if ti.RoleApplicable != wantApplicable {
				t.Fatalf("%s: %s RoleApplicable=%v, want %v", label, id, ti.RoleApplicable, wantApplicable)
			}
		}
		for _, id := range roleAny {
			ti := findTaskInfo(t, rows, id)
			if !ti.RoleApplicable {
				t.Fatalf("%s: %s（RoleAny）RoleApplicable=false", label, id)
			}
		}
	}

	te.SetRole(true)
	check(true, "主节点")
	te.SetRole(false)
	check(false, "从节点")
}

// Given 从节点（master-only 周期族 RoleApplicable=false）与其最近运行行。
// When 聚合任务视图。
// Then 不推算「下次执行」（该族永不投递，推算出的具体时间与角色不适用标注
// 自相矛盾）；主节点同形态照常推算。
func TestCollectEngineFamilies_masterOnlyNextRunAtGatedByRole(t *testing.T) {
	// 证书域不再有主节点专属的 Periodic 任务（到期两步已挂仅主节点的签发泵）后，
	// 视图侧的角色门钉测改用合成的主节点专属 Periodic 描述符（与下方 Triggerable 钉测同构）。
	setupIsolatedDB(t)
	te := taskengine.NewEngine(taskengine.Options{TickInterval: time.Hour})
	t.Cleanup(te.Stop)
	te.SetRole(true)
	const id = "master-only-periodic"
	mustRegisterTask(te, taskengine.Descriptor{
		ID: id, Family: "certificates", Name: "仅主节点周期钉测", Category: "证书",
		Kind: taskengine.KindPeriodic, RunsOn: taskengine.RoleMasterOnly,
		IntervalFn: func() time.Duration { return time.Hour },
		Run:        func(taskengine.RunContext) error { return nil },
	})
	// 视图的兜底推算只对 loop_on=true 的任务生效——合成引擎开启调度但不投递
	//（tick 间隔 1h，测试窗口内零执行）。
	te.StartLoop(id)
	if _, err := db.DB.Exec(`INSERT INTO task_runs (task_id, family, trigger, status, started_at)
		VALUES (?, 'cert', 'auto', 'success', ?)`, id, time.Now().In(CurrentLocation()).Format("2006-01-02 15:04:05")); err != nil {
		t.Fatal(err)
	}
	te.SetRole(true)
	master := findTaskInfo(t, collectEngineFamilies(te), id)
	if !master.RoleApplicable || master.NextRunAt == "" {
		t.Fatalf("主节点上周期任务应推算下次执行, RoleApplicable=%v NextRunAt=%q", master.RoleApplicable, master.NextRunAt)
	}
	te.SetRole(false)
	slave := findTaskInfo(t, collectEngineFamilies(te), id)
	if slave.RoleApplicable {
		t.Fatal("前置条件：从节点上 master-only 任务应不适用")
	}
	if slave.NextRunAt != "" {
		t.Fatalf("角色不适用任务不得推算下次执行（实际永不投递）, got %q", slave.NextRunAt)
	}
}

// Given 从节点 + 已武装的定时族（Scheduled）槽。定时族的「下次执行」来自
// NextSlotFn 纯读本地库（从节点的槽值由主端快照带入），与本机角色无关。
// When 聚合任务视图。
// Then 定时族同样受角色门约束——不得对永不投递的任务给出具体时刻（API 直读
// 消费者会据此排程；UI 的另行遮蔽不构成契约）；主节点同形态照常给出。
func TestCollectEngineFamilies_scheduledNextRunAtGatedByRole(t *testing.T) {
	te := newWireTestEngine(t)
	const id = SecurityLibraryUpdateTaskID
	// 只开威胁库：合并任务的槽就是威胁库的槽（其余库关闭，不参与）。
	closeOtherLibraries(t, "threat")
	if _, err := db.DB.Exec(`UPDATE global_config SET threat_auto_update=1 WHERE id=1`); err != nil {
		t.Fatalf("enable threat auto update: %v", err)
	}
	res, err := db.DB.Exec(`UPDATE security_threat_sources SET update_enabled=1, next_update='2999-01-02 00:00:00' WHERE name='ustc'`)
	if err != nil {
		t.Fatalf("seed threat slot: %v", err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		t.Fatalf("威胁源注册行未命中（affected=%d），夹具失效", n)
	}

	te.SetRole(true)
	master := findTaskInfo(t, collectEngineFamilies(te), id)
	if !master.RoleApplicable || master.NextRunAt == "" {
		t.Fatalf("主节点上定时任务应给出下次执行, RoleApplicable=%v NextRunAt=%q", master.RoleApplicable, master.NextRunAt)
	}
	te.SetRole(false)
	slave := findTaskInfo(t, collectEngineFamilies(te), id)
	if slave.RoleApplicable {
		t.Fatal("前置条件：从节点上 master-only 定时任务应不适用")
	}
	if slave.NextRunAt != "" {
		t.Fatalf("角色不适用定时任务不得给出下次执行（实际永不投递）, got %q", slave.NextRunAt)
	}
}

// Given 主节点 + 24h 周期任务的最近一轮在 3 天前（长时间停止后刚恢复调度）。
// When 聚合任务视图。
// Then 「下次执行」不得展示已过去的兜底推算时刻（会误导运维「该跑没跑」）；
// 兜底仅在推算值落在未来时采用。
func TestCollectEngineFamilies_periodicFallbackSkipsPastNextRun(t *testing.T) {
	// 同上：合成的主节点专属 Periodic 描述符（cert-scan 已挂仅主节点的证书签发泵，
	// 不再是该契约的载体）。
	setupIsolatedDB(t)
	te := taskengine.NewEngine(taskengine.Options{TickInterval: time.Hour})
	t.Cleanup(te.Stop)
	te.SetRole(true)
	const id = "master-only-periodic"
	mustRegisterTask(te, taskengine.Descriptor{
		ID: id, Family: "certificates", Name: "仅主节点周期钉测", Category: "证书",
		Kind: taskengine.KindPeriodic, RunsOn: taskengine.RoleMasterOnly,
		IntervalFn: func() time.Duration { return time.Hour },
		Run:        func(taskengine.RunContext) error { return nil },
	})
	// 同上：loop_on=true 但 tick 间隔 1h，测试窗口内零投递。
	te.StartLoop(id)
	past := time.Now().In(CurrentLocation()).Add(-72 * time.Hour).Format("2006-01-02 15:04:05")
	if _, err := db.DB.Exec(`INSERT INTO task_runs (task_id, family, trigger, status, started_at)
		VALUES (?, 'cert', 'auto', 'success', ?)`, id, past); err != nil {
		t.Fatal(err)
	}
	info := findTaskInfo(t, collectEngineFamilies(te), id)
	if info.NextRunAt != "" {
		t.Fatalf("最近一轮早于一个周期时不得展示过去的“下次执行”, got %q", info.NextRunAt)
	}
}

// 任务监控视图：本节点角色不允许运行的任务（如主节点上的 slave-only 任务）不得
// 暴露「运行」入口——Triggerable 必须与 RoleApplicable 合取。否则按钮可点但引擎
// 角色门恒拒，且拒绝哨兵文案方向相反（「仅允许在主节点执行」）。
func TestCollectEngineFamilies_TriggerableRequiresRoleApplicable(t *testing.T) {
	setupIsolatedDB(t)
	te := taskengine.NewEngine(taskengine.Options{TickInterval: time.Hour})
	t.Cleanup(te.Stop)
	te.SetRole(true) // 主节点角色
	next := func() time.Time { return time.Now().Add(time.Hour) }
	mustRegisterTask(te, taskengine.Descriptor{
		ID: "slave-only-view", Family: "notification",
		Name: "从节点专属任务视图钉测", Category: "通知",
		Kind: taskengine.KindScheduled, RunsOn: taskengine.RoleSlaveOnly,
		NextSlotFn: next, Run: func(taskengine.RunContext) error { return nil },
	})
	mustRegisterTask(te, taskengine.Descriptor{
		ID: "master-only-view", Family: "notification",
		Name: "主节点任务视图钉测", Category: "通知",
		Kind: taskengine.KindScheduled, RunsOn: taskengine.RoleMasterOnly,
		NextSlotFn: next, Run: func(taskengine.RunContext) error { return nil },
	})

	// Given 主节点：slave-only 任务角色不适用
	byID := map[string]TaskInfo{}
	for _, ti := range collectEngineFamilies(te) {
		byID[ti.ID] = ti
	}
	slaveOnly, ok := byID["slave-only-view"]
	if !ok {
		t.Fatal("slave-only-view 未出现在任务视图")
	}
	if slaveOnly.RoleApplicable {
		t.Fatal("主节点上 slave-only 任务 RoleApplicable 应为 false")
	}
	// Then 不得暴露「运行」入口
	if slaveOnly.Triggerable {
		t.Fatal("主节点上 slave-only 任务 Triggerable=true——按钮可点但角色门恒拒")
	}
	// 回归形状：角色适用的任务 Triggerable 不变
	if m := byID["master-only-view"]; !m.RoleApplicable || !m.Triggerable {
		t.Fatalf("主节点上 master-only 任务应可触发: role_applicable=%v triggerable=%v", m.RoleApplicable, m.Triggerable)
	}

	// When 角色翻转为从节点
	te.SetRole(false)
	for _, ti := range collectEngineFamilies(te) {
		switch ti.ID {
		case "slave-only-view":
			if !ti.Triggerable {
				t.Fatal("从节点上 slave-only 任务 Triggerable 应为 true")
			}
		case "master-only-view":
			if ti.Triggerable {
				t.Fatal("从节点上 master-only 任务 Triggerable 应为 false")
			}
		}
	}
}

// 同族：从节点上的证书签发行（仅主节点消费）同样不得暴露「运行」入口——
// RoleApplicable=false 的行 Triggerable 必须为 false，与引擎族同口径。
func TestCollectCertJobRows_slaveRoleNotTriggerable(t *testing.T) {
	setupIsolatedDB(t)
	if _, err := db.DB.Exec(`UPDATE global_config SET is_master=0 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	seedCertJobRowForTaskMonitor(t, "lb_tm_slave", "slave.example.com", "queued")

	rows, _ := collectCertJobRows()

	var found *TaskInfo
	for i := range rows {
		if strings.TrimPrefix(rows[i].Name, "ACME 签发 · ") == "slave.example.com" {
			found = &rows[i]
		}
	}
	if found == nil {
		t.Fatalf("从节点应仍可见证书行: %+v", rows)
	}
	if found.RoleApplicable {
		t.Fatal("从节点上证书行 RoleApplicable 应为 false")
	}
	if found.Triggerable {
		t.Fatal("从节点上证书行 Triggerable=true——与 RoleApplicable=false 矛盾")
	}
}
