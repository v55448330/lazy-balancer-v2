package services

import (
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/taskengine"
)

type libSlotTestEnv struct {
	te      *taskengine.Engine
	mu      *sync.Mutex
	ran     []string
	blockN  bool
	entered chan struct{}
	release chan struct{}
}

func (h *libSlotTestEnv) ranCopy() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.ran...)
}

func libSlotNewEnv(t *testing.T, blockFirst bool) *libSlotTestEnv {
	t.Helper()
	ensureSecurityLibraryFamilies()
	origFams := securityLibraryFamilies

	mu := &sync.Mutex{}
	ids := []string{"crs", "threat", "ip2region"}
	labels := map[string]string{"crs": "CRS规则库", "threat": "威胁情报库", "ip2region": "IP数据库"}
	h := &libSlotTestEnv{
		mu: mu, entered: make(chan struct{}), release: make(chan struct{}),
	}
	fams := make([]securityLibraryFamily, 0, len(ids))
	for _, id := range ids {
		fid := id
		fams = append(fams, securityLibraryFamily{
			id: fid, enabled: func() bool { return true }, enabledState: func() (bool, bool) { return true, true },
			nextSlot: func() time.Time { return time.Now().Add(time.Hour) },
			run: func(rc taskengine.RunContext) error {
				mu.Lock()
				h.ran = append(h.ran, fid)
				block := h.blockN
				h.blockN = false
				mu.Unlock()
				if block {
					close(h.entered)
					select {
					case <-h.release:
					case <-rc.Ctx.Done():
					}
				}
				RecordAuditLog(rc.Operator, "更新", labels[fid], AuditRawDetail("library manual update"), "")
				return nil
			},
		})
	}
	registerSecurityLibraryFamilies(fams)

	setupIsolatedDB(t)
	oldLogDir := taskengine.LogDir()
	taskengine.SetLogDir(t.TempDir())
	t.Cleanup(func() { taskengine.SetLogDir(oldLogDir) })

	manualLibraryTarget.Lock()
	manualLibraryTarget.id = ""
	manualLibraryTarget.Unlock()

	te := taskengine.NewEngine(taskengine.Options{TickInterval: time.Hour})
	te.SetRole(true)
	if err := te.Register(taskengine.Descriptor{
		ID: SecurityLibraryUpdateTaskID, Family: "security", Name: "规则与情报库更新",
		Kind: taskengine.KindOneshot, RunsOn: taskengine.RoleMasterOnly,
		Run: runSecurityLibraryUpdateTask,
	}); err != nil {
		t.Fatal(err)
	}
	h.te = te
	if blockFirst {
		h.blockN = true
	}
	t.Cleanup(func() {
		te.Stop()
		registerSecurityLibraryFamilies(origFams)
		manualLibraryTarget.Lock()
		manualLibraryTarget.id = ""
		manualLibraryTarget.Unlock()
	})
	return h
}

func libSlotWaitIdle(t *testing.T, te *taskengine.Engine) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if !te.IsTaskInFlight(SecurityLibraryUpdateTaskID) {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("security library update task still in flight after 5s")
}

func libSlotUpdateResources(t *testing.T) []string {
	t.Helper()
	rows, err := db.AuditDB.Query(`SELECT resource FROM audit_log WHERE action='更新' ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var r string
		if err := rows.Scan(&r); err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

func TestLibraryUpdateTargetSlot_RejectedAdmissionDoesNotHijackNextManualRun(t *testing.T) {
	// Given 三个库全部开启；调度被暂停（配置导入排空窗口），单库立即更新 admission 被拒。
	h := libSlotNewEnv(t, false)
	h.te.PauseScheduling()
	if err := RequestManualLibraryUpdate("crs"); err != nil {
		t.Fatal(err)
	}
	errTrig := TriggerTaskAsync(h.te, SecurityLibraryUpdateTaskID, TriggerAuditContext{
		Operator: "alice", Family: "CRS规则库", Name: "CRS 更新",
	})
	if errTrig == nil {
		t.Fatal("expected paused scheduling to reject trigger")
	}
	h.te.ResumeScheduling()

	// When 之后管理员在任务监控点击通用「运行」（手动触发合并任务，未指定单库）。
	errGeneric := TriggerTaskAsync(h.te, SecurityLibraryUpdateTaskID, TriggerAuditContext{
		Operator: "bob", Family: "任务监控", Name: "规则与情报库更新",
	})
	if errGeneric != nil {
		t.Fatalf("generic manual trigger after resume failed: %v", errGeneric)
	}
	libSlotWaitIdle(t, h.te)

	// Then 通用运行更新全部开启的库，而不是只跑被拒请求残留的 crs。
	got := h.ranCopy()
	slices.Sort(got)
	want := []string{"crs", "ip2region", "threat"}
	if !slices.Equal(got, want) {
		t.Fatalf("generic manual run executed %v, want all enabled libraries %v (rejected admission leaked stale target slot)", got, want)
	}
}

func TestLibraryUpdateTargetSlot_ConcurrentSingleLibraryTriggersRunAcceptedTarget(t *testing.T) {
	// Given 两个请求在 IsTaskInFlight=false 预检窗口内先后登记 crs（A）与 threat（B，覆盖了槽位）。
	h := libSlotNewEnv(t, true)
	if h.te.IsTaskInFlight(SecurityLibraryUpdateTaskID) {
		t.Fatal("precheck unexpectedly in flight")
	}
	if err := RequestManualLibraryUpdate("crs"); err != nil {
		t.Fatal(err)
	}
	if err := RequestManualLibraryUpdate("threat"); err != nil {
		t.Fatal(err)
	}

	// When A 先赢得引擎 admission（返回 200 对应 crs），B 随后被单飞 CAS 拒绝。
	errA := TriggerTaskAsync(h.te, SecurityLibraryUpdateTaskID, TriggerAuditContext{
		Operator: "alice", Family: "CRS规则库", Name: "CRS 更新",
	})
	if errA != nil {
		t.Fatalf("A trigger should be accepted: %v", errA)
	}
	<-h.entered
	errB := TriggerTaskAsync(h.te, SecurityLibraryUpdateTaskID, TriggerAuditContext{
		Operator: "bob", Family: "威胁情报库", Name: "威胁情报库更新",
	})
	close(h.release)
	libSlotWaitIdle(t, h.te)
	if !errors.Is(errB, taskengine.ErrAlreadyRunning) {
		t.Fatalf("B trigger expected ErrAlreadyRunning, got %v", errB)
	}
	firstRan := h.ranCopy()
	auditRes := libSlotUpdateResources(t)

	// Then 被受理的 A（回执与触发审计均为 CRS）实际更新 crs，审计记录的也是 CRS 规则库，而非被拒 B 的 threat。
	if !slices.Equal(firstRan, []string{"crs"}) {
		t.Errorf("accepted A(crs) run executed %v, want [crs] (must run the target of the admitted trigger)", firstRan)
	}
	if !slices.Equal(auditRes, []string{"CRS规则库"}) {
		t.Errorf("library update audit resources after A accepted = %v, want [CRS规则库] (audit must name actual target library)", auditRes)
	}
}

func TestLibraryUpdateTargetSlot_CASLoserLateRegistrationLeavesNoResidue(t *testing.T) {
	// Given A 登记 crs 并已通过引擎 admission 开始执行；B 的预检后延迟写入随后才落地。
	h := libSlotNewEnv(t, true)
	if err := RequestManualLibraryUpdate("crs"); err != nil {
		t.Fatal(err)
	}
	errA := TriggerTaskAsync(h.te, SecurityLibraryUpdateTaskID, TriggerAuditContext{
		Operator: "alice", Family: "CRS规则库", Name: "CRS 更新",
	})
	if errA != nil {
		t.Fatalf("A trigger failed: %v", errA)
	}
	<-h.entered

	// When B 在 A 运行期间登记 threat 并触发（被引擎以 ErrAlreadyRunning 拒绝）。
	if err := RequestManualLibraryUpdate("threat"); err != nil {
		t.Fatal(err)
	}
	errB := TriggerTaskAsync(h.te, SecurityLibraryUpdateTaskID, TriggerAuditContext{
		Operator: "bob", Family: "威胁情报库", Name: "威胁情报库更新",
	})
	close(h.release)
	libSlotWaitIdle(t, h.te)
	if !errors.Is(errB, taskengine.ErrAlreadyRunning) {
		t.Fatalf("B expected ErrAlreadyRunning, got %v", errB)
	}

	// 随后另一管理员点击通用「运行」。
	h.mu.Lock()
	h.ran = nil
	h.mu.Unlock()
	if _, err := db.AuditDB.Exec(`DELETE FROM audit_log`); err != nil {
		t.Fatal(err)
	}
	if err := TriggerTaskAsync(h.te, SecurityLibraryUpdateTaskID, TriggerAuditContext{
		Operator: "carol", Family: "任务监控", Name: "规则与情报库更新",
	}); err != nil {
		t.Fatal(err)
	}
	libSlotWaitIdle(t, h.te)

	// Then B 被拒留下的残留目标不得劫持下一次通用手动运行（仍更新全部开启库，审计覆盖全部库）。
	nextRan := h.ranCopy()
	slices.Sort(nextRan)
	want := []string{"crs", "ip2region", "threat"}
	if !slices.Equal(nextRan, want) {
		t.Errorf("generic manual run after CAS-loser B executed %v, want all enabled %v (B rejected trigger leaked target)", nextRan, want)
	}
	if got := len(libSlotUpdateResources(t)); got != 3 {
		t.Errorf("audit update rows for generic manual run = %d, want 3 (one per actually updated library)", got)
	}
}
