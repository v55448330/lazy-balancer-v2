package services

// 库更新空轮留痕、宿主日志镜像与巡检取消边界的行为钉测。

import (
	"context"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/taskengine"
)

func p3w321ReadTaskLog(taskID string) string {
	data, err := os.ReadFile(taskengine.TaskLogPath(taskID))
	if err != nil {
		return ""
	}
	return string(data)
}

func p3w321CountUserAction(username, action string) (int, string, string) {
	var count int
	var firstResource, firstDetail string
	rows, err := db.AuditDB.Query(`SELECT action, COALESCE(resource,''), COALESCE(detail,'') FROM audit_log WHERE username=?`, username)
	if err != nil {
		return -1, "", err.Error()
	}
	defer rows.Close()
	for rows.Next() {
		var a, r, d string
		if err := rows.Scan(&a, &r, &d); err != nil {
			return -1, "", err.Error()
		}
		if a == action {
			count++
			if count == 1 {
				firstResource, firstDetail = r, d
			}
		}
	}
	return count, firstResource, firstDetail
}

// 对照：合并任务有开启库时会走库执行体路径。
func TestLibraryEnabledManualRunLeavesTrace(t *testing.T) {
	setupIsolatedDB(t)
	ensureSecurityLibraryFamilies()
	t.Cleanup(func() { wireSecurityLibraryFamilies(); takeManualLibraryTarget() })
	takeManualLibraryTarget()

	registerSecurityLibraryFamilies([]securityLibraryFamily{{
		id:       "crs",
		enabled:  func() bool { return true },
		nextSlot: func() time.Time { return time.Time{} },
		run: func(rc taskengine.RunContext) error {
			RecordAuditLog(rc.Operator, "更新", "规则与情报库更新", libUpdateNothingDueDetail(rc.Trigger), "")
			return nil
		},
	}})

	err := runSecurityLibraryUpdateTask(taskengine.RunContext{
		Ctx: context.Background(), Trigger: "manual", Operator: "ctrl-lib-op",
	})
	if err != nil {
		t.Fatalf("开启库手动轮返回错误: %v", err)
	}
	n, _, _ := p3w321CountUserAction("ctrl-lib-op", "更新")
	if n != 1 {
		t.Fatalf("开启库手动轮更新记录数=%d, want 1", n)
	}
}

// 目标：四个自动更新开关全关时，任务页手动运行成功结束也必须恰留一条「无到期源」自记记录，
// 且引擎成功回调不得重复补记。
func TestLibraryEmptyManualRunLeavesTrace(t *testing.T) {
	setupIsolatedDB(t)
	ensureSecurityLibraryFamilies()
	t.Cleanup(func() { wireSecurityLibraryFamilies(); takeManualLibraryTarget() })
	takeManualLibraryTarget()
	wireSecurityLibraryFamilies()
	seedSecurityLibrarySwitches(t, nil)
	if securityLibraryAnyEnabled() {
		t.Fatal("前置条件失败：四个库自动更新开关应全部关闭")
	}

	const operator = "ops-lib-admin"
	runErr := runSecurityLibraryUpdateTask(taskengine.RunContext{
		Ctx: context.Background(), Trigger: "manual", Operator: operator,
	})
	RecordTaskTriggerResult(SecurityLibraryUpdateTaskID, TriggerAuditContext{
		Operator: operator, Family: "任务监控", Name: "规则与情报库更新",
	}, runErr)

	if runErr != nil {
		t.Fatalf("零到期源手动轮应成功结束（不改终态）, got %v", runErr)
	}
	var total int
	if err := db.AuditDB.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE username=?`, operator).Scan(&total); err != nil {
		t.Fatalf("查询操作人记录失败: %v", err)
	}
	n, resource, detail := p3w321CountUserAction(operator, "更新")
	if total != 1 || n != 1 || resource != "规则情报库" || !strings.Contains(detail, "无到期源") {
		t.Fatalf("零到期源手动轮自记不符: 总行数=%d 更新行数=%d resource=%q detail=%q，want 恰 1 行且 resource=规则情报库、detail 含无到期源",
			total, n, resource, detail)
	}
}

// 对照：INFO 行照旧同时进入库自身日志与合并宿主日志。
func TestCrawlerInfoLogReachesHostTask(t *testing.T) {
	setupIsolatedDB(t)
	newTaskLogDir(t)
	TaskLogfContext(context.Background(), CrawlerTaskID, "summary", "本轮完成 %d 项", 4)
	if own := p3w321ReadTaskLog(CrawlerTaskID); !strings.Contains(own, "本轮完成 4 项") {
		t.Fatalf("爬虫自身日志缺少 INFO 行: %q", own)
	}
	if host := p3w321ReadTaskLog(SecurityLibraryUpdateTaskID); !strings.Contains(host, "本轮完成 4 项") || !strings.Contains(host, CrawlerTaskID+".summary") {
		t.Fatalf("宿主日志缺少 INFO 镜像行: %q", host)
	}
}

// 目标：WARN 行同样同时进入库自身日志与合并宿主日志。
func TestCrawlerWarnLogReachesHostTask(t *testing.T) {
	setupIsolatedDB(t)
	newTaskLogDir(t)
	TaskLogfWarnContext(context.Background(), CrawlerTaskID, "retry", "下载源重试状态码=%d", 503)
	if own := p3w321ReadTaskLog(CrawlerTaskID); !strings.Contains(own, "下载源重试状态码=503") {
		t.Fatalf("爬虫自身日志缺少 WARN 行: %q", own)
	}
	host := p3w321ReadTaskLog(SecurityLibraryUpdateTaskID)
	if !strings.Contains(host, "下载源重试状态码=503") || !strings.Contains(host, CrawlerTaskID+".retry") || !strings.Contains(host, "[WARN]") {
		t.Fatalf("宿主日志缺少 WARN 镜像行（任务监控日志弹框将看不到重试告警）: %q", host)
	}
}

// 对照：ctx 存活时节拍执行参数刷新与清扫，步骤包装器同步等快步骤完成。
func TestRuntimePatrolActiveContextRunsSteps(t *testing.T) {
	newTaskLogDir(t)
	freezeRuntimePatrolClock(t)
	counts := stubRuntimePatrolSteps(t)
	runtimePatrolRearm()

	if err := runtimePatrolTick(context.Background()); err != nil {
		t.Fatalf("存活 ctx 节拍返回错误: %v", err)
	}
	directCalls := 0
	runWithStepTimeout(context.Background(), "probe", func(context.Context) { directCalls++ })
	if counts.refresh.Load() != 1 || counts.flush.Load() != 1 || directCalls != 1 {
		t.Fatalf("存活 ctx 子步骤执行次数异常: refresh=%d flush=%d direct=%d, want 1/1/1",
			counts.refresh.Load(), counts.flush.Load(), directCalls)
	}
}

// 目标：ctx 已取消时节拍与步骤包装器都不得再把工作体丢进未跟踪 goroutine 执行。
func TestRuntimePatrolCanceledContextSkipsSteps(t *testing.T) {
	newTaskLogDir(t)
	freezeRuntimePatrolClock(t)
	counts := stubRuntimePatrolSteps(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	runtimePatrolRearm()

	_ = runtimePatrolTick(ctx)
	var directCalls atomic.Int32
	runWithStepTimeout(ctx, "canceled-probe", func(context.Context) { directCalls.Add(1) })
	time.Sleep(100 * time.Millisecond)

	if r, f, d := counts.refresh.Load(), counts.flush.Load(), directCalls.Load(); r != 0 || f != 0 || d != 0 {
		t.Fatalf("ctx 取消后仍执行子步骤: refresh=%d flush=%d directFn=%d, want 全为 0（取消后不得派生写库 goroutine）", r, f, d)
	}
}
