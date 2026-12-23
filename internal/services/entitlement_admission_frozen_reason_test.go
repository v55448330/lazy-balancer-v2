package services

// 内容冻结轮次与手动触发同口径钉测：更新服务期到期（内容冻结）时，自动轮的
// 准入跳过原因必须与手动触发（license.contentUpdateExpired，内容更新已到期）
// 同一事实口径——不得写成「授权不包含该任务所需能力」把用户排查方向引向授权能力。

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/taskengine"
)

// Given 永久授权仍有效但更新服务已到期（内容冻结）。
// When 经执行准入包装器跑 rule-pack-update 自动轮。
// Then 返回 ErrTaskSkipped、任务体不执行，任务日志跳过原因为「内容更新服务已到期」
// 而非「授权不包含该任务所需能力」。
func TestEntitlementAdmission_frozenSkipNamesContentExpiry(t *testing.T) {
	setupIsolatedDB(t)
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1", frozen: true})
	if err := CheckTaskEntitlement(RulePackUpdateTaskID); !errors.Is(err, ErrLazySoftContentFrozen) {
		t.Fatalf("frozen admission error = %v, want ErrLazySoftContentFrozen", err)
	}

	dir := t.TempDir()
	oldDir := taskengine.LogDir()
	taskengine.SetLogDir(dir)
	t.Cleanup(func() { taskengine.SetLogDir(oldDir) })

	ran := false
	run := withEntitlementTaskAdmission(RulePackUpdateTaskID, func(taskengine.RunContext) error {
		ran = true
		return nil
	})
	if err := run(taskengine.RunContext{Ctx: context.Background()}); !errors.Is(err, taskengine.ErrTaskSkipped) {
		t.Fatalf("frozen round error = %v, want ErrTaskSkipped", err)
	}
	if ran {
		t.Fatal("frozen round must not run the task body")
	}

	raw, err := os.ReadFile(filepath.Join(dir, RulePackUpdateTaskID+".log"))
	if err != nil {
		t.Fatalf("read task log: %v", err)
	}
	log := string(raw)
	if !strings.Contains(log, "内容更新服务已到期") {
		t.Fatalf("frozen skip reason must name content expiry (与手动触发 license.contentUpdateExpired 同口径), got:\n%s", log)
	}
	if strings.Contains(log, "当前授权不包含该任务所需能力") {
		t.Fatalf("frozen skip must not be misattributed to missing entitlement, got:\n%s", log)
	}
}
