package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/services/appupgrade"
)

// 失败键必须可被机器提取。守护循环把 apply 的失败写回 job 状态时，经 errors.As
// 取 *appupgrade.Error.Key；取不到就一律记成 updaterUnavailable。此前「请求不可
// 读」「状态与请求不符」这两条发生在首次状态转移之前的路径返回的是字符串前缀
// 错误（文本以键开头、但不是类型），运维在面板上看到的永远是「更新器不可用」，
// 而真实原因是这份升级请求本身坏了。

func malformedRequest(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "request.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestExecute_unreadableRequestCarriesTypedKey(t *testing.T) {
	var events []string
	err := execute(context.Background(), malformedRequest(t), "pub", dependenciesForTest(&fakeEngine{}, true, &events))
	var uerr *appupgrade.Error
	if !errors.As(err, &uerr) || uerr.Key != appupgrade.ErrorRequestInvalid {
		t.Fatalf("不可读的请求必须以类型化的 %s 失败，got %v (%T)", appupgrade.ErrorRequestInvalid, err, err)
	}
	if len(events) != 0 {
		t.Fatalf("读请求失败之前不得有任何副作用，events=%v", events)
	}
}

func TestExecute_statusIDMismatchCarriesTypedKey(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	path, pub := writeRequestForTest(t, private)
	// 同一目录里躺着一份别的 job 的状态：ID 与请求不符，apply 必须拒绝接手。
	if err := appupgrade.WriteStatus(filepath.Dir(path), appupgrade.Status{ID: strings.Repeat("2", 32), Stage: appupgrade.StageAwaitingUpdater, State: appupgrade.StateQueued}); err != nil {
		t.Fatal(err)
	}
	var events []string
	err = execute(context.Background(), path, pub, dependenciesForTest(&fakeEngine{}, true, &events))
	var uerr *appupgrade.Error
	if !errors.As(err, &uerr) || uerr.Key != appupgrade.ErrorRequestInvalid {
		t.Fatalf("状态与请求不符必须以类型化的 %s 失败，got %v (%T)", appupgrade.ErrorRequestInvalid, err, err)
	}
}

func TestPersistAbandonedFailure_recordsTheRealExecuteKey(t *testing.T) {
	// 用户可见契约：一个等更新器的 job，请求本身坏了 → status.json 的 error_key
	// 是真实原因 requestInvalid，不是兜底的 updaterUnavailable。
	root := t.TempDir()
	jobDir := seedJob(t, root, strings.Repeat("a", 32), appupgrade.StageAwaitingUpdater, appupgrade.StateQueued)
	var events []string
	applyErr := execute(context.Background(), filepath.Join(jobDir, "request.json"), "pub", dependenciesForTest(&fakeEngine{}, true, &events))
	if applyErr == nil {
		t.Fatal("缺失的请求文件必须让 apply 失败")
	}
	persistAbandonedFailure(jobDir, applyErr)
	status, err := appupgrade.ReadStatus(jobDir)
	if err != nil {
		t.Fatal(err)
	}
	if status.State != appupgrade.StateFailed || status.ErrorKey != appupgrade.ErrorRequestInvalid {
		t.Fatalf("job 应落为 failed/%s，got %s/%s", appupgrade.ErrorRequestInvalid, status.State, status.ErrorKey)
	}
	if status.Events[len(status.Events)-1].ErrorKey != appupgrade.ErrorRequestInvalid {
		t.Fatalf("事件序列的最后一条也要带真实原因键，events=%+v", status.Events)
	}
}

func TestUpgradeFailure_isTypedWithKeyOnlyText(t *testing.T) {
	err := upgradeFailure(appupgrade.ErrorUpdaterUnavailable)
	var uerr *appupgrade.Error
	if !errors.As(err, &uerr) || uerr.Key != appupgrade.ErrorUpdaterUnavailable {
		t.Fatalf("upgradeFailure 必须返回类型化失败，got %v (%T)", err, err)
	}
	if got := err.Error(); got != appupgrade.ErrorUpdaterUnavailable {
		t.Fatalf("无原因的失败文本应只有键，got %q", got)
	}
}

func TestFailureWithCause_isTypedAndKeepsTheChain(t *testing.T) {
	cause := errors.New("open request.json: permission denied")
	err := failureWithCause(appupgrade.ErrorDockerUnavailable, cause)
	var uerr *appupgrade.Error
	if !errors.As(err, &uerr) || uerr.Key != appupgrade.ErrorDockerUnavailable {
		t.Fatalf("failureWithCause 必须返回类型化失败，got %v (%T)", err, err)
	}
	if !errors.Is(err, cause) {
		t.Fatal("原因链必须保留：errors.Is 仍要能穿到原始错误")
	}
	// 面向管理员/状态的文本只有键（appupgrade.Error 的既定语义）。
	if got := err.Error(); got != appupgrade.ErrorDockerUnavailable {
		t.Fatalf("Error() 应只返回键，got %q", got)
	}
}

func TestDescribeFailure_operatorText(t *testing.T) {
	cause := errors.New("open request.json: permission denied")
	cases := []struct {
		name string
		err  error
		want string
	}{
		{"类型化带原因：键 + 原因，与旧字符串前缀形态逐字节相同", failureWithCause(appupgrade.ErrorDockerUnavailable, cause), appupgrade.ErrorDockerUnavailable + ": open request.json: permission denied"},
		{"类型化无原因：只有键", upgradeFailure(appupgrade.ErrorUpdaterUnavailable), appupgrade.ErrorUpdaterUnavailable},
		{"普通错误：原文", errors.New("host lock busy"), "host lock busy"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := describeFailure(tc.err); got != tc.want {
				t.Fatalf("运维输出=%q，want %q", got, tc.want)
			}
		})
	}
}
