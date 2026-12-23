package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 面板进程里由叠加层登记的装配钩子，只在确认进入相应形态后执行：
//   - 能力装配钩子：flag 解析成功之后、启动桥进入桥接逻辑之前，各执行一次；
//   - 长驻装配钩子：只有长驻服务形态执行——-init 只初始化数据库，不启动任何
//     属于常驻面板的监听。
//
// --healthcheck 与 flag 解析失败（--help、未知参数）两组钩子都不执行。
// 短命调用形态与常驻面板共用数据卷，钩子里若启动监听会在进程退出后留下失联的
// socket 文件，常驻面板的同名监听就此不可达。

// hookCounters 登记两组计数钩子，并在用例结束后恢复钩子表（不泄漏到同包其它用例）。
func hookCounters(t *testing.T) (bootstrap, longRun *int) {
	t.Helper()
	bootstrap, longRun = new(int), new(int)
	prevBootstrap, prevLongRun := runBootstrapHooks, longRunStartHooks
	t.Cleanup(func() {
		runBootstrapHooks, longRunStartHooks = prevBootstrap, prevLongRun
	})
	runBootstrapHooks = append(runBootstrapHooks, func() { *bootstrap++ })
	longRunStartHooks = append(longRunStartHooks, func() { *longRun++ })
	return bootstrap, longRun
}

func TestRunAfterFlagParse_initOnlyRunsBootstrapHooksAlone(t *testing.T) {
	// Given 两组钩子各一个
	bootstrap, longRun := hookCounters(t)

	// When flag 解析完成且本次调用只初始化数据库
	runAfterFlagParse(true)

	// Then 只装配能力，不启动长驻监听
	if *bootstrap != 1 || *longRun != 0 {
		t.Fatalf("-init 形态钩子次数 bootstrap=%d longRun=%d, want 1/0", *bootstrap, *longRun)
	}
}

func TestRunAfterFlagParse_serveRunsBootstrapBeforeLongRunHooks(t *testing.T) {
	// Given 记录执行顺序
	var order []string
	prevBootstrap, prevLongRun := runBootstrapHooks, longRunStartHooks
	t.Cleanup(func() {
		runBootstrapHooks, longRunStartHooks = prevBootstrap, prevLongRun
	})
	runBootstrapHooks = append(runBootstrapHooks, func() { order = append(order, "bootstrap") })
	longRunStartHooks = append(longRunStartHooks, func() { order = append(order, "longRun") })

	// When flag 解析完成并进入长驻服务形态
	runAfterFlagParse(false)

	// Then 两组各执行一次，能力装配先于长驻装配（长驻装配依赖已装配的能力）
	if got := strings.Join(order, ","); got != "bootstrap,longRun" {
		t.Fatalf("hook order = %q, want bootstrap,longRun", got)
	}
}

func TestRunMain_healthcheckRunsNoHooks(t *testing.T) {
	// Given
	bootstrap, longRun := hookCounters(t)

	// When
	code := runMain(
		[]string{"lazy-balancer", "--healthcheck", "-config", "/missing/config.yaml"},
		func() int { return 1 },
		func() error {
			t.Fatal("healthcheck entered normal startup")
			return nil
		},
	)

	// Then
	if code != 1 {
		t.Fatalf("exit=%d, want healthcheck exit 1", code)
	}
	if *bootstrap != 0 || *longRun != 0 {
		t.Fatalf("healthcheck ran hooks bootstrap=%d longRun=%d, want 0/0", *bootstrap, *longRun)
	}
}

func TestRunMain_restoreRunsBootstrapHooksAlone(t *testing.T) {
	// Given 没有快照的启动桥（无事可做、退出 0）
	dataDir := t.TempDir()
	configPath := restoreBridgeConfigFile(t, dataDir)
	bootstrap, longRun := hookCounters(t)

	// When
	code := runMain(
		[]string{"lazy-balancer", "--restore-ram-projections", "-config", configPath},
		func() int {
			t.Fatal("启动桥不得进入健康检查")
			return 1
		},
		func() error {
			t.Fatal("启动桥不得进入正常启动")
			return nil
		},
	)

	// Then 启动桥要取授权声明里的内容密钥（能力已装配），但不得启动常驻监听
	if code != 0 {
		t.Fatalf("exit=%d, want 0", code)
	}
	if *bootstrap != 1 || *longRun != 0 {
		t.Fatalf("restore bridge ran hooks bootstrap=%d longRun=%d, want 1/0", *bootstrap, *longRun)
	}
}

// runMainWithHookProbe 在子进程里以真实 main() 跑一次给定参数：两组钩子各换成
// 「写标记文件」的探针，返回退出码、输出与两组钩子是否被执行。
func runMainWithHookProbe(t *testing.T, dir string, args ...string) (code int, output string, bootstrapRan, longRunRan bool) {
	t.Helper()
	probe := filepath.Join(dir, "hook-probe")
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestMainHelperProcess$")
	command.Env = append(os.Environ(),
		"LAZY_BALANCER_MAIN_HELPER=1",
		"LAZY_BALANCER_TEST_HOOK_PROBE="+probe,
		"LAZY_BALANCER_TEST_ARGS="+strings.Join(args, hookProbeArgSep),
	)
	raw, err := command.CombinedOutput()
	output = string(raw)
	if err == nil {
		return 0, output, fileExists(probe + ".bootstrap"), fileExists(probe + ".longrun")
	}
	var exitError *exec.ExitError
	if !errors.As(err, &exitError) {
		t.Fatalf("run %q: %v\n%s", args, err, output)
	}
	return exitError.ExitCode(), output, fileExists(probe + ".bootstrap"), fileExists(probe + ".longrun")
}

// hookProbeArgSep 隔开透传给子进程的参数（参数本身可能含空格，不能用空白切分）。
const hookProbeArgSep = "\x1f"

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func TestRunMain_unknownFlagRunsNoHooks(t *testing.T) {
	// Given / When 容器里一次很自然的 --version（flag 包不认识，解析即退出 2）
	code, output, bootstrapRan, longRunRan := runMainWithHookProbe(t, t.TempDir(), "--version")

	// Then 任何装配钩子都没执行
	if code != 2 {
		t.Fatalf("exit=%d, want 2 (flag parse failure)\n%s", code, output)
	}
	if bootstrapRan || longRunRan {
		t.Fatalf("unknown flag ran hooks bootstrap=%v longRun=%v, want none\n%s", bootstrapRan, longRunRan, output)
	}
}

func TestRunMain_helpRunsNoHooks(t *testing.T) {
	// Given / When
	code, output, bootstrapRan, longRunRan := runMainWithHookProbe(t, t.TempDir(), "-h")

	// Then
	if code != 0 {
		t.Fatalf("exit=%d, want 0 (usage)\n%s", code, output)
	}
	if bootstrapRan || longRunRan {
		t.Fatalf("help ran hooks bootstrap=%v longRun=%v, want none\n%s", bootstrapRan, longRunRan, output)
	}
}

func TestRunMain_initOnlyRunsBootstrapHooksAlone(t *testing.T) {
	// Given 一次真实的 -init（独立数据目录）
	dataDir := t.TempDir()
	configPath := restoreBridgeConfigFile(t, dataDir)

	// When
	code, output, bootstrapRan, longRunRan := runMainWithHookProbe(t, t.TempDir(), "-init", "-config", configPath)

	// Then 数据库初始化完成；能力已装配；长驻监听没有启动
	if code != 0 {
		t.Fatalf("exit=%d, want 0\n%s", code, output)
	}
	if !strings.Contains(output, "Database initialized successfully") {
		t.Fatalf("output missing init completion:\n%s", output)
	}
	if !bootstrapRan {
		t.Fatalf("-init did not run bootstrap hooks\n%s", output)
	}
	if longRunRan {
		t.Fatalf("-init started long-running services (would clobber the running panel's sockets)\n%s", output)
	}
}
