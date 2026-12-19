package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// restoreBridgeConfigFile 写一份只指定 data_dir 的配置文件（面板配置文件是 JSON）。
func restoreBridgeConfigFile(t *testing.T, dataDir string) string {
	t.Helper()
	configPath := filepath.Join(dataDir, "config.json")
	raw, err := json.Marshal(map[string]any{"data_dir": dataDir})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return configPath
}

// 启动桥子命令：entrypoint 在回放 last-good 之前调用，只读数据目录里的密文快照并解回
// 内存盘；不进入正常启动（不装配数据库与服务），与 --healthcheck 同样只认首个参数。
func TestRunMain_restoreProjectionsBypassesServiceStartup(t *testing.T) {
	dataDir := t.TempDir()
	configPath := restoreBridgeConfigFile(t, dataDir)
	serveCalled := false
	code := runMain(
		[]string{"lazy-balancer", "--restore-ram-projections", "-config", configPath},
		func() int {
			t.Fatal("启动桥不得进入健康检查")
			return 1
		},
		func() error {
			serveCalled = true
			return nil
		},
	)
	if code != 0 || serveCalled {
		t.Fatalf("没有快照的启动桥应无事可做并退出 0：exit=%d serveCalled=%v", code, serveCalled)
	}
}

// 快照解不开（这里是没有内容密钥的构建）必须以非零退出码如实上报，由 entrypoint 留痕。
func TestRunMain_restoreProjectionsReportsFailure(t *testing.T) {
	dataDir := t.TempDir()
	configPath := restoreBridgeConfigFile(t, dataDir)
	if err := os.WriteFile(filepath.Join(dataDir, "lazysoft-ip-projections.seal"), []byte("not-a-sealed-snapshot"), 0o600); err != nil {
		t.Fatal(err)
	}
	code := runMain(
		[]string{"lazy-balancer", "--restore-ram-projections", "-config", configPath},
		func() int { return 0 },
		func() error {
			t.Fatal("启动桥不得进入正常启动")
			return nil
		},
	)
	if code != 1 {
		t.Fatalf("快照解不开应退出 1，实际 %d", code)
	}
}

// 容器启动桥的面板侧兜底：entrypoint 回放 last-good 之前会先解回内存盘投影，但「启动
// 渲染被拒、回退 last-good」与「entrypoint 未能回放（慢启动）」两种形态下，面板自己
// 也必须在首个渲染之前把投影解回内存盘——否则引用商业地址库的名单缺文件，同一份
// 投影里用户自有的拒绝名单一并失效。位置约束：在 WAF 目录派生与云端签名公钥配置
// 之后（内存盘目录随之确定；解快照要取授权声明里的内容密钥，验签依赖签名公钥）、
// 在 BootSync（InitTaskEngine，内含首个渲染）之前。启动桥子命令同样先配签名公钥。
func TestStartup_restoresRAMProjectionsBeforeFirstRender(t *testing.T) {
	root := repoRootForVersionTest(t)
	src, err := os.ReadFile(filepath.Join(root, "cmd/server", "main.go"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	configure := strings.Index(text, "services.ConfigureWafDirs(cfg.DataDir)")
	signingKey := strings.Index(text, "services.ConfigureLazySoftCloud(cfg.LazySoftCloudURL, cfg.LazySoftPublicKeyB64)")
	reconcile := strings.Index(text, "services.ReconcileCommercialAddressStorageAtStartup(cfg.DataDir)")
	boot := strings.Index(text, "services.InitTaskEngine(")
	if configure < 0 || signingKey < 0 || reconcile < 0 || boot < 0 {
		t.Fatalf("启动序列缺关键调用：ConfigureWafDirs=%d ConfigureLazySoftCloud=%d ReconcileCommercialAddressStorageAtStartup=%d InitTaskEngine=%d", configure, signingKey, reconcile, boot)
	}
	if !(configure < signingKey && signingKey < reconcile && reconcile < boot) {
		t.Fatalf("顺序应为 WAF 目录派生 → 签名公钥配置 → 商业地址库启动对账 → BootSync：ConfigureWafDirs=%d ConfigureLazySoftCloud=%d Reconcile=%d InitTaskEngine=%d", configure, signingKey, reconcile, boot)
	}

	bridge, err := os.ReadFile(filepath.Join(root, "cmd/server", "restore_projections.go"))
	if err != nil {
		t.Fatal(err)
	}
	bridgeText := string(bridge)
	bridgeKey := strings.Index(bridgeText, "services.ConfigureLazySoftCloud(")
	bridgeRestore := strings.Index(bridgeText, "services.RestoreSealedProjectionsForBoot(")
	if bridgeKey < 0 || bridgeRestore < 0 || bridgeKey > bridgeRestore {
		t.Fatalf("启动桥子命令必须先配置签名公钥再解快照：ConfigureLazySoftCloud=%d Restore=%d", bridgeKey, bridgeRestore)
	}
}

func TestRestoreProjectionsRequested_onlyLeadingArgument(t *testing.T) {
	if !restoreProjectionsRequested([]string{"lazy-balancer", "--restore-ram-projections"}) {
		t.Fatal("首个参数是 --restore-ram-projections 时应进入启动桥")
	}
	if restoreProjectionsRequested([]string{"lazy-balancer", "-config", "--restore-ram-projections"}) {
		t.Fatal("非首位的同名参数不得进入启动桥")
	}
}
