package main

import (
	"flag"
	"fmt"
	"os"

	"lazy-balancer-v2/internal/config"
	"lazy-balancer-v2/internal/services"
)

// 容器启动桥：entrypoint 在回放 last-good 之前调用
// `lazy-balancer --restore-ram-projections`，把上一轮密封保存的名单投影解回内存盘
// （见 services/lazysoft_projection_snapshot.go）。本命令与 --healthcheck 同样只认
// 首个参数，不初始化数据库、不启动任何服务，只读数据目录里的快照。

// restoreProjectionsRequested 判断是否以启动桥模式启动。
func restoreProjectionsRequested(args []string) bool {
	return len(args) > 1 && args[1] == "--restore-ram-projections"
}

// runRestoreProjections 返回进程退出码：0=完成（没有快照即无事可做），1=失败。
// 配置读取与正式启动同一入口，data_dir 的派生规则因此一致。
func runRestoreProjections(args []string) int {
	flags := flag.NewFlagSet("restore-ram-projections", flag.ContinueOnError)
	configPath := flags.String("config", "", "Config file path")
	if err := flags.Parse(args[2:]); err != nil {
		fmt.Fprintf(os.Stderr, "restore-ram-projections: %v\n", err)
		return 1
	}
	cfg, _ := config.LoadCollectWarnings(*configPath)
	services.ConfigureWafDirs(cfg.DataDir)
	// 解快照要取授权声明里的内容密钥，授权验签依赖云端签名公钥——与正式启动同一读取口。
	services.ConfigureLazySoftCloud(cfg.LazySoftCloudURL, cfg.LazySoftPublicKeyB64)
	restored, err := services.RestoreSealedProjectionsForBoot(cfg.DataDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "restore-ram-projections: %v\n", err)
		return 1
	}
	fmt.Printf("restore-ram-projections: restored %d projection file(s) into %s\n", restored, services.SealedIPListDir())
	return 0
}
