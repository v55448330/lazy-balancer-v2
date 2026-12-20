package main

import (
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"lazy-balancer-v2/internal/services/appupgrade"
)

// 守护容器的 HEALTHCHECK：compose 以 exec 形式调用本子命令（零 shell，与主应用
// 的 lazy-balancer --healthcheck 同一约定，理由见 cmd/server/healthcheck.go）。
//
// 守护容器不提供面板 HTTP 口，不能继承镜像里主应用的探针——继承过来恒失败，
// docker ps 永久 unhealthy（2026-12-20 覆盖发布 v2.5.1-beta 后的本地部署实证：
// 探针连续失败 94 次、零输出，守护进程本身心跳正常）。
//
// 判定与主容器判运行形态同源（appupgrade.GuardianHeartbeatState）：守护心跳新鲜
// ⇔ 主容器会把自己判成 compose 形态。所以这里探的不是「进程还在」，而是
// 「守护还在履行主容器依赖它的那件事」。不健康的原因写到 stdout，docker inspect
// 的 Health.Log 直接可读。
//
// 退出码：0 健康；1 不健康；2 参数不合法（usage 到 stderr）。
const healthcheckUsage = "usage: lazy-balancer-updater healthcheck --root /path/to/app-upgrades"

func runHealthcheckArgs(args []string, stdout, stderr io.Writer, now time.Time) int {
	flags := flag.NewFlagSet("healthcheck", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	root := flags.String("root", "", "upgrade service root (DataDir/app-upgrades), shared with the app container")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || strings.TrimSpace(*root) == "" {
		fmt.Fprintln(stderr, healthcheckUsage)
		return 2
	}
	state, age := appupgrade.GuardianHeartbeatState(*root, now)
	switch state {
	case appupgrade.HeartbeatFresh:
		fmt.Fprintf(stdout, "guardian heartbeat fresh (age %s)\n", age.Round(time.Second))
		return 0
	case appupgrade.HeartbeatMissing:
		fmt.Fprintf(stdout, "guardian heartbeat missing (nothing written under %s)\n", *root)
	case appupgrade.HeartbeatUnparseable:
		fmt.Fprintf(stdout, "guardian heartbeat unparseable (%s)\n", appupgrade.GuardianHeartbeatPath(*root))
	case appupgrade.HeartbeatStale:
		fmt.Fprintf(stdout, "guardian heartbeat stale (age %s)\n", age.Round(time.Second))
	case appupgrade.HeartbeatFuture:
		fmt.Fprintf(stdout, "guardian heartbeat future (%s ahead of local clock)\n", (-age).Round(time.Second))
	}
	return 1
}
