// lazy-balancer-updater is a host helper with three verbs. `apply` is the one-shot
// executor of a signed plan. `watch` is the compose guardian loop: it writes a
// heartbeat, picks up plans awaiting an updater, and runs `apply` for each.
// `healthcheck` is the guardian container's HEALTHCHECK: it reports whether the
// heartbeat is fresh. The first two accept only plan files under the shared
// upgrade root and a host-held trust root; there is no listener or arbitrary
// image/command API.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	lbconfig "lazy-balancer-v2/internal/config"
	"lazy-balancer-v2/internal/lazysoftsig"
	"lazy-balancer-v2/internal/services/appupgrade"
)

func main() {
	cfg, err := updaterConfigFromEnv(os.Getenv)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	os.Exit(run(os.Args[1:], trustRootFromEnv(), cfg, os.Stdout, os.Stderr))
}

// trustRootFromEnv 更新器验发布清单用的信任根：自动更新的清单只由专用密钥签发（与授权、
// 规则库的根密钥是两把钥匙），所以读 LAZYSOFT_RELEASE_PUBLIC_KEY；没配时用镜像内置的
// 官方专用公钥——沿用旧 compose 文件的部署不至于因为变量名变了而无法升级。
func trustRootFromEnv() string {
	if key := strings.TrimSpace(os.Getenv("LAZYSOFT_RELEASE_PUBLIC_KEY")); key != "" {
		return key
	}
	return lazysoftsig.DefaultReleasePublicKeyB64
}

// updaterConfig 更新器自己的宿主配置：只重建这个名字的容器；容器替换期间的维护页与健康
// 探测都落在这个端口上（主节点 8000；compose 从节点在宿主侧映射为 8001）。
type updaterConfig struct {
	containerName string
	port          int
}

// updaterConfigFromEnv 读与节点侧同名的环境变量（LB_UPGRADE_CONTAINER_NAME / LB_UPGRADE_PORT）：
// 两侧必须一致——节点把配置的容器名写进请求，更新器拒绝与自己配置不符的请求。非法值直接
// 报错退出，不悄悄回落缺省：回落会让两侧对「重建哪个容器」各说各话。
func updaterConfigFromEnv(getenv func(string) string) (updaterConfig, error) {
	cfg := updaterConfig{containerName: appupgrade.DefaultContainerName, port: defaultMaintenancePort}
	if raw := strings.TrimSpace(getenv("LB_UPGRADE_CONTAINER_NAME")); raw != "" {
		if !lbconfig.ValidContainerName(raw) {
			return cfg, fmt.Errorf("LB_UPGRADE_CONTAINER_NAME=%q 不是合法的容器名", raw)
		}
		cfg.containerName = raw
	}
	if raw := strings.TrimSpace(getenv("LB_UPGRADE_PORT")); raw != "" {
		port, err := strconv.Atoi(raw)
		if err != nil || port < 1 || port > 65535 {
			return cfg, fmt.Errorf("LB_UPGRADE_PORT=%q 不是合法端口", raw)
		}
		cfg.port = port
	}
	return cfg, nil
}

const applyUsage = "usage: lazy-balancer-updater apply --request /path/to/request.json | " +
	"watch --root /path/to/app-upgrades | healthcheck --root /path/to/app-upgrades"

func run(args []string, publicKey string, cfg updaterConfig, stdout, stderr io.Writer) int {
	if len(args) >= 1 && args[0] == "watch" {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return runWatchArgs(args[1:], publicKey, cfg, ctx, stdout, stderr)
	}
	if len(args) >= 1 && args[0] == "healthcheck" {
		return runHealthcheckArgs(args[1:], stdout, stderr, time.Now())
	}
	if len(args) != 1 && (len(args) < 1 || args[0] != "apply") {
		fmt.Fprintln(stderr, applyUsage)
		return 2
	}
	flags := flag.NewFlagSet("apply", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	requestPath := flags.String("request", "", "signed upgrade request")
	if err := flags.Parse(args[1:]); err != nil || *requestPath == "" || flags.NArg() != 0 {
		fmt.Fprintln(stderr, applyUsage)
		return 2
	}
	if strings.TrimSpace(publicKey) == "" {
		fmt.Fprintln(stderr, appupgrade.ErrorManifestSignature)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	deps := productionDependencies(cfg)
	if err := execute(ctx, *requestPath, publicKey, deps); err != nil {
		// Errors are operator-only and contain no manifest signatures, backup
		// contents, registry credentials, or Docker response bodies.
		fmt.Fprintln(stderr, describeFailure(err))
		return 1
	}
	fmt.Fprintln(stdout, appupgrade.StateCompleted)
	return 0
}
