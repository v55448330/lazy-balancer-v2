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
	"strings"
	"syscall"
	"time"

	"lazy-balancer-v2/internal/services/appupgrade"
)

func main() {
	os.Exit(run(os.Args[1:], os.Getenv("LAZYSOFT_PUBLIC_KEY"), os.Stdout, os.Stderr))
}

const applyUsage = "usage: lazy-balancer-updater apply --request /path/to/request.json | " +
	"watch --root /path/to/app-upgrades | healthcheck --root /path/to/app-upgrades"

func run(args []string, publicKey string, stdout, stderr io.Writer) int {
	if len(args) >= 1 && args[0] == "watch" {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return runWatchArgs(args[1:], publicKey, ctx, stdout, stderr)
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
	deps := dependencies{
		engine: newDockerAPI(), health: productionHealth, startMaintenance: startMaintenance,
		hostLock:       func() (func(), error) { return acquireHostLock(hostLockPath) },
		healthInterval: 2 * time.Second, healthTimeout: 90 * time.Second,
	}
	if err := execute(ctx, *requestPath, publicKey, deps); err != nil {
		// Errors are operator-only and contain no manifest signatures, backup
		// contents, registry credentials, or Docker response bodies.
		fmt.Fprintln(stderr, describeFailure(err))
		return 1
	}
	fmt.Fprintln(stdout, appupgrade.StateCompleted)
	return 0
}
