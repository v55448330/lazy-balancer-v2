package main

import (
	"bytes"
	"context"
	"sync/atomic"
	"testing"
	"time"

	"lazy-balancer-v2/internal/services/appupgrade"
)

// Given Compose 守护循环正在执行一次耗时超过心跳过期阈值（90s）的升级 apply（拉镜像/健康门禁/回滚）。
// When apply 阻塞期间模拟时钟推进到 120 秒，主容器与守护探针读取共享心跳判定运行形态。
// Then 守护在 apply 期间持续按节拍续写心跳，节点仍判为 compose、允许自动升级且 healthcheck 退出 0。
func TestWatchLoopKeepsComposeShapeDuringSlowApply(t *testing.T) {
	// Given
	root := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())

	start := time.Now()
	var simNowNanos atomic.Int64
	simNowNanos.Store(start.UnixNano())
	simNow := func() time.Time { return time.Unix(0, simNowNanos.Load()) }

	applyStarted := make(chan struct{})
	releaseApply := make(chan struct{})
	beats := make(chan struct{}, 64)
	var claimCalls atomic.Int32

	deps := watchDeps{
		claimable: func(string) (string, bool) {
			if claimCalls.Add(1) == 1 {
				return "/data/app-upgrades/jobs/slow-1", true
			}
			<-ctx.Done()
			return "", false
		},
		apply: func(ctx context.Context, _ string) error {
			close(applyStarted)
			select {
			case <-releaseApply:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		},
		writeHeartbeat: func(upgradeRoot string, _ time.Time) error {
			err := writeGuardianHeartbeat(upgradeRoot, simNow())
			select {
			case beats <- struct{}{}:
			default:
			}
			return err
		},
		after: func(ctx context.Context) bool {
			select {
			case <-ctx.Done():
				return false
			case <-time.After(50 * time.Millisecond):
				return true
			}
		},
		persistAbandonedFailure: func(string, error) {},
	}

	done := make(chan struct{})
	go func() { defer close(done); watchLoop(ctx, root, deps) }()
	defer func() {
		cancel()
		close(releaseApply)
		select {
		case <-done:
		case <-time.After(5 * time.Second):
		}
	}()

	select {
	case <-applyStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("守护未进入 apply")
	}

	// 模拟时钟推进到 apply 开始后的第 120 秒（超过 90s 心跳过期阈值），并排空 apply 前的旧心跳事件。
	simNowNanos.Store(start.Add(120 * time.Second).UnixNano())
drainBeats:
	for {
		select {
		case <-beats:
		default:
			break drainBeats
		}
	}

	// When / Then
	select {
	case <-beats:
	case <-time.After(15 * time.Second):
		shape := appupgrade.DetectRuntimeShape(root, simNow())
		var out bytes.Buffer
		code := runHealthcheckArgs([]string{"--root", root}, &out, &bytes.Buffer{}, simNow())
		t.Fatalf("apply 阻塞 120s（>90s 过期阈值）期间守护未续写心跳：runtime_shape=%s（期望 compose）、can_auto_upgrade=%v（期望 true）、healthcheck_exit=%d（期望 0）healthcheck_out=%q", shape, appupgrade.CanAutoUpgrade(shape), code, out.String())
	}

	shape := appupgrade.DetectRuntimeShape(root, simNow())
	if shape != appupgrade.ShapeCompose || !appupgrade.CanAutoUpgrade(shape) {
		t.Fatalf("长耗时 apply 期间运行形态应为 compose 且允许自动升级，实际 shape=%s canAutoUpgrade=%v", shape, appupgrade.CanAutoUpgrade(shape))
	}
	var out bytes.Buffer
	if code := runHealthcheckArgs([]string{"--root", root}, &out, &bytes.Buffer{}, simNow()); code != 0 {
		t.Fatalf("apply 期间守护 healthcheck 应保持健康退出 0，实际 exit=%d out=%s", code, out.String())
	}
}

// Given 守护真正停止（心跳超过 90s 未更新）或从未有守护部署过（无心跳文件的单容器形态）。
// When 主容器判运行形态并执行 healthcheck。
// Then 如实判为 non-compose、不允许自动升级、healthcheck 非 0（对照组，不受在途升级续写心跳影响）。
func TestRuntimeShape_StaleOrMissingGuardianStillNonCompose(t *testing.T) {
	now := time.Now()
	staleRoot := t.TempDir()
	if err := writeGuardianHeartbeat(staleRoot, now.Add(-2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if shape := appupgrade.DetectRuntimeShape(staleRoot, now); shape != appupgrade.ShapeNonCompose || appupgrade.CanAutoUpgrade(shape) {
		t.Fatalf("心跳过期（守护已停）应判 non-compose 且不可自动升级，实际 shape=%s canAutoUpgrade=%v", shape, appupgrade.CanAutoUpgrade(shape))
	}
	if code := runHealthcheckArgs([]string{"--root", staleRoot}, &bytes.Buffer{}, &bytes.Buffer{}, now); code == 0 {
		t.Fatal("守护心跳过期时 healthcheck 应非 0 退出")
	}

	emptyRoot := t.TempDir()
	if shape := appupgrade.DetectRuntimeShape(emptyRoot, now); shape != appupgrade.ShapeNonCompose || appupgrade.CanAutoUpgrade(shape) {
		t.Fatalf("无守护心跳的单容器部署应如实判 non-compose，实际 shape=%s canAutoUpgrade=%v", shape, appupgrade.CanAutoUpgrade(shape))
	}
}
