package main

import (
	"bytes"
	"os"
	"strings"
	"testing"
	"time"

	"lazy-balancer-v2/internal/services/appupgrade"
)

// 守护容器的 HEALTHCHECK 探针：lazy-balancer-updater healthcheck --root <dir>。
//
// 守护容器不提供面板 HTTP 口，不能继承镜像里主应用的探针（继承过来恒失败，
// docker ps 永久 unhealthy）。探针回答的问题与主容器判运行形态时问的是同一个：
// 按同一阈值，共享卷上的守护心跳是否新鲜——所以判定逻辑必须与
// appupgrade.DetectRuntimeShape 同源，TestRunHealthcheckArgs_agreesWithRuntimeShape
// 逐秒核对两者在每个边界上的一致性。

var healthcheckNow = time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)

func healthcheckRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	return root
}

func seedHeartbeat(t *testing.T, root string, at time.Time) {
	t.Helper()
	if err := writeGuardianHeartbeat(root, at); err != nil {
		t.Fatal(err)
	}
}

func TestRunHealthcheckArgs_freshHeartbeatExitsZero(t *testing.T) {
	root := healthcheckRoot(t)
	seedHeartbeat(t, root, healthcheckNow.Add(-10*time.Second))
	var stdout, stderr bytes.Buffer
	if code := runHealthcheckArgs([]string{"--root", root}, &stdout, &stderr, healthcheckNow); code != 0 {
		t.Fatalf("新鲜心跳应判健康（0），code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	if out := stdout.String(); !strings.Contains(out, "fresh") || stderr.Len() != 0 {
		t.Fatalf("健康输出应只在 stdout 说明 fresh，stdout=%q stderr=%q", out, stderr.String())
	}
}

func TestRunHealthcheckArgs_unfreshHeartbeatExitsOneWithReason(t *testing.T) {
	cases := []struct {
		name    string
		content string // 空串 = 不写心跳文件
		reason  string
	}{
		{"过期", healthcheckNow.Add(-10 * time.Minute).Format(time.RFC3339Nano), "stale"},
		{"缺失", "", "missing"},
		{"无法解析", "not-a-timestamp", "unparseable"},
		{"远未来", healthcheckNow.Add(10 * time.Minute).Format(time.RFC3339Nano), "future"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := healthcheckRoot(t)
			if tc.content != "" {
				if err := os.WriteFile(appupgrade.GuardianHeartbeatPath(root), []byte(tc.content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			var stdout, stderr bytes.Buffer
			if code := runHealthcheckArgs([]string{"--root", root}, &stdout, &stderr, healthcheckNow); code != 1 {
				t.Fatalf("不健康应退出 1，code=%d stdout=%q", code, stdout.String())
			}
			// 原因必须写出来：继承来的探针失败时零输出，运维只能猜。
			if out := stdout.String(); !strings.Contains(out, tc.reason) {
				t.Fatalf("stdout 应说明原因 %q，stdout=%q", tc.reason, out)
			}
		})
	}
}

func TestRunHealthcheckArgs_agreesWithRuntimeShape(t *testing.T) {
	root := healthcheckRoot(t)
	for offset := -200 * time.Second; offset <= 200*time.Second; offset += time.Second {
		seedHeartbeat(t, root, healthcheckNow.Add(offset))
		wantCode := 1
		if appupgrade.DetectRuntimeShape(root, healthcheckNow) == appupgrade.ShapeCompose {
			wantCode = 0
		}
		var stdout, stderr bytes.Buffer
		if code := runHealthcheckArgs([]string{"--root", root}, &stdout, &stderr, healthcheckNow); code != wantCode {
			t.Fatalf("心跳偏移 %s：探针 code=%d，但主容器形态判定要求 %d（stdout=%q）", offset, code, wantCode, stdout.String())
		}
	}
}

func TestRunHealthcheckArgs_usage(t *testing.T) {
	cases := map[string][]string{
		"缺参数":    {},
		"缺 root": {"--root"},
		"空 root": {"--root", "  "},
		"多余位置参数": {"--root", healthcheckRoot(t), "extra"},
		"未知标志":   {"--rootx", healthcheckRoot(t)},
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if code := runHealthcheckArgs(args, &stdout, &stderr, healthcheckNow); code != 2 {
				t.Fatalf("参数不合法应退出 2（usage），code=%d stderr=%q", code, stderr.String())
			}
			if !strings.Contains(stderr.String(), "healthcheck --root") {
				t.Fatalf("stderr 应给出 healthcheck 的 usage，stderr=%q", stderr.String())
			}
		})
	}
}

func TestRunHealthcheckArgs_unreadableRootIsUnhealthyNotPanic(t *testing.T) {
	// root 指向一个普通文件：读心跳必然出错，探针必须以 1 退出而不是 panic。
	file := healthcheckRoot(t) + "/not-a-dir"
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := runHealthcheckArgs([]string{"--root", file}, &stdout, &stderr, healthcheckNow); code != 1 {
		t.Fatalf("不可读 root 应退出 1，code=%d stdout=%q", code, stdout.String())
	}
}

func TestRun_routesHealthcheckVerb(t *testing.T) {
	// compose 的探针靠动词名路由；用真实时钟写一枚心跳，经 run() 走一遍。
	root := healthcheckRoot(t)
	if err := writeGuardianHeartbeat(root, time.Now()); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := run([]string{"healthcheck", "--root", root}, "", updaterConfig{}, &stdout, &stderr); code != 0 {
		t.Fatalf("run 应把 healthcheck 路由到探针并返回 0，code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
}
