package appupgrade

// 运行形态探测钉测（2026-12-20 用户裁定）：
//   - 自动升级只在 compose 形态（有守护容器接手）下可用；
//   - 单容器形态只提示、不排队——docker run 起的容器没有守护进程接手，排了也
//     只会永远停在 awaiting_updater；
//   - 判据唯一：守护容器写入共享卷的心跳是否新鲜。
//
// 为什么不看 /proc/1/cgroup 的 compose 标签：实测 compose 起的主容器在私有
// cgroup 命名空间下 /proc/1/cgroup 只有「0::/」，看不到任何容器路径；容器的
// com.docker.compose.* 标签在容器内不可读；环境变量可伪造且 compose 并不注入。
// 守护容器只在 compose 里定义，它写的心跳是单容器环境里不存在的信号——这是
// 容器内唯一既可靠又不可伪造的 compose 判据。

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// shapeFixture 在临时数据目录里放一个指定年龄的心跳文件（age<0 = 不放）。
func shapeFixture(t *testing.T, age time.Duration) string {
	t.Helper()
	dir := t.TempDir()
	if age >= 0 {
		writeHeartbeat(t, dir, time.Now().UTC().Add(-age))
	}
	return dir
}

// writeHeartbeat 在数据目录下写入心跳文件（建好父目录）。
func writeHeartbeat(t *testing.T, dataDir string, at time.Time) {
	t.Helper()
	path := GuardianHeartbeatPath(dataDir)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(at.Format(time.RFC3339Nano)), 0o600); err != nil {
		t.Fatal(err)
	}
}

// Given 守护心跳在有效期内。
// When 探测。
// Then 形态=compose：自动升级可用。
func TestDetectRuntimeShape_freshHeartbeatIsCompose(t *testing.T) {
	if got := DetectRuntimeShape(shapeFixture(t, 10*time.Second), time.Now()); got != ShapeCompose {
		t.Fatalf("shape=%q, want %q", got, ShapeCompose)
	}
}

// Given 没有心跳文件（单容器，或 compose 但守护服务未启用）。
// When 探测。
// Then 形态=non-compose：只提示，不排队。
func TestDetectRuntimeShape_noHeartbeatIsNonCompose(t *testing.T) {
	if got := DetectRuntimeShape(shapeFixture(t, -1), time.Now()); got != ShapeNonCompose {
		t.Fatalf("shape=%q, want %q", got, ShapeNonCompose)
	}
}

// Given 心跳已过期（守护容器挂了/被停）。
// When 探测。
// Then 形态=non-compose：过期心跳等同没有——不能让用户排一个没人接手的队。
func TestDetectRuntimeShape_staleHeartbeatIsNonCompose(t *testing.T) {
	if got := DetectRuntimeShape(shapeFixture(t, guardianHeartbeatStaleAfter+time.Minute), time.Now()); got != ShapeNonCompose {
		t.Fatalf("shape=%q, want %q", got, ShapeNonCompose)
	}
}

// Given 心跳恰好等于过期阈值。
// When 探测。
// Then 仍算新鲜（阈值是「超过即过期」，边界值属于有效期内）。
func TestDetectRuntimeShape_heartbeatAtStaleBoundaryIsFresh(t *testing.T) {
	if got := DetectRuntimeShape(shapeFixture(t, guardianHeartbeatStaleAfter-time.Second), time.Now()); got != ShapeCompose {
		t.Fatalf("shape=%q, want %q", got, ShapeCompose)
	}
}

// Given 心跳时间戳来自未来（时钟漂移 / 手改文件）。
// When 探测。
// Then 不当作新鲜：超过容忍量的未来心跳无效——不能靠改心跳文件把自己变成 compose。
func TestDetectRuntimeShape_farFutureHeartbeatIsNotCompose(t *testing.T) {
	dir := shapeFixture(t, -1)
	writeHeartbeat(t, dir, time.Now().UTC().Add(time.Hour))
	if got := DetectRuntimeShape(dir, time.Now()); got != ShapeNonCompose {
		t.Fatalf("shape=%q, want %q", got, ShapeNonCompose)
	}
}

// Given 心跳来自近未来（几秒内的时钟偏差，compose 两容器共享宿主时钟，正常）。
// When 探测。
// Then 仍算新鲜（容忍 guardianHeartbeatFutureSlack）。
func TestDetectRuntimeShape_nearFutureHeartbeatIsCompose(t *testing.T) {
	dir := shapeFixture(t, -1)
	writeHeartbeat(t, dir, time.Now().UTC().Add(guardianHeartbeatFutureSlack-time.Second))
	if got := DetectRuntimeShape(dir, time.Now()); got != ShapeCompose {
		t.Fatalf("shape=%q, want %q", got, ShapeCompose)
	}
}

// Given 心跳文件内容不是合法时间戳。
// When 探测。
// Then 形态=unknown（不猜）、不 panic：界面按「无法判定」提示，不排队。
func TestDetectRuntimeShape_corruptHeartbeatIsUnknown(t *testing.T) {
	dir := shapeFixture(t, -1)
	path := GuardianHeartbeatPath(dir)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("not-a-time"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := DetectRuntimeShape(dir, time.Now()); got != ShapeUnknown {
		t.Fatalf("shape=%q, want %q", got, ShapeUnknown)
	}
}

// Given 数据目录不存在（异常部署）。
// When 探测。
// Then 形态=non-compose、不 panic（没有目录就没有守护容器，按最保守处理）。
func TestDetectRuntimeShape_missingDataDirIsNonCompose(t *testing.T) {
	if got := DetectRuntimeShape(filepath.Join(t.TempDir(), "nope"), time.Now()); got != ShapeNonCompose {
		t.Fatalf("shape=%q, want %q", got, ShapeNonCompose)
	}
}

// 形态标识是协议常量（前端按它选词条），一经发布不得改。
func TestRuntimeShapeConstants(t *testing.T) {
	if ShapeCompose != "compose" || ShapeNonCompose != "non-compose" || ShapeUnknown != "unknown" {
		t.Fatalf("shape constants changed: %q %q %q", ShapeCompose, ShapeNonCompose, ShapeUnknown)
	}
}

// 形态→能否自动升级：只有 compose 形态能排队。
func TestRuntimeShape_CanAutoUpgrade(t *testing.T) {
	cases := map[string]bool{ShapeCompose: true, ShapeNonCompose: false, ShapeUnknown: false}
	for shape, want := range cases {
		if got := CanAutoUpgrade(shape); got != want {
			t.Fatalf("CanAutoUpgrade(%q)=%v, want %v", shape, got, want)
		}
	}
}

// ---- 升级入口的形态门（预检 + 启动）----

func shapeServiceForTest(t *testing.T) (*Service, ed25519.PrivateKey) {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return newServiceForTest(t, private.Public().(ed25519.PublicKey)), private
}

// Given 没有守护心跳（单容器）。
// When 预检。
// Then 报告不 Ready，且含一条 upgrade.checkRuntimeShape=failed——不让用户走到最后一步才被拒。
func TestServicePreflight_nonComposeShapeIsNotReady(t *testing.T) {
	service, private := shapeServiceForTest(t)
	report, err := service.Preflight(signedManifestForTest(t, private))
	if err != nil {
		t.Fatalf("preflight error: %v", err)
	}
	if report.Ready {
		t.Fatalf("单容器形态预检不得 Ready: %+v", report)
	}
	if !hasCheck(report.Checks, "upgrade.checkRuntimeShape", "failed") {
		t.Fatalf("预检必须含 upgrade.checkRuntimeShape=failed: %+v", report.Checks)
	}
}

// Given 守护心跳新鲜（compose）。
// When 预检。
// Then Ready，且 upgrade.checkRuntimeShape=passed。
func TestServicePreflight_composeShapeIsReady(t *testing.T) {
	service, private := shapeServiceForTest(t)
	writeHeartbeat(t, service.root, time.Now())
	report, err := service.Preflight(signedManifestForTest(t, private))
	if err != nil {
		t.Fatalf("preflight error: %v", err)
	}
	if !report.Ready || !hasCheck(report.Checks, "upgrade.checkRuntimeShape", "passed") {
		t.Fatalf("compose 形态预检应 Ready 且 checkRuntimeShape=passed: %+v", report)
	}
}

// Given 预检已通过，但启动时守护心跳已过期（守护容器在预检后挂了）。
// When 启动升级。
// Then 拒绝：返回 upgrade.updaterUnavailable 语义的错误，且不创建任何 plan（不排队）。
func TestServiceCreatePlan_refusesWhenShapeIsNotCompose(t *testing.T) {
	service, private := shapeServiceForTest(t)
	writeHeartbeat(t, service.root, time.Now()) // 预检时还是 compose
	if _, err := service.Preflight(signedManifestForTest(t, private)); err != nil {
		t.Fatal(err)
	}
	writeHeartbeat(t, service.root, time.Now().Add(-guardianHeartbeatStaleAfter-time.Minute)) // 之后守护挂了
	_, err := service.CreatePlan(signedManifestForTest(t, private), []byte("backup"))
	var uerr *Error
	if err == nil || !errors.As(err, &uerr) {
		t.Fatalf("非 compose 形态不得创建升级计划（排了也没人接手）, err=%v", err)
	}
	if uerr.Key != ErrorUpdaterUnavailable {
		t.Fatalf("error key=%q, want %q", uerr.Key, ErrorUpdaterUnavailable)
	}
	if got, _ := service.Status(); got.ID != "" {
		t.Fatalf("拒绝后不得留下任何 plan, got %+v", got)
	}
}

func hasCheck(checks []Check, key, status string) bool {
	for _, c := range checks {
		if c.Key == key && c.Status == status {
			return true
		}
	}
	return false
}
