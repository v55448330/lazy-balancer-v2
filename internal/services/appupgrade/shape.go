package appupgrade

import (
	"os"
	"path/filepath"
	"strings"
	"time"
)

// 运行形态（2026-12-20 用户裁定）：自动升级只在 compose 形态（有守护容器接手）
// 下可用；单容器形态只提示、不排队。判据唯一：守护容器写入共享数据卷的心跳是否
// 新鲜——守护容器只在 compose 里定义，单容器环境里不存在这个信号。
//
// 为什么不读 /proc/1/cgroup 的 compose 标签：实测 compose 起的主容器在私有
// cgroup 命名空间下 /proc/1/cgroup 只有「0::/」；容器的 com.docker.compose.*
// 标签在容器内不可读；环境变量可伪造且 compose 并不注入。
const (
	// ShapeCompose 守护心跳新鲜：自动升级可用。
	ShapeCompose = "compose"
	// ShapeNonCompose 没有心跳或心跳过期：单容器，或 compose 但守护服务未启用
	// /已停——只提示，不排队（排了也只会停在 awaiting_updater）。
	ShapeNonCompose = "non-compose"
	// ShapeUnknown 心跳文件存在但无法解析：不猜，界面按「无法判定」提示。
	ShapeUnknown = "unknown"
)

// guardianHeartbeatFileName 心跳文件名。心跳位于**升级服务根目录**
// （DataDir/app-upgrades，即 Service.root）下——与 request.json / status.json /
// current 同目录：守护容器与主容器共享的就是这一个目录。探测与夹具都经由
// GuardianHeartbeatPath 拼路径，不再各自拼接。
const guardianHeartbeatFileName = "guardian.heartbeat"

// GuardianHeartbeatPath 返回升级服务根目录下心跳文件的路径（探测、守护容器、
// 测试夹具的唯一拼路径入口）。
func GuardianHeartbeatPath(upgradeRoot string) string {
	return filepath.Join(upgradeRoot, guardianHeartbeatFileName)
}

// guardianHeartbeatStaleAfter 心跳超过这个时长没有更新即视为过期（守护容器已
// 停/挂）。取守护轮询周期的若干倍，避免一次抖动就让升级入口失效。
const guardianHeartbeatStaleAfter = 90 * time.Second

// guardianHeartbeatFutureSlack 允许心跳时间戳领先本地时钟的量：守护容器与主
// 容器共享宿主时钟，正常偏差在毫秒级；超过这个量的「未来心跳」视为无效（手改
// 文件不能把自己变成 compose）。
const guardianHeartbeatFutureSlack = 30 * time.Second

// 守护心跳的判定结果。主容器判运行形态（DetectRuntimeShape）与守护容器的
// HEALTHCHECK 探针（lazy-balancer-updater healthcheck）共用 GuardianHeartbeatState
// 这一个函数：探针说健康 ⇔ 主容器会判成 compose，阈值只有一份。
const (
	// HeartbeatFresh 心跳在有效窗口内。
	HeartbeatFresh = "fresh"
	// HeartbeatMissing 心跳文件不存在或读不到。
	HeartbeatMissing = "missing"
	// HeartbeatUnparseable 心跳内容不是合法时间戳。
	HeartbeatUnparseable = "unparseable"
	// HeartbeatStale 心跳早于 now-stale：守护容器已停或挂住。
	HeartbeatStale = "stale"
	// HeartbeatFuture 心跳晚于 now+slack：远未来时间戳不采信。
	HeartbeatFuture = "future"
)

// GuardianHeartbeatState 读升级服务根目录下的守护心跳，返回判定与心跳年龄
// （心跳时间戳领先本地时钟时为负；读不到或无法解析时为 0）。任何读取/解析
// 问题都不 panic。
func GuardianHeartbeatState(upgradeRoot string, now time.Time) (state string, age time.Duration) {
	raw, err := os.ReadFile(GuardianHeartbeatPath(upgradeRoot))
	if err != nil {
		return HeartbeatMissing, 0
	}
	at, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(string(raw)))
	if err != nil {
		return HeartbeatUnparseable, 0
	}
	age = now.Sub(at)
	switch {
	case age > guardianHeartbeatStaleAfter:
		return HeartbeatStale, age
	case -age > guardianHeartbeatFutureSlack:
		return HeartbeatFuture, age
	}
	return HeartbeatFresh, age
}

// DetectRuntimeShape 按升级服务根目录（DataDir/app-upgrades）里的守护心跳判定
// 运行形态（见类型常量注释）：
//   - 文件不存在（含数据目录不存在）⇒ non-compose；
//   - 存在但不是合法时间戳 ⇒ unknown（不猜）；
//   - 时间戳早于 now-stale ⇒ non-compose（守护已停）；
//   - 时间戳晚于 now+slack ⇒ non-compose（远未来：手改文件无效）；
//   - 其余 ⇒ compose。
//
// now 由调用方传入便于测试；任何读取/解析问题都不 panic。
func DetectRuntimeShape(dataDir string, now time.Time) string {
	switch state, _ := GuardianHeartbeatState(dataDir, now); state {
	case HeartbeatFresh:
		return ShapeCompose
	case HeartbeatUnparseable:
		return ShapeUnknown
	default:
		return ShapeNonCompose
	}
}

// CanAutoUpgrade 报告该形态下是否允许把升级排进队列。
func CanAutoUpgrade(shape string) bool {
	return shape == ShapeCompose
}
