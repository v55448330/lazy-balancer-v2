package services

import (
	"context"
	"strings"
	"sync"
)

var cloudAgentTaskEventMu sync.Mutex
var cloudAgentLastLoggedErrKey string

// cloudAgentErrReadable 把云端连接稳定错误键映射为运维可读的中文原因（技术详情附在后方便于定位）。
func cloudAgentErrReadable(key string) string {
	switch key {
	case "credential_rejected":
		return "云端凭据或令牌被拒绝，正在按退避自动重试"
	case "license_revoked", "license_revoked_by_cloud":
		return "云端授权已被吊销"
	case "network_timeout", "timeout":
		return "云端连接超时"
	case "credentials_missing":
		return "缺少云端连接凭据"
	case "credential_persistence_missing", "credential_persist_failed":
		return "云端凭据本地持久化失败"
	default:
		if key == "" {
			return "云端连接异常"
		}
		return key
	}
}

// ReportCloudAgentConnectionEvent 把云端纳管常驻连接的连接事件统一归口写入 cloud-agent 常驻任务
// 自己的任务日志（tasks/cloud-agent.log），绝不写系统运行日志；同一错误键在去重窗口内重复出现只记
// 首次一行，避免每次退避重试都刷屏；错误恢复（重新在线）时记一条 INFO 恢复行并复位去重状态。
func ReportCloudAgentConnectionEvent(ctx context.Context, connected bool, errKey, detail string) {
	if ctx == nil {
		ctx = context.Background()
	}
	errKey = strings.TrimSpace(errKey)
	detail = strings.TrimSpace(detail)
	cloudAgentTaskEventMu.Lock()
	defer cloudAgentTaskEventMu.Unlock()

	if connected {
		if cloudAgentLastLoggedErrKey != "" {
			cloudAgentLastLoggedErrKey = ""
			TaskLogfContext(ctx, CloudAgentTaskID, "connect", "云端纳管连接已恢复（云端集中纳管通道在线）")
		}
		return
	}
	if errKey == "" {
		errKey = "unknown"
	}
	if errKey == cloudAgentLastLoggedErrKey {
		return
	}
	cloudAgentLastLoggedErrKey = errKey
	if detail != "" {
		TaskLogfWarnContext(ctx, CloudAgentTaskID, "connect", "%s（%s）：%s", cloudAgentErrReadable(errKey), errKey, detail)
		return
	}
	TaskLogfWarnContext(ctx, CloudAgentTaskID, "connect", "%s（%s）", cloudAgentErrReadable(errKey), errKey)
}

func cloudAgentLastReportedErrorKey() string {
	cloudConnectionRuntime.Lock()
	defer cloudConnectionRuntime.Unlock()
	return strings.TrimSpace(cloudConnectionRuntime.lastErrorKey)
}

// ResetCloudAgentTaskEventStateForTest 仅供测试重置去重状态。
func ResetCloudAgentTaskEventStateForTest() {
	cloudAgentTaskEventMu.Lock()
	cloudAgentLastLoggedErrKey = ""
	cloudAgentTaskEventMu.Unlock()
}
