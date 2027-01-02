package services

// 授权刷新：云端续期后 license_revision 递增；节点在心跳应答里发现版本不一致时
// 调用这里，向云端取回新的签名声明（与在线激活同一应答形态），交给授权能力
// 持久化，再唤醒云端代理以新凭据重连。

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"lazy-balancer-v2/internal/entitlement"
)

// ErrLazySoftRefreshUnavailable 当前构建或授权状态不能刷新授权声明。
var ErrLazySoftRefreshUnavailable = errors.New("当前授权状态不能刷新授权声明")

// lazySoftRefreshRetryBackoffs 仅对网络错误/超时与 5xx 做有限退避重试；服务端 60 秒宽限窗
// 会对同一旧 token 幂等返回同一个新凭据，因此重试始终沿用首次持久化前的同一凭据。
var lazySoftRefreshRetryBackoffs = []time.Duration{150 * time.Millisecond, 400 * time.Millisecond}

// RefreshLazySoftLicense 向云端取回本节点最新的签名声明并应用。
// 只有拿到 2xx 完整响应后才调用 Activate 持久化新令牌；失败重试不会改动本地已持久化的令牌。
func RefreshLazySoftLicense(ctx context.Context) error {
	if strings.TrimSpace(entitlement.AgentToken()) == "" {
		return ErrLazySoftRefreshUnavailable
	}
	client, err := lazySoftNodeClient()
	if err != nil {
		return err
	}
	var raw json.RawMessage
	for attempt := 0; ; attempt++ {
		raw, err = client.RefreshLicense(ctx)
		if err == nil {
			break
		}
		if ctx.Err() != nil || !lazySoftRefreshRetryable(err) || attempt >= len(lazySoftRefreshRetryBackoffs) {
			return err
		}
		timer := time.NewTimer(lazySoftRefreshRetryBackoffs[attempt])
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	if _, err := entitlement.Activate(raw); err != nil {
		return err
	}
	WakeCloudAgent()
	TaskLogf(CloudAgentTaskID, "license", "授权声明已按云端最新版本刷新")
	return nil
}

// lazySoftRefreshRetryable 区分可恢复的网络/网关故障与明确的客户端凭据拒绝（4xx 不重试）。
func lazySoftRefreshRetryable(err error) bool {
	var cloudErr *LazySoftCloudError
	if errors.As(err, &cloudErr) {
		return cloudErr.Status >= http.StatusInternalServerError
	}
	// 非云端业务状态错误：连接断开、EOF、代理超时等传输层错误。
	return true
}

// RefreshLicense 取回本节点最新的签名声明（需节点凭据）。
func (c *LazySoftCloudClient) RefreshLicense(ctx context.Context) (json.RawMessage, error) {
	return c.do(ctx, http.MethodPost, "/api/v1/edge/refresh", nil, true)
}
