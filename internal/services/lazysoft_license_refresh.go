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

	"lazy-balancer-v2/internal/entitlement"
)

// ErrLazySoftRefreshUnavailable 当前构建或授权状态不能刷新授权声明。
var ErrLazySoftRefreshUnavailable = errors.New("当前授权状态不能刷新授权声明")

// RefreshLazySoftLicense 向云端取回本节点最新的签名声明并应用。
func RefreshLazySoftLicense(ctx context.Context) error {
	if strings.TrimSpace(entitlement.AgentToken()) == "" {
		return ErrLazySoftRefreshUnavailable
	}
	client, err := lazySoftNodeClient()
	if err != nil {
		return err
	}
	raw, err := client.RefreshLicense(ctx)
	if err != nil {
		return err
	}
	if _, err := entitlement.Activate(raw); err != nil {
		return err
	}
	WakeCloudAgent()
	TaskLogf(CloudAgentTaskID, "license", "授权声明已按云端最新版本刷新")
	return nil
}

// RefreshLicense 取回本节点最新的签名声明（需节点凭据）。
func (c *LazySoftCloudClient) RefreshLicense(ctx context.Context) (json.RawMessage, error) {
	return c.do(ctx, http.MethodPost, "/api/v1/edge/refresh", nil, true)
}
