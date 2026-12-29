package services

// 云端通知通道的实际投递实现：经 LazySoftCloudClient 带节点凭据 POST 到云控
// /api/v1/edge/notifications。未启用云服务或缺凭据时立即返回 ErrCloudChannelNotReady，
// 绝不发起外连；401/403/410 归为通道未就绪稳定键，网络/5xx 报不可达。

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"lazy-balancer-v2/internal/entitlement"
	"lazy-balancer-v2/internal/notify"
)

func init() {
	notify.SetCloudNotifyUploader(uploadCloudNotification)
}

func uploadCloudNotification(ctx context.Context, payload notify.CloudNotifyPayload) error {
	if strings.TrimSpace(entitlement.AgentToken()) == "" || !CloudMgmtLinkEnabled() {
		return notify.CloudChannelNotReadyError()
	}
	client, err := lazySoftNodeClient()
	if err != nil {
		return fmt.Errorf("%w: %w", notify.CloudChannelNotReadyError(), err)
	}
	if _, err := client.PostCloudNotification(ctx, payload); err != nil {
		var cloudErr *LazySoftCloudError
		if errors.As(err, &cloudErr) {
			switch cloudErr.Status {
			case http.StatusUnauthorized, http.StatusForbidden, http.StatusGone:
				return fmt.Errorf("%w: %w", notify.CloudChannelNotReadyError(), err)
			}
		}
		if IsCloudUnreachableError(err) {
			return fmt.Errorf("cloud notify channel unreachable: %w", err)
		}
		return err
	}
	return nil
}
