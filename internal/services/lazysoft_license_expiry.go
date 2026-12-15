package services

// 授权到期检查任务：按年授权到期前 30 天、永久授权的更新服务到期后，每天经
// 通知中心提醒一次（去重在发布侧）；续期或清除授权后自然不再提醒。

import (
	"time"

	"lazy-balancer-v2/internal/entitlement"
	"lazy-balancer-v2/internal/notify"
	"lazy-balancer-v2/internal/taskengine"
)

// LicenseExpiryCheckTaskID 授权到期检查任务。
const LicenseExpiryCheckTaskID = "license-expiry-check"

// licenseExpiryReminderDays 到期前多少天开始提醒。
const licenseExpiryReminderDays = 30

// licenseNoticeDecisions 判定本轮要不要发提醒：按年授权落在提醒窗内（含已过期仍在
// 宽限期的情形）→ expiring；永久授权的更新服务已到期 → frozen。
func licenseNoticeDecisions(status entitlement.Status, now time.Time) (expiring, frozen bool) {
	if !status.Active {
		return false, false
	}
	if status.TermType == "perpetual" {
		return false, status.UpdateServiceExpired
	}
	if status.ExpiresAt == nil {
		return false, false
	}
	days := int(status.ExpiresAt.Sub(now).Hours() / 24)
	return days <= licenseExpiryReminderDays, false
}

func runLicenseExpiryCheckTask(rc taskengine.RunContext) error {
	status := entitlement.CurrentStatus()
	if !status.Active {
		return taskengine.ErrTaskSkipped
	}
	now := time.Now()
	expiring, frozen := licenseNoticeDecisions(status, now)
	switch {
	case expiring:
		notify.PublishLicenseExpiringSoon(*status.ExpiresAt, now)
		TaskLogfContext(rc.Ctx, LicenseExpiryCheckTaskID, "check", "授权将于 %s 到期，已提醒续期", status.ExpiresAt.UTC().Format(time.RFC3339))
	case frozen:
		notify.PublishLicenseUpdateServiceExpired(ptrTimeOrZero(status.UpdateServiceUntil), now)
		TaskLogfContext(rc.Ctx, LicenseExpiryCheckTaskID, "check", "更新服务已到期：功能保留，规则包与情报库不再更新")
	default:
		TaskLogfContext(rc.Ctx, LicenseExpiryCheckTaskID, "check", "授权状态正常")
	}
	return nil
}

func ptrTimeOrZero(t *time.Time) time.Time {
	if t == nil {
		return time.Time{}
	}
	return *t
}

// licenseExpiryStatusText 任务监控里的状态行。
func licenseExpiryStatusText() string {
	status := entitlement.CurrentStatus()
	if !status.Active {
		return ""
	}
	if status.TermType == "perpetual" {
		if status.UpdateServiceExpired {
			return "更新服务已到期"
		}
		if status.UpdateServiceUntil != nil {
			return "更新服务至 " + status.UpdateServiceUntil.UTC().Format("2006-01-02")
		}
		return "永久授权"
	}
	if status.ExpiresAt != nil {
		return "有效期至 " + status.ExpiresAt.UTC().Format("2006-01-02")
	}
	return ""
}
