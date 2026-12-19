package services

// 授权到期检查任务：按年授权到期前 30 天、永久授权的更新服务到期后，每天经
// 通知中心提醒一次（去重在发布侧）；续期或清除授权后自然不再提醒。

import (
	"sync"
	"time"

	"lazy-balancer-v2/internal/entitlement"
	"lazy-balancer-v2/internal/notify"
	"lazy-balancer-v2/internal/taskengine"
)

// LicenseExpiryCheckTaskID 授权到期检查任务。
const LicenseExpiryCheckTaskID = "license-expiry-check"

// licenseExpiryReminderDays 到期前多少天开始提醒。
const licenseExpiryReminderDays = 30

// licenseRuntimeObservation 是运行期授权与付费内容能力的最近已观察状态。
// 只让「有效/有特性 → 失效/无特性」触发重载；首次 Community 观察与后续重复
// inactive 都只是建立/复用基线，不产生 Caddy 副作用。
type licenseRuntimeObservation struct {
	active        bool
	commercialWAF bool
	commercialIP  bool
}

var licenseRuntimeState = struct {
	sync.Mutex
	known bool
	seen  licenseRuntimeObservation
}{}

func readLicenseRuntimeObservation() licenseRuntimeObservation {
	provider := entitlement.Current()
	return licenseRuntimeObservation{
		active:        provider.Status().Active,
		commercialWAF: provider.FeatureEnabled(entitlement.FeatureCommercialWAF),
		commercialIP:  provider.FeatureEnabled(entitlement.FeatureCommercialIP),
	}
}

func licenseRuntimeTransitionRequired(previous, current licenseRuntimeObservation) bool {
	return previous.active && !current.active ||
		previous.commercialWAF && !current.commercialWAF ||
		previous.commercialIP && !current.commercialIP
}

// licenseRuntimeConvergencePending 在首次调用时只建立基线；发现失权后保留旧基线，
// 直到 EntitlementChanged 实际完成本轮对账。
func licenseRuntimeConvergencePending() bool {
	current := readLicenseRuntimeObservation()
	licenseRuntimeState.Lock()
	defer licenseRuntimeState.Unlock()
	if !licenseRuntimeState.known {
		licenseRuntimeState.known = true
		licenseRuntimeState.seen = current
		return false
	}
	return licenseRuntimeTransitionRequired(licenseRuntimeState.seen, current)
}

func observeLicenseRuntimeTransition() bool {
	current := readLicenseRuntimeObservation()
	licenseRuntimeState.Lock()
	defer licenseRuntimeState.Unlock()
	required := licenseRuntimeState.known && licenseRuntimeTransitionRequired(licenseRuntimeState.seen, current)
	// 非失权观察立即前进；失权观察保留上一份有效/有特性基线，直到真实 reload
	// 成功。否则一次瞬态 /load 失败会把后续周期、状态与显式调用全部短路。
	if !required {
		licenseRuntimeState.known = true
		licenseRuntimeState.seen = current
	}
	return required
}

func markLicenseRuntimeConvergenceSucceeded() {
	current := readLicenseRuntimeObservation()
	licenseRuntimeState.Lock()
	licenseRuntimeState.known = true
	licenseRuntimeState.seen = current
	licenseRuntimeState.Unlock()
}

// reconcileLicenseRuntimeObservation 复用任务监控已有的 Provider 状态核验路径。
// 即使周期 housekeeping 被用户停止，状态读取仍能完成时间型硬到期的运行态收敛。
func reconcileLicenseRuntimeObservation() {
	if licenseRuntimeConvergencePending() || cloudRenderReloadPending.Load() {
		EntitlementChanged()
	}
}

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
	// 周期入口与状态读取共用 transition 判据；fresh/repeated Community 零重载。
	reconcileLicenseRuntimeObservation()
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
	reconcileLicenseRuntimeObservation()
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
