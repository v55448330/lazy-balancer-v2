package handlers

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/apimsg"
	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/entitlement"
	"lazy-balancer-v2/internal/models"
	"lazy-balancer-v2/internal/notify"
	"lazy-balancer-v2/internal/services"
)

// 授权端点（管理员）：节点侧只做三件事——校验输入、把在线激活的云端应答原样交给
// 授权能力、如实报告结果。签名与机器指纹校验属于授权能力；云端应答与离线授权包
// 一个字节都不改地转交。

// licenseOfflinePackMaxBytes 离线授权包（授权 + 规则包 + 情报库清单的签名归档）
// 的请求体上限；超限的包在读入内存前即被拒绝。
const licenseOfflinePackMaxBytes = 8 << 20

// LicenseStatus GET /license(admin)：当前授权状态。
func (h *Handlers) LicenseStatus(c *gin.Context) {
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: h.licenseStatusData()})
}

func validLazySoftPublicKey(raw string) bool {
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(raw))
	return err == nil && len(decoded) == ed25519.PublicKeySize
}

// licenseActivationSupported 当前实例能否激活授权：需要带激活能力的授权能力、
// 形态有效的签名公钥，以及可用的机器指纹（离线授权包据此绑定）。畸形覆盖必须在
// 任何云端请求之前关闭入口；Provider 收到应答后仍执行完整签名验证。
func (h *Handlers) licenseActivationSupported() bool {
	if h.cfg == nil || !validLazySoftPublicKey(h.cfg.LazySoftPublicKeyB64) {
		return false
	}
	return entitlement.CurrentStatus().ActivationSupported && entitlement.Fingerprint() != ""
}

type licenseActivationResult struct {
	Method              string `json:"method"`
	FirstCommunityToPro bool   `json:"first_community_to_pro"`
}

func newLicenseActivationResult(method string, before, after entitlement.Status) licenseActivationResult {
	return licenseActivationResult{
		Method:              method,
		FirstCommunityToPro: before.Edition == "community" && after.Edition == "pro" && after.Active,
	}
}

// LicenseActivate POST /license/activate(admin)：用授权密钥向云端在线激活。
func (h *Handlers) LicenseActivate(c *gin.Context) {
	// 激活会触发一次配置重下发：导入窗口内重发会在未提交的事务上渲染，
	// 与手动重载同一口径 409。
	if rejectWriteDuringImport(c, "backup.importInProgressLicenseActivate") {
		return
	}
	var req struct {
		LicenseKey string `json:"license_key"`
	}
	if !guardConfiguredJSONBody(c) {
		return
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(http.StatusBadRequest, "common.invalidRequestParams"))
		return
	}
	licenseKey := strings.TrimSpace(req.LicenseKey)
	if licenseKey == "" {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(http.StatusBadRequest, "license.licenseKeyRequired"))
		return
	}
	if !h.licenseActivationSupported() {
		c.JSON(http.StatusConflict, apimsg.Envelope(http.StatusConflict, "license.activationUnavailable"))
		return
	}

	previousStatus := entitlement.CurrentStatus()
	client := services.NewLazySoftCloudClient(h.cfg.LazySoftCloudURL, entitlement.AgentToken)
	answer, err := client.Activate(c.Request.Context(), services.LazySoftActivateRequest{
		LicenseKey:         licenseKey,
		MachineFingerprint: entitlement.Fingerprint(),
		NodeName:           h.cfg.NodeName,
		LBVersion:          h.cfg.Version,
	})
	if err != nil {
		h.respondLicenseCloudError(c, err)
		return
	}
	status, err := entitlement.Activate(answer)
	if err != nil {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(http.StatusBadRequest, "license.activationFailed", err.Error()))
		return
	}
	recordAudit(c, "激活授权", "授权", services.AuditRawDetail("在线激活授权密钥 "+licenseKeyPreview(licenseKey)) /* audit-detail raw */)
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: gin.H{
		"status": status, "config_reloaded": h.applyCaddyConfigE() == nil,
		"activation": newLicenseActivationResult("online", previousStatus, status),
	}})
}

// LicenseImportOffline POST /license/offline(admin)：导入离线授权包。
// 请求体就是 .lboffline 文档本身（JSON 对象）。
func (h *Handlers) LicenseImportOffline(c *gin.Context) {
	if rejectWriteDuringImport(c, "backup.importInProgressLicenseImportOffline") {
		return
	}
	if !h.licenseActivationSupported() {
		c.JSON(http.StatusConflict, apimsg.Envelope(http.StatusConflict, "license.activationUnavailable"))
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, licenseOfflinePackMaxBytes)
	raw, err := io.ReadAll(c.Request.Body)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			c.JSON(http.StatusRequestEntityTooLarge, apimsg.Envelope(http.StatusRequestEntityTooLarge, "license.offlinePackTooLarge"))
			return
		}
		c.JSON(http.StatusBadRequest, apimsg.Envelope(http.StatusBadRequest, "license.invalidOfflinePack"))
		return
	}
	var document map[string]json.RawMessage
	if !json.Valid(raw) || json.Unmarshal(raw, &document) != nil {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(http.StatusBadRequest, "license.invalidOfflinePack"))
		return
	}

	previousStatus := entitlement.CurrentStatus()
	summary, err := entitlement.ImportOffline(raw)
	if err != nil {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(http.StatusBadRequest, "license.offlineImportFailed", err.Error()))
		return
	}
	recordAudit(c, "导入授权", "授权", services.AuditRawDetail("导入离线授权包") /* audit-detail raw */)
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: gin.H{
		"summary": summary, "config_reloaded": h.applyCaddyConfigE() == nil,
		"activation": newLicenseActivationResult("offline", previousStatus, entitlement.CurrentStatus()),
	}})
}

// LicenseDeactivate POST /license/deactivate(admin)：清除授权并回到社区版。
func (h *Handlers) LicenseDeactivate(c *gin.Context) {
	if rejectWriteDuringImport(c, "backup.importInProgressLicenseDeactivate") {
		return
	}
	var req struct {
		CloudSync *bool `json:"cloud_sync"`
	}
	_ = json.NewDecoder(c.Request.Body).Decode(&req) // 空 body 按默认 cloud_sync=true 处理
	cloudSync := req.CloudSync == nil || *req.CloudSync

	// 在线绑定过云控的授权：先通知云端解绑释放机器指纹与配额，再清除本机；云端不可达时默认阻断并返回稳定键供前端二次确认。
	if cloudSync && entitlement.AgentToken() != "" {
		scope := "self"
		if isMaster, rerr := services.RoleOf(c.Request.Context(), db.GetDB()); rerr == nil && isMaster {
			scope = "cluster"
		}
		client := services.NewLazySoftCloudClient(h.cfg.LazySoftCloudURL, entitlement.AgentToken)
		if err := client.DeactivateCloudBinding(c.Request.Context(), scope); err != nil {
			services.Logf("warn", "清除授权前云端解绑未完成（未清除本机授权）: %v", err)
			c.JSON(http.StatusBadGateway, apimsg.Envelope(http.StatusBadGateway, "license.cloudUnbindUnreachable"))
			return
		}
	}
	if err := entitlement.Deactivate(); err != nil {
		c.JSON(http.StatusInternalServerError, apimsg.Envelope(http.StatusInternalServerError, "license.deactivateFailed", err.Error()))
		return
	}
	services.DisableCloudServicesOnDeactivate()
	recordAudit(c, "清除授权", "授权", services.AuditRawDetail("清除授权并回到社区版") /* audit-detail raw */)
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: gin.H{
		"status": h.licenseStatusData()["status"], "config_reloaded": h.applyCaddyConfigE() == nil,
	}})
}

// respondLicenseCloudError 区分「云端明确拒绝」（带原因的 400）与「云端不可用」
// （网络失败或网关 5xx，502）；两者都不得被当成成功或吞掉原因。
func (h *Handlers) respondLicenseCloudError(c *gin.Context, err error) {
	var cloudErr *services.LazySoftCloudError
	if errors.As(err, &cloudErr) && cloudErr.Status < http.StatusInternalServerError {
		if cloudErr.Code == "fingerprint_bound_other_license" {
			c.JSON(http.StatusBadRequest, apimsg.Envelope(http.StatusBadRequest, "license.fingerprintBoundOtherLicense"))
			return
		}
		c.JSON(http.StatusBadRequest, apimsg.Envelope(http.StatusBadRequest, "license.activationFailed", cloudErr.Message))
		return
	}
	services.Logf("warn", "授权激活无法到达云端 %s: %v", h.cfg.LazySoftCloudURL, err)
	c.JSON(http.StatusBadGateway, apimsg.Envelope(http.StatusBadGateway, "license.cloudUnreachable"))
}

// licenseKeyPreview 审计留痕只记密钥的头尾，完整密钥不进审计日志。
func licenseKeyPreview(licenseKey string) string {
	if len(licenseKey) <= 8 {
		return "****"
	}
	return licenseKey[:5] + "****" + licenseKey[len(licenseKey)-4:]
}

type licenseStatusView struct {
	entitlement.Status
	FeatureCatalog []entitlement.FeatureCatalogEntry `json:"feature_catalog"`
}

func (h *Handlers) licenseStatusData() gin.H {
	// 残留开启收敛（幂等）：节点不具备云服务条件（未授权/离线无凭据）时，旧版本
	// 允许保存的 cloud_opt_in=1 在面板读取授权状态时即被收敛为关闭并级联——
	// 与 ConsentCloudOptIn 拒绝是同一判定，避免「待重新确认」状态无入口恢复。
	services.NormalizeUnusableCloudOptIn()
	feed, _ := services.CommercialIPFeedState()
	status := entitlement.CurrentStatus()
	status.ActivationSupported = h.licenseActivationSupported()
	// 列表字段恒为数组：未安装任何规则包时给 []，不给 null（前端按数组渲染）。
	packs := entitlement.RulePackCatalog()
	if packs == nil {
		packs = []entitlement.RulePackInfo{}
	}
	// 云备份开关只读本地设置（不触发云端列表请求）：关闭云服务的确认弹框据此列出受影响项。
	cloudBackupEnabled, _, _ := services.CloudBackupSettings()
	return gin.H{
		"status":                  licenseStatusView{Status: status, FeatureCatalog: entitlement.FeatureCatalog()},
		"cloud_opt_in":            services.CloudOptInSwitch(),
		"cloud_opt_in_available":  services.CloudOptInAvailable(),
		"cloud_services_usable":   services.CloudOutboundAllowed(),
		"consent_text_version":    services.CloudConsentTextVersion,
		"consent_stale":           services.CloudConsentStale(),
		"cloud_backup_enabled":    cloudBackupEnabled,
		"cloud_connection":        services.CloudConnection(),
		"crowd_telemetry":         services.CrowdTelemetryStatus(),
		"ip_feed":                 feed,
		"rule_packs":              packs,
		"managed_defense":         services.ManagedDefenseStatus(),
		"manifest_key_configured": validLazySoftPublicKey(h.lazySoftManifestKey()),
		"cloud_url":               h.lazySoftCloudURL(),
	}
}

// LicenseCloudConsent GET /license/cloud-consent(admin)：当前云服务隐私确认文本
// 版本与本机最近一次确认记录。确认文本只在前端词条。
func (h *Handlers) LicenseCloudConsent(c *gin.Context) {
	view := services.CloudConsentStatus()
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: view})
}

// LicenseCloudOptIn PUT /license/cloud-opt-in(admin)：本节点云端服务开关。
// 这是节点本地隐私选择，所以从节点管理员也可操作；不参与集群同步。
func (h *Handlers) LicenseCloudOptIn(c *gin.Context) {
	if rejectWriteDuringImport(c, "backup.importInProgressSaveBasicSettings") {
		return
	}
	var req struct {
		Enabled        *bool  `json:"enabled"`
		ConsentVersion string `json:"consent_version,omitempty"`
		Locale         string `json:"locale,omitempty"`
	}
	if !guardConfiguredJSONBody(c) {
		return
	}
	// enabled 必须显式给出：非指针布尔会把「缺字段 / null」静默解释成显式关闭，
	// 级联关掉云备份、共享与两类自动更新——调用方可能只是键名漂移或发了部分更新
	// （与托管内容开关同一形态）。
	if err := c.ShouldBindJSON(&req); err != nil || req.Enabled == nil {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(http.StatusBadRequest, "common.invalidRequestParams"))
		return
	}
	enabled := *req.Enabled
	// 关闭云服务会一并收拢依赖它的开关：审计详情如实记下其中原本开着的，便于事后核对。
	var turnedOff []string
	if !enabled {
		turnedOff = services.CloudDependentsOn()
	}
	var err error
	if enabled {
		err = services.ConsentCloudOptIn(req.ConsentVersion, req.Locale)
	} else {
		err = services.WithdrawCloudOptIn()
	}
	if err != nil {
		switch {
		case errors.Is(err, services.ErrCloudConsentRequired):
			c.JSON(http.StatusBadRequest, apimsg.Envelope(http.StatusBadRequest, "license.cloudConsentRequired"))
		case errors.Is(err, services.ErrCloudOptInUnavailable):
			c.JSON(http.StatusConflict, apimsg.Envelope(http.StatusConflict, "license.cloudOptInUnavailable"))
		default:
			c.JSON(http.StatusInternalServerError, apimsg.Envelope(http.StatusInternalServerError, "common.serverInternalError"))
		}
		return
	}
	detail := "云端服务：关闭"
	if len(turnedOff) > 0 {
		detail += "（同时关闭：" + strings.Join(turnedOff, "、") + "）"
	}
	if enabled {
		detail = "云端服务：开启"
	}
	recordAudit(c, "更新", "授权", services.AuditRawDetail(detail) /* audit-detail raw */)
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: gin.H{
		"cloud_opt_in": services.CloudOptIn(), "cloud_connection": services.CloudConnection(),
		"consent": services.CloudConsentStatus(),
	}})
}

// LicenseManagedDefenseAutoUpdate PUT /license/managed-defense/auto-update(admin，主节点)：
// 持久化单个内容源的自动更新选择；共享任务 ID 与立即更新入口保持不变。
func (h *Handlers) LicenseManagedDefenseAutoUpdate(c *gin.Context) {
	if rejectWriteDuringImport(c, "backup.importInProgressLicenseSync") {
		return
	}
	if !requireMasterNode(c) {
		return
	}
	if !guardConfiguredJSONBody(c) {
		return
	}
	var req struct {
		Source     string `json:"source"`
		AutoUpdate *bool  `json:"auto_update"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || req.AutoUpdate == nil {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(http.StatusBadRequest, "common.invalidRequestParams"))
		return
	}
	if err := services.SetManagedDefenseAutoUpdate(req.Source, *req.AutoUpdate); err != nil {
		if errors.Is(err, services.ErrCloudServicesDisabled) {
			c.JSON(http.StatusConflict, apimsg.Envelope(http.StatusConflict, "license.cloudServicesOff"))
		} else if errors.Is(err, services.ErrManagedDefenseInvalidSource) {
			c.JSON(http.StatusBadRequest, apimsg.Envelope(http.StatusBadRequest, "common.invalidRequestParams"))
		} else {
			c.JSON(http.StatusInternalServerError, apimsg.Envelope(http.StatusInternalServerError, "common.serverInternalError"))
		}
		return
	}
	recordAudit(c, "更新", "授权", services.AuditRawDetail(fmt.Sprintf("托管内容逐源自动更新：%s=%t", req.Source, *req.AutoUpdate)) /* audit-detail raw */)
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: services.ManagedDefenseStatus()})
}

// LicenseManagedDefenseSchedule PUT /license/managed-defense/schedule(admin，主节点)：
// 保存 Lazy 威胁库更新任务的定时更新排程（星期 + HH:MM，与其它规则库同一形态）。
// 骨架复用 updateLibSchedule（导入窗口 409、参数校验、主节点门单源）。
func (h *Handlers) LicenseManagedDefenseSchedule(c *gin.Context) {
	days, hhmm, ok := h.updateLibSchedule(c, services.SetLazySoftSchedule)
	if !ok {
		return
	}
	recordAudit(c, "更新", "授权", services.AuditRawDetail(fmt.Sprintf("Lazy 威胁库定时更新设置：每周%s %s", scheduleDaysLabel(days), hhmm)) /* audit-detail raw */)
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: services.ManagedDefenseStatus()})
}

// LicenseSync POST /license/sync(admin，主节点)：立即同步商业规则包与商业 IP
// 情报库（与两个定时任务同一工作体）；装了新规则包时重新下发配置。
func (h *Handlers) LicenseSync(c *gin.Context) {
	if rejectWriteDuringImport(c, "backup.importInProgressLicenseSync") {
		return
	}
	if !requireMasterNode(c) {
		return
	}
	packs, err := services.SyncLazySoftContent(c.Request.Context())
	if err != nil {
		h.respondLicenseSyncError(c, err)
		return
	}
	recordAudit(c, "同步", "授权", services.AuditRawDetail("手动同步托管规则包与威胁情报") /* audit-detail raw */)
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: gin.H{
		"rule_packs": packs.RulePacks, "ip_feed": packs.IPFeed, "config_reloaded": packs.ConfigReloaded,
	}})
}

// respondLicenseSyncError 把同步错误映射为稳定键：未激活/缺签名公钥 → 409；
// 云端不可达或拒绝（5xx/网络）→ 502；其余（验签不过、包损坏）→ 400 并带原因。
func (h *Handlers) respondLicenseSyncError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, services.ErrLazySoftNotActivated):
		c.JSON(http.StatusConflict, apimsg.Envelope(http.StatusConflict, "license.notActivated"))
	case errors.Is(err, services.ErrLazySoftOfflineLicensed):
		c.JSON(http.StatusConflict, apimsg.Envelope(http.StatusConflict, "license.offlineLicensedNoSync"))
	case errors.Is(err, services.ErrLazySoftManifestKeyMissing):
		c.JSON(http.StatusConflict, apimsg.Envelope(http.StatusConflict, "license.manifestKeyMissing"))
	case errors.Is(err, services.ErrLazySoftContentFrozen):
		c.JSON(http.StatusConflict, apimsg.Envelope(http.StatusConflict, "license.contentUpdateExpired"))
	case errors.Is(err, services.ErrTaskNotEntitled):
		c.JSON(http.StatusConflict, apimsg.Envelope(http.StatusConflict, "license.taskUnavailable"))
	case errors.Is(err, services.ErrCloudServicesDisabled):
		c.JSON(http.StatusConflict, apimsg.Envelope(http.StatusConflict, "license.cloudServicesOff"))
	default:
		var cloudErr *services.LazySoftCloudError
		if errors.As(err, &cloudErr) && cloudErr.Status < http.StatusInternalServerError {
			// 云端明确拒绝（凭据失效等）：带原因的 400，不是「连不上」。
			c.JSON(http.StatusBadRequest, apimsg.Envelope(http.StatusBadRequest, "license.syncFailed", cloudErr.Message))
			return
		}
		if services.IsCloudUnreachableError(err) {
			c.JSON(http.StatusBadGateway, apimsg.Envelope(http.StatusBadGateway, "license.syncCloudError", err.Error()))
			return
		}
		c.JSON(http.StatusBadRequest, apimsg.Envelope(http.StatusBadRequest, "license.syncFailed", err.Error()))
	}
}

// LicenseCrowdConsent GET /license/crowd-consent(admin)：当前要求的隐私授权文本
// 版本、本机最近一次同意记录与云端回报的上报区域。授权文本本身只在前端词条。
func (h *Handlers) LicenseCrowdConsent(c *gin.Context) {
	view := services.CrowdConsentStatus()
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: gin.H{
		"text_version": view.TextVersion,
		"consented":    view.Consented,
		"region":       services.CrowdTelemetryStatus().Region,
	}})
}

// LicenseCrowdTelemetry PUT /license/crowd-telemetry(admin，主节点)：众包情报
// 上报的自愿开关。开启必须携带当前版本的授权文本（用户已在弹框里勾选同意），
// 节点记录同意时间与界面语言；关闭可选择同时请求云端删除已上报的观测。
func (h *Handlers) LicenseCrowdTelemetry(c *gin.Context) {
	if !requireMasterNode(c) {
		return
	}
	var req struct {
		OptIn          *bool  `json:"opt_in"`
		ConsentVersion string `json:"consent_version,omitempty"`
		DeleteReported bool   `json:"delete_reported,omitempty"`
		Locale         string `json:"locale,omitempty"`
	}
	if !guardConfiguredJSONBody(c) {
		return
	}
	// opt_in 必须显式给出：非指针布尔会把「缺字段 / null」静默解释成显式撤回——
	// 调用方可能只是键名漂移或发了部分更新（与云服务开关同一形态）。
	if err := c.ShouldBindJSON(&req); err != nil || req.OptIn == nil {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(http.StatusBadRequest, "common.invalidRequestParams"))
		return
	}
	optIn := *req.OptIn
	if optIn && !services.CrowdTelemetryEligible() {
		// 原因按「先授权、后离线、后开关」排序：未激活或授权不含该能力的节点说明
		// 授权原因；已激活但没有云端凭据的离线授权节点没有「云服务」开关，用专门
		// 的离线键（凭据口径与云备份离线判别一致）；「云服务已关闭」只说明给授权
		// 含该能力、有凭据却没开云服务的节点。
		if !services.CloudManagementLicensed() {
			c.JSON(http.StatusConflict, apimsg.Envelope(http.StatusConflict, "license.crowdTelemetryUnavailable"))
			return
		}
		if cloudBackupOfflineLicensed() {
			c.JSON(http.StatusConflict, apimsg.Envelope(http.StatusConflict, "license.offlineLicensedNoSync"))
			return
		}
		if !services.CloudOutboundAllowed() {
			c.JSON(http.StatusConflict, apimsg.Envelope(http.StatusConflict, "license.cloudServicesOff"))
			return
		}
		c.JSON(http.StatusConflict, apimsg.Envelope(http.StatusConflict, "license.crowdTelemetryUnavailable"))
		return
	}
	if optIn && strings.TrimSpace(req.ConsentVersion) != services.CrowdConsentTextVersion {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(http.StatusBadRequest, "license.crowdConsentRequired"))
		return
	}
	deleted := 0
	var err error
	if optIn {
		err = services.ConsentCrowdTelemetry(req.Locale)
	} else {
		deleted, err = services.WithdrawCrowdTelemetry(req.DeleteReported)
	}
	if err != nil {
		switch {
		case errors.Is(err, services.ErrLazySoftCrowdUnavailable):
			c.JSON(http.StatusConflict, apimsg.Envelope(http.StatusConflict, "license.crowdTelemetryUnavailable"))
		case services.IsCloudUnreachableError(err):
			c.JSON(http.StatusBadGateway, apimsg.Envelope(http.StatusBadGateway, "license.cloudUnreachable"))
		default:
			c.JSON(http.StatusInternalServerError, apimsg.Envelope(http.StatusInternalServerError, "common.serverInternalError"))
		}
		return
	}
	detail := "众包情报上报：关闭"
	if optIn {
		detail = "众包情报上报：同意隐私授权并开启"
	} else if req.DeleteReported {
		detail = "众包情报上报：关闭并请求删除已上报记录"
	}
	recordAudit(c, "更新", "授权", services.AuditRawDetail(detail) /* audit-detail raw */)
	data := gin.H{"crowd_telemetry": services.CrowdTelemetryStatus(), "consent": services.CrowdConsentStatus()}
	if !optIn {
		data["delete_requested"] = deleted
	}
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: data})
}

// ---- 云端指令宿主 ----

// cloudCommandHost 云端管理指令在宿主侧的落点（services.CloudCommandHost）。
type cloudCommandHost struct {
	h *Handlers
}

// NewCloudCommandHost 返回交给任务引擎装配的指令宿主。
func NewCloudCommandHost(h *Handlers) services.CloudCommandHost { return cloudCommandHost{h} }

func (host cloudCommandHost) ReloadConfig() error { return host.h.applyCaddyConfigE() }

func (host cloudCommandHost) RestartService(operator string) {
	services.RecordAuditLog("cloud", "重启", "系统", services.AuditRawDetail("云端下发的管理指令触发服务重启") /* audit-detail raw */, "")
	notify.Publish(notify.Event{Type: notify.EvtRestartRequested, Fields: map[string]string{"1": "LazySoft Cloud"}})
	restartProcess()
}

func (host cloudCommandHost) Snapshot() services.CloudHostSnapshot {
	return services.CloudHostSnapshot{
		Version:    host.h.effectiveVersion(),
		NodeName:   host.h.nodeName(),
		UptimeSec:  getUptime(),
		CPUPercent: cpuPercentOrZero(),
	}
}

func (h *Handlers) effectiveVersion() string {
	dataDir, version := "", ""
	if h.cfg != nil {
		dataDir, version = h.cfg.DataDir, h.cfg.Version
	}
	if branding := loadBrandingConfig(dataDir); branding.Version != "" {
		version = branding.Version
	}
	return version
}

func (h *Handlers) lazySoftManifestKey() string {
	if h.cfg == nil {
		return ""
	}
	return h.cfg.LazySoftPublicKeyB64
}

func (h *Handlers) lazySoftCloudURL() string {
	if h.cfg == nil {
		return ""
	}
	return h.cfg.LazySoftCloudURL
}

func (h *Handlers) nodeName() string {
	if h.cfg == nil {
		return ""
	}
	return h.cfg.NodeName
}

func cpuPercentOrZero() float64 {
	value, err := getCPUPercent()
	if err != nil {
		return 0
	}
	return value
}
