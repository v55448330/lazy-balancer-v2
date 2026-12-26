package handlers

// Node-local application upgrades. Requests select no image, digest, container,
// command, or host path: the only executable input is a freshly verified release
// manifest. The admin group supplies authentication, MFA and read-only guards.

import (
	"encoding/json"
	"io"
	"net/http"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/apimsg"
	"lazy-balancer-v2/internal/models"
	"lazy-balancer-v2/internal/notify"
	"lazy-balancer-v2/internal/services"
	"lazy-balancer-v2/internal/services/appupgrade"
)

func (h *Handlers) upgradeService() (*appupgrade.Service, error) {
	if service := services.CurrentAppUpgradeService(); service != nil {
		return service, nil
	}
	if h.cfg == nil {
		return nil, &appupgrade.Error{Key: appupgrade.ErrorUpdaterUnavailable}
	}
	return services.ConfigureAppUpgrade(appupgrade.Config{
		DataDir: h.cfg.DataDir, CurrentVersion: h.cfg.Version,
		ContainerName: h.cfg.AppUpgradeContainerName, PublicKeyB64: h.cfg.LazySoftReleaseKeyB64,
		CatalogURL: h.cfg.LazySoftCatalogURL,
	})
}

// GetAppUpgrade returns the durable updater stage. It carries no release verdict:
// the only source of "what can I upgrade to" is a user-triggered CheckAppUpgrade.
func (h *Handlers) GetAppUpgrade(c *gin.Context) {
	service, err := h.upgradeService()
	if err != nil {
		writeAppUpgradeError(c, err)
		return
	}
	status, err := service.Status()
	if err != nil {
		writeAppUpgradeError(c, err)
		return
	}
	if status.Events == nil {
		status.Events = []appupgrade.StatusEvent{}
	}
	// 运行形态（2026-12-20 约定）：前端在用户点预检之前就能据此说明能否自动
	// 升级——单容器形态只提示、不排队。标识语言无关，一经发布不得改。
	shape := services.AppUpgradeRuntimeShape()
	// 最近一次「检查升级」的持久结论（节点本地文件）：从未检查或记录损坏时为
	// 显式 null——卡片「版本检查」行以它为准，不从升级状态推断版本结论。
	var lastCheck any
	if record, ok := service.LastCheck(); ok {
		lastCheck = record
	}
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: gin.H{
		"status":  status,
		"task_id": services.AppUpgradeTaskID, "downtime_notice_key": "upgrade.downtimeNotice",
		"runtime_shape": shape, "auto_upgrade_allowed": appupgrade.CanAutoUpgrade(shape),
		"last_check": lastCheck,
	}})
}

// CheckAppUpgrade is the whole of the "check for upgrades" button: the node fetches
// the official version catalog itself, lists the newest stable and beta releases
// that are newer than the running version, and returns each one's local upgrade
// verdict. The request selects no image, digest, container, command, or host path;
// manifests come only from the signed catalog and are verified with the node's
// built-in key. Docker pull availability is checked by the host updater before
// downtime. Cloud service and Pro license are not prerequisites.
func (h *Handlers) CheckAppUpgrade(c *gin.Context) {
	if !requireMasterNode(c) {
		return
	}
	service, err := h.upgradeService()
	if err != nil {
		writeAppUpgradeError(c, err)
		return
	}
	result, err := service.Check(c.Request.Context())
	if err != nil {
		writeAppUpgradeError(c, err)
		return
	}
	publishAppUpgradeAvailable(notify.LocalNodeName(), result)
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: result})
}

// publishAppUpgradeAvailable 检查到可升级版本时发 upgrade.available：版本列表
// 正式版在前、测试版在后，没有的不列；无可选项不发。
func publishAppUpgradeAvailable(node string, result appupgrade.CheckResult) {
	if len(result.Options) == 0 {
		return
	}
	stable, beta := appUpgradeAvailableVersions(result.Options)
	notify.PublishAppUpgradeAvailable(node, notify.AppUpgradeAvailableOptions(stable, beta))
}

// appUpgradeAvailableVersions 可选版本按通道拆出（正式版/测试版各至多一条）。
func appUpgradeAvailableVersions(options []appupgrade.ReleaseOption) (stable, beta string) {
	for _, option := range options {
		switch option.Channel {
		case appupgrade.ChannelStable:
			stable = option.Version
		case appupgrade.ChannelBeta:
			beta = option.Version
		}
	}
	return stable, beta
}

// StartAppUpgrade snapshots all backup sections through the existing consistent
// exporter, commits the signed plan, then uses the unified oneshot task lifecycle.
func (h *Handlers) StartAppUpgrade(c *gin.Context) {
	if !requireMasterNode(c) {
		return
	}
	service, err := h.upgradeService()
	if err != nil {
		writeAppUpgradeError(c, err)
		return
	}
	if !guardConfiguredJSONBody(c) {
		return
	}
	var input struct {
		PreflightToken string `json:"preflight_token"`
	}
	decoder := json.NewDecoder(c.Request.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil || input.PreflightToken == "" {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "common.invalidRequestParams"))
		return
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "common.invalidRequestParams"))
		return
	}
	manifest, err := service.Candidate(input.PreflightToken)
	if err != nil {
		writeAppUpgradeError(c, err)
		return
	}
	// 升级前的备份恒为全部分区（与云备份计划的备份范围无关）。
	backup, _, err := h.ExportLbbakForCloudBackup(c.Request.Context(), "")
	if err != nil {
		writeAppUpgradeError(c, &appupgrade.Error{Key: appupgrade.ErrorBackupInvalid, Cause: err})
		return
	}
	plan, err := service.CreatePlan(manifest, backup)
	if err != nil {
		writeAppUpgradeError(c, err)
		return
	}
	te := services.TaskEngine()
	if te == nil {
		_ = service.MarkFailed(plan.ID, appupgrade.ErrorUpdaterUnavailable)
		respondTaskEngineUnavailable(c)
		return
	}
	// 专用审计上下文（与从节点工单路径同口径）：明细在「手动触发任务」之外点名
	// 目标版本与通道——事后要知道这一次装的是哪个版本。
	actx := appUpgradeTriggerAuditContext(c, manifest)
	if err := services.TriggerTaskAsync(te, services.AppUpgradeTaskID, actx); err != nil {
		_ = service.MarkFailed(plan.ID, appupgrade.ErrorUpdaterUnavailable)
		respondTaskTriggerAdmissionError(c, err)
		return
	}
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: gin.H{
		"id": plan.ID, "status": plan.Status, "helper_required": true,
		"helper_key": "upgrade.hostHelperRequired", "task_id": services.AppUpgradeTaskID,
	}})
}

func writeAppUpgradeError(c *gin.Context, err error) {
	key := services.AppUpgradeErrorKey(err)
	status := appUpgradeErrorStatus(key)
	// 信封的 message_key 就是升级域的稳定键：按文档生成客户端的人读到的语义与界面一致——
	// 「已是最新」「目录取不到」不再套「请求参数无效」「服务器内部错误」这类通用键。
	response := apimsg.Envelope(status, key)
	response.Data = gin.H{"error_key": key}
	c.JSON(status, response)
}

// appUpgradeErrorStatus 升级域稳定键 → HTTP 状态。
func appUpgradeErrorStatus(key string) int {
	switch key {
	case appupgrade.ErrorNoNewerVersion, appupgrade.ErrorUpgradeActive:
		return http.StatusConflict
	case appupgrade.ErrorPreflightInvalid:
		return http.StatusBadRequest
	case appupgrade.ErrorStorage, appupgrade.ErrorBackupInvalid:
		return http.StatusInternalServerError
	default:
		return http.StatusBadGateway
	}
}

// appUpgradeTriggerAuditContext 升级启动的审计上下文：明细在「手动触发任务」之外点名目标版本
// 与通道——事后要知道这一次装的是哪个版本。目标版本是带键的明细片段，前端按界面语言渲染。
func appUpgradeTriggerAuditContext(c *gin.Context, manifest appupgrade.Manifest) services.TriggerAuditContext {
	actx := triggerAuditContext(c, "系统", "应用版本升级")
	if actx.Detail.IsZero() {
		actx.Detail = services.AuditTextDetail("audit.taskManualTrigger", actx.Name)
	}
	actx.Detail = services.AppendAuditDetail(actx.Detail,
		services.AuditTextPart("audit.appUpgradeTarget", manifest.Version, manifest.Channel))
	return actx
}
