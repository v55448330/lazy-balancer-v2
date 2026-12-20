package handlers

// Node-local application upgrades. Requests select no image, digest, container,
// command, or host path: the only executable input is a freshly verified release
// manifest. The admin group supplies authentication, MFA and read-only guards.

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/apimsg"
	"lazy-balancer-v2/internal/models"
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
		DataDir: h.cfg.DataDir, CurrentVersion: h.cfg.Version, Channel: services.ReleaseChannelForVersion(h.cfg.Version),
		ContainerName: appupgrade.DefaultContainerName, PublicKeyB64: h.cfg.LazySoftPublicKeyB64,
	})
}

// GetAppUpgrade returns the last verified release plus the durable updater stage.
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
	// 运行形态（2026-12-20 用户裁定）：前端在用户点预检之前就能据此说明能否自动
	// 升级——单容器形态只提示、不排队。标识语言无关，一经发布不得改。
	shape := services.AppUpgradeRuntimeShape()
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: gin.H{
		"release": services.LatestReleaseInfo(), "status": status,
		"task_id": services.AppUpgradeTaskID, "downtime_notice_key": "upgrade.downtimeNotice",
		"runtime_shape": shape, "auto_upgrade_allowed": appupgrade.CanAutoUpgrade(shape),
	}})
}

// PreflightAppUpgrade verifies a fresh manifest and local write/space/single-job
// gates. Docker pull availability is checked by the host updater before downtime.
func (h *Handlers) PreflightAppUpgrade(c *gin.Context) {
	if !requireMasterNode(c) {
		return
	}
	if !rejectCloudUpgradeWhenServicesOff(c) {
		return
	}
	service, err := h.upgradeService()
	if err != nil {
		writeAppUpgradeError(c, err)
		return
	}
	manifest, err := services.FetchAppUpgradeCandidate(c.Request.Context(), h.cfg.Version)
	if err != nil {
		writeAppUpgradeError(c, err)
		return
	}
	report, err := service.Preflight(manifest)
	if err != nil {
		writeAppUpgradeError(c, err)
		return
	}
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: report})
}

// StartAppUpgrade snapshots all backup sections through the existing consistent
// exporter, commits the signed plan, then uses the unified oneshot task lifecycle.
func (h *Handlers) StartAppUpgrade(c *gin.Context) {
	if !requireMasterNode(c) {
		return
	}
	if !rejectCloudUpgradeWhenServicesOff(c) {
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
	actx := triggerAuditContext(c, "系统", "应用版本升级")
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

// rejectCloudUpgradeWhenServicesOff 在线升级是云服务的一部分：云服务被开关关住的节点不得
// 预检或启动（镜像部署的节点在宿主机更新镜像）。返回 false 表示已写出拒绝响应。
func rejectCloudUpgradeWhenServicesOff(c *gin.Context) bool {
	if services.CloudOutboundAllowed() {
		return true
	}
	c.JSON(http.StatusConflict, apimsg.Envelope(http.StatusConflict, "license.cloudServicesOff"))
	return false
}

func writeAppUpgradeError(c *gin.Context, err error) {
	key := services.AppUpgradeErrorKey(err)
	status := http.StatusBadGateway
	messageKey := "common.serverInternalError"
	switch key {
	case appupgrade.ErrorNoNewerVersion, appupgrade.ErrorUpgradeActive:
		status = http.StatusConflict
		messageKey = "common.invalidRequestParams"
	case appupgrade.ErrorPreflightInvalid:
		status = http.StatusBadRequest
		messageKey = "common.invalidRequestParams"
	case appupgrade.ErrorStorage, appupgrade.ErrorBackupInvalid:
		status = http.StatusInternalServerError
	case appupgrade.ErrorManifestInvalid, appupgrade.ErrorManifestSignature, appupgrade.ErrorRequestInvalid:
		status = http.StatusBadGateway
	}
	var cloudErr *services.LazySoftCloudError
	if errors.As(err, &cloudErr) && cloudErr.Status == http.StatusNotFound {
		key = appupgrade.ErrorNoNewerVersion
		status = http.StatusConflict
	}
	response := apimsg.Envelope(status, messageKey)
	response.Data = gin.H{"error_key": key}
	c.JSON(status, response)
}
