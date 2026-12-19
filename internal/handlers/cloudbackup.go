package handlers

// 云备份（专业版）与规则误报的面板接口。云备份在节点侧加密后上传，云端零知识：
// 面板只拿到密文元数据；恢复时在节点上解密，再走与本地备份相同的预览与还原链。

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/apimsg"
	"lazy-balancer-v2/internal/models"
	"lazy-balancer-v2/internal/services"
	"lazy-balancer-v2/internal/taskengine"
)

const cloudBackupCloudTimeout = 20 * time.Second

func cloudBackupNextRunRFC3339(value string, loc *time.Location) string {
	if loc == nil {
		loc = time.UTC
	}
	parsed, err := time.ParseInLocation("2006-01-02 15:04:05", value, loc)
	if err != nil {
		return ""
	}
	return parsed.Format(time.RFC3339)
}

// ExportLbbakForCloudBackup 云备份任务体取「配置导出包」的入口：与本地自动备份
// 同一导出函数（全部分区），返回原始字节与分区清单；加密与上传由任务体完成。
func (h *Handlers) ExportLbbakForCloudBackup(ctx context.Context) ([]byte, []string, error) {
	payload, sections, _, _, err := h.buildLbbakExport(ctx, nil)
	return payload, sections, err
}

// CloudBackupSettings GET /settings/cloud-backup（admin）：设置、运行态与云端备份列表。
func (h *Handlers) CloudBackupSettings(c *gin.Context) {
	enabled, intervalHours, keep, err := services.CloudBackupSettings()
	if err != nil {
		c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "common.serverInternalError"))
		return
	}
	state, _ := services.CloudBackupRunState()
	licensed := services.CloudBackupLicensed()
	data := gin.H{
		"licensed": licensed, "enabled": enabled, "interval_hours": intervalHours, "keep": keep,
		"state": state, "backups": []services.LazySoftCloudBackup{}, "backups_error_key": "",
	}
	if licensed {
		ctx, cancel := context.WithTimeout(c.Request.Context(), cloudBackupCloudTimeout)
		defer cancel()
		if list, err := services.ListCloudBackups(ctx); err == nil {
			data["backups"] = list
		} else {
			data["backups_error_key"] = services.CloudBackupErrorKeyFor(err)
		}
	}
	data["next_run_at"] = nil
	if task, ok := services.CloudBackupTaskView(); ok && task.NextRunAt != "" {
		if nextRun := cloudBackupNextRunRFC3339(task.NextRunAt, services.CurrentLocation()); nextRun != "" {
			data["next_run_at"] = nextRun
		}
	}
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: data})
}

// cloudBackupUnavailableKey 云备份不可用的稳定键：云服务被开关关住时说明真实原因，
// 其余情形才是授权或节点条件不具备（未激活、离线授权没有云端凭据）。
func cloudBackupUnavailableKey() string {
	if !services.CloudServicesUsable() {
		return "license.cloudServicesOff"
	}
	return "cloudbackup.notLicensed"
}

// UpdateCloudBackupSettings PUT /settings/cloud-backup（admin，主节点）：只改请求里出现的字段。
func (h *Handlers) UpdateCloudBackupSettings(c *gin.Context) {
	if !requireMasterNode(c) {
		return
	}
	var req struct {
		Enabled       *bool `json:"enabled,omitempty"`
		IntervalHours *int  `json:"interval_hours,omitempty"`
		Keep          *int  `json:"keep,omitempty"`
	}
	if !guardConfiguredJSONBody(c) {
		return
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "common.invalidRequestParams"))
		return
	}
	enabled, intervalHours, keep, err := services.CloudBackupSettings()
	if err != nil {
		c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "common.serverInternalError"))
		return
	}
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	if req.IntervalHours != nil {
		intervalHours = *req.IntervalHours
	}
	if req.Keep != nil {
		keep = *req.Keep
	}
	if enabled && !services.CloudBackupLicensed() {
		c.JSON(http.StatusConflict, apimsg.Envelope(409, cloudBackupUnavailableKey()))
		return
	}
	if err := services.SetCloudBackupSettings(enabled, intervalHours, keep); err != nil {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "cloudbackup.settingsInvalid"))
		return
	}
	stateLabel := "关闭"
	if enabled {
		stateLabel = "开启"
	}
	recordAudit(c, "更新", "云备份", services.AuditRawDetail("云备份："+stateLabel+"，间隔 "+strconv.Itoa(intervalHours)+" 小时，云端保留 "+strconv.Itoa(keep)+" 份") /* audit-detail raw */)
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: gin.H{"enabled": enabled, "interval_hours": intervalHours, "keep": keep}})
}

// RunCloudBackupNow POST /settings/cloud-backup/run（admin，主节点）：立即备份一次。
func (h *Handlers) RunCloudBackupNow(c *gin.Context) {
	if !requireMasterNode(c) {
		return
	}
	if !services.CloudBackupLicensed() {
		c.JSON(http.StatusConflict, apimsg.Envelope(409, cloudBackupUnavailableKey()))
		return
	}
	te := services.TaskEngine()
	if te == nil {
		respondTaskEngineUnavailable(c)
		return
	}
	actx := triggerAuditContext(c, "云备份", "云备份")
	if err := services.TriggerTaskAsync(te, services.CloudBackupTaskID, actx); err != nil {
		switch {
		case errors.Is(err, taskengine.ErrAlreadyRunning):
			c.JSON(http.StatusConflict, apimsg.Envelope(409, "cloudbackup.triggerAlreadyRunning"))
		case errors.Is(err, taskengine.ErrSchedulingPaused), errors.Is(err, taskengine.ErrEngineStopped):
			c.JSON(http.StatusConflict, apimsg.Envelope(409, "cloudbackup.triggerUnavailable"))
		case errors.Is(err, taskengine.ErrNotMaster):
			clusterMasterForbidden(c, err)
		default:
			services.Logf("error", "手动云备份触发失败: %v", err)
			c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "cloudbackup.triggerFailed"))
		}
		return
	}
	c.JSON(http.StatusAccepted, apimsg.Envelope(0, "cloudbackup.manualTriggerAccepted"))
}

// CloudBackupRecoveryKey GET /settings/cloud-backup/recovery-key（admin，主节点）：
// 云端还没有本租户的恢复密钥时由本节点生成并只返回这一次。
func (h *Handlers) CloudBackupRecoveryKey(c *gin.Context) {
	if !requireMasterNode(c) {
		return
	}
	if !services.CloudBackupLicensed() {
		c.JSON(http.StatusConflict, apimsg.Envelope(409, cloudBackupUnavailableKey()))
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), cloudBackupCloudTimeout)
	defer cancel()
	recoveryKey, created, err := services.EnsureTenantKey(ctx)
	if err != nil {
		c.JSON(http.StatusBadGateway, apimsg.Envelope(502, "cloudbackup.recoveryKeyUnavailable", services.CloudBackupErrorKeyFor(err)))
		return
	}
	if !created {
		c.JSON(http.StatusConflict, apimsg.Envelope(409, "cloudbackup.recoveryKeyShownOnce"))
		return
	}
	recordAudit(c, "查看", "云备份", services.AuditRawDetail("生成云备份恢复密钥（只显示一次）") /* audit-detail raw */)
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: gin.H{"recovery_key": recoveryKey}})
}

type cloudBackupRestoreRequest struct {
	BackupID    string `json:"backup_id"`
	RecoveryKey string `json:"recovery_key,omitempty"`
	Ticket      string `json:"ticket,omitempty"`
}

// fetchCloudBackup 取回并解开一份云端备份；失败时已写好应答，返回 ok=false。
func (h *Handlers) fetchCloudBackup(c *gin.Context, req cloudBackupRestoreRequest) ([]byte, bool) {
	if !requireMasterNode(c) {
		return nil, false
	}
	if req.BackupID == "" {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "common.invalidRequestParams"))
		return nil, false
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), cloudBackupCloudTimeout)
	defer cancel()
	plaintext, err := services.FetchCloudBackupPlaintext(ctx, req.BackupID, req.Ticket, req.RecoveryKey)
	if err != nil {
		switch {
		case errors.Is(err, services.ErrCloudBackupIntegrity):
			c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "cloudbackup.restoreInvalidKey"))
		case services.IsCloudUnreachableError(err):
			c.JSON(http.StatusBadGateway, apimsg.Envelope(502, "license.cloudUnreachable"))
		default:
			c.JSON(http.StatusBadGateway, apimsg.Envelope(502, "cloudbackup.backupUnavailable", services.CloudBackupErrorKeyFor(err)))
		}
		return nil, false
	}
	return plaintext, true
}

// CloudBackupRestorePreview POST /settings/cloud-backup/restore/preview（admin，主节点）：
// 解密后走与本地备份相同的导入校验链。
func (h *Handlers) CloudBackupRestorePreview(c *gin.Context) {
	var req cloudBackupRestoreRequest
	if !guardConfiguredJSONBody(c) {
		return
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "common.invalidRequestParams"))
		return
	}
	plaintext, ok := h.fetchCloudBackup(c, req)
	if !ok {
		return
	}
	c.Request.Body = io.NopCloser(bytes.NewReader(plaintext))
	h.ValidateConfigImport(c)
}

// CloudBackupRestore POST /settings/cloud-backup/restore（admin，主节点）：解密后还原。
func (h *Handlers) CloudBackupRestore(c *gin.Context) {
	var req cloudBackupRestoreRequest
	if !guardConfiguredJSONBody(c) {
		return
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "common.invalidRequestParams"))
		return
	}
	plaintext, ok := h.fetchCloudBackup(c, req)
	if !ok {
		return
	}
	recordAudit(c, "还原", "云备份", services.AuditRawDetail("从云端备份还原："+req.BackupID) /* audit-detail raw */)
	h.importConfigBackupCore(c, plaintext, "cloud-"+req.BackupID+".lbbak", "还原")
}

// cloudBackupDownloadName 备份 ID 来自请求体，进入附件文件名前只保留字母、数字与 -_.：
// 响应头不得回写任意输入（引号、换行会让 Content-Disposition 失去附件语义）。
func cloudBackupDownloadName(backupID string) string {
	var name strings.Builder
	for _, r := range backupID {
		if name.Len() >= 64 {
			break
		}
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			name.WriteRune(r)
		}
	}
	if name.Len() == 0 {
		return "cloud-backup.lbbak"
	}
	return "cloud-" + name.String() + ".lbbak"
}

// CloudBackupDownload POST /settings/cloud-backup/download（admin，主节点）：取回一份云端备份，
// 在本节点解密后作为备份文件下载。取回、解密与失败口径和还原预览是同一条链；下载下来的
// 文件与本地备份同格式，可经「导入」还原。
func (h *Handlers) CloudBackupDownload(c *gin.Context) {
	var req cloudBackupRestoreRequest
	if !guardConfiguredJSONBody(c) {
		return
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "common.invalidRequestParams"))
		return
	}
	if !services.CloudBackupLicensed() {
		c.JSON(http.StatusConflict, apimsg.Envelope(409, cloudBackupUnavailableKey()))
		return
	}
	plaintext, ok := h.fetchCloudBackup(c, req)
	if !ok {
		return
	}
	recordAudit(c, "查看", "云备份", services.AuditRawDetail("下载云备份："+req.BackupID) /* audit-detail raw */)
	c.Header("Content-Disposition", `attachment; filename="`+cloudBackupDownloadName(req.BackupID)+`"`)
	c.Data(http.StatusOK, "application/octet-stream", plaintext)
}

// SecurityEventFalsePositive POST /security/events/:id/false-positive（admin）：
// 把一条拦截记录标记为误报——只按规则号累计，不外发任何请求内容。
func (h *Handlers) SecurityEventFalsePositive(c *gin.Context) {
	eventID, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil || eventID <= 0 {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "common.invalidRequestParams"))
		return
	}
	ruleID, err := services.SecurityEventRuleID(eventID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "common.serverInternalError"))
		return
	}
	if ruleID == "" {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.falsePositiveRuleMissing"))
		return
	}
	if err := services.RecordRuleFalsePositive(ruleID); err != nil {
		c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "common.serverInternalError"))
		return
	}
	recordAudit(c, "标记", "安全事件", services.AuditRawDetail("标记规则误报："+ruleID) /* audit-detail raw */)
	c.JSON(http.StatusAccepted, models.APIResponse{Code: 0, Data: gin.H{"recorded": true, "rule_id": ruleID}})
}
