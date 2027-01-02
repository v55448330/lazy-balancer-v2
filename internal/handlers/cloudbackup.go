package handlers

// 云备份（专业版）与规则误报的面板接口。云备份在节点侧加密后上传，云端零知识：
// 面板只拿到密文元数据；恢复时在节点上解密，再走与本地备份相同的预览与还原链。

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/apimsg"
	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/entitlement"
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

// ExportLbbakForCloudBackup 云备份任务体取「配置导出包」的入口：与本地自动备份同一
// 导出函数与同一份范围解码，按云备份计划的备份范围导出（空 = 全部分区）；加密与上传
// 由任务体完成。
func (h *Handlers) ExportLbbakForCloudBackup(ctx context.Context, sectionsRaw string) ([]byte, []string, error) {
	sections, err := decodeAutoBackupSectionsRaw(sql.NullString{String: sectionsRaw, Valid: strings.TrimSpace(sectionsRaw) != ""})
	if err != nil {
		return nil, nil, err
	}
	payload, exported, _, _, err := h.buildLbbakExport(ctx, sections)
	return payload, exported, err
}

// cloudBackupSectionsForView 计划里的备份范围 → 分类键数组；存储值损坏时回落治理默认。
func cloudBackupSectionsForView(raw string) []string {
	if sections, err := decodeAutoBackupSectionsRaw(sql.NullString{String: raw, Valid: strings.TrimSpace(raw) != ""}); err == nil && len(sections) > 0 {
		return sections
	}
	var fallback []string
	_ = json.Unmarshal([]byte(db.DefaultAutoBackupSections), &fallback)
	return fallback
}

// backupPlanAuditLabel 计划的审计摘要：「每天 03:00」「每周3 03:00」「每月5日 03:00」。
func backupPlanAuditLabel(frequency string, day int, hhmm string) string {
	switch frequency {
	case "weekly":
		return fmt.Sprintf("每周%d %s", day, hhmm)
	case "monthly":
		return fmt.Sprintf("每月%d日 %s", day, hhmm)
	default:
		return "每天 " + hhmm
	}
}

// CloudBackupSettings GET /settings/cloud-backup（admin）：设置、运行态与云端备份列表。
func (h *Handlers) CloudBackupSettings(c *gin.Context) {
	// 运行态先取，必须早于「上次备份时间」与云端列表：列表请求最长可达 20 秒，备份若在这期间
	// 结束，「不在运行 + 旧的上次时间」会被面板判成这次运行没有执行。
	data := gin.H{"running": false, "next_run_at": nil}
	if task, ok := services.CloudBackupTaskView(); ok {
		data["running"] = task.Status == services.TaskStatusRunning
		if task.NextRunAt != "" {
			if nextRun := cloudBackupNextRunRFC3339(task.NextRunAt, services.CurrentLocation()); nextRun != "" {
				data["next_run_at"] = nextRun
			}
		}
	}
	enabled, plan, err := services.CloudBackupSettings()
	if err != nil {
		c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "common.serverInternalError"))
		return
	}
	state, _ := services.CloudBackupRunState()
	licensed := services.CloudBackupLicensed()
	data["licensed"] = licensed
	data["recovery_key_initialized"] = tenantPubInitialized(h)
	data["enabled"] = enabled
	data["frequency"] = plan.Frequency
	data["time"] = plan.Time
	data["day"] = plan.Day
	data["keep"] = plan.Keep
	data["sections"] = cloudBackupSectionsForView(plan.Sections)
	data["state"] = state
	data["backups"] = []services.LazySoftCloudBackup{}
	data["backups_error_key"] = ""
	if licensed {
		ctx, cancel := context.WithTimeout(c.Request.Context(), cloudBackupCloudTimeout)
		defer cancel()
		if list, err := services.ListCloudBackups(ctx); err == nil {
			data["backups"] = list
		} else {
			data["backups_error_key"] = services.CloudBackupErrorKeyFor(err)
		}
	}
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: data})
}

// cloudBackupOfflineLicensed 节点已激活专业版但没有任何云端凭据（离线授权）：它没有
// 「云服务」开关、也不与云端通信，409 原因要与「授权含能力但没开云服务」区分开。
// 凭据口径与 services.cloudCredentialsPresent 一致（代理令牌，或集群注册凭据）。
func cloudBackupOfflineLicensed() bool {
	if !entitlement.CurrentStatus().Active {
		return false
	}
	if strings.TrimSpace(entitlement.AgentToken()) != "" {
		return false
	}
	cluster := strings.TrimSpace(entitlement.ClusterID()) != "" && strings.TrimSpace(entitlement.EnrollmentToken()) != ""
	return !cluster
}

// cloudBackupUnavailableKey 云备份不可用的稳定键：先授权、后离线、后开关——未激活
// 或授权不含云端能力的节点是授权原因；已激活但没有云端凭据的离线授权节点没有
// 「云服务」开关，用专门的离线键；授权含该能力、有凭据却没开云服务的节点才是
// 云服务原因。
func cloudBackupUnavailableKey() string {
	if !services.CloudManagementLicensed() {
		return "cloudbackup.notLicensed"
	}
	if cloudBackupOfflineLicensed() {
		return "license.offlineLicensedNoSync"
	}
	return "license.cloudServicesOff"
}

// 云备份保留份数范围 1–90（与云端硬上限、前端 keep-max 及导入校验一致）；
// 本地自动备份保持 1–30（autoBackupKeepMax）不变。
const (
	cloudBackupKeepMin = 1
	cloudBackupKeepMax = 90
)

// UpdateCloudBackupSettings PUT /settings/cloud-backup（admin，主节点）：整体替换云备份计划。
// 字段口径同本地自动备份（PUT /settings/auto-backup），仅保留份数上限为 1–90（本地 1–30）。
func (h *Handlers) UpdateCloudBackupSettings(c *gin.Context) {
	// 计划列在 global_config 全量替换范围内：导入窗口内的提交会被导入静默覆盖，
	// 与同族写者同口径 409 fast-fail。
	if rejectWriteDuringImport(c, "backup.importInProgressSaveCloudBackupSettings") {
		return
	}
	if !requireMasterNode(c) {
		return
	}
	req, ok := bindBackupPlanRequest(c, cloudBackupKeepMin, cloudBackupKeepMax)
	if !ok {
		return
	}
	if *req.Enabled && !services.CloudBackupLicensed() {
		c.JSON(http.StatusConflict, apimsg.Envelope(409, cloudBackupUnavailableKey()))
		return
	}
	// 分类键数组序列化不会失败；万一失败按通用内部错误应答（不直出服务层错误原文）。
	sectionsJSON, err := json.Marshal(req.Sections)
	if err != nil {
		c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "common.serverInternalError"))
		return
	}
	plan := services.CloudBackupPlan{Frequency: *req.Frequency, Time: *req.Time, Day: *req.Day, Keep: *req.Keep, Sections: string(sectionsJSON)}
	if err := services.SetCloudBackupSettings(*req.Enabled, plan); err != nil {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "cloudbackup.settingsInvalid"))
		return
	}
	stateLabel := "关闭"
	if *req.Enabled {
		stateLabel = "开启"
	}
	recordAudit(c, "更新", "云备份", services.AuditRawDetail("云备份："+stateLabel+"，"+backupPlanAuditLabel(*req.Frequency, *req.Day, *req.Time)+"，云端保留 "+strconv.Itoa(*req.Keep)+" 份") /* audit-detail raw */)
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: gin.H{
		"enabled": *req.Enabled, "frequency": plan.Frequency, "time": plan.Time, "day": plan.Day, "keep": plan.Keep, "sections": req.Sections,
	}})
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
	// 云备份取回共用一道授权门：关闭云服务或授权失效后，节点既发的 Agent Token
	// 不得再用于向云端取回备份（还原预览、正式还原与下载三个消费方同口径）。
	if !services.CloudBackupLicensed() {
		c.JSON(http.StatusConflict, apimsg.Envelope(409, cloudBackupUnavailableKey()))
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
		var cloudErr *services.LazySoftCloudError
		switch {
		case errors.Is(err, services.ErrCloudBackupIntegrity):
			c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "cloudbackup.restoreInvalidKey"))
		case errors.As(err, &cloudErr) && (cloudErr.Status == http.StatusForbidden || cloudErr.Code == "restore_ticket_invalid"):
			// 云端 403 / restore_ticket_invalid 是恢复票或凭据前置条件缺失，不是云端取回故障。
			c.JSON(http.StatusForbidden, apimsg.Envelope(403, "cloudbackup.restoreTicketRequired"))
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
	// 成功「还原」审计由 importConfigBackupCore 在提交成功后写入；提前记会把 409/400 失败误报成已还原。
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
	plaintext, ok := h.fetchCloudBackup(c, req)
	if !ok {
		return
	}
	recordAudit(c, "查看", "云备份", services.AuditRawDetail("下载云备份："+req.BackupID) /* audit-detail raw */)
	c.Header("Content-Disposition", `attachment; filename="`+cloudBackupDownloadName(req.BackupID)+`"`)
	c.Data(http.StatusOK, "application/octet-stream", plaintext)
}

// CloudBackupDelete DELETE /settings/cloud-backup/:id（admin，主节点）：删除本租户的一份
// 云端备份。云端没有这份备份时按稳定键 404，不落审计。
func (h *Handlers) CloudBackupDelete(c *gin.Context) {
	if !requireMasterNode(c) {
		return
	}
	backupID := strings.TrimSpace(c.Param("id"))
	if backupID == "" || len(backupID) > 128 {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "common.invalidRequestParams"))
		return
	}
	if !services.CloudBackupLicensed() {
		c.JSON(http.StatusConflict, apimsg.Envelope(409, cloudBackupUnavailableKey()))
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), cloudBackupCloudTimeout)
	defer cancel()
	if err := services.DeleteCloudBackup(ctx, backupID); err != nil {
		switch {
		case errors.Is(err, services.ErrCloudBackupNotFound):
			c.JSON(http.StatusNotFound, apimsg.Envelope(404, services.CloudBackupErrorNotFound))
		case services.IsCloudUnreachableError(err):
			c.JSON(http.StatusBadGateway, apimsg.Envelope(502, "license.cloudUnreachable"))
		default:
			c.JSON(http.StatusBadGateway, apimsg.Envelope(502, "cloudbackup.backupUnavailable", services.CloudBackupErrorKeyFor(err)))
		}
		return
	}
	recordAudit(c, "删除", "云备份", services.AuditRawDetail("删除云备份："+backupID) /* audit-detail raw */)
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: gin.H{"backup_id": backupID, "deleted": true}})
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
