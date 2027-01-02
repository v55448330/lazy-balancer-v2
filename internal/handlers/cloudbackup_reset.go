package handlers

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/apimsg"
	"lazy-balancer-v2/internal/models"
	"lazy-balancer-v2/internal/services"
)

var (
	cloudBackupResetMu      sync.Mutex
	cloudBackupLastResetAt  time.Time
	cloudBackupLastResetKey string
	cloudBackupLastResetPub string
)

const cloudBackupResetIdempotencyWindow = 5 * time.Second

func cloudBackupTenantPubPath(h *Handlers) string {
	if h == nil || h.cfg == nil || strings.TrimSpace(h.cfg.DataDir) == "" {
		return ""
	}
	return filepath.Join(h.cfg.DataDir, "license", "tenant_pub")
}

func tenantPubInitialized(h *Handlers) bool {
	p := cloudBackupTenantPubPath(h)
	if p == "" {
		return false
	}
	raw, err := os.ReadFile(p)
	return err == nil && strings.TrimSpace(string(raw)) != ""
}

// CloudBackupRecoveryKeyReset POST /settings/cloud-backup/recovery-key/reset（admin，主节点，MFA step-up 由 admin 组挂载）：
// 生成新 X25519 密钥对并轮换本地 tenant_pub 与云端公钥。轮换私钥生命周期（0600 pending
// 暂存 + 回读云端公钥对账 + 确认交付后清除 pending）由 services.RotateTenantRecoveryKey 单源承担；
// 只有确认云端未提交新公钥且本地回滚成功时才不落 pending，绝不回滚成与云端孤儿公钥分裂的状态。
func (h *Handlers) CloudBackupRecoveryKeyReset(c *gin.Context) {
	if !requireMasterNode(c) {
		return
	}
	if !services.CloudBackupLicensed() {
		c.JSON(http.StatusConflict, apimsg.Envelope(http.StatusConflict, cloudBackupUnavailableKey()))
		return
	}
	var req struct {
		Confirm bool `json:"confirm"`
	}
	if !guardConfiguredJSONBody(c) {
		return
	}
	if err := c.ShouldBindJSON(&req); err != nil || !req.Confirm {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(http.StatusBadRequest, "common.invalidRequestParams"))
		return
	}
	pubPath := cloudBackupTenantPubPath(h)
	if pubPath == "" {
		c.JSON(http.StatusInternalServerError, apimsg.Envelope(http.StatusInternalServerError, "cloudbackup.recoveryKeyResetFailed"))
		return
	}
	// 串行化整个轮换过程，并对刚完成的重置做同钥幂等：并发重复确认不再二次轮换。
	cloudBackupResetMu.Lock()
	defer cloudBackupResetMu.Unlock()
	if cloudBackupLastResetKey != "" && time.Since(cloudBackupLastResetAt) < cloudBackupResetIdempotencyWindow {
		if cur, err := os.ReadFile(pubPath); err == nil && strings.TrimSpace(string(cur)) == cloudBackupLastResetPub {
			c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: gin.H{"recovery_key": cloudBackupLastResetKey}})
			return
		}
	}
	// 关键轮换与对账段脱离客户端请求取消：用户关页/断连不中断本地落库与回读收尾，
	// 服务层内部回读另有 8s 独立超时预算。
	ctx, cancel := context.WithTimeout(context.WithoutCancel(c.Request.Context()), 25*time.Second)
	defer cancel()
	recoveryKey, pendingRetained, err := services.RotateTenantRecoveryKey(ctx)
	if err != nil {
		resp := apimsg.Envelope(http.StatusBadGateway, "cloudbackup.recoveryKeyResetFailed")
		// 结构化布尔标志披露本地是否仍持有可取回的 pending 私钥（语言中立，非界面文案）：
		// 前端据此提供「立即取回恢复密钥」入口；已确认回滚（false）则不误导用户取新钥。
		resp.Data = gin.H{"pending_retained": pendingRetained}
		c.JSON(http.StatusBadGateway, resp)
		return
	}

	cloudBackupLastResetAt = time.Now()
	cloudBackupLastResetKey = recoveryKey
	if cur, readErr := os.ReadFile(pubPath); readErr == nil {
		cloudBackupLastResetPub = strings.TrimSpace(string(cur))
	}
	recordAudit(c, "重置", "云备份", services.AuditRawDetail("重置云备份恢复密钥（只显示一次）") /* audit-detail raw */)
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: gin.H{"recovery_key": recoveryKey}})
}
