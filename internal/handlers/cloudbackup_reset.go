package handlers

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/apimsg"
	"lazy-balancer-v2/internal/atomicfile"
	"lazy-balancer-v2/internal/entitlement"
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

// formatLocalRecoveryKey 与 services.FormatRecoveryKey 逐字一致：
// 32 字节种子 base32 无填充大写，按 4 字符分 13 组、组间连字符。
func formatLocalRecoveryKey(priv *ecdh.PrivateKey) string {
	encoded := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(priv.Bytes())
	var out strings.Builder
	for i := 0; i < len(encoded); i += 4 {
		if i > 0 {
			out.WriteByte('-')
		}
		end := min(i+4, len(encoded))
		out.WriteString(encoded[i:end])
	}
	return out.String()
}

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

// rotateCloudTenantPubOnCloud 调云控 POST /api/v1/edge/backups/tenant-key/rotate 轮换租户公钥。
func rotateCloudTenantPubOnCloud(ctx context.Context, baseURL, pubB64 string) error {
	if strings.TrimSpace(baseURL) == "" {
		return errors.New("cloud backup base url is empty")
	}
	token := strings.TrimSpace(entitlement.AgentToken())
	if token == "" {
		return errors.New("cloud agent token is empty")
	}
	body, err := json.Marshal(map[string]string{"public_key_b64": pubB64})
	if err != nil {
		return err
	}
	endpoint := strings.TrimRight(baseURL, "/") + "/api/v1/edge/backups/tenant-key/rotate"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return fmt.Errorf("tenant-key rotate returned HTTP %d", resp.StatusCode)
	}
	return nil
}

// CloudBackupRecoveryKeyReset POST /settings/cloud-backup/recovery-key/reset（admin，主节点，MFA step-up 由 admin 组挂载）：
// 生成新 X25519 密钥对并轮换本地 tenant_pub 与云端公钥；云端失败回滚本地公钥，私钥绝不落盘，只在本响应返回一次。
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
	oldRaw, oldErr := os.ReadFile(pubPath)
	oldExists := oldErr == nil

	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		c.JSON(http.StatusInternalServerError, apimsg.Envelope(http.StatusInternalServerError, "cloudbackup.recoveryKeyResetFailed"))
		return
	}
	pubB64 := base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes())
	if err := atomicfile.WriteAtomic(pubPath, []byte(pubB64+"\n"), 0o600); err != nil {
		services.Logf("error", "重置云备份恢复密钥：写入本地租户公钥失败: %v", err)
		c.JSON(http.StatusInternalServerError, apimsg.Envelope(http.StatusInternalServerError, "cloudbackup.recoveryKeyResetFailed"))
		return
	}

	baseURL := services.LazySoftCloudURL()
	if baseURL == "" && h.cfg != nil {
		baseURL = h.cfg.LazySoftCloudURL
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 20*time.Second)
	defer cancel()
	if err := rotateCloudTenantPubOnCloud(ctx, baseURL, pubB64); err != nil {
		// 云端轮换失败：立即回滚本地公钥，确保本地加密公钥与云端公钥绝不分裂。
		var rbErr error
		if oldExists {
			rbErr = atomicfile.WriteAtomic(pubPath, oldRaw, 0o600)
		} else {
			rbErr = os.Remove(pubPath)
		}
		services.Logf("error", "重置云备份恢复密钥：云端轮换公钥失败，已回滚本地公钥（rollbackErr=%v）: %v", rbErr, err)
		c.JSON(http.StatusBadGateway, apimsg.Envelope(http.StatusBadGateway, "cloudbackup.recoveryKeyResetFailed"))
		return
	}

	recoveryKey := formatLocalRecoveryKey(priv)
	cloudBackupLastResetAt = time.Now()
	cloudBackupLastResetKey = recoveryKey
	cloudBackupLastResetPub = pubB64
	recordAudit(c, "重置", "云备份", services.AuditRawDetail("重置云备份恢复密钥（只显示一次）") /* audit-detail raw */)
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: gin.H{"recovery_key": recoveryKey}})
}
