package handlers

// 飞书配对码 REST（登录用户自助，照 QQ 绑定码口径）：POST 发起配对（弹框显示
// 6 位码，用户在飞书里向机器人发「绑定 <码>」）、GET 轮询绑定结果、DELETE 取消。
// 凭据来源：channel_id>0 时读本人（或管理员代管）通道里已存的 app_id/app_secret；
// 否则用请求体里的 app_id/app_secret。绑定成功 = 面板经事件长连接收到入站指令
// 并回填接收者（GET 轮询领取）。

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/apimsg"
	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
	"lazy-balancer-v2/internal/notify"
	"lazy-balancer-v2/internal/services"
)

// feishuPairFieldBounds 配对请求体凭据字段上限（与 validateChannelTarget 同口径）。
const (
	feishuPairAppIDMax  = 64
	feishuPairSecretMax = 256
)

// errFeishuPairFields 配对发起的凭据字段缺失/超限（回 notify.channelTargetValidationFailed
// 的参数，中文母本与通道保存门同一口径）。
var errFeishuPairFields = errors.New("飞书通道需要 App ID、App Secret 与接收者")

// errFeishuPairWrongType channel_id 指向的通道不是飞书通道。
var errFeishuPairWrongType = errors.New("配对仅支持飞书通道")

// notifyFeishuPairAllowed 一次配对发起是否在限流窗口内（发起在内存里留会话并唤醒
// 长连接，次数必须有界；轮询无外呼不限流）。
func notifyFeishuPairAllowed(uid int64) bool {
	return services.NotifyActionAllowed("notify.feishu_pair", uid, 10, notifyActionWindow)
}

// PostFeishuPair POST /notification/feishu/pair——发起配对，返回 6 位码（5 分钟有效）。
func (h *Handlers) PostFeishuPair(c *gin.Context) {
	uid := contextUserID(c)
	// 限流先于参数解析：被限流的请求不探通道存在性，也不占内存条目。
	if !notifyFeishuPairAllowed(uid) {
		c.JSON(http.StatusTooManyRequests, apimsg.Envelope(429, "notify.bindRateLimited"))
		return
	}
	var req struct {
		AppID     string `json:"app_id"`
		AppSecret string `json:"app_secret"`
		ChannelID int64  `json:"channel_id"`
	}
	if !guardConfiguredJSONBody(c) {
		return
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "common.malformedRequest"))
		return
	}
	appID, appSecret := req.AppID, req.AppSecret
	if req.ChannelID > 0 {
		// 通道凭据优先：必须 type=feishu 且属主或管理员（他人通道 403，与通道更新/删除/测试同口径）。
		admin := isAdminRequest(c)
		var owner int64
		var typ, target string
		qerr := db.DB.QueryRow(`SELECT user_id, type, COALESCE(target,'') FROM notification_channels WHERE id=?`, req.ChannelID).
			Scan(&owner, &typ, &target)
		if errors.Is(qerr, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, apimsg.Envelope(404, "notify.channelNotFound"))
			return
		}
		if qerr != nil {
			// 库读故障（忙/锁/关停）不是「通道不存在」：500 键化 + 底层原因进运行
			// 日志，与通道更新/删除/测试/重发的属主预检同口径（audit167 A167-H07-P3-01）。
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.channelListQueryFailed", qerr))
			return
		}
		if owner != uid && !admin {
			c.JSON(http.StatusForbidden, apimsg.Envelope(403, "notify.canOnlyManageOwnChannel"))
			return
		}
		if typ != channelTypeFeishu {
			c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "notify.channelTargetValidationFailed", apimsg.ErrMsg(errFeishuPairWrongType)))
			return
		}
		var stored struct {
			AppID     string `json:"app_id"`
			AppSecret string `json:"app_secret"`
		}
		_ = json.Unmarshal([]byte(target), &stored)
		if stored.AppID == "" || stored.AppSecret == "" {
			c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "notify.feishuCredentialsInvalid"))
			return
		}
		appID, appSecret = stored.AppID, stored.AppSecret
	} else if appID == "" || appSecret == "" || len(appID) > feishuPairAppIDMax || len(appSecret) > feishuPairSecretMax {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "notify.channelTargetValidationFailed", apimsg.ErrMsg(errFeishuPairFields)))
		return
	}
	code := notify.StartFeishuPair(uid, appID, appSecret)
	recordAudit(c, "绑定", "通知通道", services.AuditRawDetail("发起飞书配对（待发送 绑定 <码>）") /* audit-detail raw */)
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: gin.H{"code": code, "expires_in": int((5 * time.Minute).Seconds())}})
}

// GetFeishuPair GET /notification/feishu/pair——轮询配对结果（无外呼，不限流）。
// has_task=false 且 expired=true：会话超期已清；bound=true：领取即清（再轮询回无会话）。
func (h *Handlers) GetFeishuPair(c *gin.Context) {
	hasTask, expired, r := notify.PollFeishuPair(contextUserID(c))
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: gin.H{
		"has_task":        hasTask,
		"expired":         expired,
		"bound":           r.Bound,
		"receive_id_type": r.ReceiveIDType,
		"receive_id":      r.ReceiveID,
	}})
}

// DeleteFeishuPair DELETE /notification/feishu/pair——弹框关闭/切类型时取消会话。
func (h *Handlers) DeleteFeishuPair(c *gin.Context) {
	notify.ClearFeishuPair(contextUserID(c))
	recordAudit(c, "绑定", "通知通道", services.AuditRawDetail("取消飞书配对") /* audit-detail raw */)
	c.JSON(http.StatusOK, models.APIResponse{Code: 0})
}
