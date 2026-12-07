package handlers

// 微信 iLink 扫码登录 REST：二维码获取 / 状态轮询，以及通道向导的微信分支判据。登录
// 用户自助（2026-12-08 裁定：微信机器人按用户，不再限管理员）。协议与凭据见
// internal/notify/wxbot.go：扫码会话、待钉凭据都按发起的用户记，别人轮询得到 idle；
// 只有管理员在全局登录凭据未配置时首登落全局（此后全局不再用于发送）。

import (
	"context"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/apimsg"
	"lazy-balancer-v2/internal/models"
	"lazy-balancer-v2/internal/notify"
	"lazy-balancer-v2/internal/services"
)

// StartWxQRLogin POST /notification/wx/qr/start——当前用户发起扫码登录，返回
// qrcode_img_content（可直接渲染为二维码图）。同一用户重新发起会替换自己的旧会话。
func (h *Handlers) StartWxQRLogin(c *gin.Context) {
	uid := contextUserID(c)
	// 产码每次都会外呼微信：按用户限流（任何登录用户都能触发）。
	if !notifyWxQRStartAllowed(uid) {
		c.JSON(http.StatusTooManyRequests, apimsg.Envelope(429, "notify.bindRateLimited"))
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 15*time.Second)
	defer cancel()
	qrImg, err := notify.WxQRLoginStart(ctx, uid, isAdminRequest(c))
	if err != nil {
		c.JSON(http.StatusBadGateway, apimsg.Envelope(502, "notify.wxLoginStartFailed", err.Error()))
		return
	}
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: gin.H{"qr_content": qrImg}})
}

// GetWxQRStatus GET /notification/wx/qr/status——轮询本人发起的扫码会话（wait / scaned /
// confirmed / expired，另含 need_verifycode / scaned_but_redirect / verify_code_blocked /
// binded_redirect；没有本人的会话回 idle）。confirmed 时凭据已记为本人待钉（管理员首登
// 另落全局），响应带扫码者 wxid 与 bot account_id 供弹框注册绑定会话。
// ?verify_code=：手机端数字配对码，状态含 need_verifycode 之后由前端提交，随这一次轮询
// 带给微信。
func (h *Handlers) GetWxQRStatus(c *gin.Context) {
	uid := contextUserID(c)
	// 有进行中的会话时每次轮询都外呼微信：按用户限流（没有会话的轮询在下面得到 idle，
	// 不占额度；上限 60 次/分钟，前端 3 秒一拍不受影响）。
	if notify.WxQRLoginActiveFor(uid) && !notifyWxPollAllowed(uid) {
		c.JSON(http.StatusTooManyRequests, apimsg.Envelope(429, "notify.bindRateLimited"))
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 45*time.Second)
	defer cancel()
	status, confirmed, err := notify.WxQRLoginPoll(ctx, uid, c.Query("verify_code"))
	if err != nil {
		c.JSON(http.StatusBadGateway, apimsg.Envelope(502, "notify.wxLoginPollFailed", err.Error()))
		return
	}
	if confirmed {
		// 登录确认即凭据就绪——产码 start 不记（一次登录一次审计）。
		recordAudit(c, "绑定", "通知设置", services.AuditRawDetail("微信机器人扫码登录成功") /* audit-detail raw */)
	}
	data := gin.H{"status": status, "confirmed": confirmed}
	if confirmed {
		data["scanner_id"], data["bot_key"] = notify.WxScanIdentity(uid)
	}
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: data})
}

// GetWxBindState GET /notification/wx/bind-state——通道向导微信分支判据：receiver 优先取
// 「本次扫码确认」凭据的扫码者 wxid（本人的待钉凭据）；没有时才领本人机器人的最近入站
// 接收者（3 分钟内有效，领取即清）。本人扫码进行中 notify 侧不回填入站接收者——防
// 扫码期间旧 bot 入站消息泄漏旧 wxid（未扫码跳 wxid 根因）。bot_ready 按用户算：本人
// 有待钉的扫码凭据，或本人通道里钉着登录凭据；全局登录凭据不算。
func (h *Handlers) GetWxBindState(c *gin.Context) {
	const captureWindow = 3 * time.Minute
	uid := contextUserID(c)
	receiver := notify.WxDefaultReceiver(uid)
	if receiver == "" {
		receiver = notify.WxTakePendingReceiver(uid, captureWindow)
	}
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: gin.H{
		"bot_ready": notify.WxBotLoggedIn(uid),
		"receiver":  receiver,
	}})
}
