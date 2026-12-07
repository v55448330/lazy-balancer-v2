package handlers

// 绑定会话 REST（弹框统一绑定流程：扫码→连接测试→发送「绑定测试」→确认→保存）：
// POST 注册会话（扫码确认后），GET 轮询 phase/连接态。per-user（business 组鉴权）。
// 入站「绑定测试」由 notify 入站处理挂钩标记 confirmed+品牌回复；保存门控由弹框
// 据 phase 决定。审计：注册/确认属绑定动作，handler 显式留痕（Explicit）。

import (
	"lazy-balancer-v2/internal/services"
	"net/http"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/apimsg"
	"lazy-balancer-v2/internal/models"
	"lazy-balancer-v2/internal/notify"
)

// maxBindSessionBodyBytes 绑定会话端点的请求体上限：只有类型、扫码者、机器人三个
// 标识字段，合法请求不过百余字节。全局请求体上限以 MB 计，任凭它就会把超大串整个
// 读进内存再解析。
const maxBindSessionBodyBytes = 4 << 10

// PostBindSession POST /notification/bind-session——扫码确认+连接测试后注册会话。
func (h *Handlers) PostBindSession(c *gin.Context) {
	var req struct {
		Type      string `json:"type"`
		ScannerID string `json:"scanner_id"`
		BotKey    string `json:"bot_key"`
	}
	if c.Request.ContentLength > maxBindSessionBodyBytes {
		c.JSON(http.StatusRequestEntityTooLarge, apimsg.Envelope(413, "common.requestBodyTooLarge"))
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxBindSessionBodyBytes)
	if err := c.ShouldBindJSON(&req); err != nil {
		if isRequestBodyTooLarge(err) {
			c.JSON(http.StatusRequestEntityTooLarge, apimsg.Envelope(413, "common.requestBodyTooLarge"))
			return
		}
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "common.malformedRequest"))
		return
	}
	// 标识字段有长度上限：会话条目连同键留在内存里到过期为止，大小必须有界。
	if (req.Type != "qq" && req.Type != "wx_clawbot") || req.ScannerID == "" || len(req.ScannerID) > notify.BindSessionFieldMax || len(req.BotKey) > notify.BindSessionFieldMax {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "common.malformedRequest"))
		return
	}
	uid := contextUserID(c)
	// 发起绑定会话按用户限流：每次新增一个保留 10 分钟的内存条目并唤醒一次对账。
	if !notifyBindSessionAllowed(uid) {
		c.JSON(http.StatusTooManyRequests, apimsg.Envelope(429, "notify.bindRateLimited"))
		return
	}
	// 绑定会话只能挂在本人这次绑定/扫码得到的机器人上：会话键里的扫码者与机器人只是
	// 标识，不设这道门就能用别人的机器人建会话——轮询拿到它的在线态、等它的入站
	// 「绑定测试」来确认。QQ 认本人绑定记录里的 appid 与 openid（扫码者就是绑定记录
	// 里的那个人）；微信认本人待钉凭据的扫码者与机器人。QQ 待绑定 secret 随会话携带，
	// supervisor 提前建连破死锁；wx 凭据经本人待钉凭据枚举，secret 留空。
	secret, ownBot := "", false
	if req.Type == "qq" {
		qqTaskMu.Lock()
		if b, ok := qqBoundByUser[uid]; ok && b.AppID == req.BotKey && b.OpenID == req.ScannerID {
			ownBot, secret = true, b.Secret
		}
		qqTaskMu.Unlock()
	} else {
		scannerID, botKey := notify.WxScanIdentity(uid)
		ownBot = scannerID != "" && scannerID == req.ScannerID && botKey != "" && botKey == req.BotKey
	}
	if !ownBot {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "notify.bindSessionBotNotOwn"))
		return
	}
	if !notify.StartBindSessionWithCred(uid, req.Type, req.ScannerID, req.BotKey, secret) {
		// 会话键（类型|扫码者|机器人）正由另一个用户进行：不覆盖。
		c.JSON(http.StatusConflict, apimsg.Envelope(409, "notify.bindSessionTaken"))
		return
	}
	recordAudit(c, "绑定", "通知通道", services.AuditRawDetail("发起绑定会话（"+req.Type+"，待发送绑定测试）") /* audit-detail raw */)
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: gin.H{
		"phase":     "awaiting_message",
		"connected": notify.BindSessionConnected(req.Type, req.BotKey),
	}})
}

// GetBindSession GET /notification/bind-session——轮询会话 phase/接收者/连接态。非属主
// 或无会话=idle，且不给连接态（会话标识不构成访问凭据，不得借此探知机器人在线否）。
func (h *Handlers) GetBindSession(c *gin.Context) {
	typ := c.Query("type")
	scannerID := c.Query("scanner_id")
	botKey := c.Query("bot_key")
	phase, receiver, connected := notify.PollBindSessionView(contextUserID(c), typ, scannerID, botKey)
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: gin.H{
		"phase":     phase,
		"receiver":  receiver,
		"connected": connected,
	}})
}

// DeleteBindSession DELETE /notification/bind-session——弹框取消清理绑定会话+
// 待绑定凭据（防幽灵入站连接）。qq 同步清 qqBoundByUser 匹配项。
func (h *Handlers) DeleteBindSession(c *gin.Context) {
	typ := c.Query("type")
	scannerID := c.Query("scanner_id")
	botKey := c.Query("bot_key")
	uid := contextUserID(c)
	if typ == "qq" {
		qqTaskMu.Lock()
		if b, ok := qqBoundByUser[uid]; ok && b.AppID == botKey {
			delete(qqBoundByUser, uid)
		}
		qqTaskMu.Unlock()
	}
	notify.AbortBindSession(uid, typ, scannerID, botKey)
	recordAudit(c, "绑定", "通知通道", services.AuditRawDetail("取消绑定会话（"+typ+"）") /* audit-detail raw */)
	c.JSON(http.StatusOK, models.APIResponse{Code: 0})
}
