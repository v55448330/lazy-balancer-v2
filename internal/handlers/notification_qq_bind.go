package handlers

// QQ 扫码绑定 REST（官方插件协议：create_bind_task → connect.html 二维码 →
// poll_bind_result → 凭据下发）。协议实现见 internal/notify/qqbind.go。
// 状态机：POST 生成二维码（per-user task，内存态；重启作废重新生成）→
// 前端轮询 GET → completed 时凭据落 notify_settings + openid 绑定通知通道。

import (
	"context"
	"lazy-balancer-v2/internal/services"
	"net/http"
	"sync"
	"time"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/apimsg"
	"lazy-balancer-v2/internal/models"
	"lazy-balancer-v2/internal/notify"
)

var (
	qqTaskMu     sync.Mutex
	qqTaskByUser = map[int64]*notify.BindTask{}
	// qqBoundByUser 最近一次绑定完成下发的凭据（per-user，qqTaskMu 守护）。
	// 多机器人：全局仅首 bot（入站 WS），后续 bot 凭据在保存通道时钉入
	// target——本映射是保存钉住的凭据源（openid 匹配防误钉）。
	qqBoundByUser = map[int64]qqBoundCred{}
)

// qqBoundCred 扫码绑定完成下发的凭据+openid。
type qqBoundCred struct {
	AppID  string
	Secret string
	OpenID string
}

// PostQQBindCode 生成扫码绑定二维码（旧任务作废）。
func (h *Handlers) PostQQBindCode(c *gin.Context) {
	uid := contextUserID(c)
	// 取码每次都会外呼 QQ 的建码接口：按用户限流（通道与绑定放开给非管理员后，
	// 任何登录用户都能触发）。
	if !notifyBindAllowed(uid) {
		c.JSON(http.StatusTooManyRequests, apimsg.Envelope(429, "notify.bindRateLimited"))
		return
	}
	qrContent, task, err := notify.CreateBindTask()
	if err != nil {
		c.JSON(http.StatusBadGateway, apimsg.Envelope(502, "notify.qqBindTaskCreateFailed", err.Error()))
		return
	}
	qqTaskMu.Lock()
	qqTaskByUser[uid] = task
	qqTaskMu.Unlock()
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: gin.H{
		"qr_content": qrContent,
		"expires_in": 300, // 统一绑定窗口 5min（与 wx 一致；超时提示获取新码）
	}})
}

// GetQQBindCode 轮询绑定状态：completed 时凭据落 notify_settings + openid 绑
// 定通知通道（投递目标），返回 bound=true。
func (h *Handlers) GetQQBindCode(c *gin.Context) {
	uid := contextUserID(c)
	qqTaskMu.Lock()
	task := qqTaskByUser[uid]
	qqTaskMu.Unlock()
	if task == nil {
		c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: gin.H{"bound": false, "has_task": false}})
		return
	}
	if time.Since(task.CreatedAt) > 5*time.Minute {
		qqTaskMu.Lock()
		delete(qqTaskByUser, uid)
		qqTaskMu.Unlock()
		c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: gin.H{"bound": false, "has_task": false, "expired": true}})
		return
	}

	// 有进行中的任务时每次轮询都外呼 QQ：按用户限流（无任务与已过期的轮询在上面
	// 已返回，不占额度；上限 60 次/分钟，前端 2.5–3 秒一拍不受影响）。
	if !notifyQQPollAllowed(uid) {
		c.JSON(http.StatusTooManyRequests, apimsg.Envelope(429, "notify.bindRateLimited"))
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 10*time.Second)
	defer cancel()
	result, err := notify.PollBindResult(ctx, task)
	if err != nil {
		c.JSON(http.StatusBadGateway, apimsg.Envelope(502, "notify.qqBindPollFailed", err.Error()))
		return
	}
	if result.Status != notify.BindCompleted {
		c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: gin.H{
			"bound": false, "has_task": true, "status": int(result.Status),
		}})
		return
	}

	// 全局机器人凭据只由管理员的绑定来定（入站 WS 鉴权单源 + 无本人绑定者的回退
	// 发送凭据）：扫码的人决定签发哪个机器人，非管理员绑定时全局未配置也不得把
	// 自己的机器人变成全局——他的凭据只记入 qqBoundByUser（保存通道时钉进本人
	// 通道）。后续绑定不覆盖全局（覆盖=连接 Daemon 重连老 bot 掉线根因）。通道
	// 创建不在此处——「保存」动作是建通道的唯一入口（此前绑定完成即 upsert 通道，
	// 导致「删除通道→重新绑定→保存」被误判已存在）。
	if isAdminRequest(c) {
		if _, err := notify.SaveQQBotCredentialsIfAbsent(result.AppID, result.AppSecret); err != nil {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.qqBindCredentialSaveFailed", err))
			return
		}
	}
	qqTaskMu.Lock()
	delete(qqTaskByUser, uid)
	qqBoundByUser[uid] = qqBoundCred{AppID: result.AppID, Secret: result.AppSecret, OpenID: result.UserOpenID}
	qqTaskMu.Unlock()

	recordAudit(c, "绑定", "QQ 机器人", services.AuditRawDetail("扫码绑定成功（AppID "+result.AppID+"，openid "+result.UserOpenID+"）") /* audit-detail raw */)
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: gin.H{
		"bound":  true,
		"appid":  result.AppID,
		"openid": result.UserOpenID,
	}})
}
