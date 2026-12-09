package handlers

// QQ 扫码绑定 REST（官方插件协议：create_bind_task → connect.html 二维码 →
// poll_bind_result → 凭据下发）。协议实现见 internal/notify/qqbind.go。
// 状态机：POST 生成二维码（per-user task，内存态；重启作废重新生成）→
// 前端轮询 GET → completed 时凭据记入本人待钉记录，保存通道时钉进本人通道。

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
	// 多机器人：每个用户绑定自己的机器人，凭据在保存通道时钉入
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
		// 传输层错误原文只进运行日志（可能含代理/内网地址），响应只回稳定键。
		services.Logf("error", "QQ 扫码绑定：创建建码任务失败: %v", err)
		c.JSON(http.StatusBadGateway, apimsg.Envelope(502, "notify.qqBindTaskCreateFailed"))
		return
	}
	qqTaskMu.Lock()
	qqTaskByUser[uid] = task
	qqTaskMu.Unlock()
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: gin.H{
		"qr_content": qrContent,
		"expires_in": 300, // 统一绑定窗口 5min（与飞书配对一致；超时提示获取新码）
	}})
}

// GetQQBindCode 轮询绑定状态：completed 时凭据记入本人待钉记录（保存通道时
// 钉进本人通道，不落全局键），返回 bound=true。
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
		services.Logf("error", "QQ 扫码绑定：轮询绑定结果失败: %v", err)
		c.JSON(http.StatusBadGateway, apimsg.Envelope(502, "notify.qqBindPollFailed"))
		return
	}
	if result.Status != notify.BindCompleted {
		c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: gin.H{
			"bound": false, "has_task": true, "status": int(result.Status),
		}})
		return
	}

	// 凭据只记入本人待钉记录（qqBoundByUser）——保存通道时钉进本人通道（2026-12-08
	// 用户裁定：没有全局概念，扫码绑定不落全局；此前「管理员首绑落全局」随全局
	// 凭据退役移除）。通道创建不在此处——「保存」动作是建通道的唯一入口（此前绑定
	// 完成即 upsert 通道，导致「删除通道→重新绑定→保存」被误判已存在）。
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
