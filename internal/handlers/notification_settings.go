package handlers

// 通知中心管理设置 REST（管理员）：凭据（SMTP）、MCP 推送开关、
// 拦截聚合阈值、每日日报手动触发。secret 类写后不回显（GET 只回「已配置」
// 布尔）；PUT 部分更新（只更新提供的键）。

import (
	"context"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/apimsg"
	"lazy-balancer-v2/internal/models"
	"time"

	"lazy-balancer-v2/internal/notify"
	"lazy-balancer-v2/internal/services"
)

// GetNotificationSettings GET /notification/settings——聚合 notify_settings
// 键值；secret 类只回布尔。
func (h *Handlers) GetNotificationSettings(c *gin.Context) {
	if !isAdminRequest(c) {
		c.JSON(http.StatusForbidden, apimsg.Envelope(403, "notify.settingsAdminOnly"))
		return
	}
	m := notify.GetSettings(
		notify.KeySMTPHost, notify.KeySMTPPort, notify.KeySMTPUser, notify.KeySMTPPass, notify.KeySMTPFrom,
		notify.KeySMTPTLS, notify.KeySMTPInsecure,
	)
	infoAt, warnAt, criticalAt := notify.BlockedThresholdsAll()
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: gin.H{
		"smtp": gin.H{
			"host":            m[notify.KeySMTPHost],
			"port":            m[notify.KeySMTPPort],
			"user":            m[notify.KeySMTPUser],
			"from":            m[notify.KeySMTPFrom],
			"pass_configured": m[notify.KeySMTPPass] != "",
			"tls":             m[notify.KeySMTPTLS] != "0",
			"insecure":        m[notify.KeySMTPInsecure] == "1",
		},
		// SMTP 凭据不回显（机器人凭据归各用户自己的通道，不在本设置里）
		"mcp_enabled":        notify.MCPEnabled(),
		"api_enabled":        notify.APIEnabled(),
		"attack_info_at":     infoAt,
		"attack_warn_at":     warnAt,
		"attack_critical_at": criticalAt,
	}})
}

// UpdateNotificationSettings PUT /notification/settings——部分更新：仅出现
// 在请求体中的键生效；secret 类传空串=清除。三档阈值（info/warn/critical）
// 以生效值合并请求值后整体校验 1<=info<warn<critical。
func (h *Handlers) UpdateNotificationSettings(c *gin.Context) {
	if !isAdminRequest(c) {
		c.JSON(http.StatusForbidden, apimsg.Envelope(403, "notify.settingsAdminOnly"))
		return
	}
	// 通知设置（含全局 API / MCP 接入开关）只对主节点生效：从节点放行 =
	// 面板显示「已关闭」而实际接入面在主节点。与
	// 通知中心其它写端点共用 requireNotifyMaster，不得只做到管理员门。
	if !requireNotifyMaster(c) {
		return
	}
	var req struct {
		SMTP *struct {
			Host     *string `json:"host"`
			Port     *string `json:"port"`
			User     *string `json:"user"`
			Pass     *string `json:"pass"`
			From     *string `json:"from"`
			TLS      *bool   `json:"tls"`
			Insecure *bool   `json:"insecure"`
		} `json:"smtp"`
		// QQ 凭据不走本端点：扫码绑定完成时自动落库（凭据单源，手工覆盖
		// 入口已删——避免与扫码态互相踩踏）。
		MCPEnabled       *bool `json:"mcp_enabled"`
		APIEnabled       *bool `json:"api_enabled"`
		AttackInfoAt     *int  `json:"attack_info_at"`
		AttackWarnAt     *int  `json:"attack_warn_at"`
		AttackCriticalAt *int  `json:"attack_critical_at"`
	}
	if !guardConfiguredJSONBody(c) {
		return
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "common.malformedRequest"))
		return
	}

	updates := map[string]string{}
	changed := []string{}
	put := func(key string, v *string) {
		if v != nil {
			updates[key] = *v
			changed = append(changed, key)
		}
	}
	if req.SMTP != nil {
		if req.SMTP.Port != nil && *req.SMTP.Port != "" {
			if p, err := strconv.Atoi(*req.SMTP.Port); err != nil || p < 1 || p > 65535 {
				c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "notify.smtpPortInvalid"))
				return
			}
		}
		put(notify.KeySMTPHost, req.SMTP.Host)
		put(notify.KeySMTPPort, req.SMTP.Port)
		put(notify.KeySMTPUser, req.SMTP.User)
		put(notify.KeySMTPPass, req.SMTP.Pass)
		put(notify.KeySMTPFrom, req.SMTP.From)
		if req.SMTP.TLS != nil {
			v := "1"
			if !*req.SMTP.TLS {
				v = "0"
			}
			updates[notify.KeySMTPTLS] = v
			changed = append(changed, notify.KeySMTPTLS)
		}
		if req.SMTP.Insecure != nil {
			v := "0"
			if *req.SMTP.Insecure {
				v = "1"
			}
			updates[notify.KeySMTPInsecure] = v
			changed = append(changed, notify.KeySMTPInsecure)
		}
	}
	if req.MCPEnabled != nil {
		v := "0"
		if *req.MCPEnabled {
			v = "1"
		}
		updates[notify.KeyMCPEnabled] = v
		changed = append(changed, notify.KeyMCPEnabled)
	}
	if req.APIEnabled != nil {
		v := "0"
		if *req.APIEnabled {
			v = "1"
		}
		updates[notify.KeyAPIEnabled] = v
		changed = append(changed, notify.KeyAPIEnabled)
	}
	// 三档阈值：以生效值合并请求值后整体校验（1 <= info < warn < critical）。
	// 仅当请求携带任一阈值键时才校验——存量两档配置的生效值允许 warn 等于
	// info 起点（读侧兼容口径），不得拦住其它设置的保存。
	infoAt, warnAt, criticalAt := notify.BlockedThresholdsAll()
	thresholdsTouched := req.AttackInfoAt != nil || req.AttackWarnAt != nil || req.AttackCriticalAt != nil
	if req.AttackInfoAt != nil {
		infoAt = *req.AttackInfoAt
	}
	if req.AttackWarnAt != nil {
		warnAt = *req.AttackWarnAt
	}
	if req.AttackCriticalAt != nil {
		criticalAt = *req.AttackCriticalAt
	}
	// 写入侧拒绝而非静默抬升——GET 回读与保存值必须一致；info 低于下限 1
	// 会让窗末判级永不触发（告警静默消失），同样拒绝。
	if thresholdsTouched && (infoAt < notify.MinBlockedInfoAt || warnAt <= infoAt || criticalAt <= warnAt) {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "notify.attackThresholdsInvalid"))
		return
	}
	if thresholdsTouched {
		// 落盘=校验通过的生效三元组整组：只写请求里出现的键会让库内残留的
		// 旧值/脏值在下次读取时复活，或让读侧整体回落把本次保存值吞掉。
		updates[notify.KeyAttackInfoAt] = strconv.Itoa(infoAt)
		updates[notify.KeyAttackWarnAt] = strconv.Itoa(warnAt)
		updates[notify.KeyAttackCriticalAt] = strconv.Itoa(criticalAt)
		changed = append(changed, notify.KeyAttackInfoAt, notify.KeyAttackWarnAt, notify.KeyAttackCriticalAt)
	}

	if len(changed) == 0 {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "common.malformedRequest"))
		return
	}
	if err := notify.SetSettings(updates); err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.settingsSaveFailed", err))
		return
	}
	recordAudit(c, "修改", "通知设置", services.FormatAuditDetail(services.AuditTextPart("audit.changedKeys", strings.Join(changed, ",")), services.AuditRawPart(""), services.AuditResultPart("success")))
	notify.Publish(notify.Event{Type: notify.EvtNotificationCfgChanged, Fields: map[string]string{"1": c.GetString("username")}})
	c.JSON(http.StatusOK, apimsg.Envelope(0, "notify.settingsSaved"))
}

// TestSMTPSettings POST /notification/settings/smtp-test——SMTP 连通性测试
// （管理员）：真实发送一封标记测试邮件。test_to 空=发给发件人自己（from），
// 非空=发给指定收件人——「空=仅握手+AUTH 不投递」是旧注释口径，与实现相反；
// host 非空=用表单草稿（测试先于保存），空密码沿用已保存密码。
func (h *Handlers) TestSMTPSettings(c *gin.Context) {
	if !isAdminRequest(c) {
		c.JSON(http.StatusForbidden, apimsg.Envelope(403, "notify.settingsAdminOnly"))
		return
	}
	var req struct {
		TestTo string `json:"test_to"`
		// 草稿（测试先于保存）：host 非空时用未保存配置测试，pass 空沿用已存。
		Host     string `json:"host"`
		Port     string `json:"port"`
		User     string `json:"user"`
		Pass     string `json:"pass"`
		From     string `json:"from"`
		TLS      bool   `json:"tls"`
		Insecure bool   `json:"insecure"`
	}
	if !guardConfiguredJSONBody(c) {
		return
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "common.malformedRequest"))
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 30*time.Second)
	defer cancel()
	var draft *notify.SMTPDraft
	if req.Host != "" {
		draft = &notify.SMTPDraft{Host: req.Host, Port: req.Port, User: req.User, Pass: req.Pass, From: req.From, TLS: req.TLS, Insecure: req.Insecure}
	}
	if err := notify.SmtpConnectivityTest(ctx, req.TestTo, draft); err != nil {
		c.JSON(http.StatusBadGateway, apimsg.Envelope(502, "notify.testMessageSendFailed", err.Error()))
		return
	}
	c.JSON(http.StatusOK, apimsg.Envelope(0, "notify.testMessageSent"))
}
