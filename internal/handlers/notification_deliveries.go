package handlers

// 通知中心投递流水 REST：全平台投递流水（用户裁定恒全量，不区分用户视角）+
// 失败重发。?all=1 已随「投递全量维度」移除（ead50b61）；可见性口径见
// ListNotificationDeliveries 与 notification_subs_test 的恒全量钉测。
// 跨属主可见性：管理员排障视角，正文截断脱敏；重发为属主或管理员，全部
// 留审计。

import (
	"database/sql"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/apimsg"
	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
	"lazy-balancer-v2/internal/notify"
	"lazy-balancer-v2/internal/services"
)

type notificationDeliveryDTO struct {
	ID         int64  `json:"id"`
	UserID     int64  `json:"user_id"`
	Username   string `json:"username"`
	EventType  string `json:"event_type"`
	EventTitle string `json:"event_title"`
	Level      string `json:"level"`
	Title      string `json:"title"`
	Body       string `json:"body"`
	Status     string `json:"status"`
	IsTest     bool   `json:"is_test"`
	Attempts   int    `json:"attempts"`
	Error      string `json:"error"`
	// 原因的稳定键与槽位参数：发送前终止原因已键化；空键=发送器原文/键化前的历史行，
	// 前端回落 error 原文。恒为数组（不得序列化成 null）。
	ErrorKey    string               `json:"error_key"`
	ErrorParams []string             `json:"error_params"`
	CreatedAt   string               `json:"created_at"`
	SentAt      string               `json:"sent_at"`
	Channels    []deliveryChannelDTO `json:"channels"`
}

// deliveryChannelDTO 每通道投递结果（notification_delivery_channels JOIN）。
type deliveryChannelDTO struct {
	ChannelID   int64  `json:"channel_id"`
	ChannelName string `json:"channel_name"`
	ChannelType string `json:"channel_type"`
	Status      string `json:"status"`
	Error       string `json:"error"`
	// 分通道错误的稳定键：通道失败原因就是该投递行的键化原因时继承主行的键（见列表
	// 接口里的派生），跨属主占位带占位键；发送器原文无键。
	ErrorKey   string `json:"error_key"`
	DurationMs int64  `json:"duration_ms"` // 通道处理耗时（毫秒）
}

// maskDeliveryBody 跨属主正文脱敏：rune 截断到 200 字符（保留边界完整字符）。
func maskDeliveryBody(body string) string {
	runes := []rune(body)
	if len(runes) <= 200 {
		return body
	}
	return string(runes[:200]) + "…（截断）"
}

// crossOwnerMaskedErrorKey 非属主且非管理员可见的错误占位的稳定键（中文母本在
// 词条目录，英文译文在前端词条）。错误原文可能携带 webhook URL token、内网地址与
// 远端响应体（含外部数据），只做长度截断仍会泄漏。可见性口径（2026-12-07 用户
// 裁定）：属主与管理员看原文（管理员排障需要），其余跨属主只看状态与占位。
const crossOwnerMaskedErrorKey = "notify.deliveryErrorMasked"

// maskDeliveryErrors 把主行与分通道的非空错误换成占位，占位以稳定键下发（前端按
// 界面语言渲染）；键化原因的键与参数一并换成占位键，不泄露原因类别。
func maskDeliveryErrors(d *notificationDeliveryDTO) {
	if d.Error != "" {
		d.Error, d.ErrorKey, d.ErrorParams = apimsg.T(crossOwnerMaskedErrorKey), crossOwnerMaskedErrorKey, []string{}
	}
	for i := range d.Channels {
		if ch := &d.Channels[i]; ch.Error != "" {
			ch.Error, ch.ErrorKey = apimsg.T(crossOwnerMaskedErrorKey), crossOwnerMaskedErrorKey
		}
	}
}

// deliveryErrorParams 解码 error_params 列；无参数返回空数组（API 的切片字段不得是
// nil——序列化成 null 会让前端 .length 报错）。列值形态与 cert_jobs.message_params
// 相同（JSON 字符串数组），解码复用同一入口。
func deliveryErrorParams(raw string) []string {
	if params := services.ParseJobMessageParams(raw); params != nil {
		return params
	}
	return []string{}
}

// ListNotificationDeliveries GET /notification/deliveries——投递流水恒全量
// （投递记录不区分用户视角；用户/通道维度经行内 username+channels 呈现）。
// 跨属主正文截断脱敏；?status= ∈ pending/sent/partial/failed/dead；分页 ?page/&page_size
// （默认 50 上限 200）+ total（底部统计，审计页同口径）。
func (h *Handlers) ListNotificationDeliveries(c *gin.Context) {
	uid := contextUserID(c)
	admin := isAdminRequest(c)

	// 分页走全仓统一解析口径（parsePaginationParam）：给出但非整数即 400（此前
	// page 畸形静默当第 1 页，是全 handlers 唯一绕开分页单源的端点）。
	pageSize, ok := parsePaginationParam(c, "page_size", 50, 200)
	if !ok {
		return
	}
	page, ok := parsePaginationParam(c, "page", 1, 1<<30)
	if !ok {
		return
	}
	status := c.Query("status")
	if status != "" {
		switch status {
		case "pending", "sent", "partial", "failed", "dead":
		default:
			c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "notify.unsupportedDeliveryStatusFilter", status))
			return
		}
	}

	where := " WHERE 1=1"
	args := []any{}
	if status != "" {
		where += ` AND d.status=?`
		args = append(args, status)
	}
	// total（底部统计）：与列表同过滤口径
	var total int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM notification_deliveries d`+where, args...).Scan(&total); err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.deliveryReadFailed", err))
		return
	}
	// 用户列：显示名优先（无显示名回退用户名）
	query := `SELECT d.id, d.user_id, COALESCE(NULLIF(u.display_name,''), u.username, ''), d.event_type, d.level, d.title, d.body, d.status, d.attempts, COALESCE(d.error,''), COALESCE(d.error_key,''), COALESCE(d.error_params,''), d.created_at, COALESCE(d.sent_at,''), d.is_test
		FROM notification_deliveries d LEFT JOIN users u ON u.id = d.user_id` + where + ` ORDER BY d.id DESC LIMIT ? OFFSET ?`
	args = append(args, pageSize, (page-1)*pageSize)

	rows, err := db.DB.Query(query, args...)
	if err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.deliveryReadFailed", err))
		return
	}
	defer rows.Close()
	// 事件可读标题（目录单源；日报等目录外事件显式映射，不回退裸键）
	titles := map[string]string{}
	for _, e := range notify.CatalogExport() {
		titles[e.ID] = e.Title
	}
	titles[notify.EvtDailyReport] = "每日日报"
	out := make([]notificationDeliveryDTO, 0, pageSize)
	ids := make([]int64, 0, pageSize)
	for rows.Next() {
		var d notificationDeliveryDTO
		var attempts, isTest int
		var errorKey, errorParams string
		if err := rows.Scan(&d.ID, &d.UserID, &d.Username, &d.EventType, &d.Level, &d.Title, &d.Body, &d.Status, &attempts, &d.Error, &errorKey, &errorParams, &d.CreatedAt, &d.SentAt, &isTest); err != nil {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.deliveryReadFailed", err))
			return
		}
		d.Attempts = attempts
		d.IsTest = isTest != 0
		d.ErrorKey, d.ErrorParams = errorKey, deliveryErrorParams(errorParams)
		d.EventTitle = d.EventType
		if t, ok := titles[d.EventType]; ok {
			d.EventTitle = t
		}
		if d.UserID != uid {
			d.Body = maskDeliveryBody(d.Body)
		}
		d.Channels = []deliveryChannelDTO{}
		out = append(out, d)
		ids = append(ids, d.ID)
	}
	if err := rows.Err(); err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.deliveryReadFailed", err))
		return
	}
	// 每通道结果批量 JOIN（一次查询，按 delivery_id 归组）。通道名优先现表名，
	// 通道已删回退结果行快照名，再回退「通道 #id」。
	if len(ids) > 0 {
		placeholders := make([]byte, 0, len(ids)*2)
		chArgs := make([]any, 0, len(ids))
		for i, id := range ids {
			if i > 0 {
				placeholders = append(placeholders, ',')
			}
			placeholders = append(placeholders, '?')
			chArgs = append(chArgs, id)
		}
		chRows, err := db.DB.Query(`SELECT nc.delivery_id, nc.channel_id, COALESCE(NULLIF(c.name,''), NULLIF(nc.channel_name,''), ''), nc.channel_type, nc.status, COALESCE(nc.error,''), COALESCE(nc.duration_ms,0)
			FROM notification_delivery_channels nc LEFT JOIN notification_channels c ON c.id = nc.channel_id
			WHERE nc.delivery_id IN (`+string(placeholders)+`)
			  AND nc.id=(SELECT MAX(id) FROM notification_delivery_channels
			             WHERE delivery_id=nc.delivery_id AND channel_id=nc.channel_id)
			ORDER BY nc.id`, chArgs...)
		if err != nil {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.deliveryReadFailed", err))
			return
		}
		byDelivery := map[int64]int{}
		for i, id := range ids {
			byDelivery[id] = i
		}
		for chRows.Next() {
			var deliveryID int64
			var ch deliveryChannelDTO
			if err := chRows.Scan(&deliveryID, &ch.ChannelID, &ch.ChannelName, &ch.ChannelType, &ch.Status, &ch.Error, &ch.DurationMs); err != nil {
				chRows.Close()
				c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.deliveryReadFailed", err))
				return
			}
			if ch.ChannelName == "" {
				ch.ChannelName = "通道 #" + strconv.FormatInt(ch.ChannelID, 10)
			}
			if idx, ok := byDelivery[deliveryID]; ok {
				out[idx].Channels = append(out[idx].Channels, ch)
			}
		}
		if err := chRows.Err(); err != nil {
			chRows.Close()
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.deliveryReadFailed", err))
			return
		}
		chRows.Close()
	}
	// 分通道结果表没有键列。通道失败原因就是该投递行的键化原因时（文本逐字相同，
	// 如全部通道都没带机器人凭据），把投递行的键带给这条通道结果：前端按界面语言
	// 渲染分通道原因，英文界面不出现中文母本。混合失败的投递行原文是多段拼接，
	// 与任一通道的原文都不相等，通道结果保持无键、回落原文。
	for i := range out {
		if out[i].ErrorKey == "" {
			continue
		}
		for j := range out[i].Channels {
			if ch := &out[i].Channels[j]; ch.Error != "" && ch.Error == out[i].Error {
				ch.ErrorKey = out[i].ErrorKey
			}
		}
	}
	// 错误可见性：属主与管理员看原文；其余跨属主行把主行与分通道错误换成占位。
	for i := range out {
		if out[i].UserID != uid && !admin {
			maskDeliveryErrors(&out[i])
		}
	}
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: gin.H{"deliveries": out, "total": total}})
}

// ResendNotificationDelivery POST /notification/deliveries/:id/resend——
// 属主或管理员把失败态投递（failed / dead / partial）重置回 pending 并唤醒投递
// 循环；已送达的投递没有重发语义（重发=同一消息再发一遍）。按用户限流。
// 通道测试行（event_type=channel.test）一律 409 拒绝：测试是手动即时外发留痕，
// 重发会把同一条测试广播到全部订阅通道（底层 ResendDelivery 同门拒绝）。
// body {"failed_only": bool}：failed_only 且 partial 时只重发失败通道
// （retry_channel_ids 过滤，派发消费后清空）；否则重发全部通道。空 body=全量。
// 审计详情=投递标题+通道名（禁「投递 #id」形态）。
func (h *Handlers) ResendNotificationDelivery(c *gin.Context) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "common.malformedRequest"))
		return
	}
	var req struct {
		FailedOnly bool `json:"failed_only"`
	}
	if !guardConfiguredJSONBody(c) {
		return
	}
	// 空 body 兼容（旧客户端无 body 全量重发）：EOF 视同缺省，坏 JSON 仍 400。
	if err := c.ShouldBindJSON(&req); err != nil && !errors.Is(err, io.EOF) {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "common.malformedRequest"))
		return
	}
	uid := contextUserID(c)
	admin := isAdminRequest(c)
	var owner int64
	var status, title, eventType string
	if err := db.DB.QueryRow(`SELECT user_id, status, title, event_type FROM notification_deliveries WHERE id=?`, id).Scan(&owner, &status, &title, &eventType); err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.deliveryReadFailed", err))
			return
		}
		c.JSON(http.StatusNotFound, apimsg.Envelope(404, "notify.deliveryNotFound"))
		return
	}
	if owner != uid && !admin {
		c.JSON(http.StatusForbidden, apimsg.Envelope(403, "notify.canOnlyResendOwnDelivery"))
		return
	}
	if eventType == "channel.test" {
		// 通道测试行不可重发（测试=手动即时外发，重发=再广播一遍）；
		// 放在状态机之前——测试行无论 sent/failed 都没有重发语义。
		c.JSON(http.StatusConflict, apimsg.Envelope(409, "notify.channelTestNotResendable"))
		return
	}
	if status == "pending" {
		c.JSON(http.StatusConflict, apimsg.Envelope(409, "notify.deliveryAlreadyQueued"))
		return
	}
	if status != "failed" && status != "dead" && status != "partial" {
		c.JSON(http.StatusConflict, apimsg.Envelope(409, "notify.deliveryNotResendable"))
		return
	}
	if !notifyResendAllowed(uid) {
		c.JSON(http.StatusTooManyRequests, apimsg.Envelope(429, "notify.resendRateLimited"))
		return
	}
	// 审计通道名在重置前取快照（重置唤醒投递后结果行可能追加）。
	names := resendAuditChannelNames(id, req.FailedOnly && status == "partial")
	found, reset, err := notify.ResendDelivery(id, req.FailedOnly)
	if err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.deliveryResendFailed", err))
		return
	}
	if !found || !reset {
		// 预检后状态被并发改变（已 pending 或已删除）。
		c.JSON(http.StatusConflict, apimsg.Envelope(409, "notify.deliveryAlreadyQueued"))
		return
	}
	subject := "重发投递「" + title + "」"
	if len(names) > 0 {
		subject += "（通道：" + strings.Join(names, "、") + "）"
	}
	if owner != uid {
		subject = "管理员" + subject
	}
	recordAudit(c, "重发", "通知投递", services.FormatAuditDetail(services.AuditRawPart(subject) /* audit-detail raw */, services.AuditResultPart("success")))
	c.JSON(http.StatusOK, apimsg.Envelope(0, "notify.resendAccepted"))
}

// resendAuditChannelNames 重发审计通道名：每通道取最新结果行（重发追加行，
// 历史行不计）；failedOnly 仅取最新仍失败的通道。名优先现表名 > 结果行快照名 >
// 通道类型（审计详情禁「通道 #id」形态）。
func resendAuditChannelNames(id int64, failedOnly bool) []string {
	rows, err := db.DB.Query(`SELECT COALESCE(NULLIF(c.name,''), NULLIF(nc.channel_name,''), nc.channel_type), nc.status
		FROM notification_delivery_channels nc LEFT JOIN notification_channels c ON c.id=nc.channel_id
		WHERE nc.delivery_id=? AND nc.id IN (SELECT MAX(id) FROM notification_delivery_channels WHERE delivery_id=? GROUP BY channel_id)
		ORDER BY nc.channel_id`, id, id)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var name, status string
		if rows.Scan(&name, &status) != nil {
			continue
		}
		if failedOnly && status != "failed" {
			continue
		}
		names = append(names, name)
	}
	return names
}
