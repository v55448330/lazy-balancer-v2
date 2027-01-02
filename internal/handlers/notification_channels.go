package handlers

// 通知中心 REST：通道 CRUD/测试、订阅矩阵、投递流水/重发、
// 管理员凭据与全平台概览、MCP 会话列表。
// 权限：登录用户=自己的资源；管理员=全平台元数据（通道目标对非属主脱敏），
// 跨属主管理动作审计留痕（管理可见性纪律：元数据+聚合计数可见，内容与联系方式脱敏）。
// 投递错误的可见性另见 notification_deliveries.go：属主与管理员看原文、其余跨属主
// 为占位（2026-12-07 约定）——管理员代测他人通道的失败回执同样回原始错误。
// 角色判定与 API Key 同口径：c.GetString("role") == "admin"（apiKeyAuth 链注入）。

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/accesslog"
	"lazy-balancer-v2/internal/apimsg"
	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/entitlement"
	"lazy-balancer-v2/internal/models"
	"lazy-balancer-v2/internal/notify"
	"lazy-balancer-v2/internal/services"
)

const (
	channelTypeWebhook = "webhook"
	channelTypeEmail   = "email"
	channelTypeQQ      = "qq"
	channelTypeFeishu  = "feishu"
)

type notificationChannelDTO struct {
	ID     int64  `json:"id"`
	UserID int64  `json:"user_id"`
	Type   string `json:"type"`
	Name   string `json:"name"`
	Target string `json:"target"`
	// TargetMasked=true 表示 target 已脱敏（非属主视角）：调用方（前端编辑
	// 抽屉）不得把该展示值回写 target，否则会把掩码串写进真实目标。
	TargetMasked  bool   `json:"target_masked"`
	Enabled       bool   `json:"enabled"`
	LastTestAt    string `json:"last_test_at"`
	LastTestOK    bool   `json:"last_test_ok"`
	StyleConfig   string `json:"style_config"`
	LinkConnected bool   `json:"link_connected"` // qq 实时入站在线态
	LinkState     string `json:"link_state"`     // online/offline/none
}

// isAdminRequest 角色门（与 API Key 管理同口径：apiKeyAuth 注入 role）。
func isAdminRequest(c *gin.Context) bool { return c.GetString("role") == "admin" }

// parseAdminUserIDFilter 管理端 ?user_id 筛选解析（读/写端点共用）：仅管理员
// 请求生效；空串/缺省=未指定（specified=false）；存在且非空但不是正整数=畸形
// （malformed=true，调用方必须 400 拒绝且不得落任何写）。此前畸形值被静默忽略
// ——读侧退化成全平台视图（管理员以为筛选已生效）、写侧把配置写到管理员本人名下。
func parseAdminUserIDFilter(c *gin.Context) (uid int64, specified bool, malformed bool) {
	if !isAdminRequest(c) {
		return 0, false, false
	}
	q := c.Query("user_id")
	if q == "" {
		return 0, false, false
	}
	v, err := strconv.ParseInt(q, 10, 64)
	if err != nil || v <= 0 {
		return 0, true, true
	}
	return v, true, false
}

// botChannelSaved 机器人通道（qq/feishu）新建成功后的收尾：清除该用户的绑定会话/
// 配对会话（绑定完成落库=会话使命结束）并唤醒飞书长连接对账（新凭据秒级建连）。
// webhook/email 通道与绑定会话无关，清除会静默打断进行到一半的绑定流程。
func botChannelSaved(uid int64, typ string) {
	switch typ {
	case channelTypeQQ:
		notify.ClearBindSessionsByUser(uid)
	case channelTypeFeishu:
		notify.ClearFeishuPair(uid)
		notify.WakeFeishuConnection()
	}
}

func scanNotificationChannel(scan func(...any) error) (notificationChannelDTO, string, error) {
	var r notificationChannelDTO
	var enabled, testOK int
	var lastTest string
	err := scan(&r.ID, &r.UserID, &r.Type, &r.Name, &r.Target, &r.StyleConfig, &enabled, &lastTest, &testOK)
	r.Enabled = enabled != 0
	r.LastTestAt = lastTest
	r.LastTestOK = testOK != 0
	return r, r.Target, err
}

// ListNotificationChannels GET /notification/channels——管理员全平台（目标对
// 非属主脱敏），普通用户仅自己的。
func (h *Handlers) ListNotificationChannels(c *gin.Context) {
	admin := isAdminRequest(c)
	uid := contextUserID(c)
	query := `SELECT id, user_id, type, name, target, COALESCE(style_config,'{}'), enabled, COALESCE(last_test_at,''), COALESCE(last_test_ok,0)
		FROM notification_channels`
	args := []any{}
	if !admin {
		query += ` WHERE user_id=?`
		args = append(args, uid)
	} else if v, specified, malformed := parseAdminUserIDFilter(c); malformed {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "common.malformedRequest"))
		return
	} else if specified {
		query += ` WHERE user_id=?`
		args = append(args, v)
	}
	query += ` ORDER BY id`
	rows, err := db.DB.Query(query, args...)
	if err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.channelListQueryFailed", err))
		return
	}
	defer rows.Close()
	out := make([]notificationChannelDTO, 0, 4)
	for rows.Next() {
		r, _, err := scanNotificationChannel(rows.Scan)
		if err != nil {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.channelListQueryFailed", err))
			return
		}
		if r.Type == channelTypeQQ {
			r.LinkConnected, r.LinkState = notify.ChannelLinkStatus(r.Type, r.Target)
		} else {
			r.LinkState = "none"
		}
		// 模板作用域读面归一：存量行（日报模板仍在事件键上）直接按新布局输出。
		r.StyleConfig = notify.CanonicalChannelStyleJSON(r.StyleConfig)
		if r.UserID != uid {
			r.Target = maskChannelTarget(r.Type, r.Target)
			r.TargetMasked = true
			// headers 里的 Authorization/X-Api-Key 同样是凭据：只掩码 target
			// 会让管理员排障视图直接读出他人 webhook token。
			r.StyleConfig = maskChannelStyleHeaders(r.StyleConfig)
		}
		out = append(out, r)
	}
	// 属主不是管理员的机器人通道：凭据键不出读侧——属主本人也只看到接收者（凭据由
	// 服务端从属主自己的扫码钉入，不经手提交）。非属主视角的整体脱敏是既有口径，在上面。
	ownRestricted, ownChecked := false, false
	for i := range out {
		if out[i].UserID != uid || len(botChannelCredentialKeys[out[i].Type]) == 0 {
			continue
		}
		if !ownChecked {
			var err error
			if ownRestricted, err = channelOwnerRestricted(uid); err != nil {
				c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.channelListQueryFailed", err))
				return
			}
			ownChecked = true
		}
		if ownRestricted {
			out[i].Target = stripBotChannelCredentials(out[i].Type, out[i].Target)
		}
	}
	if err := rows.Err(); err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.channelListQueryFailed", err))
		return
	}
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: gin.H{"channels": out}})
}

// maskChannelTarget 通道目标脱敏（管理员排障视角）。通用口径：首尾各留 3 字符。
// 三个按类型改写的分支：邮件通道 target 是 JSON {"email":...}（validateChannelTarget
// 契约），解析后只掩码内层邮箱并保持合法 JSON——按裸邮箱取首字符/首个 @ 会产出
// {***@corp.example.com"} 残渣（非法 JSON 且泄露完整收件域名）；飞书通道只去掉
// app_secret 键、接收者与 app_id 原样保留供编辑回填（maskFeishuSecret）。
// JSON 解析失败的存量行与畸形 JSON 走通用首尾掩码。
func maskChannelTarget(typ, target string) string {
	if typ == "cloud" {
		return `{"scope":"tenant"}`
	}
	if typ == channelTypeEmail {
		var m map[string]any
		if json.Unmarshal([]byte(target), &m) == nil {
			if email, _ := m["email"].(string); email != "" {
				m["email"] = maskEdges(email)
				if b, err := json.Marshal(m); err == nil {
					return string(b)
				}
			}
		}
	}
	if typ == channelTypeFeishu {
		if masked := maskFeishuSecret(target); masked != "" {
			return masked
		}
	}
	return maskEdges(target)
}

// maskFeishuSecret 飞书 target 掩码：去掉 app_secret 键后重新序列化（只作用于
// 非属主行；非管理员属主走 stripBotChannelCredentials 剥除凭据键、管理员属主回
// 原文——与 QQ 三视角同口径）；接收者/app_id 保留供编辑回填；解析失败回空串
// （调用方走整体首尾掩码兜底）。
func maskFeishuSecret(target string) string {
	var m map[string]any
	if json.Unmarshal([]byte(target), &m) != nil || m == nil {
		return ""
	}
	removed := false
	for k := range m {
		if strings.EqualFold(k, "app_secret") {
			delete(m, k)
			removed = true
		}
	}
	if !removed {
		return target
	}
	b, err := json.Marshal(m)
	if err != nil {
		return ""
	}
	return string(b)
}

// maskEdges 首尾各留 3 个字符，中间掩码（长度 ≤6 整体掩码）。
func maskEdges(s string) string {
	r := []rune(s)
	if len(r) > 6 {
		return string(r[:3]) + "***" + string(r[len(r)-3:])
	}
	return "***"
}

// styleSensitiveHeaders 需要跨属主掩码的请求头：认证/密钥类（含 X-* 自定义）
// 全部视为凭据；内容协商类保留原值供排障识别请求形态。
func styleHeaderSensitive(name string) bool {
	switch strings.ToLower(name) {
	case "content-type", "accept", "user-agent", "cache-control":
		return false // 内容协商类：无凭据，保留供排障识别
	}
	return true // Authorization/X-Api-Key/X-* 自定义头均可能携带 token
}

// maskChannelStyleHeaders 非属主视角的 style_config 脱敏：仅掩码 headers
// 值（Authorization/X-Api-Key 等凭据原样返回=管理员排障读走 token）。
func maskChannelStyleHeaders(styleJSON string) string {
	var m map[string]any
	if json.Unmarshal([]byte(styleJSON), &m) != nil {
		return styleJSON
	}
	headers, ok := m["headers"].(map[string]any)
	if !ok || len(headers) == 0 {
		return styleJSON
	}
	for k, v := range headers {
		if !styleHeaderSensitive(k) {
			continue
		}
		if s, ok := v.(string); ok && s != "" {
			headers[k] = "***"
		}
	}
	b, err := json.Marshal(m)
	if err != nil {
		return styleJSON
	}
	return string(b)
}

// restoreMaskedStyleHeaders 旧前端把列表里的掩码值当真实值回写时，用既有
// style_config 还原被掩码的头值（与服务端 target 回写兜底同纪律：前端版本
// 不得决定数据安全/完整性）。
func restoreMaskedStyleHeaders(raw json.RawMessage, current string) json.RawMessage {
	var sub, cur map[string]any
	if json.Unmarshal(raw, &sub) != nil || json.Unmarshal([]byte(current), &cur) != nil {
		return raw
	}
	subHeaders, ok := sub["headers"].(map[string]any)
	if !ok {
		return raw
	}
	curHeaders, ok := cur["headers"].(map[string]any)
	if !ok {
		return raw
	}
	restored := false
	for k, v := range subHeaders {
		if s, ok := v.(string); ok && s == "***" {
			if prev, ok := curHeaders[k].(string); ok && prev != "" {
				subHeaders[k] = prev
				restored = true
			}
		}
	}
	if !restored {
		return raw
	}
	b, err := json.Marshal(sub)
	if err != nil {
		return raw
	}
	return b
}

// targetContainsMaskedValue 提交的 target JSON 中是否有字符串值等于脱敏串
// （旧前端把列表展示值当真实值回写的形态）。仅精确相等才豁免，用户名/URL
// 里正常出现 *** 不受影响。
func targetContainsMaskedValue(raw, masked string) bool {
	if masked == "" || raw == "" {
		return false
	}
	var m map[string]any
	if json.Unmarshal([]byte(raw), &m) != nil {
		return false
	}
	for _, v := range m {
		if s, ok := v.(string); ok && s == masked {
			return true
		}
	}
	return false
}

// validateChannelTarget 通道目标 JSON 校验（按类型的最小契约）。
func validateChannelTarget(typ, raw string) error {
	if typ == "cloud" && strings.TrimSpace(raw) == "" {
		return nil
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		return err
	}
	switch typ {
	case "cloud":
		for k := range m {
			if k != "scope" {
				return errors.New("cloud 通道 target 仅允许 scope 键")
			}
		}
		if s, ok := m["scope"]; ok {
			scopeStr, isStr := s.(string)
			if !isStr || (scopeStr != "" && scopeStr != "tenant") {
				return errors.New("cloud 通道 scope 仅支持 tenant")
			}
		}
	case channelTypeWebhook:
		if u, _ := m["url"].(string); !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
			return errors.New("webhook 通道需要 http(s) URL")
		}
		for k := range m {
			if k != "url" {
				return errors.New("webhook 通道 target 仅允许 url 键，method/headers/模板须写入 style_config 校验")
			}
		}
	case channelTypeEmail:
		if e, _ := m["email"].(string); !strings.Contains(e, "@") {
			return errors.New("邮件通道需要收件邮箱")
		}
		for k := range m {
			if k != "email" {
				return errors.New("邮件通道 target 仅允许 email 键，模板须写入 style_config 校验")
			}
		}
	case channelTypeQQ:
		if o, _ := m["openid"].(string); o == "" {
			return errors.New("QQ 通道需先完成扫码绑定（扫码后在 QQ 中发送“绑定测试”）")
		}
	case channelTypeFeishu:
		// 四键契约（计划步 5）：app_id cli_ 前缀 ≤64、app_secret ≤256、
		// receive_id_type ∈ open_id|chat_id、receive_id 按 type 校验前缀。
		appID, _ := m["app_id"].(string)
		secret, _ := m["app_secret"].(string)
		recvType, _ := m["receive_id_type"].(string)
		receiver, _ := m["receive_id"].(string)
		if appID == "" || secret == "" || recvType == "" || receiver == "" {
			return errors.New("飞书通道需要 App ID、App Secret 与接收者")
		}
		if len(appID) > 64 || len(secret) > 256 {
			return errors.New("飞书通道需要 App ID、App Secret 与接收者")
		}
		if !strings.HasPrefix(appID, "cli_") {
			return errors.New("飞书 App ID 应以 cli_ 开头（开放平台应用凭证页）")
		}
		if recvType != "open_id" && recvType != "chat_id" {
			return errors.New("飞书接收者类型仅支持 open_id/chat_id")
		}
		if (recvType == "open_id" && !strings.HasPrefix(receiver, "ou_")) || (recvType == "chat_id" && !strings.HasPrefix(receiver, "oc_")) {
			return errors.New("飞书接收者 ID 与类型不匹配（open_id 以 ou_ 开头、chat_id 以 oc_ 开头）")
		}
	}
	return nil
}

// requireOwnBotChannel 机器人通道保存前的最后一道（QQ 2026-12-07 / 飞书 2026-12-08
// 约定：通道一律带属主自己的机器人，不再回退全局）。QQ：前面（本人绑定 / 管理员
// 显式提交）没带上凭据时，从本人已有的同一 openid 的通道复用；飞书：应用凭据由
// 用户自己提交（没有可复用的全局凭据），身份排他由 receiverBoundByOther 判定。
// 返回补齐后的 target 与本人已有的同内容通道 id（>0 时调用方按幂等复用返回，
// 不另建行）；ok=false 时已写好「请先绑定」的回执。
func (h *Handlers) requireOwnBotChannel(c *gin.Context, uid int64, typ, target string) (bound string, existingID int64, ok bool) {
	switch typ {
	case channelTypeQQ:
		bound, existingID, ok = qqBoundTarget(uid, target)
		if !ok {
			c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "notify.qqBindRequired"))
			return bound, existingID, ok
		}
	case channelTypeFeishu:
		// 飞书：凭据随提交自带，无服务端可钉内容；身份冲突在事务内统一判定。
		return target, 0, true
	default:
		return target, 0, true
	}
	return bound, existingID, ok
}

// findExistingNotificationChannel 幂等复用查找：钉住 target 优先，亦匹配没带凭据
// 的原样 target（同一接收者重复保存不另建行）。rawMatch=true 表示命中的是原样 target
// 那一行——行里可能还没有这次补出的凭据，调用方据此把凭据落进行里。q 传调用方的
// 写事务，查找与插入之间不留窗口。
func findExistingNotificationChannel(q channelQueryRower, uid int64, typ, pinned, raw string) (id int64, rawMatch bool, ok bool) {
	if err := q.QueryRow(`SELECT id FROM notification_channels
		WHERE user_id=? AND type=? AND target=?`, uid, typ, pinned).Scan(&id); err == nil {
		return id, false, true
	}
	if pinned != raw {
		if err := q.QueryRow(`SELECT id FROM notification_channels
			WHERE user_id=? AND type=? AND target=?`, uid, typ, raw).Scan(&id); err == nil {
			return id, true, true
		}
	}
	return 0, false, false
}

// CreateNotificationChannel POST /notification/channels。
func (h *Handlers) CreateNotificationChannel(c *gin.Context) {
	uid := contextUserID(c)
	var req struct {
		Type        string          `json:"type"`
		Name        string          `json:"name"`
		Target      string          `json:"target"`
		StyleConfig json.RawMessage `json:"style_config"`
	}
	if !guardConfiguredJSONBody(c) {
		return
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "common.malformedRequest"))
		return
	}
	switch req.Type {
	case channelTypeWebhook, channelTypeEmail, channelTypeQQ, channelTypeFeishu, "cloud":
	default:
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "notify.unsupportedChannelType"))
		return
	}
	if req.Type == "cloud" {
		if !services.CloudOptIn() || strings.TrimSpace(entitlement.AgentToken()) == "" {
			c.JSON(http.StatusBadRequest, apimsg.Envelope(http.StatusBadRequest, "notify.cloudChannelRequiresService"))
			return
		}
		if strings.TrimSpace(req.Target) == "" {
			req.Target = `{"scope":"tenant"}`
		}
	}
	if err := validateChannelTarget(req.Type, req.Target); err != nil {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "notify.channelTargetValidationFailed", apimsg.ErrMsg(err)))
		return
	}
	if req.Type == "cloud" {
		// 归一为唯一规范形态，保证 UNIQUE(user_id,type,target) 幂等与列表展示稳定。
		req.Target = `{"scope":"tenant"}`
	}
	// 属主即操作者：非管理员的 webhook 只能指向公网地址，且不得提交机器人凭据键
	// （机器人凭据只能来自本人扫码，由保存路径钉入）。
	admin := isAdminRequest(c)
	if !admin {
		if err := rejectNonAllowedKeys(req.Type, req.Target); err != nil {
			c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "notify.channelTargetFieldNotAllowed", apimsg.ErrMsg(err)))
			return
		}
		if req.Type == channelTypeWebhook && !notify.WebhookTargetPublic(c.Request.Context(), webhookTargetURL(req.Target)) {
			c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "notify.webhookTargetNotAllowed"))
			return
		}
	}
	styleConfig := "{}"
	if len(req.StyleConfig) > 0 {
		normalized, err := validateChannelStyle(req.Type, req.StyleConfig)
		if err != nil {
			c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "notify.channelStyleValidationFailed", apimsg.ErrMsg(err)))
			return
		}
		styleConfig = notify.CanonicalTemplateScope(normalized, "")
	}
	// 机器人凭据（2026-12-07 QQ 约定：通道一律带属主自己绑定的机器人）：提交里已带
	// 凭据的原样保留（管理员经接口配置），否则钉本人这次绑定得到的那份；仍没有就从
	// 本人已有的同一 openid 的通道复用；全局凭据不钉进任何人的行。
	target := pinOwnBotChannelTarget(uid, req.Type, req.Target)
	if _, isBot := botChannelTargetKeys[req.Type]; isBot {
		bound, existingID, ok := h.requireOwnBotChannel(c, uid, req.Type, target)
		if !ok {
			return
		}
		if existingID > 0 {
			// 补齐后的 target 与本人已有的通道相同：按幂等复用返回，不另建行。
			botChannelSaved(uid, req.Type)
			c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: gin.H{"id": existingID, "reused": true}})
			return
		}
		target = bound
	}
	// 判定与写入放进同一写事务（BEGIN IMMEDIATE 即取写锁）：两个用户同时保存同一
	// 身份时，后到的一方等前者提交后再判定、回 409；判定与写入分开做，窗口里
	// 两边都查不到对方，会双双落库。事务内只走 tx：复用分支先结束事务，再做
	// 绑定会话清理等事务外的写入。
	tx, err := db.DB.Begin()
	if err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.channelCreateFailed", err))
		return
	}
	defer tx.Rollback()
	// 一个接收身份只属一个用户（2026-12-07 约定）：冲突回 409 并写明是谁。
	if name, taken, err := receiverBoundByOther(tx, uid, req.Type, target); err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.channelListQueryFailed", err))
		return
	} else if taken {
		c.JSON(http.StatusConflict, apimsg.Envelope(409, "notify.receiverAlreadyBound", name))
		return
	}
	// 同 user+type+target 唯一约束：先查既有行幂等复用（绑定后重复保存
	// 是正常路径——接收者不变，二次提交不是错误）。
	if id, rawMatch, ok := findExistingNotificationChannel(tx, uid, req.Type, target, req.Target); ok {
		if rawMatch {
			// 命中的是没带机器人凭据的原样行（存量迁移时还没有凭据可钉）：把这次补出
			// 的凭据落进行里，否则行永远发不出去，而这次扫码已被下面的收尾消费。
			if _, err := tx.Exec(`UPDATE notification_channels SET target=?, last_test_ok=NULL, last_test_at=NULL, updated_at=datetime('now') WHERE id=?`, target, id); err != nil {
				c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.channelCreateFailed", err))
				return
			}
		}
		if err := tx.Commit(); err != nil {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.channelCreateFailed", err))
			return
		}
		botChannelSaved(uid, req.Type)
		c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: gin.H{"id": id, "reused": true}})
		return
	}
	// 通道数上限只拦新增：重复保存既有通道（扫码绑定后的正常路径）在上面按幂等返回。
	// 计数与插在同一条语句里：先计数再插入时，并发请求都读到旧计数，会一起落库。
	res, err := tx.Exec(`INSERT INTO notification_channels (user_id, type, name, target, style_config, enabled, created_at, updated_at)
		SELECT ?,?,?,?,?,1,datetime('now'),datetime('now') WHERE (SELECT COUNT(*) FROM notification_channels WHERE user_id=?) < ?`,
		uid, req.Type, req.Name, target, styleConfig, uid, maxChannelsPerUser)
	if err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.channelCreateFailed", err))
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "notify.channelLimitReached", maxChannelsPerUser))
		return
	}
	id, _ := res.LastInsertId()
	if err := tx.Commit(); err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.channelCreateFailed", err))
		return
	}
	botChannelSaved(uid, req.Type)
	notify.Publish(notify.Event{Type: notify.EvtNotifyChannelChanged, Fields: map[string]string{"1": c.GetString("username"), "2": "创建", "3": req.Name}})
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: gin.H{"id": id}})
}

// UpdateNotificationChannel PUT /notification/channels/:id——属主或管理员。
func (h *Handlers) UpdateNotificationChannel(c *gin.Context) {
	id, _ := strconv.ParseInt(c.Param("id"), 10, 64)
	uid := contextUserID(c)
	admin := isAdminRequest(c)
	var owner int64
	var typ, name, currentTarget, currentStyle string
	if err := db.DB.QueryRow(`SELECT user_id, type, name, COALESCE(target,''), COALESCE(style_config,'{}') FROM notification_channels WHERE id=?`, id).Scan(&owner, &typ, &name, &currentTarget, &currentStyle); err != nil {
		// 行缺失之外一律 500（读失败键）：DB 忙/锁/关停伪装成「不存在」会误导
		// 属主且零日志（同 notification_rules/mfa 分判口径）。
		if !errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.channelListQueryFailed", err))
			return
		}
		c.JSON(http.StatusNotFound, apimsg.Envelope(404, "notify.channelNotFound"))
		return
	}
	if owner != uid && !admin {
		c.JSON(http.StatusForbidden, apimsg.Envelope(403, "notify.canOnlyManageOwnChannel"))
		return
	}
	// 出站与凭据约束按属主算（管理员代管他人通道时同样生效）。
	ownerRestricted, err := channelOwnerRestricted(owner)
	if err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.channelListQueryFailed", err))
		return
	}
	var req struct {
		Name        string          `json:"name"`
		Target      string          `json:"target"`
		Enabled     *bool           `json:"enabled"`
		StyleConfig json.RawMessage `json:"style_config"`
	}
	if !guardConfiguredJSONBody(c) {
		return
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "notify.invalidRequest", apimsg.ErrMsg(err)))
		return
	}
	// 校验先行（无副作用），写库统一进单事务——四条 UPDATE 曾各自独立提交：
	// 中途失败（DB 忙/约束）会留下「名称已改、目标/启用态未改」的半更新行。
	normalizedStyle := ""
	hasStyle := false
	if len(req.StyleConfig) > 0 {
		// 列表对非属主掩码 headers 值：旧前端原样回写时还原既有真实值，
		// 避免把 "***" 写进 Authorization 破坏投递。
		req.StyleConfig = restoreMaskedStyleHeaders(req.StyleConfig, currentStyle)
		normalized, err := validateChannelStyle(typ, req.StyleConfig)
		if err != nil {
			c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "notify.channelStyleValidationFailed", apimsg.ErrMsg(err)))
			return
		}
		normalizedStyle, hasStyle = notify.CanonicalTemplateScope(normalized, currentStyle), true
	}
	var feishuRestored string // 飞书更新：回填库内密钥后的 target（feishu 更新路径专用）
	if req.Target != "" {
		// 飞书更新：提交体缺 app_secret 是正常形态（列表读侧不回显密钥），
		// 先回填库内密钥再走四键校验（创建路径仍要求四键齐）。其它类型先校验。
		feishuRestored = req.Target
		if typ == channelTypeFeishu {
			if targetValue(req.Target, "app_id") != "" && targetValue(currentTarget, "app_id") != "" &&
				targetValue(req.Target, "app_id") != targetValue(currentTarget, "app_id") && targetValue(req.Target, "app_secret") == "" {
				c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "notify.channelTargetValidationFailed", apimsg.ErrMsg(errors.New("更换飞书应用需填写新的 App Secret"))))
				return
			}
			feishuRestored = restoreStoredBotCredentials(typ, req.Target, currentTarget)
			if err := validateChannelTarget(typ, feishuRestored); err != nil {
				c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "notify.channelTargetValidationFailed", apimsg.ErrMsg(err)))
				return
			}
		} else if err := validateChannelTarget(typ, req.Target); err != nil {
			c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "notify.channelTargetValidationFailed", apimsg.ErrMsg(err)))
			return
		}
		if typ == "cloud" {
			req.Target = `{"scope":"tenant"}`
		}
		if !admin {
			if err := rejectNonAllowedKeys(typ, req.Target); err != nil {
				c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "notify.channelTargetFieldNotAllowed", apimsg.ErrMsg(err)))
				return
			}
		}
		if typ == channelTypeWebhook && ownerRestricted && !notify.WebhookTargetPublic(c.Request.Context(), webhookTargetURL(req.Target)) {
			c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "notify.webhookTargetNotAllowed"))
			return
		}
		// 旧前端兜底：列表对非属主 target 整体脱敏，旧版编辑把掩码串当新目标
		// 回写（形如 {"openid":"{\"o***6\"}"}）。服务端识别「内层值等于当前目标
		// 的脱敏串」→ 视为未变更，跳过 target 更新——不能让前端版本决定数据安全。
		if req.Target == maskChannelTarget(typ, currentTarget) || targetContainsMaskedValue(req.Target, maskChannelTarget(typ, currentTarget)) {
			services.Logf("warn", "通知通道 %d 的 target 提交为脱敏串（旧前端回写），按未变更处理", id)
			req.Target = ""
		}
	}
	// 目标补齐与绑定判定只依赖请求和库内现值，放在事务之前：事务一旦 BEGIN 就持有
	// 写锁，里面再向连接池借连接读库，高峰时会和等锁的写入互相等待（主库池上限 10）。
	var target string
	if req.Target != "" {
		// 机器人凭据：提交里带了完整凭据的以提交为准（管理员经接口替属主配置）；否则
		// 提交里缺的凭据键用库内已有的，不随一次普通编辑丢失。接收者变了就不带回库内
		// 凭据（QQ 同规则）：旧机器人的凭据配一个新接收者，等于把属主的机器人带给
		// 任意接收者——须本人绑定了那个 openid。
		target = req.Target
		switch {
		case admin && typ == channelTypeQQ && hasQQCredentials(req.Target):
			// 管理员显式提交了成对凭据：以提交为准（不被属主的绑定覆盖）。
		case typ == channelTypeFeishu:
			// 飞书：回填与校验已在 target 校验块完成（feishuRestored），此处直接
			// 采用；身份排他在事务内按 channelIdentityOf 判定。
			target = feishuRestored
		case ownerRestricted:
			restored := req.Target
			if typ != channelTypeQQ || sameReceiver(typ, req.Target, currentTarget) {
				restored = restoreStoredBotCredentials(typ, req.Target, currentTarget)
			}
			target = pinOwnBotChannelTarget(owner, typ, restored)
		default:
			target = pinOwnBotChannelTarget(owner, typ, req.Target)
		}
		if _, isBot := botChannelTargetKeys[typ]; isBot {
			bound, _, ok := h.requireOwnBotChannel(c, owner, typ, target)
			if !ok {
				return
			}
			target = bound
		}
	}
	tx, err := db.DB.Begin()
	if err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.channelUpdateFailed", err))
		return
	}
	defer tx.Rollback()
	failTx := func(err error) {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.channelUpdateFailed", err))
	}
	if hasStyle {
		if _, err := tx.Exec(`UPDATE notification_channels SET style_config=?, updated_at=datetime('now') WHERE id=?`, normalizedStyle, id); err != nil {
			failTx(err)
			return
		}
	}
	if req.Name != "" {
		if _, err := tx.Exec(`UPDATE notification_channels SET name=?, updated_at=datetime('now') WHERE id=?`, req.Name, id); err != nil {
			failTx(err)
			return
		}
	}
	if req.Target != "" {
		identityKept := sameReceiver(typ, target, currentTarget)
		if sameChannelTarget(target, currentTarget) {
			target = currentTarget // 键序/空白差异不算目标变更（不清测试结果）
		} else if !identityKept {
			// 身份变了才查冲突：只换令牌的重绑（接收者不变）不查——否则存量里跨用户
			// 重复的接收者（约定不动的行）永远换不了令牌，删掉重建又 409。
			if name, taken, err := receiverBoundByOther(tx, owner, typ, target); err != nil {
				failTx(err)
				return
			} else if taken {
				c.JSON(http.StatusConflict, apimsg.Envelope(409, "notify.receiverAlreadyBound", name))
				return
			}
		}
		if target != currentTarget {
			// 改成与自己另一条通道内容相同：UPDATE 会撞 UNIQUE(user_id,type,target)
			// 回 500，这里拦成明确的 400。
			if dup, err := ownChannelWithSameTarget(tx, owner, typ, target, id); err != nil {
				failTx(err)
				return
			} else if dup > 0 {
				c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "notify.channelTargetSameAsOwnChannel"))
				return
			}
			// 目标已变=旧验证结论失效：不能把重绑前的“验证失败”继续显示在
			// 新 bot 上（用户可见“绑定成功但验证失败”根因）。落为未验证，
			// 重绑/保存后的自动测试再写真实结果。
			if _, err := tx.Exec(`UPDATE notification_channels SET target=?, last_test_ok=NULL, last_test_at=NULL, updated_at=datetime('now') WHERE id=?`, target, id); err != nil {
				failTx(err)
				return
			}
		} else if _, err := tx.Exec(`UPDATE notification_channels SET target=?, updated_at=datetime('now') WHERE id=?`, target, id); err != nil {
			failTx(err)
			return
		}
	}
	if req.Enabled != nil {
		if _, err := tx.Exec(`UPDATE notification_channels SET enabled=?, updated_at=datetime('now') WHERE id=?`, boolToInt(*req.Enabled), id); err != nil {
			failTx(err)
			return
		}
	}
	if err := tx.Commit(); err != nil {
		failTx(err)
		return
	}
	// 审计详情=通道名+结果（禁「通道 #id」形态）；改名以新名为准。
	auditName := req.Name
	if auditName == "" {
		auditName = name
	}
	if auditName == "" {
		auditName = typ
	}
	subject := "通道「" + auditName + "」"
	if owner != uid {
		subject = "管理员修改用户" + subject
	}
	recordAudit(c, "修改", "通知通道", services.FormatAuditDetail(services.AuditRawPart(subject) /* audit-detail raw */, services.AuditResultPart("success")))
	notify.Publish(notify.Event{Type: notify.EvtNotifyChannelChanged, Fields: map[string]string{"1": c.GetString("username"), "2": "更新", "3": auditName}})
	c.JSON(http.StatusOK, models.APIResponse{Code: 0})
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// DeleteNotificationChannel DELETE /notification/channels/:id——属主或管理员，
// 删除审计留痕（跨属主注明管理员代删；Explicit 分类=中间件不复记）。
func (h *Handlers) DeleteNotificationChannel(c *gin.Context) {
	id, _ := strconv.ParseInt(c.Param("id"), 10, 64)
	uid := contextUserID(c)
	admin := isAdminRequest(c)
	var owner int64
	var typ, name, currentTarget string
	if err := db.DB.QueryRow(`SELECT user_id, type, name, COALESCE(target,'') FROM notification_channels WHERE id=?`, id).Scan(&owner, &typ, &name, &currentTarget); err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.channelListQueryFailed", err))
			return
		}
		c.JSON(http.StatusNotFound, apimsg.Envelope(404, "notify.channelNotFound"))
		return
	}
	if owner != uid && !admin {
		c.JSON(http.StatusForbidden, apimsg.Envelope(403, "notify.canOnlyManageOwnChannel"))
		return
	}
	if _, err := db.DB.Exec(`DELETE FROM notification_channels WHERE id=?`, id); err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.channelDeleteFailed", err))
		return
	}
	auditName := name
	if auditName == "" {
		auditName = typ
	}
	subject := "通道「" + auditName + "」"
	if owner != uid {
		subject = "管理员删除用户" + subject
	}
	recordAudit(c, "删除", "通知通道", services.FormatAuditDetail(services.AuditRawPart(subject) /* audit-detail raw */, services.AuditResultPart("success")))
	notify.Publish(notify.Event{Type: notify.EvtNotifyChannelChanged, Fields: map[string]string{"1": c.GetString("username"), "2": "删除", "3": auditName}})
	c.JSON(http.StatusOK, models.APIResponse{Code: 0})
}

// TestNotificationChannel POST /notification/channels/:id/test——发送测试消息。
// 审计留痕（Explicit：通道名+结果，成功/失败均记录；详情不含目标 URL）。
func (h *Handlers) TestNotificationChannel(c *gin.Context) {
	id, _ := strconv.ParseInt(c.Param("id"), 10, 64)
	uid := contextUserID(c)
	// 限流先于通道查询：被限流的请求不区分「通道存在 / 属主是谁」，不外发也不泄露存在性。
	if !notifyTestAllowed(uid) {
		c.JSON(http.StatusTooManyRequests, apimsg.Envelope(429, "notify.testRateLimited"))
		return
	}
	admin := isAdminRequest(c)
	var typ, target, name, style string
	var owner int64
	if err := db.DB.QueryRow(`SELECT user_id, type, target, name, COALESCE(style_config,'') FROM notification_channels WHERE id=?`, id).Scan(&owner, &typ, &target, &name, &style); err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.channelListQueryFailed", err))
			return
		}
		c.JSON(http.StatusNotFound, apimsg.Envelope(404, "notify.channelNotFound"))
		return
	}
	if owner != uid && !admin {
		c.JSON(http.StatusForbidden, apimsg.Envelope(403, "notify.canOnlyTestOwnChannel"))
		return
	}
	// 出站约束按属主算（管理员代测非管理员属主的通道时同样受限）。
	ownerRestricted, err := channelOwnerRestricted(owner)
	if err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.channelListQueryFailed", err))
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 15*time.Second)
	defer cancel()
	// 测试与真实投递同口径：样式（method/headers/模板）合并进 target，否则 GET/自定义头不生效。
	err = notify.TestChannel(ctx, typ, notify.MergeStyleIntoTarget(target, style), ownerRestricted)
	ok := err == nil
	if _, err := db.DB.Exec(`UPDATE notification_channels SET last_test_at=datetime('now'), last_test_ok=? WHERE id=?`, boolToInt(ok), id); err != nil {
		// 回写失败不改变回执（测试消息已外发、留痕另落），但必须可追查。
		services.Logf("error", "notification channel %d: write test result failed: %v", id, err)
	}
	// 通道测试留痕投递记录（约定：所有外发消息含测试均可见）。
	testErr := ""
	if err != nil {
		testErr = err.Error()
	}
	recordErr := notify.RecordChannelTestDelivery(owner, id, typ, name, ok, testErr, notify.SendFailureKey(err))
	if recordErr != nil {
		services.Logf("error", "notification channel %d: record test delivery failed: %v", id, recordErr)
	}
	auditName := name
	if auditName == "" {
		auditName = typ
	}
	subject := "通道「" + auditName + "」"
	if owner != uid {
		subject = "管理员测试用户" + subject
	}
	if ok {
		recordAudit(c, "测试", "通知通道", services.FormatAuditDetail(services.AuditRawPart(subject) /* audit-detail raw */, services.AuditResultPart("success")))
	} else {
		recordAudit(c, "测试", "通知通道", services.FormatAuditDetail(services.AuditRawPart(subject) /* audit-detail raw */, services.AuditResultPart("failed")))
	}
	if err != nil {
		// 发送前就能判定的原因（通道没带机器人凭据）带稳定键：直接回键，不把它当
		// 发送器原文塞进参数——英文界面按词条渲染。
		if key := notify.SendFailureKey(err); key != "" {
			c.JSON(http.StatusBadGateway, apimsg.Envelope(502, key))
			return
		}
		// 回执带原始错误，属主与管理员代测同口径：管理员在投递记录里本就能看到同一条
		// 错误原文，回执单独脱敏没有意义。
		c.JSON(http.StatusBadGateway, apimsg.Envelope(502, "notify.testMessageSendFailed", err.Error()))
		return
	}
	if recordErr != nil {
		// 测试消息已经外发：投递记录落不下=「所有外发消息含测试均可见」被破坏，
		// 不得静默报成功（与规则测试落不下投递行即 502 同口径）。不带原始错误
		// （可能含通道目标），前端按稳定键渲染。
		c.JSON(http.StatusBadGateway, apimsg.Envelope(502, "notify.testDeliveryRecordFailed"))
		return
	}
	c.JSON(http.StatusOK, apimsg.Envelope(0, "notify.testMessageSent"))
}

// validateChannelStyle 通道消息样式校验+归一（返回规范化 JSON）：
//
//	键白名单 payload_template/subject_template/body_template/content_template/
//	daily_payload_template/daily_body_template/daily_content_template/
//	daily_mode/msg_type/daily_format/body_format/method/headers
//	正文模板两套作用域：事件键只用于事件、daily_* 键只用于日报（同门校验）
//	webhook.payload_template：{{占位符}}替换后必须可解析 JSON
//	webhook.method ∈ GET/POST；headers 键白名单（认证/内容类型类，禁 Host/Cookie 等）
//	qq.msg_type ∈ text/markdown；*.daily_format ∈ 格式白名单；email 键值白名单
//	daily_mode ∈ modules/template；作用域归一（CanonicalTemplateScope）由调用方
//	在本函数之后执行。
func validateChannelStyle(typ string, raw json.RawMessage) (string, error) {
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return "", fmt.Errorf("消息样式解析失败: %w", err)
	}
	out := map[string]any{}
	validFormats := map[string]bool{"text": true, "markdown": true, "html": true, "json": true}
	for k, v := range m {
		sv, _ := v.(string)
		switch k {
		case "payload_template", "daily_payload_template":
			// 事件载荷模板与日报载荷模板（日报卡写入口）同门校验。
			if typ != "webhook" {
				return "", errors.New("payload_template 仅 webhook 通道支持")
			}
			if sv == "" {
				continue
			}
			if err := probeWebhookPayloadTemplate(sv); err != nil {
				return "", err
			}
			out[k] = sv
		case "subject_template":
			if typ != "email" {
				return "", errors.New("subject_template 仅邮件通道支持")
			}
			if len(sv) > 300 {
				return "", errors.New("subject_template 过长（≤300）")
			}
			out[k] = sv
		case "body_template", "daily_body_template":
			// 事件正文模板与日报正文模板（日报卡写入口）同门校验。
			if typ != "email" {
				return "", errors.New("body_template 仅邮件通道支持")
			}
			if len(sv) > 4000 {
				return "", errors.New("body_template 过长（≤4000）")
			}
			out[k] = sv
		case "content_template", "daily_content_template":
			// 事件正文模板与日报正文模板（日报卡写入口）同门校验。
			if typ == "cloud" {
				if k == "daily_content_template" {
					return "", errors.New("云端通道日报模板请走规则 channel_templates")
				}
				if len(sv) > 4000 {
					return "", errors.New("content_template 过长（≤4000）")
				}
				out[k] = sv
				continue
			}
			if typ != "qq" && typ != channelTypeFeishu {
				return "", errors.New("content_template 仅 QQ/飞书通道支持")
			}
			if len(sv) > 2000 {
				return "", errors.New("content_template 过长（≤2000）")
			}
			out[k] = sv
		case "body_format":
			if typ != "email" {
				return "", errors.New("body_format 仅邮件通道支持")
			}
			if sv != "html" && sv != "text" {
				return "", errors.New("body_format 仅支持 html/text")
			}
			out[k] = sv
		case "msg_type":
			if typ != "qq" && typ != channelTypeFeishu {
				return "", errors.New("msg_type 仅 QQ/飞书通道支持")
			}
			if typ == "qq" && sv != "text" && sv != "markdown" {
				return "", errors.New("msg_type 仅支持 text/markdown")
			}
			if typ == channelTypeFeishu && sv != "interactive" {
				// 2026-12-08 约定：消息形态暂时只允许卡片（interactive）。
				// 发送器 post/text 渲染路径保留，放开时改这里与前端禁用态即可。
				return "", errors.New("msg_type 暂时仅支持卡片（interactive）")
			}
			out[k] = sv
		case "daily_format":
			if !validFormats[sv] {
				return "", errors.New("daily_format 仅支持 text/markdown/html/json")
			}
			out[k] = sv
		case "daily_mode":
			// 日报渲染模式（前端保存无条件携带）：白名单外一律 400——此前该
			// 键不在校验表，保存日报模板恒 400（后端半边）。
			if sv != "modules" && sv != "template" {
				return "", errors.New("daily_mode 仅支持 modules/template")
			}
			out[k] = sv
		case "method":
			if typ != "webhook" {
				return "", errors.New("method 仅 webhook 通道支持")
			}
			if sv != "" && sv != "GET" && sv != "POST" {
				return "", errors.New("method 仅支持 GET/POST")
			}
			if sv != "" {
				out[k] = sv
			}
		case "headers":
			if typ != "webhook" {
				return "", errors.New("headers 仅 webhook 通道支持")
			}
			hm, ok := v.(map[string]any)
			if !ok {
				return "", errors.New("headers 必须是键值对象")
			}
			if len(hm) > 8 {
				return "", errors.New("headers 最多 8 个")
			}
			clean := map[string]string{}
			for hk, hv := range hm {
				if !webhookHeaderAllowed(hk) {
					return "", fmt.Errorf("header 不在允许列表: %s（支持 Authorization/%s/Content-Type/Accept/User-Agent/X-* 自定义）", hk, accesslog.APIKeyHeaderName)
				}
				hvStr, _ := hv.(string)
				if len(hvStr) > 500 {
					return "", fmt.Errorf("header %s 值过长（≤500）", hk)
				}
				if strings.ContainsAny(hvStr, "\r\n") {
					return "", fmt.Errorf("header %s 值含非法换行", hk)
				}
				if hvStr != "" {
					clean[hk] = hvStr
				}
			}
			if len(clean) > 0 {
				out[k] = clean
			}
		default:
			return "", fmt.Errorf("未知消息样式键: %s", k)
		}
	}
	b, err := json.Marshal(out)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// probeWebhookPayloadTemplate 占位符替换后必须可解析 JSON（保存即拦截，
// 投递期才不踩坏模板）。两种占位符约定都接受：裸占位符（保存侧 probe 口径）
// 与裹引号占位符（规则弹框旧预置的写法）——后者连引号一起替换，避免误判成
// `""probe""` 非法 JSON。
func probeWebhookPayloadTemplate(sv string) error {
	quoted := regexp.MustCompile(`"\{\{[^}]*}}"`).ReplaceAllString(sv, `"probe"`)
	probe := regexp.MustCompile(`\{\{[^}]*}}`).ReplaceAllString(quoted, `"probe"`)
	if !json.Valid([]byte(probe)) {
		return errors.New("payload_template 不是合法 JSON 模板（占位符替换后仍需可解析）")
	}
	return nil
}

// ruleTemplateValidationError 规则模板校验的业务错误（handler 按语义键提示）。
type ruleTemplateValidationError struct{ key string }

func (e *ruleTemplateValidationError) Error() string { return e.key }

// validateRuleChannelTemplates 规则级「事件×通道模板」保存门（与派发渲染同门）：
// webhook → JSON 载荷模板（占位符替换后可解析，兼容裹引号写法）；机器人
// ≤2000 字节；邮件 ≤4000 字节。通道行不存在（已删除）跳过——不因历史模板
// 阻止规则保存。database 读取失败按基础设施错误返回（调用方映射 500）。
func validateRuleChannelTemplates(database *sql.DB, userID int64, tpls map[string]string) error {
	if len(tpls) == 0 {
		return nil
	}
	// 键按数值归一后再查（与派发侧 strconv.ParseInt 同口径）：SQLite 对 INTEGER
	// 列做数值亲和，"05"/"+5" 这类写法在 IN 里同样命中该通道——拿原始字符串
	// 键回查类型会落空，等于借写法绕过保存门。无法解析的键派发侧永不命中，
	// 不拦。
	byChannel := make(map[int64]string, len(tpls))
	idArgs := make([]any, 0, len(tpls))
	dupIDs := map[int64]bool{}
	for id, tpl := range tpls {
		chID, err := strconv.ParseInt(id, 10, 64)
		if err != nil || chID <= 0 {
			continue
		}
		if _, dup := byChannel[chID]; dup {
			// 同数值别名（"1"/"01" 指向同一通道）：后写覆盖先写——哪份值
			// 通过校验取决于 map 遍历序，「通过校验的值」与派发侧实际选中的
			// 值可能不同，非法载荷能借别名键在保存 200 后进入真实投递。
			// 归一后重复的通道 ID 一律拒绝（合法/非法两个方向都稳定 400，
			// 合法模板之间也不得随机选一）。
			dupIDs[chID] = true
		}
		byChannel[chID] = tpl
		idArgs = append(idArgs, chID)
	}
	if len(dupIDs) > 0 {
		return &ruleTemplateValidationError{key: "notify.ruleTemplateDuplicateChannel"}
	}
	if len(idArgs) == 0 {
		return nil
	}
	args := make([]any, 0, len(idArgs)+1)
	args = append(args, userID)
	args = append(args, idArgs...)
	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(idArgs)), ",")
	rows, err := database.Query(`SELECT id, type FROM notification_channels WHERE user_id=? AND id IN (`+placeholders+`)`, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	types := make(map[int64]string, len(idArgs))
	for rows.Next() {
		var id int64
		var typ string
		if err := rows.Scan(&id, &typ); err != nil {
			return err
		}
		types[id] = typ
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for chID, tpl := range byChannel {
		switch types[chID] {
		case "webhook":
			if err := probeWebhookPayloadTemplate(tpl); err != nil {
				return &ruleTemplateValidationError{key: "notify.ruleTemplateInvalidJson"}
			}
		case "email", "cloud":
			if len(tpl) > 4000 {
				return &ruleTemplateValidationError{key: "notify.ruleTemplateTooLong"}
			}
		case "qq", channelTypeFeishu:
			if len(tpl) > 2000 {
				return &ruleTemplateValidationError{key: "notify.ruleTemplateTooLong"}
			}
		}
	}
	return nil
}

// webhookHeaderNameRe 头名 token 语法（RFC 9110 tchar 字符集，长度上限 64 与既有头名长度门一致）。
var webhookHeaderNameRe = regexp.MustCompile("^[!#$%&'*+\\-.^_`|~0-9A-Za-z]{1,64}$")

// webhookHeaderAllowed 自定义头白名单：认证/内容协商类 + X- 前缀自定义。
// 禁 Host/Cookie/Set-Cookie/Transfer-Encoding 等可致请求走私或会话泄漏的头。
func webhookHeaderAllowed(name string) bool {
	// HTTP 头名是 token（字母/数字/连字符，1–64）：回车换行、空格、冒号等一律在保存侧拒绝，
	// 不依赖发送侧 net/http 兜底（保存侧是唯一一道门）。
	if !webhookHeaderNameRe.MatchString(name) {
		return false
	}
	lower := strings.ToLower(name)
	switch lower {
	case "authorization", "x-api-key", "content-type", "accept", "user-agent", "cache-control":
		return true
	}
	return strings.HasPrefix(lower, "x-") && len(name) <= 64
}
