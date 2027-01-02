package handlers

// 通知规则聚合视图（notification rules）：把分散在 subscriptions（事件订阅）、
// channels（通道）、daily（日报配置）中的配置聚合为用户可理解的「规则」。
//
// 一条规则 = 触发条件 + 接收通道 + 消息模板 + 启用状态
//   - 事件规则：{trigger: "event", events: [...], min_level, channels: [...], body_template}
//   - 日报规则：{trigger: "daily", send_time, items, channels: [...], formats}
//
// 底层存储不变——聚合视图在读取时 JOIN，写入时拆解回原表。

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/apimsg"
	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
	"lazy-balancer-v2/internal/notify"
	"lazy-balancer-v2/internal/services"
)

// NotificationRule 聚合规则视图（前端消费的唯一形态）。
type NotificationRule struct {
	ID               string            `json:"id"`                         // 规则标识（group:<组> 或 daily）
	Trigger          string            `json:"trigger"`                    // event | daily
	Title            string            `json:"title"`                      // 显示名
	Events           []string          `json:"events"`                     // 已启用订阅的事件子集（组内全量选项=event_titles 键集）
	EventTitles      map[string]string `json:"event_titles"`               // 事件 ID → 用户可读标题（禁止裸键展示）
	EventLevels      map[string]string `json:"event_levels"`               // 事件 ID → 目录默认级别（info/warn/critical，标签配色）
	EventMinLevels   map[string]string `json:"event_min_levels,omitempty"` // 事件 ID → 该行生效的订阅下限（空级别行回落目录级别）
	MinLevel         string            `json:"min_level"`                  // 最低级别
	SendTime         string            `json:"send_time"`                  // 日报投递时间
	Items            []string          `json:"items"`                      // 日报包含项目
	Formats          map[string]string `json:"formats"`                    // 日报 per-channel 格式
	Channels         []RuleChannel     `json:"channels"`                   // 接收通道：缺省=全部启用通道；空=显式不投递
	ChannelIDs       []int64           `json:"channel_ids"`                // 显式选定通道：缺省=全部启用；空数组=显式不投递
	ChannelTemplates map[string]string `json:"channel_templates"`          // 通道 ID → 事件×通道模板
	BodyTemplate     string            `json:"body_template"`              // 事件级消息模板
	UpdatedAt        string            `json:"updated_at"`                 // 最近更新（UTC 存储）
	UpdatedBy        int64             `json:"updated_by"`                 // 更新者用户 ID
	UpdatedByName    string            `json:"updated_by_name"`            // 更新者显示名
	Enabled          bool              `json:"enabled"`
	Subscribed       bool              `json:"subscribed"` // 事件是否已订阅
}

// RuleChannel 规则关联的通道摘要。
type RuleChannel struct {
	ID         int64  `json:"id"`
	Type       string `json:"type"`
	Name       string `json:"name"`
	LastTestOK bool   `json:"last_test_ok"`
}

// sanitizeRuleChannelIDs 规则保存时的通道就绪清洗（2026-11-22 约定）：
// 剔除已停用/不存在的通道与「已知测试失败」（last_test_at 非空且
// last_test_ok=0——从未测试保留，未测≠失败）的通道——失效通道自动取消选择，
// 不再允许发送；测试通过后用户可再选。返回保序子集；显式空数组语义由调用方
// 保留（'[]' 不经过此处）。
func sanitizeRuleChannelIDs(database interface{ QueryRow(string, ...any) *sql.Row }, userID int64, ids []int64) []int64 {
	out, _ := sanitizeRuleChannelIDsE(database, userID, ids)
	return out
}

// sanitizeRuleChannelIDsE 区分通道不存在/不可用（sql.ErrNoRows 或状态不满足，剔除）
// 与真实存储故障（其余 err 上抛，由调用方回 500 并回滚，不得误报 400 通道不可用）。
func sanitizeRuleChannelIDsE(database interface{ QueryRow(string, ...any) *sql.Row }, userID int64, ids []int64) ([]int64, error) {
	if len(ids) == 0 {
		return ids, nil
	}
	out := make([]int64, 0, len(ids))
	for _, id := range ids {
		var typ, target, lastTestAt string
		var enabled, testOK int
		err := database.QueryRow(`SELECT type, COALESCE(target,''), COALESCE(enabled,1),
			COALESCE(last_test_at,''), COALESCE(last_test_ok,0)
			FROM notification_channels WHERE id=? AND user_id=?`, id, userID).Scan(&typ, &target, &enabled, &lastTestAt, &testOK)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			return nil, err
		}
		if enabled == 0 {
			continue
		}
		if lastTestAt != "" && testOK == 0 {
			continue
		}
		out = append(out, id)
	}
	return out, nil
}

// ruleChannelsForIDs 按显式通道选择过滤启用通道（保 allChannels 顺序）。
// 返回非 nil 切片：显式空选序列化为 []（=显式不投递），不得回落全部通道。
func ruleChannelsForIDs(all []RuleChannel, ids []int64) []RuleChannel {
	idSet := make(map[int64]bool, len(ids))
	for _, id := range ids {
		idSet[id] = true
	}
	out := make([]RuleChannel, 0, len(ids))
	for _, ch := range all {
		if idSet[ch.ID] {
			out = append(out, ch)
		}
	}
	return out
}

// GetNotificationRules GET /notification/rules——聚合当前用户的全部通知规则。
func (h *Handlers) GetNotificationRules(c *gin.Context) {
	uid := contextUserID(c)
	// 管理员可指定 user_id 查看其他用户配置（隐私：target 脱敏在列表层处理）；
	// 畸形值 400 拒绝（静默忽略会让筛选失效退化成全平台视图）。
	if v, specified, malformed := parseAdminUserIDFilter(c); malformed {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "common.malformedRequest"))
		return
	} else if specified {
		uid = v
	}

	// 1. 读取用户全部通道
	chRows, err := db.DB.Query(`SELECT id, type, name, COALESCE(last_test_ok,0), COALESCE(target,'') FROM notification_channels
		WHERE user_id=? AND enabled=1 ORDER BY id`, uid)
	if err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.rulesQueryFailed", err))
		return
	}
	var allChannels []RuleChannel
	for chRows.Next() {
		var ch RuleChannel
		var target string
		if err := chRows.Scan(&ch.ID, &ch.Type, &ch.Name, &ch.LastTestOK, &target); err != nil {
			chRows.Close()
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.rulesQueryFailed", err))
			return
		}
		allChannels = append(allChannels, ch)
	}
	if err := chRows.Err(); err != nil {
		chRows.Close()
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.rulesQueryFailed", err))
		return
	}
	chRows.Close()

	rules := make([]NotificationRule, 0)

	// 2. 事件目录 → 事件规则
	catalog := notify.CatalogExport()
	subRows, err := db.DB.Query(`SELECT event_type, COALESCE(min_level,''), COALESCE(body_template,''),
		COALESCE(channel_ids,''), COALESCE(channel_templates,''), COALESCE(updated_at,''), COALESCE(updated_by,0), COALESCE(enabled,1)
		FROM notification_subscriptions WHERE user_id=?`, uid)
	if err != nil {
		// 聚合读失败必须 500：静默降级为空规则会让「已停用/已配置」在 UI 上
		// 看起来像未配置，用户保存后反而覆盖真实配置。
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.rulesQueryFailed", err))
		return
	}
	type subState struct {
		level, tpl, ids, tpls string
		updatedAt             string
		updatedBy             int64
		enabled               int
	}
	subsByEvent := map[string]subState{}
	for subRows.Next() {
		var ev string
		var s subState
		if err := subRows.Scan(&ev, &s.level, &s.tpl, &s.ids, &s.tpls, &s.updatedAt, &s.updatedBy, &s.enabled); err != nil {
			subRows.Close()
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.rulesQueryFailed", err))
			return
		}
		subsByEvent[ev] = s
	}
	if err := subRows.Err(); err != nil {
		subRows.Close()
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.rulesQueryFailed", err))
		return
	}
	subRows.Close()

	// 按目录分组（同类事件合并为一条规则）
	groupMap := map[string][]notify.CatalogItem{}
	for _, e := range catalog {
		groupMap[e.Group] = append(groupMap[e.Group], e)
	}
	for group, entries := range groupMap {
		rule := NotificationRule{
			ID:          "group:" + group,
			Trigger:     "event",
			Title:       group,
			Events:      []string{},
			EventTitles: map[string]string{},
			EventLevels: map[string]string{},
			Enabled:     true,
		}
		hasSub := false
		hasEnabled := false
		for _, e := range entries {
			// 选项源=组内全量事件（EventTitles/EventLevels 键集），Events 仅
			// 承载「已启用订阅」子集（前端复选回显口径）。
			rule.EventTitles[e.ID] = e.Title
			rule.EventLevels[e.ID] = string(e.Level)
			if sub, ok := subsByEvent[e.ID]; ok {
				hasSub = true
				// 组级「更新时间/更新人」=组内最近一次订阅变更（停用行同样记录）。
				if sub.updatedAt > rule.UpdatedAt {
					rule.UpdatedAt = sub.updatedAt
					rule.UpdatedBy = sub.updatedBy
				}
				if sub.enabled == 0 {
					// 停用行不参与启用/通道/级别聚合，但模板仍回显——模板-only
					// 保存落物化行承载模板（显式停用行同样保留模板），弹框重开
					// 不得「保存成功但回显为空」。
					if len(rule.ChannelTemplates) == 0 && sub.tpls != "" {
						var m map[string]string
						if json.Unmarshal([]byte(sub.tpls), &m) == nil {
							rule.ChannelTemplates = m
						}
					}
					if rule.BodyTemplate == "" && sub.tpl != "" {
						rule.BodyTemplate = sub.tpl
					}
					continue
				}
				hasEnabled = true
				rule.Events = append(rule.Events, e.ID)
				rule.MinLevel = sub.level
				// 逐事件级别回显（规则卡逐事件下限下拉的读面）：空级别行（历史
				// 数据/默认订阅起始）回落目录级别，不落空串键值。
				lv := sub.level
				if strings.TrimSpace(lv) == "" {
					lv = string(e.Level)
				}
				if rule.EventMinLevels == nil {
					rule.EventMinLevels = map[string]string{}
				}
				rule.EventMinLevels[e.ID] = lv
				if sub.tpl != "" {
					rule.BodyTemplate = sub.tpl
				}
				// 通道选择/每通道模板：组内取首个非空配置（组级 UI 单一口径）。
				// '[]' 显式空选须保留（不投递语义）——用 nil 判定而非 len。
				if rule.ChannelIDs == nil && sub.ids != "" {
					var ids []int64
					if json.Unmarshal([]byte(sub.ids), &ids) == nil {
						if ids == nil {
							ids = []int64{}
						}
						rule.ChannelIDs = ids
					}
				}
				if len(rule.ChannelTemplates) == 0 && sub.tpls != "" {
					var m map[string]string
					if json.Unmarshal([]byte(sub.tpls), &m) == nil {
						rule.ChannelTemplates = m
					}
				}
			}
		}
		// 接收通道三态：nil=全部启用通道（缺省）；[]=不投递（显式空选）；
		// 非空=仅选定通道。
		if rule.ChannelIDs != nil {
			rule.Channels = ruleChannelsForIDs(allChannels, rule.ChannelIDs)
		} else {
			rule.Channels = allChannels
		}
		// 默认配置（2026-12-26 约定）：整组没有任何显式订阅行时，目录默认订阅的事件
		// 就是「已勾选」——聚合视图按这份配置原样返回（开关开、事件勾选、逐事件级别=目录
		// 级别），规则页正常渲染即可，不另加解释性标识。默认没有通知通道，不会真的投递；
		// 投递侧对零行用户的默认兜底与这里同源（CatalogExport 的 DefaultSubscribed）。
		if !hasSub {
			for _, e := range entries {
				if !e.DefaultSubscribed {
					continue
				}
				rule.Events = append(rule.Events, e.ID)
				if rule.EventMinLevels == nil {
					rule.EventMinLevels = map[string]string{}
				}
				rule.EventMinLevels[e.ID] = string(e.Level)
			}
		}
		rule.Subscribed = hasSub || len(rule.Events) > 0
		// 启用态=存在启用行，或零行组的默认配置带默认订阅事件；全停用=未激活（更新信息仍保留）。
		rule.Enabled = hasEnabled || (!hasSub && len(rule.Events) > 0)
		rules = append(rules, rule)
	}

	// 3. 日报规则（恒呈现：停用态也显示卡片，允许重新启用与配置；
	// GetDailyConfig 无行返回默认启用配置，err 仅 DB 故障时非 nil——DB 故障
	// 必须 500，静默丢卡片同样属于聚合读失真
	dailyCfg, err := notify.GetDailyConfig(uid)
	if err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.dailyConfigReadFailed", err))
		return
	}
	{
		// 日报目标通道= sys.daily_report 订阅行 channel_ids 三态（与事件规则同口径）。
		// 无行=缺省（全部启用通道）；DB 故障/列损坏必须 500——静默降级会把
		// 「显式空选=不投递」误显示为全部通道（同族）。
		var dailyIDs, dailyAt string
		var dailyBy int64
		err := db.DB.QueryRow(`SELECT COALESCE(channel_ids,''), COALESCE(updated_at,''), COALESCE(updated_by,0) FROM notification_subscriptions WHERE user_id=? AND event_type=?`, uid, notify.EvtDailyReport).Scan(&dailyIDs, &dailyAt, &dailyBy)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.rulesQueryFailed", err))
			return
		}
		var chIDs []int64
		if dailyIDs != "" {
			if err := json.Unmarshal([]byte(dailyIDs), &chIDs); err != nil {
				c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.rulesQueryFailed", err))
				return
			}
		}
		// 接收通道三态与事件规则同口径：nil=全部启用通道（缺省）；
		// []=不投递；非空=仅选定通道（真实投递面由 daemon 按 channel_ids 消费）。
		dailyChannels := allChannels
		if chIDs != nil {
			dailyChannels = ruleChannelsForIDs(allChannels, chIDs)
		}
		rules = append(rules, NotificationRule{
			ID:         "daily",
			Trigger:    "daily",
			Title:      "每日摘要",
			SendTime:   dailyCfg.SendTime,
			Items:      dailyCfg.Items,
			Formats:    dailyCfg.Formats,
			Channels:   dailyChannels,
			ChannelIDs: chIDs,
			UpdatedAt:  dailyAt,
			UpdatedBy:  dailyBy,
			Enabled:    dailyCfg.Enabled,
		})
	}

	// 更新者显示名（id→display_name/username），供前端「更新用户」列。
	if rows, err := db.DB.Query(`SELECT id, COALESCE(display_name,''), username FROM users`); err == nil {
		nameByID := map[int64]string{}
		for rows.Next() {
			var id int64
			var dn, un string
			if rows.Scan(&id, &dn, &un) == nil {
				if dn != "" {
					nameByID[id] = dn
				} else {
					nameByID[id] = un
				}
			}
		}
		rows.Close()
		for i := range rules {
			if rules[i].UpdatedBy > 0 {
				rules[i].UpdatedByName = nameByID[rules[i].UpdatedBy]
			}
		}
	}

	// 固定顺序（catalog 声明序），不随启停/保存变化：此前按 Enabled+Trigger 排序，
	// 同 trigger 的事件组比较恒 false 且来源是 Go map 遍历 → 每次请求顺序随机，
	// 任何配置修改触发刷新都会导致表格行重排。日报恒末位。
	groupRank := map[string]int{}
	for i, e := range catalog {
		if _, ok := groupRank[e.Group]; !ok {
			groupRank[e.Group] = i
		}
	}
	rankOf := func(r NotificationRule) int {
		if r.Trigger == "daily" {
			return 1 << 30
		}
		if len(r.ID) > 6 && r.ID[:6] == "group:" {
			if v, ok := groupRank[r.ID[6:]]; ok {
				return v
			}
		}
		return 1 << 29
	}
	sort.SliceStable(rules, func(i, j int) bool { return rankOf(rules[i]) < rankOf(rules[j]) })

	// 三档拦截阈值（所有登录用户可读）：规则卡逐事件下限的选项说明与安全组
	// 提示共用同一生效值（BlockedThresholdsAll 单源，非法组合回落内置默认）。
	infoAt, warnAt, criticalAt := notify.BlockedThresholdsAll()
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: gin.H{
		"rules":       rules,
		"channels":    allChannels, // 供「添加规则」向导选择通道
		"catalog":     catalog,     // 事件目录（供向导选择触发条件）
		"daily_items": dailyItemsForWizard(),
		// 大模块分组（2026-11-21 约定：日报配置按模块选择）
		"daily_modules": notify.DailyModules(),
		"attack_thresholds": gin.H{
			"info_at":     infoAt,
			"warn_at":     warnAt,
			"critical_at": criticalAt,
		},
	}})
}

// UpdateNotificationRule POST /notification/rules/:id——部分更新单条规则。
// 拆解写回底层表（subscriptions / notification_daily）。缺省键=不动既有值：
// 模板保存不得误启用已停用规则、级别调整不得清空模板。例外（模板-only 保存）：
// 零订阅行组仅带模板键时落物化行承载模板——目录默认订阅事件 enabled=1+目录
// 级别（显式行按同级别评估=投递面不变），其余 opt-out 行（enabled=0、级别
// 空串）；不得把默认订阅事件落成 enabled=0（会把用户从默认订阅静默退订）。
func (h *Handlers) UpdateNotificationRule(c *gin.Context) {
	uid := contextUserID(c)
	// 管理员代管他人配置：?user_id=X 时写回该用户（与 GET 视角同口径；
	// 非管理员忽略该参数恒本人）。此前写侧恒 contextUserID——管理员在
	// 他人视角保存会静默写到自己名下（浏览器实测抓出的归属缺陷）。
	// 畸形值必须在落任何写之前 400（静默忽略会把配置写到管理员本人名下）。
	if v, specified, malformed := parseAdminUserIDFilter(c); malformed {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "common.malformedRequest"))
		return
	} else if specified {
		uid = v
	}
	ruleID := c.Param("id")
	actor := contextUserID(c) // 操作者（管理员代管时=管理员本人）

	var req struct {
		Enabled          *bool             `json:"enabled"`
		Events           *[]string         `json:"events"` // 组内事件选择（inline 编辑；未选=取消订阅）
		MinLevel         *string           `json:"min_level"`
		EventMinLevels   map[string]string `json:"event_min_levels"` // 逐事件下限覆盖（键=组内事件 ID，值 ∈ info/warn/critical）
		BodyTemplate     *string           `json:"body_template"`
		ChannelIDs       *[]int64          `json:"channel_ids"`       // 显式通道选择：缺省=沿用既有；空数组=显式不投递
		ChannelTemplates map[string]string `json:"channel_templates"` // 通道 ID → 事件×通道模板
		SendTime         string            `json:"send_time"`
		Items            []string          `json:"items"`
		Formats          map[string]string `json:"formats"`
	}
	if !guardConfiguredJSONBody(c) {
		return
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "notify.invalidRequest", apimsg.ErrMsg(err)))
		return
	}

	switch {
	case ruleID == "daily":
		// 与独立日报端点同一白名单/格式口径（此前本端点直接落库：任意
		// send_time/items 可覆盖真实日报配置）。
		if req.SendTime != "" && !validateDailySendTime(c, req.SendTime) {
			return
		}
		if !validateDailyItems(c, req.Items) {
			return
		}
		// 更新日报配置
		cfg, err := notify.GetDailyConfig(uid)
		if err != nil {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.dailyConfigReadFailed", err))
			return
		}
		if req.Enabled != nil {
			cfg.Enabled = *req.Enabled
		}
		if req.SendTime != "" {
			cfg.SendTime = req.SendTime
		}
		if len(req.Items) > 0 {
			cfg.Items = req.Items
		}
		if req.Formats != nil {
			cfg.Formats = req.Formats
		}
		// 通道选择先过就绪清洗再落任何写：400 必须整请求拒绝（不得先写
		// daily 配置再报通道错）。非空选择清洗为空=400；显式空数组=不投递，合法。
		var selectedChannelIDs []int64
		if req.ChannelIDs != nil {
			ids := *req.ChannelIDs
			if len(ids) > 0 {
				var cleanErr error
				ids, cleanErr = sanitizeRuleChannelIDsE(db.DB, uid, ids)
				if cleanErr != nil {
					c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.dailyTargetChannelSaveFailed", cleanErr))
					return
				}
				if len(ids) == 0 {
					c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "notify.selectedChannelsAllUnavailable"))
					return
				}
			}
			selectedChannelIDs = ids
		}
		// 日报配置与目标通道订阅行同事务：任一失败整体回滚，不得留下
		// 「保存失败但时间/项目已改、通道选择仍旧」的半写状态。
		tx, err := db.DB.BeginTx(c.Request.Context(), nil)
		if err != nil {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.dailyConfigSaveFailed", err))
			return
		}
		defer tx.Rollback()
		if err := notify.SaveDailyConfigTx(c.Request.Context(), tx, cfg); err != nil {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.dailyConfigSaveFailed", err))
			return
		}
		// 日报目标通道落 sys.daily_report 订阅行（deliverOne 消费三态）；
		// 同时记录更新者/时间（items/send_time 变更亦刷新）。
		if req.ChannelIDs != nil {
			b, _ := json.Marshal(selectedChannelIDs)
			if _, err := tx.ExecContext(c.Request.Context(), `INSERT INTO notification_subscriptions (user_id, event_type, min_level, body_template, channel_ids, channel_templates, enabled, updated_at, updated_by)
				VALUES (?,?,?,?,?,?,1,datetime('now'),?)
				ON CONFLICT(user_id, event_type) DO UPDATE SET channel_ids=excluded.channel_ids, enabled=1, updated_at=excluded.updated_at, updated_by=excluded.updated_by`,
				uid, notify.EvtDailyReport, "info", "", string(b), "", actor); err != nil {
				c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.dailyTargetChannelSaveFailed", err))
				return
			}
		} else if _, err := tx.ExecContext(c.Request.Context(), `UPDATE notification_subscriptions SET updated_at=datetime('now'), updated_by=? WHERE user_id=? AND event_type=?`, actor, uid, notify.EvtDailyReport); err != nil {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.dailyUpdatedAtSaveFailed", err))
			return
		}
		if err := tx.Commit(); err != nil {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.dailyConfigSaveFailed", err))
			return
		}

	case len(ruleID) > 6 && ruleID[:6] == "group:":
		// 更新事件组订阅：对该组全部事件设置/删除订阅行
		group := ruleID[6:]
		catalog := notify.CatalogExport()
		var eventIDs []string
		catalogByEvent := map[string]notify.CatalogItem{}
		for _, e := range catalog {
			if e.Group == group {
				eventIDs = append(eventIDs, e.ID)
				catalogByEvent[e.ID] = e
			}
		}
		if len(eventIDs) == 0 {
			c.JSON(http.StatusNotFound, apimsg.Envelope(404, "notify.eventGroupNotFound", group))
			return
		}
		// 级别白名单与订阅矩阵端点同源（validSubLevel）：此前原样落库，
		// min_level:"urgent" 会让 levelRank=0 变成最宽松下限（静默放行全部级别）。
		if req.MinLevel != nil && !validSubLevel(*req.MinLevel) {
			c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "notify.invalidSubscriptionLevel"))
			return
		}
		// 逐事件下限覆盖：键必须属于本组事件（组外键不得夹带改他组行）、值过
		// 级别白名单。放在事务前——400 不触碰任何行。
		for ev, lvl := range req.EventMinLevels {
			if _, ok := catalogByEvent[ev]; !ok {
				c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "notify.subscriptionEventNotInCatalog", ev))
				return
			}
			if !validSubLevel(lvl) {
				c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "notify.invalidSubscriptionLevel"))
				return
			}
		}
		// 规则级「事件×通道模板」保存门（与派发渲染同门）：webhook 必须是可
		// 解析的 JSON 载荷模板、机器人/邮件模板长度受限。放在事务前——400 不
		// 触碰任何行。
		if req.ChannelTemplates != nil {
			clean := make(map[string]string, len(req.ChannelTemplates))
			for k, v := range req.ChannelTemplates {
				if v != "" {
					clean[k] = v
				}
			}
			if err := validateRuleChannelTemplates(db.DB, uid, clean); err != nil {
				var rv *ruleTemplateValidationError
				if errors.As(err, &rv) {
					c.JSON(http.StatusBadRequest, apimsg.Envelope(400, rv.key))
					return
				}
				c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.ruleTemplateValidationFailed", err))
				return
			}
		}
		// 组写入包单事务：任一事件行失败不得留下半组订阅（此前逐条 Exec，
		// 失败中止时前半组已落库，UI 与投递口径分叉）。
		tx, err := db.DB.BeginTx(c.Request.Context(), nil)
		if err != nil {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.subscriptionSaveFailed", err))
			return
		}
		defer tx.Rollback()
		for _, ev := range eventIDs {
			// inline 事件选择：未选=取消订阅（删行）；选中=确保订阅行存在。
			wantOn := req.Enabled != nil && *req.Enabled
			if req.Events != nil {
				selected := false
				for _, s := range *req.Events {
					if s == ev {
						selected = true
						break
					}
				}
				if !selected {
					// 取消选择=停用行（保留更新者/时间，不删行；无行时补建
					// opt-out 行，否则默认订阅兜底让取消静默失效）。
					if err := disableSubscriptionRow(tx, uid, ev, actor); err != nil {
						c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.subscriptionCancelFailed", err))
						return
					}
					// 取消选择同时带模板键时不在此止步：行已由停用补建，下方
					// 行读取读到 enabled=0、wantOn=false 保持停用，模板经既有
					// 部分更新落库（与显式停用+模板同口径）；无模板键照旧 continue。
					if req.ChannelTemplates == nil && req.BodyTemplate == nil {
						continue
					}
				} else {
					// 选中事件=确保订阅行存在；启用语义只归属选中集合（未选中
					// 事件即便携带模板键也保持停用行落库，不得被误置启用）。
					wantOn = true
				}
			} else if req.Enabled != nil && !*req.Enabled {
				// 显式停用=停用行（保留更新者/时间，不删行；投递侧按 enabled=0
				// 过滤；无行时同样补建，否则默认订阅继续投递）。
				if err := disableSubscriptionRow(tx, uid, ev, actor); err != nil {
					c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.subscriptionCancelFailed", err))
					return
				}
				// 停用请求同时带模板键时不在此止步：行已由停用补建，下方行读取
				// 读到 enabled=0、wantOn=false 保持停用，模板经既有部分更新落库
				//（与零行组模板-only 保存同口径）；无模板键照旧 continue。
				if req.ChannelTemplates == nil && req.BodyTemplate == nil {
					continue
				}
			}
			// 部分更新：先读既有行，缺省键沿用现值；无行且未要求启用=不动。
			// 读错误必须区分 ErrNoRows（无行=按默认值建行）与真实故障：
			// 此前一律当无行用默认值覆盖，DB 故障窄窗会清掉真实配置。
			var curLevel, curTpl, curIDs, curTpls string
			curEnabled := 0
			rowExisted := true
			err := tx.QueryRow(`SELECT COALESCE(min_level,''), COALESCE(body_template,''),
				COALESCE(channel_ids,''), COALESCE(channel_templates,''), COALESCE(enabled,1) FROM notification_subscriptions WHERE user_id=? AND event_type=?`, uid, ev).Scan(&curLevel, &curTpl, &curIDs, &curTpls, &curEnabled)
			if err != nil {
				if !errors.Is(err, sql.ErrNoRows) {
					c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.subscriptionReadFailed", err))
					return
				}
				if !wantOn {
					// 模板-only 保存落物化行承载模板，不改订阅语义：零行组仅带
					// 模板键（channel_templates/body_template）时把当前有效订阅
					// 态物化为显式行——目录默认订阅（DefaultSubscribed，critical+
					// warn）事件 enabled=1、min_level=目录级别（显式行按同级别
					// 评估=投递面不变；落 enabled=0 会把用户从默认订阅静默退订，
					// 只改模板就停收证书签发失败/临期预警）；非默认事件 enabled=0、
					// min_level 空串（零行时本就不收）。之后 enabled:true 走既有
					// 路径保留已存模板；无模板键保持不建行（缺省键=不动既有值，
					// 不静默替用户做出选择）。
					if req.ChannelTemplates == nil && req.BodyTemplate == nil {
						continue // 未订阅且未要求启用：不建行
					}
					curLevel, curTpl, curIDs, curTpls = "", "", "", ""
					curEnabled = 0
					if entry, ok := catalogByEvent[ev]; ok && entry.DefaultSubscribed {
						curLevel, curEnabled = entry.Level, 1
					}
					rowExisted = false
				} else {
					curLevel, curTpl, curIDs, curTpls = "info", "", "", ""
					curEnabled = 1
					rowExisted = false
				}
			}
			// 部分更新（仅模板/级别）不得误启用已停用行；显式启用/选中才置 1。
			if wantOn {
				curEnabled = 1
			}
			// 组级 min_level 只作为「新订阅事件的起始门槛」：已有行保留逐事件
			// 级别（组内事件可在订阅矩阵逐条配置，组保存不得用单一值回写全部）。
			if req.MinLevel != nil && (!rowExisted || strings.TrimSpace(curLevel) == "") {
				curLevel = *req.MinLevel
			}
			// 逐事件下限覆盖（event_min_levels）：显式给出该事件的级别直接设置，
			// 含修改已有行（组级门槛是「新行起始」，逐事件覆盖才是精确控制）；
			// 键缺省（不传）=既有行为不变。
			if lvl, ok := req.EventMinLevels[ev]; ok {
				curLevel = lvl
			}
			if req.BodyTemplate != nil {
				curTpl = *req.BodyTemplate
			}
			if req.ChannelIDs != nil {
				// 显式空数组='[]'=不投递任何通道（约定）；非空=仅选定通道。
				// 缺省键（nil）才沿用现值；'' 缺省态=全部启用通道（默认订阅）。
				// 非空选择过就绪清洗：失效通道不落库（会话待刷新=发送被派发侧跳过）；
				// 清洗后为空=400（不得静默落 "[]" 变成显式不投递）。
				ids := *req.ChannelIDs
				if len(ids) > 0 {
					var cleanErr error
					ids, cleanErr = sanitizeRuleChannelIDsE(tx, uid, ids)
					if cleanErr != nil {
						c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.rulesQueryFailed", cleanErr))
						return
					}
					if len(ids) == 0 {
						c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "notify.selectedChannelsAllUnavailable"))
						return
					}
				}
				b, _ := json.Marshal(ids)
				curIDs = string(b)
			}
			if req.ChannelTemplates != nil {
				// 剔除空值键后整体覆盖（所见即所存）
				clean := map[string]string{}
				for k, v := range req.ChannelTemplates {
					if v != "" {
						clean[k] = v
					}
				}
				if len(clean) > 0 {
					b, _ := json.Marshal(clean)
					curTpls = string(b)
				} else {
					curTpls = ""
				}
			}
			if _, err := tx.Exec(`INSERT INTO notification_subscriptions (user_id, event_type, min_level, body_template, channel_ids, channel_templates, enabled, updated_at, updated_by)
				VALUES (?,?,?,?,?,?,?,datetime('now'),?)
				ON CONFLICT(user_id, event_type) DO UPDATE SET min_level=excluded.min_level, body_template=excluded.body_template,
				channel_ids=excluded.channel_ids, channel_templates=excluded.channel_templates, enabled=excluded.enabled,
				updated_at=excluded.updated_at, updated_by=excluded.updated_by`,
				uid, ev, curLevel, curTpl, curIDs, curTpls, curEnabled, actor); err != nil {
				c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.subscriptionSaveFailed", err))
				return
			}
		}
		if err := tx.Commit(); err != nil {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.subscriptionSaveFailed", err))
			return
		}

	default:
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "notify.invalidRuleId", ruleID))
		return
	}

	// 审计留痕（Explicit：规则名+结果；管理员代管注明目标用户）。
	ruleTitle := "每日摘要"
	if strings.HasPrefix(ruleID, "group:") {
		ruleTitle = ruleID[6:]
	}
	proxy := ""
	if uid != contextUserID(c) {
		proxy = "管理员代管用户 " + strconv.FormatInt(uid, 10)
	}
	recordAudit(c, "修改", "通知规则", services.FormatAuditDetail(services.AuditRawPart(proxy) /* audit-detail raw */, services.AuditTextPart("audit.ruleQuoted", ruleTitle), services.AuditResultPart("success")))
	notify.Publish(notify.Event{Type: notify.EvtNotifyRuleChanged, Fields: map[string]string{"1": c.GetString("username"), "2": "更新", "3": ruleTitle}})
	c.JSON(http.StatusOK, models.APIResponse{Code: 0})
}

// requireNotifyMaster 通知测试发送的主节点门：从节点不存在
// pending 消费方（投递 Daemon 仅主节点运行），放行=API 成功但消息永不投递的
// 假成功。角色读脱离客户端生命周期（与 requireMasterNode 同口径：请求 ctx
// 已取消不得误报成角色查询失败），查询失败响亮 500。
func requireNotifyMaster(c *gin.Context) bool {
	if db.DB == nil {
		c.JSON(http.StatusInternalServerError, clusterErrorKeyedResponse(http.StatusInternalServerError, "cluster.roleQueryFailed", nil))
		return false
	}
	roleCtx, cancel := context.WithTimeout(context.WithoutCancel(c.Request.Context()), 2*time.Second)
	isMaster, err := services.RoleOf(roleCtx, db.DB)
	cancel()
	return requireMasterResult(c, isMaster, err, masterGateOptions{
		queryFailure:    "节点角色查询失败",
		queryFailureKey: "cluster.roleQueryFailed",
		forbidden:       "通知配置仅主节点生效，请在主节点操作",
		forbiddenKey:    "notification.masterOnlyOperation",
	})
}

// TestNotificationRule POST /notification/rules/:id/test——按规则选定通道+
// 每通道模板渲染测试消息，落投递行（【测试】标记）走真实投递管线。
// 管理员 ?user_id 代管视角同写侧。结果见投递记录（约定：测试必须留痕）。
func (h *Handlers) TestNotificationRule(c *gin.Context) {
	if !requireNotifyMaster(c) {
		return
	}
	uid := contextUserID(c)
	// 测试发送是写动作（落投递队列），畸形 ?user_id 必须先 400 拒绝。
	if v, specified, malformed := parseAdminUserIDFilter(c); malformed {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "common.malformedRequest"))
		return
	} else if specified {
		uid = v
	}
	// 测试发送按操作者限流（与管理员代管视角的 uid 无关）：入队即外发一次。
	if !notifyTestAllowed(contextUserID(c)) {
		c.JSON(http.StatusTooManyRequests, apimsg.Envelope(429, "notify.testRateLimited"))
		return
	}
	ruleID := c.Param("id")
	if len(ruleID) < 7 || ruleID[:6] != "group:" {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "notify.invalidRuleId", ruleID))
		return
	}
	group := ruleID[6:]
	// 取组内首个事件作为测试消息事件形态（模板占位符 {{event}} 渲染源）
	eventType := ""
	for _, e := range notify.CatalogExport() {
		if e.Group == group {
			eventType = e.ID
			break
		}
	}
	if eventType == "" {
		c.JSON(http.StatusNotFound, apimsg.Envelope(404, "notify.eventGroupNotFound", group))
		return
	}
	proxy := ""
	if uid != contextUserID(c) {
		proxy = "管理员代管用户 " + strconv.FormatInt(uid, 10)
	}
	if err := notify.EnqueueTestDelivery(uid, eventType); err != nil {
		recordAudit(c, "测试", "通知规则", services.FormatAuditDetail(services.AuditRawPart(proxy) /* audit-detail raw */, services.AuditTextPart("audit.ruleQuoted", group), services.AuditResultPart("failed")))
		if errors.Is(err, notify.ErrNotifyStoreRead) {
			// 存储读失败：稳定键 500，原始错误只进运行日志（不经 %s 参数直送客户端）。
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.channelListQueryFailed", err))
			return
		}
		if errors.Is(err, notify.ErrAccountDisabled) {
			// 停用账号不收通知：原因以稳定键回执（英文界面不出现中文），不把原因当
			// 参数塞进通用失败模板。
			c.JSON(http.StatusBadGateway, apimsg.Envelope(502, notify.ReasonKeyAccountDisabled))
			return
		}
		c.JSON(http.StatusBadGateway, apimsg.Envelope(502, "notify.testMessageEnqueueFailed", apimsg.ErrMsg(err)))
		return
	}
	recordAudit(c, "测试", "通知规则", services.FormatAuditDetail(services.AuditRawPart(proxy) /* audit-detail raw */, services.AuditTextPart("audit.ruleQuoted", group), services.AuditResultPart("success")))
	c.JSON(http.StatusOK, apimsg.Envelope(0, "notify.testMessageQueued"))
}

// TestNotificationDaily POST /notification/daily/test——日报测试发送（每日摘要
// 卡「测试发送」；与定时日报同管线，结果见投递记录）。管理员 ?user_id 代管
// 目标用户（落目标用户名下，与规则测试/规则视图同口径）；非管理员恒本人。
func (h *Handlers) TestNotificationDaily(c *gin.Context) {
	if !requireNotifyMaster(c) {
		return
	}
	uid := contextUserID(c)
	// 日报测试是写动作（落投递队列），畸形 ?user_id 必须先 400 拒绝。
	if v, specified, malformed := parseAdminUserIDFilter(c); malformed {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "common.malformedRequest"))
		return
	} else if specified {
		uid = v
	}
	// 测试发送按操作者限流（与管理员代管视角的 uid 无关）：入队即外发一次。
	if !notifyTestAllowed(contextUserID(c)) {
		c.JSON(http.StatusTooManyRequests, apimsg.Envelope(429, "notify.testRateLimited"))
		return
	}
	// 本路由为 Generic（auditRoutePolicies）且 FormatAuditAction 已映射
	// 「测试/通知日报」：用户动作审计由中间件统一记录，handler 不得再记
	// （单次动作双条，TestAuditGenericRoutesExactlyOnce 绊线）。管理员代管
	// 的目标用户不进这条映射记录——目标留痕需路由转 Explicit（services 侧
	// 策略变更，另行约定）。
	if err := notify.DeliverDailyForUser(uid, time.Now()); err != nil {
		if errors.Is(err, notify.ErrAccountDisabled) {
			// 停用账号：原因以稳定键回执（与规则测试同口径），不把原因塞进参数。
			c.JSON(http.StatusBadGateway, apimsg.Envelope(502, notify.ReasonKeyAccountDisabled))
			return
		}
		// 存储读失败或日报配置读取/解析失败（后者 DeliverDailyForUser 未包装哨兵，仅错误路径复核）：
		// 统一回 500 稳定键且不传原文参数，原始错误只进运行日志。
		if errors.Is(err, notify.ErrNotifyStoreRead) {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.channelListQueryFailed", err))
			return
		}
		if _, cfgErr := notify.GetDailyConfig(uid); cfgErr != nil {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.channelListQueryFailed", err))
			return
		}
		c.JSON(http.StatusBadGateway, apimsg.Envelope(502, "notify.dailyReportSendFailed", apimsg.ErrMsg(err)))
		return
	}
	c.JSON(http.StatusOK, apimsg.Envelope(0, "notify.dailyReportTestQueued"))
}

// dailyItemsForWizard 日报可选项（向导选择包含项目）。
func dailyItemsForWizard() []gin.H {
	items := make([]gin.H, 0, len(notify.DailyItemIDs))
	for _, id := range notify.DailyItemIDs {
		items = append(items, gin.H{"id": id, "label": notify.DailyItemLabels[id]})
	}
	return items
}

// GetAdminNotificationOverview GET /notification/admin/overview——管理员视角：
// 通知统计+通道类型分布+用户列表。?user_id=X 时统计收窄到该用户（概览筛选器），
// 缺省=全平台汇总。
func (h *Handlers) GetAdminNotificationOverview(c *gin.Context) {
	if !isAdminRequest(c) {
		c.JSON(http.StatusForbidden, models.APIResponse{Code: 403, Message: "admin only"})
		return
	}
	// 统计口径：可选 user_id 收窄（与投递趋势筛选器同语义）；畸形值 400。
	scope := ""
	scopeArgs := []any{}
	if v, specified, malformed := parseAdminUserIDFilter(c); malformed {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "common.malformedRequest"))
		return
	} else if specified {
		scope = " WHERE user_id=?"
		scopeArgs = append(scopeArgs, v)
	}
	var totalChannels, totalRules, totalDeliveries, sentDeliveries int
	chQuery := `SELECT COUNT(*) FROM notification_channels WHERE enabled=1`
	if scope != "" {
		chQuery += ` AND user_id=?`
	}
	if err := db.DB.QueryRow(chQuery, scopeArgs...).Scan(&totalChannels); err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.statsQueryFailed", err))
		return
	}
	// 活跃规则=启用中的规则卡数（事件组卡 + 日报卡），与用户视角「规则页里启用的
	// 规则卡」同一语义。此前数的是订阅表全部行数：停用行、承载模板的物化行都
	// 计入，而只靠默认订阅收通知的零行用户一行不占——同一标签两种语义。
	activeRules, err := countActiveRuleCards(scope != "", scopeArgs)
	if err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.statsQueryFailed", err))
		return
	}
	totalRules = activeRules
	// 投递统计读主库（notification_deliveries 在主库，非指标库）；
	// 成功口径=sent+partial（partial=部分通道成功）。
	dlQuery := `SELECT COUNT(*) FROM notification_deliveries` + scope
	if err := db.DB.QueryRow(dlQuery, scopeArgs...).Scan(&totalDeliveries); err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.statsQueryFailed", err))
		return
	}
	sentQuery := `SELECT COUNT(*) FROM notification_deliveries WHERE status IN ('sent','partial')`
	if scope != "" {
		sentQuery += ` AND user_id=?`
	}
	if err := db.DB.QueryRow(sentQuery, scopeArgs...).Scan(&sentDeliveries); err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.statsQueryFailed", err))
		return
	}
	rate := float64(0)
	if totalDeliveries > 0 {
		rate = float64(sentDeliveries) / float64(totalDeliveries)
	}

	// 通道类型分布（启用通道；概览饼图数据源）
	type typeCount struct {
		Type  string `json:"type"`
		Count int    `json:"count"`
	}
	byType := make([]typeCount, 0, 4)
	tcQuery := `SELECT type, COUNT(*) FROM notification_channels WHERE enabled=1`
	if scope != "" {
		tcQuery += ` AND user_id=?`
	}
	tcQuery += ` GROUP BY type ORDER BY type`
	tcRows, err := db.DB.Query(tcQuery, scopeArgs...)
	if err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.channelTypeDistributionQueryFailed", err))
		return
	}
	for tcRows.Next() {
		var tc typeCount
		if err := tcRows.Scan(&tc.Type, &tc.Count); err != nil {
			tcRows.Close()
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.channelTypeDistributionQueryFailed", err))
			return
		}
		byType = append(byType, tc)
	}
	if err := tcRows.Err(); err != nil {
		tcRows.Close()
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.channelTypeDistributionQueryFailed", err))
		return
	}
	tcRows.Close()

	// 用户列表（供筛选器）
	type userBrief struct {
		ID       int64  `json:"id"`
		Username string `json:"username"`
	}
	var users []userBrief
	rows, err := db.DB.Query(`SELECT id, username FROM users ORDER BY id`)
	if err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.userListQueryFailed", err))
		return
	}
	defer rows.Close()
	for rows.Next() {
		var u userBrief
		if err := rows.Scan(&u.ID, &u.Username); err != nil {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.userListQueryFailed", err))
			return
		}
		users = append(users, u)
	}
	if err := rows.Err(); err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.userListQueryFailed", err))
		return
	}

	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: gin.H{
		"stats":           gin.H{"channels": totalChannels, "rules": totalRules, "deliveries": totalDeliveries, "success_rate": rate},
		"channel_by_type": byType,
		"users":           users,
	}})
}

// GetDeliveryTrend GET /notification/delivery-trend——7天投递趋势（按日计数+成功率）。
// 普通用户=本人；管理员默认全平台（与概览统计卡一致），可 ?user_id=X 下钻指定用户。
func (h *Handlers) GetDeliveryTrend(c *gin.Context) {
	uid := contextUserID(c)
	scope, args := " AND user_id=?", []any{uid}
	if isAdminRequest(c) {
		if v, specified, malformed := parseAdminUserIDFilter(c); malformed {
			c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "common.malformedRequest"))
			return
		} else if specified {
			uid = v
			args = []any{uid}
		} else {
			// 概览页的管理员口径=全平台（与 admin/overview、delivery-stats 一致）；
			// 显式 ?user_id 仍可下钻单用户。
			scope, args = "", nil
		}
	}
	type dayStat struct {
		Date  string  `json:"date"`
		Total int     `json:"total"`
		Sent  int     `json:"sent"`
		Rate  float64 `json:"rate"`
	}
	out := make([]dayStat, 0, 7)
	// created_at 以 UTC 落库（evt.Time.UTC()/datetime('now')），日桶须同用 UTC，
	// 否则本地时区午夜窗口（如 UTC+8 00:00-08:00）会漏计当日投递。
	// 7 个日桶由同一时间快照派生（deliveryTrendDayBuckets）：循环内逐次取当前
	// 时间会在跨 UTC 午夜的请求里输出不连续序列（缺当日、多出明日），前端对
	// 全部行求和后概览卡少计一整天。
	for _, day := range deliveryTrendDayBuckets(time.Now().UTC()) {
		var total, sent int
		if err := db.DB.QueryRow(`SELECT COUNT(*) FROM notification_deliveries WHERE substr(created_at,1,10)=?`+scope,
			append([]any{day}, args...)...).Scan(&total); err != nil {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.deliveryTrendQueryFailed", err))
			return
		}
		if err := db.DB.QueryRow(`SELECT COUNT(*) FROM notification_deliveries WHERE substr(created_at,1,10)=? AND status IN ('sent','partial')`+scope,
			append([]any{day}, args...)...).Scan(&sent); err != nil {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.deliveryTrendQueryFailed", err))
			return
		}
		rate := float64(0)
		if total > 0 {
			rate = float64(sent) / float64(total)
		}
		out = append(out, dayStat{Date: day, Total: total, Sent: sent, Rate: rate})
	}
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: gin.H{"trend": out}})
}

// deliveryTrendDayBuckets 由单一时间快照派生投递趋势的 7 个日桶（[D-6, D]，
// 含输入日在内）。日期序列必须同源：循环内逐次读时钟会在跨 UTC 午夜时把
// 序列切出「缺一日 + 多一日」的不连续输出，前端逐行求和的近 7 天投递量与
// 成功率随之漏计。固定时刻钉测见 notification_delivery_trend_test.go。
func deliveryTrendDayBuckets(nowUTC time.Time) []string {
	days := make([]string, 0, 7)
	for i := 6; i >= 0; i-- {
		days = append(days, nowUTC.AddDate(0, 0, -i).Format("2006-01-02"))
	}
	return days
}

// GetDeliveryStats GET /notification/delivery-stats——投递分布统计（概览图表数据源）。
// 口径：notification_delivery_channels 每通道结果行（7 天窗口）。管理员=全平台
// （概览不区分用户），普通用户=本人。返回：
//   - by_channel：每通道投递量+成功率（通道名 JOIN，已删通道以「通道 #id」兜底）
//   - by_type：每通道类型投递量+成功率
//   - by_event：每事件类型投递量（TOP 10，标题经目录映射）
func (h *Handlers) GetDeliveryStats(c *gin.Context) {
	scope, args := "", []any{}
	if !isAdminRequest(c) {
		scope = " WHERE user_id=?"
		args = append(args, contextUserID(c))
	}
	window := "created_at >= datetime('now', '-7 days')"
	where := window
	if scope != "" {
		where = window + " AND user_id=?"
	}

	type chanStat struct {
		ChannelID int64   `json:"channel_id"`
		Name      string  `json:"name"`
		Type      string  `json:"type"`
		Total     int     `json:"total"`
		Sent      int     `json:"sent"`
		Rate      float64 `json:"rate"`
	}
	byChannel := make([]chanStat, 0)
	q := `SELECT channel_id, channel_type, COUNT(*), SUM(CASE WHEN status='sent' THEN 1 ELSE 0 END)
		FROM notification_delivery_channels WHERE ` + where + ` GROUP BY channel_id, channel_type ORDER BY COUNT(*) DESC`
	rows, err := db.DB.Query(q, args...)
	if err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.deliveryDistributionQueryFailed", err))
		return
	}
	for rows.Next() {
		var s chanStat
		if err := rows.Scan(&s.ChannelID, &s.Type, &s.Total, &s.Sent); err != nil {
			rows.Close()
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.deliveryDistributionQueryFailed", err))
			return
		}
		if s.Total > 0 {
			s.Rate = float64(s.Sent) / float64(s.Total)
		}
		s.Name = "通道 #" + strconv.FormatInt(s.ChannelID, 10)
		var name string
		if err := db.DB.QueryRow(`SELECT name FROM notification_channels WHERE id=?`, s.ChannelID).Scan(&name); err == nil {
			s.Name = name
		} else if !errors.Is(err, sql.ErrNoRows) {
			// 行已删（通道 #id 兜底）之外一律 500：DB 故障静默兜底会把
			// 「读不到名称」伪装成已删通道。
			rows.Close()
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.deliveryDistributionQueryFailed", err))
			return
		}
		byChannel = append(byChannel, s)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.deliveryDistributionQueryFailed", err))
		return
	}
	rows.Close()

	type typeStat struct {
		Type  string  `json:"type"`
		Total int     `json:"total"`
		Sent  int     `json:"sent"`
		Rate  float64 `json:"rate"`
	}
	byType := make([]typeStat, 0, 4)
	q = `SELECT channel_type, COUNT(*), SUM(CASE WHEN status='sent' THEN 1 ELSE 0 END)
		FROM notification_delivery_channels WHERE ` + where + ` GROUP BY channel_type ORDER BY COUNT(*) DESC`
	rows, err = db.DB.Query(q, args...)
	if err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.deliveryDistributionQueryFailed", err))
		return
	}
	for rows.Next() {
		var s typeStat
		if err := rows.Scan(&s.Type, &s.Total, &s.Sent); err != nil {
			rows.Close()
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.deliveryDistributionQueryFailed", err))
			return
		}
		if s.Total > 0 {
			s.Rate = float64(s.Sent) / float64(s.Total)
		}
		byType = append(byType, s)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.deliveryDistributionQueryFailed", err))
		return
	}
	rows.Close()

	type eventStat struct {
		EventType string `json:"event_type"`
		Title     string `json:"title"`
		Total     int    `json:"total"`
	}
	byEvent := make([]eventStat, 0, 10)
	titles := map[string]string{}
	for _, e := range notify.CatalogExport() {
		titles[e.ID] = e.Title
	}
	q = `SELECT event_type, COUNT(*) FROM notification_delivery_channels WHERE ` + where +
		` GROUP BY event_type ORDER BY COUNT(*) DESC LIMIT 10`
	rows, err = db.DB.Query(q, args...)
	if err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.deliveryDistributionQueryFailed", err))
		return
	}
	for rows.Next() {
		var s eventStat
		if err := rows.Scan(&s.EventType, &s.Total); err != nil {
			rows.Close()
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.deliveryDistributionQueryFailed", err))
			return
		}
		s.Title = s.EventType
		if t, ok := titles[s.EventType]; ok {
			s.Title = t
		}
		byEvent = append(byEvent, s)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "notify.deliveryDistributionQueryFailed", err))
		return
	}
	rows.Close()

	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: gin.H{
		"by_channel": byChannel,
		"by_type":    byType,
		"by_event":   byEvent,
	}})
}

// countActiveRuleCards 统计「活跃规则」= 规则页启用中的规则卡数（scoped=按 user_id 收窄，
// scopeArgs 同概览口径；全平台=false）：
//   - 事件组卡：与 GetNotificationRules 的 rule.Enabled 同口径——组内存在启用订阅行，或整组
//     无任何显式订阅行（含模板-only 行）且组内带目录默认订阅事件；显式全停用组不计入；
//   - 日报卡：日报启用（无配置行=默认启用）。
//
// 口径=配置态：停用账号的规则卡照常计入（与其规则页一致，不靠概览数字表达投递暂停）。
func countActiveRuleCards(scoped bool, scopeArgs []any) (int, error) {
	catalogGroups := map[string]string{}
	allGroups := map[string]bool{}
	defaultSubGroups := map[string]bool{}
	for _, e := range notify.CatalogExport() {
		catalogGroups[e.ID] = e.Group
		allGroups[e.Group] = true
		if e.DefaultSubscribed {
			defaultSubGroups[e.Group] = true
		}
	}
	subScope := ""
	if scoped {
		subScope = " WHERE user_id=?"
	}
	rows, err := db.DB.Query(`SELECT user_id, event_type, COALESCE(enabled,1) FROM notification_subscriptions`+subScope, scopeArgs...)
	if err != nil {
		return 0, err
	}
	hasSubGroup := map[string]bool{}
	groupEnabled := map[string]bool{}
	for rows.Next() {
		var uid int64
		var ev string
		var enabled int
		if err := rows.Scan(&uid, &ev, &enabled); err != nil {
			rows.Close()
			return 0, err
		}
		// 日报目标通道行等非目录事件不占事件规则卡（日报卡单独计）。
		if group, ok := catalogGroups[ev]; ok {
			key := strconv.FormatInt(uid, 10) + "/" + group
			hasSubGroup[key] = true
			if enabled != 0 {
				groupEnabled[key] = true
			}
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	rows.Close()

	userScope := ""
	if scoped {
		userScope = " WHERE id=?"
	}
	urows, err := db.DB.Query(`SELECT id FROM users`+userScope, scopeArgs...)
	if err != nil {
		return 0, err
	}
	var uids []int64
	for urows.Next() {
		var id int64
		if err := urows.Scan(&id); err != nil {
			urows.Close()
			return 0, err
		}
		uids = append(uids, id)
	}
	if err := urows.Err(); err != nil {
		urows.Close()
		return 0, err
	}
	urows.Close()

	eventCards := 0
	for _, uid := range uids {
		prefix := strconv.FormatInt(uid, 10) + "/"
		for group := range allGroups {
			key := prefix + group
			if groupEnabled[key] || (!hasSubGroup[key] && defaultSubGroups[group]) {
				eventCards++
			}
		}
	}

	dailyScope := ""
	if scoped {
		dailyScope = " AND u.id=?"
	}
	var dailyCards int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM users u
		LEFT JOIN notification_daily nd ON nd.user_id=u.id
		WHERE COALESCE(json_extract(nd.config,'$.enabled'),1)=1`+dailyScope, scopeArgs...).Scan(&dailyCards); err != nil {
		return 0, err
	}
	return eventCards + dailyCards, nil
}
