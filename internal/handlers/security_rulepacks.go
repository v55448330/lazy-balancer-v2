package handlers

// 策略的商业规则包选择（专业版）。这是一个职责单一的窄端点：只改
// security_policies.rule_pack_refs 一列，不进入策略通用创建/更新载荷——那套
// 载荷带阶段归零矩阵与四套并行结构体，一个只属于内容防护阶段的选择列不在
// 其中再复制一份；读取侧只有详情接口与渲染钩子两处。

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/apimsg"
	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/entitlement"
	"lazy-balancer-v2/internal/models"
	"lazy-balancer-v2/internal/services"
)

// errRulePackRefused 事务段已写出 4xx 拒绝响应的哨兵。
var errRulePackRefused = errors.New("rule pack update refused")

// UpdateSecurityPolicyRulePacks PUT /security/policies/:id/rule-packs(admin，主节点)：
// 整体替换一条策略的规则包选择。非空选择需要专业版授权；只允许配置在内容防护
// （WAF）阶段策略上；写入即递增集群版本并重新下发配置。
func (h *Handlers) UpdateSecurityPolicyRulePacks(c *gin.Context) {
	if rejectWriteDuringImport(c, "backup.importInProgressUpdatePolicyRulePacks") {
		return
	}
	policyID := c.Param("id")
	if _, ok := parsePositiveNumericID(policyID); !ok {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(http.StatusBadRequest, "security.policyIdInvalid"))
		return
	}
	if !requireMasterNode(c) {
		return
	}
	var req struct {
		RulePackRefs json.RawMessage `json:"rule_pack_refs"`
	}
	if !guardConfiguredJSONBody(c) {
		return
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(http.StatusBadRequest, "common.invalidRequestParams"))
		return
	}
	selections, err := services.ParseRulePackSelections(string(req.RulePackRefs))
	if err != nil {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(http.StatusBadRequest, "security.rulePackRefsInvalid", err.Error()))
		return
	}
	// 清空永远允许（停用授权后不留死配置）；非空选择需要专业版且云服务未被开关关住。
	if len(selections) > 0 && !services.RulePackFeatureEnabled() {
		if !services.CloudServicesUsable() {
			c.JSON(http.StatusConflict, apimsg.Envelope(http.StatusConflict, "license.cloudServicesOff"))
			return
		}
		c.JSON(http.StatusForbidden, apimsg.Envelope(http.StatusForbidden, "security.rulePackProFeatureRequired"))
		return
	}

	// 持锁段：事务内写入 + 事务视图渲染/应用（与其它配置写路径同一咽喉点）。
	// 「只有可渲染配置可落库」：渲染拒绝在提交前发生——不落库、不递增集群
	// 版本、响应携带真实错误；传输/系统失败按既定退化提交语义收尾（既有
	// finishTxApply 三分支），不再有「先提交再应用、失败只回
	// config_reloaded=false」的半截状态。
	h.caddyOpMu.Lock()
	writeErr := h.replacePolicyRulePacks(c, policyID, selections)
	h.caddyOpMu.Unlock()
	if writeErr != nil {
		return
	}
}

// replacePolicyRulePacks 在配置操作锁内把规则包选择写进策略行、递增集群版本，
// 并经事务内应用收尾下发配置。调用方必须已持 caddyOpMu 并负责解锁；除
// finishTxApply 收尾外，任何失败都已写出响应并返回非 nil。
func (h *Handlers) replacePolicyRulePacks(c *gin.Context, policyID string, selections []entitlement.RulePackSelection) error {
	internal := func(err error) error {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return err
	}
	tx, err := beginCaddyWriteTx(c)
	if err != nil {
		return internal(err)
	}
	defer tx.Rollback()
	// 先判 err 再判存在性：读故障不得被误报成「策略不存在」。
	var exists int
	var policyType string
	var policyScenarioKey string
	if err := tx.QueryRowContext(caddyWriteCtx(c), "SELECT COUNT(*), COALESCE(MAX(policy_type),''), COALESCE(MAX(scenario_key),'') FROM security_policies WHERE id=?", policyID).Scan(&exists, &policyType, &policyScenarioKey); err != nil {
		return internal(err)
	}
	if exists == 0 {
		c.JSON(http.StatusNotFound, apimsg.Envelope(http.StatusNotFound, "security.policyNotFound"))
		return errRulePackRefused
	}
	// 托管策略治理门（计划 1a 节：托管策略的规则包引用归场景链管理）：
	// rule_pack_refs 是策略参数面，与通用更新同门——未开「允许自定义」拒绝
	// （含清空：统一口径，不区分载荷），开启后放行。置于阶段白名单之前，
	// 托管行的规则包请求统一以治理门口径拒绝。
	if rejectManagedScenarioPolicy(c, policyScenarioKey, policyID, true) {
		return errRulePackRefused
	}
	if !rulePackPolicyTypeAllowed(policyType) {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(http.StatusBadRequest, "security.rulePackNeedWafPolicy"))
		return errRulePackRefused
	}
	if message, err := validateRulePackIPListRefs(tx, selections); err != nil {
		return internal(err)
	} else if message != "" {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(http.StatusBadRequest, "security.rulePackRefsInvalid", message))
		return errRulePackRefused
	}
	normalized, err := json.Marshal(selections)
	if err != nil {
		return internal(err)
	}
	if _, err := tx.ExecContext(caddyWriteCtx(c), `UPDATE security_policies SET rule_pack_refs=?, updated_at=datetime('now'), updated_by=? WHERE id=?`,
		string(normalized), int(contextUserID(c)), policyID); err != nil {
		return internal(err)
	}
	// 规则包选择是集群同步列：从端按版本号拉新快照。
	if err := services.BumpClusterVersion(caddyWriteCtx(c), tx); err != nil {
		return internal(err)
	}
	// 事务内应用收尾（2026-09-06 约定 ①②：只有可渲染配置可落库）：渲染拒绝
	// 回滚 + 400；传输/系统失败退化提交 + 显式失败消息；成功提交 + 重载审计。
	h.finishTxApply(c, tx, txApplyFinish{
		Resource:    "安全策略",
		AuditAction: "更新",
		AuditDetail: fmt.Sprintf("策略 #%s 托管防护规则包：%s", policyID, rulePackSelectionsLabel(selections)),
		SuccessMsg:  apimsg.T("security.policyUpdated"),
		MessageKey:  "security.policyUpdated",
		Data:        gin.H{"rule_pack_refs": selections},
	})
	return nil
}

// validateRulePackIPListRefs 在写事务内同时校验存在性与自定义名单角色。
// system=1 一律拒绝（含云端托管名单），防止只读/内置内容被当作排除放行集。
func validateRulePackIPListRefs(q policyQueryRower, selections []entitlement.RulePackSelection) (string, error) {
	refs := services.RulePackIPListRefs(selections)
	if len(refs) == 0 {
		return "", nil
	}
	type listRole struct {
		exists bool
		system bool
	}
	found := make(map[int64]listRole, len(refs))
	for _, chunk := range chunkIDs(refs, 500) {
		rows, err := q.Query("SELECT id, COALESCE(system,0) FROM security_ip_lists WHERE id IN ("+chunk.placeholders+")", chunk.args...)
		if err != nil {
			return "", err
		}
		for rows.Next() {
			var id int64
			var system int
			if err := rows.Scan(&id, &system); err != nil {
				rows.Close()
				return "", err
			}
			found[id] = listRole{exists: true, system: system != 0}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return "", err
		}
	}
	for _, id := range refs {
		role := found[id]
		if !role.exists {
			return fmt.Sprintf("托管规则排除引用了不存在的 IP 列表 #%d", id), nil
		}
		if role.system {
			return fmt.Sprintf("IP 列表 #%d 是内置名单，不能用于托管规则排除", id), nil
		}
	}
	return "", nil
}

// rulePackPolicyTypeAllowed 规则包只属于内容防护（WAF）阶段；旧版未分类策略
// （空类型）沿用其 WAF 能力，同样允许。
func rulePackPolicyTypeAllowed(policyType string) bool {
	return policyType == "" || policyType == models.PolicyTypeStage3
}

func rulePackSelectionsLabel(selections []entitlement.RulePackSelection) string {
	if len(selections) == 0 {
		return "清空"
	}
	packs := make([]string, 0, len(selections))
	for _, selection := range selections {
		packs = append(packs, selection.PackID)
	}
	return fmt.Sprintf("%d 个（%s）", len(packs), strings.Join(packs, ", "))
}

// loadPolicyRulePackRefs 详情读取路径：取一条策略的规则包选择原文（恒为数组文本）。
func loadPolicyRulePackRefs(policyID int) (string, error) {
	var raw string
	if err := db.DB.QueryRow(`SELECT COALESCE(rule_pack_refs,'[]') FROM security_policies WHERE id=?`, policyID).Scan(&raw); err != nil {
		return "", err
	}
	return rulePackRefsOrDefault(raw), nil
}

// rulePackRefsOrDefault 空值归一为空数组文本。
func rulePackRefsOrDefault(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return "[]"
	}
	return raw
}
