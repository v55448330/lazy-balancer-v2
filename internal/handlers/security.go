package handlers

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"lazy-balancer-v2/geoipnames"
	"lazy-balancer-v2/internal/apimsg"
	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
	"lazy-balancer-v2/internal/notify"
	"lazy-balancer-v2/internal/services"
	"lazy-balancer-v2/internal/taskengine"

	"github.com/gin-gonic/gin"
)

// crsRulesDir 是 CRS 规则文件目录测试缝：空值=按 services.CRSLiveDir() 派生
// （ 单点派生——避免 services 写侧与 handlers 读侧各持一份 /app
// 硬编码，data_dir ≠ /app/data 时分叉）；测试注入临时目录。
var crsRulesDir = ""

// crsSetupConf 与 crsRulesDir 同款测试缝：空值=派生。
var crsSetupConf = ""

// crsRulesDirPath / crsSetupConfPath 解析当前 CRS 读取路径（测试缝优先）。
func crsRulesDirPath() string {
	if crsRulesDir != "" {
		return crsRulesDir
	}
	return filepath.Join(services.CRSLiveDir(), "rules")
}

func crsSetupConfPath() string {
	if crsSetupConf != "" {
		return crsSetupConf
	}
	return filepath.Join(services.CRSLiveDir(), "crs-setup.conf")
}

// customRuleRefPolicy 引用某条自定义规则的安全策略（展示面）。与删除 409 门
// 同口径：只计 ID 数组引用形态——内嵌对象随策略存储，不构成悬空引用。
type customRuleRefPolicy struct {
	ID      int    `json:"id"`
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
}

// customRuleListRow 自定义规则列表行：规则本体 + 引用面，字段命名与 IP 名单
// 同形（ref_count 含禁用策略的展示面引用；ref_count_enabled 与删除 409 门
// 同口径，只有启用策略的引用会阻止删除）。
type customRuleListRow struct {
	models.SecurityCustomRule
	RefCount        int                   `json:"ref_count"`
	RefCountEnabled int                   `json:"ref_count_enabled"`
	RefPolicies     []customRuleRefPolicy `json:"ref_policies"`
}

// loadCustomRuleRefPolicies 一次查询全部策略的 custom_rules 并在 Go 侧解析
// 引用关系（SQL LIKE 无法精确匹配 JSON 数组元素，且策略 custom_rules 允许
// 内嵌对象形状）。
func loadCustomRuleRefPolicies() (map[int64][]customRuleRefPolicy, error) {
	rows, err := db.DB.Query(`SELECT id, COALESCE(name,''), COALESCE(enabled,0), COALESCE(custom_rules,'[]') FROM security_policies ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	refs := make(map[int64][]customRuleRefPolicy)
	for rows.Next() {
		var policyID, enabled int
		var policyName, customRules string
		if err := rows.Scan(&policyID, &policyName, &enabled, &customRules); err != nil {
			return nil, err
		}
		var ids []int
		if json.Unmarshal([]byte(customRules), &ids) != nil {
			continue // 内嵌对象形状不构成 ID 引用（与删除 409 门同口径）
		}
		seen := make(map[int]struct{}, len(ids))
		for _, ruleID := range ids {
			if _, dup := seen[ruleID]; dup {
				continue
			}
			seen[ruleID] = struct{}{}
			refs[int64(ruleID)] = append(refs[int64(ruleID)], customRuleRefPolicy{ID: policyID, Name: policyName, Enabled: enabled != 0})
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return refs, nil
}

func (h *Handlers) ListSecurityCustomRules(c *gin.Context) {
	rows, err := db.DB.Query("SELECT id, name, COALESCE(description,''), COALESCE(conditions,'[]'), COALESCE(NULLIF(condition_logic,''),'and'), COALESCE(action,'block'), COALESCE(score,5), COALESCE(enabled,1), COALESCE(created_at,''), COALESCE(updated_at,''), COALESCE(updated_by,0), COALESCE(scenario_key,''), COALESCE(owner_policy_id,0) FROM security_custom_rules ORDER BY id")
	if err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	defer rows.Close()
	var rules []models.SecurityCustomRule
	for rows.Next() {
		var r models.SecurityCustomRule
		var conditionsJSON string
		if err := rows.Scan(&r.ID, &r.Name, &r.Description, &conditionsJSON, &r.ConditionLogic, &r.Action, &r.Score, &r.Enabled, &r.CreatedAt, &r.UpdatedAt, &r.UpdatedBy, &r.ScenarioKey, &r.OwnerPolicyID); err != nil {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
			return
		}
		// 解析失败与下方 rows.Err 同口径显式 500（「残缺列表不得
		// 以 200 返回」）——零值形态混入 200 会让该行在 UI 呈现「无条件规则」且
		// 不可编辑保存，发射端又整条跳过，等于一条规则被静默停用。
		if err := json.Unmarshal([]byte(conditionsJSON), &r.Conditions); err != nil {
			c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "security.customRuleConditionParseFailed", r.ID, err))
			return
		}
		rules = append(rules, r)
	}
	// 迭代失败显式报错：对齐 ListSecurityPolicies/GetSecurityPolicy
	// 的既有标准，残缺列表不得以 200 返回。
	if err := rows.Err(); err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	refs, err := loadCustomRuleRefPolicies()
	if err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	// ref_policies 恒空数组（非 null）：前端契约声明为非可选数组，null 会在
	// 展开引用清单时崩渲染（与 IP 名单列表同口径）。
	out := make([]customRuleListRow, 0, len(rules))
	for _, r := range rules {
		row := customRuleListRow{SecurityCustomRule: r, RefPolicies: refs[int64(r.ID)]}
		if row.RefPolicies == nil {
			row.RefPolicies = []customRuleRefPolicy{}
		}
		row.RefCount = len(row.RefPolicies)
		for _, ref := range row.RefPolicies {
			if ref.Enabled {
				row.RefCountEnabled++
			}
		}
		out = append(out, row)
	}
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: out})
}

const (
	securityNameMaxRunes        = 100
	securityDescriptionMaxRunes = 500
)

// validateBlockPagePayload 是拦截页创建/编辑共用的载荷门：名称/描述/内容
// 必填与长度、64KB 内容上限、JSON 变体必须是合法 JSON、内容类型默认值与白名单。
// 空 ContentType 归一为默认 html（原地写回）。错误文案沿用端点既有 400 语义。
func validateBlockPagePayload(page *models.SecurityBlockPage) error {
	if strings.TrimSpace(page.Name) == "" {
		return fmt.Errorf("拦截页面名称不能为空")
	}
	if utf8.RuneCountInString(page.Name) > securityNameMaxRunes {
		return fmt.Errorf("拦截页面名称不能超过 100 字符")
	}
	if utf8.RuneCountInString(page.Description) > securityDescriptionMaxRunes {
		return fmt.Errorf("拦截页面描述不能超过 500 字符")
	}
	if strings.TrimSpace(page.Content) == "" {
		return fmt.Errorf("拦截页面内容不能为空")
	}
	if len(page.Content) > 64<<10 {
		return fmt.Errorf("拦截页面内容不能超过 64KB")
	}
	if len(page.JSONContent) > 64<<10 {
		return fmt.Errorf("拦截页面 JSON 内容不能超过 64KB")
	}
	if !blockPageJSONContentValid(page.JSONContent) {
		return &services.ValidationError{Key: "security.blockPageJsonInvalid"}
	}
	if page.ContentType == "" {
		page.ContentType = models.DefaultBlockPageContentType
	}
	if !models.ValidBlockPageContentType(page.ContentType) {
		return fmt.Errorf("内容类型不支持，可选：text/html、application/json、application/xml、text/plain（均 UTF-8）")
	}
	return nil
}

// blockPageJSONContentValid 拦截页的 JSON 变体是否可直接下发：留空（没有 JSON 变体）
// 或合法 JSON。保存 / 编辑与导入两条落库通道共用——它会以 application/json 下发给
// 被拦的 API 客户端，非法 JSON 让客户端解析失败。
func blockPageJSONContentValid(jsonContent string) bool {
	return jsonContent == "" || json.Valid([]byte(jsonContent))
}

func intsToStrings(ids []int64) []string {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = strconv.FormatInt(id, 10)
	}
	return out
}

// missingCustomRuleIPListRefs 返回条件引用的、库里不存在的 IP 名单 id（字符串化）。
func missingCustomRuleIPListRefs(conditions []models.CustomRuleCondition) []string {
	seen := map[int64]bool{}
	var ids []int64
	for _, cond := range conditions {
		for _, id := range cond.IPListIDs {
			if id > 0 && !seen[id] {
				seen[id] = true
				ids = append(ids, id)
			}
		}
	}
	if len(ids) == 0 || db.DB == nil {
		return nil
	}
	existing := map[int64]bool{}
	ph := strings.TrimSuffix(strings.Repeat("?,", len(ids)), ",")
	args := make([]any, len(ids))
	for i, id := range ids {
		args[i] = id
	}
	rows, err := db.DB.Query(`SELECT id FROM security_ip_lists WHERE id IN (`+ph+`)`, args...)
	if err != nil {
		// 查询失败按「全部缺失」处理：宁可拒绝保存，也不让引用不明的规则生效。
		return intsToStrings(ids)
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			existing[id] = true
		}
	}
	var missing []string
	for _, id := range ids {
		if !existing[id] {
			missing = append(missing, strconv.FormatInt(id, 10))
		}
	}
	return missing
}

func validateSecurityCustomRule(rule *models.SecurityCustomRule) error {
	// 负 ID 发射 id:crID+10000 会生成重复（id:10 撞
	// body processor）或负 SecRule id，整份 coraza 配置被拒——本函数是
	// Create/Update/导入三路径的单一收口点，在此拒绝（发射侧另有兜底跳过）。
	if rule.ID < 0 {
		return fmt.Errorf("规则 id 不能为负数")
	}
	if strings.TrimSpace(rule.Name) == "" {
		return fmt.Errorf("规则名称不能为空")
	}
	// 规则名进入 SecRule msg 引号串：控制字符会截断规则行，双引号会提前闭合动作，
	// 任一皆可致 coraza 拒绝整份配置。pattern 已有三重防护，name 对齐同口径。
	for _, r := range rule.Name {
		if r < 0x20 || r == 0x7f || r == '"' {
			return fmt.Errorf("规则名称不能包含控制字符或双引号")
		}
	}
	// 规则名随 SecRule msg 发射,长度封顶 100 rune。
	if utf8.RuneCountInString(rule.Name) > securityNameMaxRunes {
		return fmt.Errorf("规则名称不能超过 100 字符")
	}
	// description 补封顶——
	// 对齐策略描述 500 rune 口径；DB 列无长度约束，超长串随列表响应/审计
	// 详情放大。本函数是 Create/Update/导入三路径的单一收口点。
	if utf8.RuneCountInString(rule.Description) > securityDescriptionMaxRunes {
		return fmt.Errorf("规则描述不能超过 500 字符")
	}
	if rule.ConditionLogic != "and" && rule.ConditionLogic != "or" {
		return fmt.Errorf("条件关系必须为 and 或 or，当前值 %s", rule.ConditionLogic)
	}
	if rule.Action != "block" && rule.Action != "log" && rule.Action != "pass" {
		return fmt.Errorf("动作必须为 block、log 或 pass，当前值 %s", rule.Action)
	}
	validScores := map[int]bool{1: true, 3: true, 5: true, 10: true, 20: true}
	if !validScores[rule.Score] {
		return fmt.Errorf("异常分值必须为 1/3/5/10/20 之一，当前值 %d", rule.Score)
	}
	if err := services.ValidateCustomRuleConditions(rule.Conditions); err != nil {
		return err
	}
	return nil
}

// securityCustomRuleMaxGlobalCount 自定义规则全局数量上限
// 常量化——此前 200 以魔数散落在计数判定与文案两处）。与 IP 名单
// ipListMaxGlobalCount 同阈值的双限额口径。
const securityCustomRuleMaxGlobalCount = 200

// securityPolicyMaxGlobalCount 安全策略全局数量上限：策略行被列表/导入/绑定
// 逐行消费（列表每策略 N 次查询），写侧无上限时导入与 API 可无界增长。
// 与自定义规则/IP 名单 200 同族双限额口径，计数在写事务内 fail-closed。
const securityPolicyMaxGlobalCount = 200

// securityBlockPageMaxGlobalCount 拦截页面全局数量上限：列表每行回传全量
// content（单页上限 64KiB），无上限时一次列表可回传数十 MB。同族限额口径。
const securityBlockPageMaxGlobalCount = 200

// createSecurityCustomRulePreLockHook 测试屏障（生产恒 nil）：用于证明写请求
// 已到达共享 caddyOpMu 入口，避免负向锁测试依赖固定等待。
var createSecurityCustomRulePreLockHook func()

func (h *Handlers) CreateSecurityCustomRule(c *gin.Context) {
	if rejectWriteDuringImport(c, "backup.importInProgressCustomRuleWrite") {
		return
	}
	var req models.CreateCustomRuleRequest
	if !guardConfiguredJSONBody(c) {
		return
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "common.invalidRequestParams"))
		return
	}
	// 省略 enabled = 启用（零值陷阱家族）——
	// MCP/API 无需感知默认值，也不得因省略而创建静默禁用的 WAF 规则。
	rule := models.SecurityCustomRule{
		Name:           req.Name,
		Description:    req.Description,
		Conditions:     req.Conditions,
		ConditionLogic: "and",
		Action:         req.Action,
		Score:          req.Score,
		Enabled:        req.Enabled == nil || *req.Enabled,
	}
	if req.ConditionLogic != nil {
		rule.ConditionLogic = *req.ConditionLogic
	}
	if createSecurityCustomRulePreLockHook != nil {
		createSecurityCustomRulePreLockHook()
	}
	h.caddyOpMu.Lock()
	defer h.caddyOpMu.Unlock()
	if err := validateSecurityCustomRule(&rule); err != nil {
		c.JSON(http.StatusBadRequest, serviceErrResponse(http.StatusBadRequest, err))
		return
	}
	// 来源 IP 条件引用的 IP 名单必须存在：否则规则在渲染时整条跳过（见发射侧），
	// 用户却以为拦截已生效。
	if missing := missingCustomRuleIPListRefs(rule.Conditions); len(missing) > 0 {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.customRuleIpListNotFound", strings.Join(missing, ",")))
		return
	}
	conditionsJSON, _ := json.Marshal(rule.Conditions)
	tx, err := beginCaddyWriteTx(c)
	if err != nil {
		c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "security.transactionBeginFailed"))
		return
	}
	defer tx.Rollback()
	// 全局数量上限（对齐 IP 名单 ipListMaxGlobalCount=200
	// 双限额口径——曾无上限）。计数移入 BEGIN IMMEDIATE
	// 事务内与插入同锁（消除计数-插入间并发窗口），计数查询失败 fail-closed
	// 拒绝——此前 `err == nil &&` 判定使 DB 故障静默跳过上限继续创建。
	var ruleCount int
	if err := tx.QueryRowContext(caddyWriteCtx(c), "SELECT COUNT(*) FROM security_custom_rules").Scan(&ruleCount); err != nil {
		c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "security.customRuleCountQueryFailed"))
		return
	}
	if ruleCount >= securityCustomRuleMaxGlobalCount {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.customRuleLimitReached", securityCustomRuleMaxGlobalCount))
		return
	}
	result, err := tx.Exec(`INSERT INTO security_custom_rules (name, description, conditions, condition_logic, action, score, enabled, updated_by) VALUES (?,?,?,?,?,?,?,?)`,
		rule.Name, rule.Description, string(conditionsJSON), rule.ConditionLogic, rule.Action, rule.Score, rule.Enabled, int(contextUserID(c)))
	if err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	id, _ := result.LastInsertId()
	h.finishTxApply(c, tx, txApplyFinish{
		Resource: "自定义规则", AuditAction: "创建",
		Notify:      &notify.Event{Type: notify.EvtCustomRuleChanged, Fields: map[string]string{"1": c.GetString("username"), "2": "创建了", "3": rule.Name}},
		AuditDetail: fmt.Sprintf("名称：%s（#%d）", rule.Name, id),
		SuccessMsg:  apimsg.T("security.ruleCreatedSuccess"),
		MessageKey:  "security.ruleCreatedSuccess",
		Data:        gin.H{"id": id},
	})
}

func (h *Handlers) UpdateSecurityCustomRule(c *gin.Context) {
	if rejectWriteDuringImport(c, "backup.importInProgressCustomRuleWrite") {
		return
	}
	id := c.Param("id")
	if _, ok := parsePositiveNumericID(id); !ok {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.ruleIdInvalid"))
		return
	}
	var req models.UpdateCustomRuleRequest
	if !guardConfiguredJSONBody(c) {
		return
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "common.invalidRequestParams"))
		return
	}
	h.caddyOpMu.Lock()
	defer h.caddyOpMu.Unlock()
	// 省略即保持现值（与 UpdateSecurityPolicy 同口径）——enabled 是本
	// 端点唯一「零值语义恰为禁用」的字段，MCP 无约束 body 的部分更新此前会把
	// 零值 false 直写落库，WAF 静默少一条拦截规则且审计无痕迹。先读现值合并为
	// 有效形态再过统一校验（校验规则不变，只是输入从「绑定零值」改为「现值」）。
	// 读-合并-写包进事务（DSN _txlock=immediate 使首个读即持写锁，
	// 与 UpdateSecurityPolicy 同机制）——此前裸连接读后合并再全列写，两个并发
	// 部分更新会互相静默覆盖（丢 enabled 翻转 = WAF 规则静默启/禁用）。
	tx, err := beginCaddyWriteTx(c)
	if err != nil {
		c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "security.transactionBeginFailed"))
		return
	}
	defer tx.Rollback()
	var existing models.SecurityCustomRule
	var existingConditionsJSON string
	if err := tx.QueryRowContext(caddyWriteCtx(c),
		`SELECT name, COALESCE(description,''), COALESCE(conditions,'[]'), COALESCE(NULLIF(condition_logic,''),'and'), COALESCE(action,'block'), COALESCE(score,5), COALESCE(enabled,1), COALESCE(scenario_key,'') FROM security_custom_rules WHERE id=?`, id,
	).Scan(&existing.Name, &existing.Description, &existingConditionsJSON, &existing.ConditionLogic, &existing.Action, &existing.Score, &existing.Enabled, &existing.ScenarioKey); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, apimsg.Envelope(404, "rule.ruleNotFound"))
			return
		}
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "rule.loadFailed", err))
		return
	}
	if existing.ScenarioKey != "" {
		c.JSON(http.StatusForbidden, apimsg.Envelope(403, "security.customRuleScenarioManaged"))
		return
	}
	// 存量条件「非空但解析失败」与「用户漏传条件」是不同故障——
	// 吞错会使损坏行走到「至少需要一个匹配条件」400，被误归因为用户输入
	//（与 storage_corrupted 口径对齐）。
	if existingConditionsJSON != "" {
		if uerr := json.Unmarshal([]byte(existingConditionsJSON), &existing.Conditions); uerr != nil {
			recordAudit(c, "更新失败", "自定义规则", services.FormatAuditDetail(services.AuditTextPart("audit.ruleIdNumber", id), services.AuditResultPart("storage_corrupted")))
			c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "security.customRuleStoredConditionsCorrupted"))
			return
		}
	}
	merged := models.SecurityCustomRule{
		Name:           existing.Name,
		Description:    existing.Description,
		Conditions:     existing.Conditions,
		ConditionLogic: existing.ConditionLogic,
		Action:         existing.Action,
		Score:          existing.Score,
		Enabled:        existing.Enabled,
	}
	if req.Name != nil {
		merged.Name = *req.Name
	}
	if req.Description != nil {
		merged.Description = *req.Description
	}
	if req.Conditions != nil {
		merged.Conditions = *req.Conditions
	}
	if req.ConditionLogic != nil {
		merged.ConditionLogic = *req.ConditionLogic
	}
	if req.Action != nil {
		merged.Action = *req.Action
	}
	if req.Score != nil {
		merged.Score = *req.Score
	}
	if req.Enabled != nil {
		merged.Enabled = *req.Enabled
	}
	if err := validateSecurityCustomRule(&merged); err != nil {
		c.JSON(http.StatusBadRequest, serviceErrResponse(http.StatusBadRequest, err))
		return
	}
	// 启用中的规则引用的名单必须存在（禁用规则可保留悬挂引用，重新启用时在此拦截）。
	if merged.Enabled {
		if missing := missingCustomRuleIPListRefs(merged.Conditions); len(missing) > 0 {
			c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.customRuleIpListNotFound", strings.Join(missing, ",")))
			return
		}
	}
	conditionsJSON, _ := json.Marshal(merged.Conditions)
	result, err := tx.ExecContext(caddyWriteCtx(c), `UPDATE security_custom_rules SET name=?, description=?, conditions=?, condition_logic=?, action=?, score=?, enabled=?, updated_by=?, updated_at=datetime('now') WHERE id=?`,
		merged.Name, merged.Description, string(conditionsJSON), merged.ConditionLogic, merged.Action, merged.Score, merged.Enabled, int(contextUserID(c)), id)
	if err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	if !rowsAffectedOrRespond(c, result, "rule.ruleNotFound") {
		return
	}
	h.finishTxApply(c, tx, txApplyFinish{
		Resource: "自定义规则", AuditAction: "更新",
		Notify:      &notify.Event{Type: notify.EvtCustomRuleChanged, Fields: map[string]string{"1": c.GetString("username"), "2": "更新了", "3": merged.Name}},
		AuditDetail: fmt.Sprintf("名称：%s（#%s）", merged.Name, id),
		SuccessMsg:  apimsg.T("rule.updated"),
		MessageKey:  "rule.updated",
	})
}

func (h *Handlers) DeleteSecurityCustomRule(c *gin.Context) {
	if rejectWriteDuringImport(c, "backup.importInProgressCustomRuleWrite") {
		return
	}
	// 非规范数字 id 一律 400：SQLite 数值亲和使 '5.0' 等
	// 形态仍命中 id=5 行——Atoi 失败若放行会跳过下方引用检查后照常删除
	// （与 DeleteIPList 的 ParseInt 门同族口径）。
	listID, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil || listID <= 0 {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.invalidRuleId"))
		return
	}
	h.caddyOpMu.Lock()
	defer h.caddyOpMu.Unlock()

	// 引用检查与删除必须同事务：检查通过后、DELETE 之前并发的策略更新（启用引用
	// 策略）或新建引用策略会造成悬空引用，发射端仅日志跳过，WAF 规则静默丢失。
	// 写锁来自 DSN 的 _txlock=immediate（glebarez 驱动忽略 TxOptions.Isolation，
	// 非只读 BeginTx 一律 BEGIN IMMEDIATE）：引用检查的 SELECT 即持写锁，并发的
	// UpdateSecurityPolicy/CreateSecurityPolicy 无法在检查与 DELETE 之间提交。
	tx, err := beginCaddyWriteTx(c)
	if err != nil {
		c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "security.dbTransactionBeginFailed"))
		return
	}
	defer tx.Rollback()
	var delScenarioKey string
	if qErr := tx.QueryRowContext(caddyWriteCtx(c), `SELECT COALESCE(scenario_key,'') FROM security_custom_rules WHERE id=?`, listID).Scan(&delScenarioKey); qErr != nil {
		if qErr != sql.ErrNoRows {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", qErr))
			return
		}
	} else if delScenarioKey != "" {
		c.JSON(http.StatusForbidden, apimsg.Envelope(403, "security.customRuleScenarioManaged"))
		return
	}
	// 被启用策略引用的自定义规则不可删除：静默删除会产生悬空引用，发射阶段规则
	// 被跳过且无提示，必须先解除绑定。仅 ID 数组形态计入引用（内嵌对象随策略
	// 存储，删除单条规则不构成悬空）。listID 已在上方 ParseInt 校验为规范数字
	// 且 >0，直接复用（删除原二次 Atoi 恒真分支）。
	var referenced int
	rows, err := tx.QueryContext(caddyWriteCtx(c), `SELECT COALESCE(custom_rules,'[]') FROM security_policies WHERE enabled=1`)
	if err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			rows.Close()
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
			return
		}
		var ids []int
		if json.Unmarshal([]byte(raw), &ids) != nil {
			continue // 内嵌对象形状不构成 ID 引用
		}
		for _, rid := range ids {
			if rid == int(listID) {
				referenced++
				break
			}
		}
	}
	rows.Close()
	if rowsErr := rows.Err(); rowsErr != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", rowsErr))
		return
	}
	if referenced > 0 {
		c.JSON(http.StatusConflict, apimsg.Envelope(409, "security.customRuleInUseByPolicies", referenced))
		return
	}
	result, err := tx.ExecContext(caddyWriteCtx(c), "DELETE FROM security_custom_rules WHERE id=?", listID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	if !rowsAffectedOrRespond(c, result, "rule.ruleNotFound") {
		return
	}
	h.finishTxApply(c, tx, txApplyFinish{
		Resource: "自定义规则", AuditAction: "删除",
		Notify:      &notify.Event{Type: notify.EvtCustomRuleChanged, Fields: map[string]string{"1": c.GetString("username"), "2": "删除了", "3": fmt.Sprintf("#%d", listID)}},
		AuditDetail: fmt.Sprintf("规则 #%d", listID),
		SuccessMsg:  apimsg.T("rule.deleted"),
		MessageKey:  "rule.deleted",
	})
}

func (h *Handlers) ListSecurityBlockPages(c *gin.Context) {
	// 列表载荷含全量 content（单页 ≤64KiB，页面总数 ≤200，最坏约 12.8MiB）：
	// content 同时是编辑器的唯一数据源（无详情端点，PUT 为全量覆盖），
	// 截断会让「查看→保存」把页面内容写掉，因此不做逐行裁剪；上限由
	// securityBlockPageMaxGlobalCount（200）与 validateBlockPagePayload 的
	// 64KiB 共同界定，响应经 HTTP gzip 压缩传输。
	// 引用计数与 DeleteSecurityBlockPage 门同口径（有意设计，两种口径的
	// 取舍已约定保留）：策略侧仅计启用（禁用策略的配页是休眠配置，删除后
	// 运行期 JOIN 容忍悬挂）；规则侧阶段页引用全量计（禁用规则重新启用即
	// 生效，静默丢失引用伤害更大）——两侧口径不同但与删除门逐一对应。
	rows, err := db.DB.Query(`SELECT bp.id, bp.name, COALESCE(bp.description,''), COALESCE(bp.content,''), COALESCE(bp.json_content,''), COALESCE(bp.content_type,'text/html; charset=utf-8'), COALESCE(bp.is_default,0), COALESCE(bp.is_builtin,0), COALESCE(bp.created_by,0), COALESCE(bp.created_at,''), COALESCE(bp.updated_by,0), COALESCE(bp.updated_at,''),
		(SELECT COUNT(*) FROM (
			SELECT b.rule_caddy_id FROM security_policy_bindings b JOIN security_policies p ON p.id=b.policy_id WHERE p.block_page_id=bp.id AND p.enabled=1
			UNION SELECT r.caddy_id FROM lb_rules r WHERE r.block_page_stage1_id=bp.id OR r.block_page_stage3_id=bp.id
		)) AS rule_ref_count
		FROM security_block_pages bp ORDER BY bp.is_default DESC, bp.is_builtin DESC, bp.id`)
	if err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	defer rows.Close()
	// 列表行 = 页面行 + 显示名稳定码（仅下发，不接受客户端提交——写入沿用
	// models.SecurityBlockPage，name_key 由服务端按 id 派生）。
	type blockPageListItem struct {
		models.SecurityBlockPage
		NameKey string `json:"name_key"`
	}
	var pages []blockPageListItem
	for rows.Next() {
		var p models.SecurityBlockPage
		if err := rows.Scan(&p.ID, &p.Name, &p.Description, &p.Content, &p.JSONContent, &p.ContentType, &p.IsDefault, &p.IsBuiltin, &p.CreatedBy, &p.CreatedAt, &p.UpdatedBy, &p.UpdatedAt, &p.RuleRefCount); err != nil {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
			return
		}
		// 内置页随行下发显示名稳定码（前端按码查词条渲染）；自定义页为空串，
		// 界面展示用户填写的名称/描述原文。
		pages = append(pages, blockPageListItem{
			SecurityBlockPage: p,
			NameKey:           models.BuiltinBlockPageDisplayKey(p.ID),
		})
	}
	// 迭代失败显式报错：对齐 ListSecurityPolicies/GetSecurityPolicy
	// 的既有标准，残缺列表不得以 200 返回。
	if err := rows.Err(); err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	if pages == nil {
		pages = []blockPageListItem{}
	}
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: pages})
}

func (h *Handlers) CreateSecurityBlockPage(c *gin.Context) {
	if rejectWriteDuringImport(c, "backup.importInProgressBlockPageWrite") {
		return
	}
	var req models.SecurityBlockPage
	if !guardConfiguredJSONBody(c) {
		return
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "common.invalidRequestParams"))
		return
	}
	h.caddyOpMu.Lock()
	defer h.caddyOpMu.Unlock()
	if err := validateBlockPagePayload(&req); err != nil {
		c.JSON(http.StatusBadRequest, serviceErrResponse(http.StatusBadRequest, err))
		return
	}
	// API 不允许创建默认拦截页：默认页仅 db 种子行，第二个
	// is_default=1 页面不可编辑（:243）不可删除（:283），且 branding 重渲染
	// 会覆盖全部默认页内容——产生不可管理的死行。
	if req.IsDefault {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.defaultBlockPageCannotBeCreated"))
		return
	}
	// 内置页（is_builtin）与显式 id 同口径拒绝：INSERT 列清单不含这两列，
	// 静默丢弃会让调用方以为「已创建内置页/指定了 id」，实际落普通行。
	if req.IsBuiltin {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.builtinBlockPageCannotBeCreated"))
		return
	}
	if req.ID != 0 {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.blockPageIdCannotBeSpecified"))
		return
	}
	tx, err := beginCaddyWriteTx(c)
	if err != nil {
		c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "security.transactionBeginFailed"))
		return
	}
	defer tx.Rollback()
	// 全局数量上限（同族 200 双限额口径）：列表每行回传全量 content
	// （单页 ≤64KiB），无上限时一次列表可回传数十 MB。计数与插入同事务。
	var pageCount int
	if err := tx.QueryRowContext(caddyWriteCtx(c), "SELECT COUNT(*) FROM security_block_pages").Scan(&pageCount); err != nil {
		c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "security.blockPageCountQueryFailed"))
		return
	}
	if pageCount >= securityBlockPageMaxGlobalCount {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.blockPageLimitReached", securityBlockPageMaxGlobalCount))
		return
	}
	result, err := tx.Exec(`INSERT INTO security_block_pages (name, description, content, json_content, content_type, is_default, created_by, updated_by) VALUES (?,?,?,?,?,?,?,?)`,
		req.Name, req.Description, req.Content, req.JSONContent, req.ContentType, false, int(contextUserID(c)), int(contextUserID(c)))
	if err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	id, _ := result.LastInsertId()
	h.finishTxApply(c, tx, txApplyFinish{
		Resource: "拦截页面", AuditAction: "创建",
		Notify:      &notify.Event{Type: notify.EvtBlockPageChanged, Fields: map[string]string{"1": c.GetString("username"), "2": "创建了", "3": req.Name}},
		AuditDetail: fmt.Sprintf("名称：%s（#%d）", req.Name, id),
		SuccessMsg:  apimsg.T("security.blockPageCreated"),
		MessageKey:  "security.blockPageCreated",
		Data:        gin.H{"id": id},
	})
}

func (h *Handlers) UpdateSecurityBlockPage(c *gin.Context) {
	if rejectWriteDuringImport(c, "backup.importInProgressBlockPageWrite") {
		return
	}
	id := c.Param("id")
	if _, ok := parsePositiveNumericID(id); !ok {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.invalidBlockPageId"))
		return
	}
	// 指针合并语义（与 UpdateRule/PUT 同域口径）：省略字段保留库中原值，
	// 显式空串才清空。旧实现用值结构体全量替换——省略 description 会静默
	// 清空描述、省略 content_type 会把自定义类型重置为默认 text/html。
	var req struct {
		Name        *string `json:"name"`
		Description *string `json:"description"`
		Content     *string `json:"content"`
		JSONContent *string `json:"json_content"`
		ContentType *string `json:"content_type"`
	}
	if !guardConfiguredJSONBody(c) {
		return
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "common.invalidRequestParams"))
		return
	}
	h.caddyOpMu.Lock()
	defer h.caddyOpMu.Unlock()
	var isDefault, isBuiltin bool
	// is_default 检查与 UPDATE 必须同事务（镜像 DeleteSecurityBlockPage
	// 非事务读 + 错误丢弃的旧实现存在并发窗口：导入路径可在 SELECT 与
	// UPDATE 之间把该页重建为默认页，使 UPDATE 绕过 403 契约改到默认页内容。
	tx, err := beginCaddyWriteTx(c)
	if err != nil {
		c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "security.dbTransactionBeginFailed"))
		return
	}
	defer tx.Rollback()
	var page models.SecurityBlockPage
	if err := tx.QueryRowContext(caddyWriteCtx(c), `SELECT COALESCE(is_default,0), COALESCE(is_builtin,0), name, COALESCE(description,''), COALESCE(content,''), COALESCE(json_content,''), COALESCE(content_type,'') FROM security_block_pages WHERE id=?`, id).
		Scan(&isDefault, &isBuiltin, &page.Name, &page.Description, &page.Content, &page.JSONContent, &page.ContentType); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, apimsg.Envelope(404, "security.blockPageNotFound"))
		} else {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		}
		return
	}
	// 合并省略字段（校验作用于合并后的终值：只传 content 的调用方不会被
	// 「name 为空」误拒）。校验仍在默认页/内置页 403 门之前执行——旧实现
	// 先校验后进门，载荷非法时恒 400（契约保持）。
	if req.Name != nil {
		page.Name = *req.Name
	}
	if req.Description != nil {
		page.Description = *req.Description
	}
	if req.Content != nil {
		page.Content = *req.Content
	}
	if req.JSONContent != nil {
		page.JSONContent = *req.JSONContent
	}
	if req.ContentType != nil {
		page.ContentType = *req.ContentType
	}
	if err := validateBlockPagePayload(&page); err != nil {
		c.JSON(http.StatusBadRequest, serviceErrResponse(http.StatusBadRequest, err))
		return
	}
	// 内置备选页（限流/维护）与默认页同门禁（2026-09-25 约定：不可编辑/删除）
	if isDefault {
		c.JSON(http.StatusForbidden, apimsg.Envelope(403, "security.defaultBlockPageCannotBeEdited"))
		return
	}
	if isBuiltin {
		c.JSON(http.StatusForbidden, apimsg.Envelope(403, "security.builtinBlockPageCannotBeEdited"))
		return
	}
	result, err := tx.ExecContext(caddyWriteCtx(c), `UPDATE security_block_pages SET name=?, description=?, content=?, json_content=?, content_type=?, updated_by=?, updated_at=datetime('now') WHERE id=?`,
		page.Name, page.Description, page.Content, page.JSONContent, page.ContentType, int(contextUserID(c)), id)
	if err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	if !rowsAffectedOrRespond(c, result, "security.blockPageNotFound") {
		return
	}
	h.finishTxApply(c, tx, txApplyFinish{
		Resource: "拦截页面", AuditAction: "更新",
		Notify:      &notify.Event{Type: notify.EvtBlockPageChanged, Fields: map[string]string{"1": c.GetString("username"), "2": "更新了", "3": page.Name}},
		AuditDetail: fmt.Sprintf("名称：%s（#%s）", page.Name, id),
		SuccessMsg:  apimsg.T("security.blockPageUpdated"),
		MessageKey:  "security.blockPageUpdated",
	})
}

func (h *Handlers) DeleteSecurityBlockPage(c *gin.Context) {
	if rejectWriteDuringImport(c, "backup.importInProgressBlockPageWrite") {
		return
	}
	if _, ok := parsePositiveNumericID(c.Param("id")); !ok {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.invalidBlockPageId"))
		return
	}
	h.caddyOpMu.Lock()
	defer h.caddyOpMu.Unlock()

	id := c.Param("id")
	// 默认页检查 + 引用检查与删除必须同事务：检查通过后、DELETE 之前并发的策略
	// 更新可把引用该页面的策略置 enabled=1，悬空引用会让拦截响应静默退化回
	// Caddy 默认页面。写锁来自 DSN 的 _txlock=immediate（非只读 BeginTx 一律
	// BEGIN IMMEDIATE）：首个 SELECT 即持写锁，并发的策略更新无法在检查与
	// DELETE 之间提交（同 DeleteSecurityCustomRule）。
	tx, err := beginCaddyWriteTx(c)
	if err != nil {
		c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "security.dbTransactionBeginFailed"))
		return
	}
	defer tx.Rollback()
	var isDefault, isBuiltin bool
	var pageName string
	if err := tx.QueryRowContext(caddyWriteCtx(c), "SELECT COALESCE(is_default,0), COALESCE(is_builtin,0), COALESCE(name,'') FROM security_block_pages WHERE id=?", id).Scan(&isDefault, &isBuiltin, &pageName); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, apimsg.Envelope(404, "security.blockPageNotFound"))
		} else {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		}
		return
	}
	if isDefault {
		c.JSON(http.StatusForbidden, apimsg.Envelope(403, "security.defaultBlockPageCannotBeDeleted"))
		return
	}
	// 内置备选页（限流/维护）与默认页同门禁（2026-09-25 约定：不可编辑/删除）
	if isBuiltin {
		c.JSON(http.StatusForbidden, apimsg.Envelope(403, "security.builtinBlockPageCannotBeDeleted"))
		return
	}
	// 被启用策略引用的拦截页面不可删除：静默删除会让这些策略的拦截
	// 响应退化回 Caddy 默认页面，必须先解除绑定。
	var referenced int
	if err := tx.QueryRowContext(caddyWriteCtx(c), "SELECT COUNT(*) FROM security_policies WHERE block_page_id=? AND enabled=1", id).Scan(&referenced); err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	if referenced > 0 {
		c.JSON(http.StatusConflict, apimsg.Envelope(409, "security.blockPageInUseByPolicies", referenced))
		return
	}
	// 规则级阶段拦截页引用：lb_rules 的 block_page_stage1_id /
	// block_page_stage3_id 指向该页时，静默删除会让对应规则的阶段 1/3 拦截
	// 响应回落「跟随策略」或 Caddy 默认页面，必须先解除规则级引用。与策略
	// 引用检查同事务（写锁已持），并发绑定无法插到检查与 DELETE 之间。
	var ruleReferenced int
	if err := tx.QueryRowContext(caddyWriteCtx(c), "SELECT COUNT(*) FROM lb_rules WHERE block_page_stage1_id=? OR block_page_stage3_id=?", id, id).Scan(&ruleReferenced); err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	if ruleReferenced > 0 {
		c.JSON(http.StatusConflict, apimsg.Envelope(409, "security.blockPageInUseByRuleStages", ruleReferenced))
		return
	}
	result, err := tx.ExecContext(caddyWriteCtx(c), "DELETE FROM security_block_pages WHERE id=?", id)
	if err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	if !rowsAffectedOrRespond(c, result, "security.blockPageNotFound") {
		return
	}
	h.finishTxApply(c, tx, txApplyFinish{
		Resource: "拦截页面", AuditAction: "删除",
		Notify:      &notify.Event{Type: notify.EvtBlockPageChanged, Fields: map[string]string{"1": c.GetString("username"), "2": "删除了", "3": displayNameOrID(pageName, id)}},
		AuditDetail: fmt.Sprintf("页面 #%s", id),
		SuccessMsg:  apimsg.T("security.blockPageDeleted"),
		MessageKey:  "security.blockPageDeleted",
	})
}

// securityPolicySelectColumns 是 ListSecurityPolicies/GetSecurityPolicy 共用的
// 列投影:与 scanSecurityPolicyInto 逐列对应、同默认值、同相对顺序
// （canonical 副本：internal/services/security.go scanSecurityPolicyByID、
// internal/services/caddy.go loadSecurityPolicyContext 批量预载）。services/ 归
// 并行任务持有且两侧列集本就不同，此处按既定回退方案保持 handlers 本地副本——
// 改任一侧默认值时必须同步另一侧，勿单方面漂移。两点刻意差异：
//  1. 多 COALESCE(updated_by,0)（第 20 位）：PolicySummary/详情响应需要该列，
//     生成投影不含；
//  2. enabled 用 COALESCE(enabled,1)（schema 默认 TRUE）：List/Get 无 enabled
//     WHERE 过滤，NULL-enabled 行须按 schema 默认呈现启用态；生成路径以
//     WHERE enabled=1 守卫，NULL 行本就被过滤，故裸列即可。
//  3. 库值唯一真相（批 3）刻意第三差异：anomaly_threshold 此处保留
//     COALESCE(...,5)（展示层对带外 NULL 行按 Create 默认呈现，容忍遗留脏
//     行）；services 两条生成投影已改 COALESCE(...,0) 无效哨兵——NULL/<=0
//     在渲染层 fail-visible（BuildCorazaDirectives 显性报错），展示层不做
//     行为消费，无需同口径。
//
// 人机/CC 列的 COALESCE 回退值绑定 db.Default* 治理常量（与 services 侧
// securityPolicyRowColumns 同口径，AST 钉 TestSecurityPolicySelectColumns_bindsGovernedDefaults）。
var securityPolicySelectColumns = `id, name, COALESCE(description,''), COALESCE(mode,'off'), COALESCE(anomaly_threshold,5), COALESCE(ip_acl_mode,''), COALESCE(ip_acl_list,'[]'), COALESCE(ip_acl_enabled,0), COALESCE(ip_whitelist_enabled,1), COALESCE(ip_whitelist,'[]'), COALESCE(ip_blacklist,'[]'),
	COALESCE(crs_rule_groups,'[]'), COALESCE(crs_excluded_rules,'[]'), COALESCE(custom_rules,'[]'), COALESCE(block_page_id,0), COALESCE(block_status_code,0), COALESCE(enabled,1), COALESCE(updated_by,0), COALESCE(created_at,''), COALESCE(updated_at,''), COALESCE(geoip_countries,'[]'), COALESCE(geoip_mode,'off'), COALESCE(geoip_crawler_exempt,0), COALESCE(geoip_crawler_engines,'[]'), COALESCE(waf_check_response,0), COALESCE(log_request_body,0), COALESCE(ip_acl_list_refs,'[]'), COALESCE(ip_whitelist_refs,'[]'), COALESCE(policy_type,''), COALESCE(trust_detection,0),
	COALESCE(human_verify_mode,'off'), COALESCE(human_verify_type,'` + db.DefaultHumanVerifyType + `'), COALESCE(human_verify_ttl,` + strconv.Itoa(db.DefaultHumanVerifyTTL) + `), COALESCE(human_exempt_paths,'[]'),
	COALESCE(cc_detect_enabled,0), COALESCE(cc_rps_limit,` + strconv.Itoa(db.DefaultCCRPSLimit) + `), COALESCE(cc_rps_window,` + strconv.Itoa(db.DefaultCCRPSWindow) + `), COALESCE(cc_4xx_ratio,` + strconv.Itoa(db.DefaultCC4xxRatio) + `), COALESCE(cc_min_requests,` + strconv.Itoa(db.DefaultCCMinRequests) + `), COALESCE(cc_4xx_count,` + strconv.Itoa(db.DefaultCC4xxCount) + `),
	COALESCE(cc_session_anomaly,0), COALESCE(cc_session_ua_threshold,` + strconv.Itoa(db.DefaultCCSessionUAThreshold) + `), COALESCE(cc_trigger_action,'challenge'), COALESCE(cc_queue_wait_sec,0), COALESCE(block_response_mode,'auto'),
	COALESCE(response_headers_x_content_type_options,'off'), COALESCE(response_headers_referrer_policy,'off'), COALESCE(response_headers_x_frame_options,'off'),
	COALESCE(response_headers_hsts_enabled,0), COALESCE(response_headers_hsts_max_age,0), COALESCE(response_headers_hsts_include_subdomains,0),
	COALESCE(response_headers_csp_mode,'off'), COALESCE(response_headers_csp_value,''), COALESCE(response_headers_csp_template,'custom'), COALESCE(response_headers_csp_config,'{}'),
	COALESCE(cc_path_rules,'[]'), COALESCE(queue_config,'{}'), COALESCE(crs_direction,'both'),
	COALESCE(scenario_key,''), COALESCE(managed_hash,''), COALESCE(policy_aux_config,'{}')`

func (h *Handlers) ListSecurityPolicies(c *gin.Context) {
	// 过滤条件按「主查询列名」与「绑定计数查询的限定列名」成对给出：绑定计数
	// 复用同一条件集但作用于 `b JOIN p`（此前直接复用裸列名，一旦
	// security_policy_bindings 增列 enabled/id 即变 ambiguous column 500）。
	type policyFilter struct{ policy, bound string }
	var filters []policyFilter
	args := []any{}
	// enabled 三态：缺省=不过滤；true/1=仅启用；false/0=仅禁用（此前 false 被
	// 静默忽略返回全量，API/MCP 消费方无从察觉）。
	switch c.Query("enabled") {
	case "true", "1":
		filters = append(filters, policyFilter{"enabled=1", "p.enabled=1"})
	case "false", "0":
		filters = append(filters, policyFilter{"enabled=0", "p.enabled=0"})
	}
	// 按关联规则过滤（IP 归属地弹窗使用：只列出绑定到该规则的策略）
	if ruleCaddyID := c.Query("rule_caddy_id"); ruleCaddyID != "" {
		filters = append(filters, policyFilter{
			`id IN (SELECT policy_id FROM security_policy_bindings WHERE rule_caddy_id=?)`,
			`p.id IN (SELECT policy_id FROM security_policy_bindings WHERE rule_caddy_id=?)`,
		})
		args = append(args, ruleCaddyID)
	}
	query := `SELECT ` + securityPolicySelectColumns + ` FROM security_policies`
	if len(filters) > 0 {
		conditions := make([]string, len(filters))
		for i, f := range filters {
			conditions[i] = f.policy
		}
		query += " WHERE " + strings.Join(conditions, " AND ")
	}
	query += " ORDER BY id"
	rows, err := db.DB.Query(query, args...)
	if err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	defer rows.Close()
	type policyListRow struct {
		p                models.SecurityPolicy
		crsExcludedCount int
	}
	loadedPolicies := make([]policyListRow, 0)
	for rows.Next() {
		var p models.SecurityPolicy
		if err := scanSecurityPolicy(rows, &p); err != nil {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
			return
		}
		var crsExcluded []json.RawMessage
		// 解析失败 500(与 ListIPLists 同款口径)——吞错时带外脏
		// 行显示 0 排除、实际 N 排除,观测缺口。
		if err := json.Unmarshal(p.CRSExcludedRules, &crsExcluded); err != nil {
			c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "security.policyCrsExclusionsParseFailed"))
			return
		}
		loadedPolicies = append(loadedPolicies, policyListRow{p: p, crsExcludedCount: len(crsExcluded)})
	}
	rows.Close()

	var policies []models.SecurityPolicySummary
	bindingCounts := map[int]int{}
	// 绑定计数限定于过滤结果集策略(与主查询同语义、列名加 p. 前缀)
	// ——此前无条件全表 GROUP BY,过滤结果为空也执行。
	bindingQuery := "SELECT b.policy_id, COUNT(*) FROM security_policy_bindings b JOIN security_policies p ON p.id=b.policy_id"
	if len(filters) > 0 {
		conditions := make([]string, len(filters))
		for i, f := range filters {
			conditions[i] = f.bound
		}
		bindingQuery += " WHERE " + strings.Join(conditions, " AND ")
	}
	bindingQuery += " GROUP BY b.policy_id"
	bindingRows, err := db.DB.Query(bindingQuery, args...)
	if err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	for bindingRows.Next() {
		var pid, cnt int
		if err := bindingRows.Scan(&pid, &cnt); err != nil {
			bindingRows.Close()
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
			return
		}
		bindingCounts[pid] = cnt
	}
	bindingRows.Close()
	if err := bindingRows.Err(); err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	// blocked_24h / trigger_24h：近 24h 每策略事件计数（metrics 库 security_events，
	// policy_id>0 归因行；走 idx_security_events_action_time 索引范围（action 等值 + event_time 范围），单趟扫描）。
	// blocked_24h 仅计 blocked；trigger_24h 计 blocked+logged（「24h 触发」列口径）。
	// 归因口径同 securityEventsAttributePolicy：多策略
	// CRS 重叠时按绑定执行序（rank ASC，policy_id ASC 兜底）首绑定归因——实际拦截引擎在审计数据中不可恢复，
	// 计数是归因记账口径而非引擎级判定。
	blockedCounts := map[int]int{}
	triggerCounts := map[int]int{}
	if db.MetricsDB != nil {
		counts, err := loadSecurityPolicy24hCounts(db.MetricsDB, time.Now())
		if err != nil {
			services.Logf("error", "security policies: 24h event count query failed: %v", err)
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
			return
		}
		blockedCounts = counts.blocked
		triggerCounts = counts.trigger
	}
	policyPointers := make([]*models.SecurityPolicy, len(loadedPolicies))
	for i := range loadedPolicies {
		policyPointers[i] = &loadedPolicies[i].p
	}
	// HasIPControl 摘要与发射面同源需要引用名单的实际条目（引用的
	// 列表为空/缺失时不再虚报「IP 访问控制已启用」）——批次内一次批量查询。
	services.ResolvePolicyIPListRefsForSummary(policyPointers)
	// 「空白名单」判定（ACL 开启 + allow + 生效条目为零 → 绑定即全拒）只用上方
	// 摘要侧的存在性与 inline 条目，不调用渲染装载函数：读端点不得写审计副作用，
	// 也不为摘要全量展开引用名单（PolicyACLEmptyAllow 自带判据）。
	customRuleCounts := services.CountEnabledCustomRulesBatch(policyPointers)
	// CRS 陈旧选择检测复用同一份索引（缓存命中零重建；索引键含目录+版本+
	// 聚合 stat，CRS 更替后自动重判）。
	crsIndex := services.GetCRSRuleIndex()
	// 预置策略显示键：身份=库内 is_default_policy=1（同名用户自建策略不在内，
	// 用户内容不得被翻译）；键来自 models.DefaultCatalogPresetIdentities 单源。
	loadedIDs := make([]int, len(loadedPolicies))
	for i := range loadedPolicies {
		loadedIDs[i] = loadedPolicies[i].p.ID
	}
	presetKeys, presetKeyErr := loadDefaultPresetPolicyNameKeys(loadedIDs)
	if presetKeyErr != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", presetKeyErr))
		return
	}
	for i := range loadedPolicies {
		p := loadedPolicies[i].p
		customRulesCount := customRuleCounts[i]
		hasGeoIP := services.PolicyHasGeoIP(&p)
		policies = append(policies, models.SecurityPolicySummary{
			ID: p.ID, Name: p.Name, NameKey: presetKeys[p.ID], Mode: p.Mode, Enabled: p.Enabled, RuleCount: bindingCounts[p.ID],
			HasWAF: p.Mode == "blocking" || p.Mode == "detection", HasIPControl: services.SecurityPolicyHasIPControl(&p),
			HasGeoIP: hasGeoIP, HasCustomRules: p.Mode != "off" && customRulesCount > 0,
			AnomalyThreshold: p.AnomalyThreshold,
			IPACLMode:        p.IPACLMode,
			IPACLEnabled:     p.IPACLEnabled,
			ACLEmptyAllow:    services.PolicyACLEmptyAllow(&p),
			TrustDetection:   p.TrustDetection,
			HumanVerifyMode:  p.HumanVerifyMode, HumanVerifyType: p.HumanVerifyType,
			HumanVerifyTTL: p.HumanVerifyTTL, HumanExemptPaths: string(p.HumanExemptPaths),
			CCDetectEnabled: p.CCDetectEnabled, CCRPSLimit: p.CCRPSLimit, CCRPSWindow: p.CCRPSWindow,
			CC4xxRatio: p.CC4xxRatio, CCMinRequests: p.CCMinRequests, CC4xxCount: p.CC4xxCount, CCSessionAnomaly: p.CCSessionAnomaly, CCSessionUAThreshold: p.CCSessionUAThreshold,
			CCTriggerAction: p.CCTriggerAction, CCQueueWaitSec: p.CCQueueWaitSec,
			Blocked24h:         blockedCounts[p.ID],
			Trigger24h:         triggerCounts[p.ID],
			IPWhitelistEnabled: p.IPWhitelistEnabled,
			IPACLList:          p.IPACLList,
			IPWhitelist:        rawJSONString(p.IPWhitelist),
			IPBlacklist:        rawJSONString(p.IPBlacklist),
			CRSExcludedCount:   loadedPolicies[i].crsExcludedCount,
			CRSRuleGroups:      p.CRSRuleGroups,
			CRSStaleSelections: services.CRSStaleSelections(p.CRSRuleGroups, p.CRSExcludedRules, crsIndex),
			CustomRulesCount:   customRulesCount,
			// 阶段 3 判定口径（引用非空，含禁用条目）——前端与 G3 逐字对齐。
			CustomRulesRefCount: models.CustomRulesRefCount(p.CustomRules),
			UpdatedBy:           p.UpdatedBy,
			UpdatedAt:           p.UpdatedAt,
			GeoIPCountries:      rawJSONString(p.GeoIPCountries),
			GeoIPMode:           p.GeoIPMode,
			// 摘要必须携带爬虫豁免两列——列表编辑入口按摘要渲染
			// 回写时若缺席会把豁免静默关闭（详情 DTO 同修）。
			GeoIPCrawlerExempt:                 p.GeoIPCrawlerExempt,
			GeoIPCrawlerEngines:                rawJSONString(p.GeoIPCrawlerEngines),
			WAFCheckResponse:                   p.WAFCheckResponse,
			LogRequestBody:                     p.LogRequestBody,
			IPACLListRefs:                      p.IPACLListRefs,
			IPWhitelistRefs:                    p.IPWhitelistRefs,
			PolicyType:                         models.NormalizePolicyType(p.PolicyType),
			ScenarioKey:                        p.ScenarioKey,
			ScenarioKeys:                       services.PolicyCarriedScenarioKeys(&p),
			QueueConfig:                        string(p.QueueConfig),
			CCPathRules:                        string(p.CCPathRules),
			PolicyAuxConfig:                    string(p.PolicyAuxConfig),
			ResponseHeadersXContentTypeOptions: p.ResponseHeadersXContentTypeOptions, ResponseHeadersReferrerPolicy: p.ResponseHeadersReferrerPolicy,
			ResponseHeadersXFrameOptions: p.ResponseHeadersXFrameOptions, ResponseHeadersHSTSEnabled: p.ResponseHeadersHSTSEnabled,
			ResponseHeadersHSTSMaxAge: p.ResponseHeadersHSTSMaxAge, ResponseHeadersHSTSIncludeSubdomains: p.ResponseHeadersHSTSIncludeSubdomains,
			ResponseHeadersCSPMode: p.ResponseHeadersCSPMode, ResponseHeadersCSPValue: p.ResponseHeadersCSPValue,
			ResponseHeadersCSPTemplate: p.ResponseHeadersCSPTemplate, ResponseHeadersCSPConfig: p.ResponseHeadersCSPConfig,
		})
	}
	if policies == nil {
		policies = []models.SecurityPolicySummary{}
	}
	// 策略行迭代失败显式报错：与 GetSecurityOverview 建立的「迭代失败
	// 显式 500」标准一致，部分列表不得以 200 返回。
	if err := rows.Err(); err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: policies})
}

func (h *Handlers) GetSecurityPolicy(c *gin.Context) {
	id := c.Param("id")
	// 读路径补齐非规范数字 ID 家族门（SQLite 数值亲和使 '5.0' 命中
	// id=5）——与 Update/Delete/Split/Bind/Unbind 全部写路径同口径 400。
	if _, ok := parsePositiveNumericID(id); !ok {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.policyIdInvalid"))
		return
	}
	var p models.SecurityPolicy
	err := scanSecurityPolicyRow(db.DB.QueryRow(`SELECT `+securityPolicySelectColumns+` FROM security_policies WHERE id=?`, id), &p)
	if err == sql.ErrNoRows {
		c.JSON(http.StatusNotFound, apimsg.Envelope(404, "security.policyNotFound"))
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	detailKeys, detailKeyErr := loadDefaultPresetPolicyNameKeys([]int{p.ID})
	if detailKeyErr != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", detailKeyErr))
		return
	}
	p.NameKey = detailKeys[p.ID]
	// 详情是规则包选择唯一的列表外读取面：单独读这一列（列表与渲染路径不携带）。
	if p.RulePackRefs, err = loadPolicyRulePackRefs(p.ID); err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}

	var bindings []string
	rows, err := db.DB.Query("SELECT rule_caddy_id FROM security_policy_bindings WHERE policy_id=? ORDER BY rule_caddy_id ASC", id)
	if err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	defer rows.Close()
	for rows.Next() {
		var b string
		if err := rows.Scan(&b); err != nil {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
			return
		}
		bindings = append(bindings, b)
	}
	// 绑定迭代失败显式报错：对齐 ListSecurityPolicies/GetAllSecurityBindings
	// 的既有模式，残缺绑定列表不得以 200 返回。
	if err := rows.Err(); err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	if bindings == nil {
		bindings = []string{}
	}
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: gin.H{"policy": newSecurityPolicyDetail(&p), "bindings": bindings}})
}

// policyQueryRower 抽象 *sql.DB 与 *sql.Tx 的查询能力，供引用校验在写事务内执行
// （三-3：校验+写入同事务，镜像 删除侧事务）。Query 供
// IP 列表引用的批量 IN 存在性检查（单次查询判定整批 id）。
type policyQueryRower interface {
	Query(query string, args ...any) (*sql.Rows, error)
	QueryRow(query string, args ...any) *sql.Row
}

// policyRowQueryer 抽象 *sql.DB 与 *sql.Tx 的带上下文单行查询能力，供 mixed
// 判定（rejectMixedPolicies）在写事务内执行。
type policyRowQueryer interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// scenarioCustomizeAllowed 读取场景意图中该场景键的「允许自定义」（缺省 false）。
// 意图读取失败按锁定处理（fail-closed）：治理门宁拒勿放，库级故障会随即在
// 调用方的读写路径上以同因暴露。
func scenarioCustomizeAllowed(scenarioKey string) bool {
	if scenarioKey == "" {
		return false
	}
	intent, err := services.LoadSecurityScenarioIntent()
	if err != nil {
		return false
	}
	return intent.CustomizeAllowed[scenarioKey]
}

// rejectManagedScenarioPolicy 托管策略治理门（计划第 4 节表格）：scenario_key
// 非空的策略受场景防护治理。allowWhenCustomizable=true 的操作（改参数/启停）
// 在该场景开启「允许自定义」后放行；false 的操作（删除/解绑/拆分）一律拒绝。
// 拒绝时写出 400 键化信封（security.scenarioPolicyLocked，参数=场景键、策略 id）
// 并返回 true，调用方直接 return。
func rejectManagedScenarioPolicy(c *gin.Context, scenarioKey, policyID string, allowWhenCustomizable bool) bool {
	if scenarioKey == "" {
		return false
	}
	if allowWhenCustomizable && scenarioCustomizeAllowed(scenarioKey) {
		return false
	}
	c.JSON(http.StatusBadRequest, apimsg.Envelope(http.StatusBadRequest, "security.scenarioPolicyLocked", scenarioKey, policyID))
	return true
}

// scenarioUnbindTargetTx 解绑门判定单源：查询 ruleCaddyIDs 现有绑定中「场景托管
// 且不在提交保留集内」的首个策略（返回场景键与策略 id）。keepIDs 为空表示提交
// 集为空（全部托管绑定都视为被移除）。供原子替换（单规则）与批量绑定 replace
// 模式共用；merge 模式合并后是现有绑定的超集，不存在解绑，不进入本判定。
// JOIN lb_rules 把悬挂绑定（规则已删）排除在拒绝面外——批量端点对不存在规则
// 走 skipped，不因悬挂行拒绝整批。
func scenarioUnbindTargetTx(ctx context.Context, tx *sql.Tx, ruleCaddyIDs []string, keepIDs []int) (string, int64, bool, error) {
	if len(ruleCaddyIDs) == 0 {
		return "", 0, false, nil
	}
	placeholders := make([]string, len(ruleCaddyIDs))
	args := make([]any, len(ruleCaddyIDs))
	for i, id := range ruleCaddyIDs {
		placeholders[i] = "?"
		args[i] = id
	}
	query := `SELECT COALESCE(p.scenario_key,''), b.policy_id
		FROM security_policy_bindings b
		JOIN security_policies p ON p.id=b.policy_id
		JOIN lb_rules r ON r.caddy_id=b.rule_caddy_id
		WHERE b.rule_caddy_id IN (` + strings.Join(placeholders, ",") + `)
		AND COALESCE(p.scenario_key,'')<>''`
	if len(keepIDs) > 0 {
		keepPlaceholders := make([]string, len(keepIDs))
		for i, id := range keepIDs {
			keepPlaceholders[i] = "?"
			args = append(args, id)
		}
		query += ` AND b.policy_id NOT IN (` + strings.Join(keepPlaceholders, ",") + `)`
	}
	query += ` ORDER BY b.policy_id LIMIT 1`
	var scenarioKey string
	var policyID int64
	if err := tx.QueryRowContext(ctx, query, args...).Scan(&scenarioKey, &policyID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", 0, false, nil
		}
		return "", 0, false, err
	}
	return scenarioKey, policyID, true, nil
}

// rejectMixedPolicies 判定给定策略 id 集合是否含 mixed（兼容旧版形态）。混合
// 策略仅可更新迁移（2026-09-20 约定）：不得新绑定到规则——存量混合绑定
// 保持有效，迁移入口=策略页「更新迁移」（拆分单职策略）。四个写路径
// （BindRuleToPolicy / setRulePoliciesInTx / BatchBindSecurityPolicies /
// BulkUpdatePolicyBindings）此前各持一份判定，历史 收敛为单一实现。
// 返回非 nil msg=拒绝（调用方映射 400 原文案）；返回 err=数据库错误（映射 500）。
func rejectMixedPolicies(ctx context.Context, q policyRowQueryer, ids []int) (*string, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	placeholders := make([]string, len(ids))
	args := make([]interface{}, len(ids))
	for i, id := range ids {
		placeholders[i] = "?"
		args[i] = id
	}
	var mixedCount int
	if err := q.QueryRowContext(ctx, "SELECT COUNT(*) FROM security_policies WHERE policy_type='mixed' AND id IN ("+strings.Join(placeholders, ",")+")", args...).Scan(&mixedCount); err != nil {
		return nil, err
	}
	if mixedCount > 0 {
		msg := "混合策略为兼容旧版形态，仅支持“更新迁移”，不允许绑定规则"
		return &msg, nil
	}
	return nil, nil
}

// validateSecurityPolicyReferences 校验策略引用的拦截页面与自定义规则存在性：
// block_page_id 非 0 时必须在 security_block_pages 中存在，否则拦截响应静默退化
// 回 Caddy 默认页面；custom_rules 为 ID 数组时每个 ID 必须存在，悬空引用在发射
// 阶段被静默跳过。内嵌对象形状随策略存储，不在此校验。查询在调用方提供的
// 事务/连接上执行。返回非空 msg 表示校验失败（400），返回 err 表示数据库错误（500）。
func validateSecurityPolicyReferences(q policyQueryRower, blockPageID int, customRulesJSON string) (string, error) {
	if blockPageID != 0 {
		var exists int
		if err := q.QueryRow("SELECT COUNT(*) FROM security_block_pages WHERE id=?", blockPageID).Scan(&exists); err != nil {
			return "", err
		}
		if exists == 0 {
			return fmt.Sprintf("拦截页面不存在（id=%d）", blockPageID), nil
		}
	}
	var ids []int
	if customRulesJSON != "" && json.Unmarshal([]byte(customRulesJSON), &ids) == nil {
		// 去重+单次 IN(镜像 validateIPListRefsExistence)
		// ——此前逐 ID COUNT 在 BEGIN IMMEDIATE 写锁内串行,重复 ID 数组可持锁
		// 数秒阻塞全部并发写。
		seen := make(map[int]struct{}, len(ids))
		unique := make([]int, 0, len(ids))
		for _, id := range ids {
			if _, dup := seen[id]; dup {
				continue
			}
			seen[id] = struct{}{}
			unique = append(unique, id)
		}
		// 32766 绑定变量上限分块(与 validateIPListRefsExistence 同型;
		// fail-closed——分块查询失败整体 500)。
		const chunkLimit = 500
		found := make(map[int]struct{}, len(unique))
		for start := 0; start < len(unique); start += chunkLimit {
			end := start + chunkLimit
			if end > len(unique) {
				end = len(unique)
			}
			chunk := unique[start:end]
			placeholders := make([]string, len(chunk))
			args := make([]interface{}, len(chunk))
			for i, id := range chunk {
				placeholders[i] = "?"
				args[i] = id
			}
			rows, err := q.Query("SELECT id FROM security_custom_rules WHERE id IN ("+strings.Join(placeholders, ",")+")", args...)
			if err != nil {
				return "", err
			}
			for rows.Next() {
				var fid int
				if err := rows.Scan(&fid); err != nil {
					rows.Close()
					return "", err
				}
				found[fid] = struct{}{}
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return "", err
			}
		}
		for _, id := range unique {
			if _, ok := found[id]; !ok {
				return fmt.Sprintf("自定义规则不存在（id=%d）", id), nil
			}
		}
	}
	return "", nil
}

// normalizeEmptyJSONList 把「显式空串/空白」的 JSON 列归一为 "[]"——Create
// （值语义）与 Update（指针语义）共用同一 helper 与同一张字段表，避免两处
// 归一清单漂移（漏一处即库内同时出现 "" 与 "[]"，扫描/渲染/去重口径分叉）。
func normalizeEmptyJSONList(val *string) {
	if val != nil && strings.TrimSpace(*val) == "" {
		*val = "[]"
	}
}

// policyWhitelistDefault：Create 缺省（含旧客户端不传）视为启用——保持存量
// 「名单非空即生效」语义不回退。
func policyWhitelistDefault(v *bool) bool {
	return v == nil || *v
}

// validatePolicyReferenceExistence 是策略「引用存在性」的单源门序列：拦截页 +
// 自定义规则（validateSecurityPolicyReferences）、IP 名单 refs（ACL/信任，
// validateIPListRefsExistence）、CRS 排除作用域引用的名单
// （crsExcludedListRefs）。创建、更新（有效形态）与拆分迁移三处同门——拆分
// 是「新建策略」路径，子策略要落库的引用面必须与 Create 一样逐一存在，否则
// 悬空引用会让 ACL/信任合并集静默缩窄为 inline-only。
// 内置威胁名单禁令（validateBuiltinThreatListRefs）需 mode 的有效形态，
// 由各调用方在拿到 ACL 模式后单独调用。
// 查询在调用方事务内执行（与写入同锁，无校验-写入间 TOCTOU）。
func validatePolicyReferenceExistence(q policyQueryRower, blockPageID int, customRules, crsExcluded string, aclRefs, wlRefs []int64) (string, error) {
	if msg, err := validateSecurityPolicyReferences(q, blockPageID, customRules); err != nil || msg != "" {
		return msg, err
	}
	if msg, err := validateIPListRefsExistence(q, aclRefs, wlRefs); err != nil || msg != "" {
		return msg, err
	}
	if crsRefs := crsExcludedListRefs(crsExcluded); len(crsRefs) > 0 {
		if msg, err := validateIPListRefsExistence(q, crsRefs, nil); err != nil || msg != "" {
			return msg, err
		}
	}
	return "", nil
}

// notifyPublish 是安全域写收尾事件发布的测试缝（生产=notify.Publish）。
// 与 txCommitForTest 同格：测试替换后恢复，禁止生产路径绕过。
var notifyPublish = notify.Publish

func responseHeaderPolicyValuesFromCreate(req *models.CreateSecurityPolicyRequest) models.ResponseHeaderPolicyValues {
	return models.ResponseHeaderPolicyValues{
		Headers: models.SecurityHeaderValues{
			XContentTypeOptions:   req.ResponseHeadersXContentTypeOptions,
			ReferrerPolicy:        req.ResponseHeadersReferrerPolicy,
			XFrameOptions:         req.ResponseHeadersXFrameOptions,
			HSTSEnabled:           boolToInt(req.ResponseHeadersHSTSEnabled),
			HSTSMaxAge:            req.ResponseHeadersHSTSMaxAge,
			HSTSIncludeSubdomains: boolToInt(req.ResponseHeadersHSTSIncludeSubdomains),
			CSPMode:               req.ResponseHeadersCSPMode,
			CSPValue:              req.ResponseHeadersCSPValue,
		},
		CSPTemplate: req.ResponseHeadersCSPTemplate,
		CSPConfig:   req.ResponseHeadersCSPConfig,
	}
}

func applyResponseHeaderPolicyValuesToCreate(req *models.CreateSecurityPolicyRequest, values models.ResponseHeaderPolicyValues) {
	req.ResponseHeadersXContentTypeOptions = values.Headers.XContentTypeOptions
	req.ResponseHeadersReferrerPolicy = values.Headers.ReferrerPolicy
	req.ResponseHeadersXFrameOptions = values.Headers.XFrameOptions
	req.ResponseHeadersHSTSEnabled = values.Headers.HSTSEnabled == 1
	req.ResponseHeadersHSTSMaxAge = values.Headers.HSTSMaxAge
	req.ResponseHeadersHSTSIncludeSubdomains = values.Headers.HSTSIncludeSubdomains == 1
	req.ResponseHeadersCSPMode = values.Headers.CSPMode
	req.ResponseHeadersCSPValue = values.Headers.CSPValue
	req.ResponseHeadersCSPTemplate = values.CSPTemplate
	req.ResponseHeadersCSPConfig = values.CSPConfig
}

func mergedResponseHeaderPolicyValues(req *models.UpdateSecurityPolicyRequest, stored *models.SecurityPolicy) models.ResponseHeaderPolicyValues {
	values := stored.ResponseHeaderPolicyValues()
	if req.ResponseHeadersXContentTypeOptions != nil {
		values.Headers.XContentTypeOptions = *req.ResponseHeadersXContentTypeOptions
	}
	if req.ResponseHeadersReferrerPolicy != nil {
		values.Headers.ReferrerPolicy = *req.ResponseHeadersReferrerPolicy
	}
	if req.ResponseHeadersXFrameOptions != nil {
		values.Headers.XFrameOptions = *req.ResponseHeadersXFrameOptions
	}
	if req.ResponseHeadersHSTSEnabled != nil {
		values.Headers.HSTSEnabled = boolToInt(*req.ResponseHeadersHSTSEnabled)
	}
	if req.ResponseHeadersHSTSMaxAge != nil {
		values.Headers.HSTSMaxAge = *req.ResponseHeadersHSTSMaxAge
	}
	if req.ResponseHeadersHSTSIncludeSubdomains != nil {
		values.Headers.HSTSIncludeSubdomains = boolToInt(*req.ResponseHeadersHSTSIncludeSubdomains)
	}
	if req.ResponseHeadersCSPMode != nil {
		values.Headers.CSPMode = *req.ResponseHeadersCSPMode
	}
	if req.ResponseHeadersCSPValue != nil {
		values.Headers.CSPValue = *req.ResponseHeadersCSPValue
	}
	if req.ResponseHeadersCSPTemplate != nil {
		values.CSPTemplate = *req.ResponseHeadersCSPTemplate
	}
	if req.ResponseHeadersCSPConfig != nil {
		values.CSPConfig = *req.ResponseHeadersCSPConfig
	}
	return values
}

func applyResponseHeaderPolicyValuesToUpdate(req *models.UpdateSecurityPolicyRequest, values models.ResponseHeaderPolicyValues) {
	req.ResponseHeadersXContentTypeOptions = new(values.Headers.XContentTypeOptions)
	req.ResponseHeadersReferrerPolicy = new(values.Headers.ReferrerPolicy)
	req.ResponseHeadersXFrameOptions = new(values.Headers.XFrameOptions)
	req.ResponseHeadersHSTSEnabled = new(values.Headers.HSTSEnabled == 1)
	req.ResponseHeadersHSTSMaxAge = new(values.Headers.HSTSMaxAge)
	req.ResponseHeadersHSTSIncludeSubdomains = new(values.Headers.HSTSIncludeSubdomains == 1)
	req.ResponseHeadersCSPMode = new(values.Headers.CSPMode)
	req.ResponseHeadersCSPValue = new(values.Headers.CSPValue)
	req.ResponseHeadersCSPTemplate = new(values.CSPTemplate)
	req.ResponseHeadersCSPConfig = new(values.CSPConfig)
}

func responseHeadersUpdateRequested(req *models.UpdateSecurityPolicyRequest) bool {
	return req.ResponseHeadersXContentTypeOptions != nil || req.ResponseHeadersReferrerPolicy != nil ||
		req.ResponseHeadersXFrameOptions != nil || req.ResponseHeadersHSTSEnabled != nil || req.ResponseHeadersHSTSMaxAge != nil ||
		req.ResponseHeadersHSTSIncludeSubdomains != nil || req.ResponseHeadersCSPMode != nil || req.ResponseHeadersCSPValue != nil ||
		req.ResponseHeadersCSPTemplate != nil || req.ResponseHeadersCSPConfig != nil
}

func writeResponseHeadersValidationError(c *gin.Context, validation *models.SecurityHeaderValidationError) {
	c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.responseHeadersInvalid", validation.Field, validation.Code, validation.Allowed))
}

func (h *Handlers) CreateSecurityPolicy(c *gin.Context) {
	if rejectWriteDuringImport(c, "backup.importInProgressSecurityPolicyWrite") {
		return
	}
	var req models.CreateSecurityPolicyRequest
	if !guardConfiguredJSONBody(c) {
		return
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "common.invalidRequestParams"))
		return
	}
	h.caddyOpMu.Lock()
	defer h.caddyOpMu.Unlock()
	h.createSecurityPolicyInLock(c, req, false)
}

// DuplicateSecurityPolicy（计划第 4 节）：POST /security/policies/:id/duplicate
// 把任意策略（托管或自建）复制为自建策略：新行身份两列（scenario_key/
// managed_hash）为空、不带任何绑定（创建路径本就不写绑定）；名称沿用仓库复制
// 惯例「原名（副本）」（超长截断基名，与规则复制同一形态）。写侧校验/管理员
// 权限/审计/从节点只读守卫与创建共用同一实现（createSecurityPolicyInLock），
// 响应返回新策略详情（形态同 GET /security/policies/:id）。
func (h *Handlers) DuplicateSecurityPolicy(c *gin.Context) {
	if rejectWriteDuringImport(c, "backup.importInProgressSecurityPolicyWrite") {
		return
	}
	if _, ok := parsePositiveNumericID(c.Param("id")); !ok {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.invalidPolicyId"))
		return
	}
	h.caddyOpMu.Lock()
	defer h.caddyOpMu.Unlock()
	id := c.Param("id")
	// 源行读取进 BEGIN IMMEDIATE（导入窗口不持 caddyOpMu，消除读-复制间漂移）；
	// 只读事务读完即回滚，写侧由 createSecurityPolicyInLock 重新开事务。
	tx, err := beginCaddyWriteTx(c)
	if err != nil {
		c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "security.dbTransactionBeginFailed"))
		return
	}
	var source models.SecurityPolicy
	if err := scanSecurityPolicyRow(tx.QueryRowContext(caddyWriteCtx(c), `SELECT `+securityPolicySelectColumns+` FROM security_policies WHERE id=?`, id), &source); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, apimsg.Envelope(404, "security.policyNotFound"))
		} else {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		}
		return
	}
	_ = tx.Rollback()
	h.createSecurityPolicyInLock(c, securityPolicyDuplicateRequest(&source), true, source.ID)
}

// policyDuplicateName 生成副本名「原名（副本）」；源名超长时截断基名保证总长
// 不突破策略名上限（截基名不截后缀，否则后缀被截掉副本名不可辨识）——与规则
// 复制（ruleDuplicateName）同一惯例。
func policyDuplicateName(sourceName string) string {
	const suffix = "（副本）"
	base := []rune(sourceName)
	if limit := securityNameMaxRunes - utf8.RuneCountInString(suffix); len(base) > limit {
		base = base[:limit]
	}
	return string(base) + suffix
}

// securityPolicyDuplicateRequest 把存量策略行投影为创建请求（复制为自建）：
// 业务字段逐一随源；身份两列（scenario_key/managed_hash）与绑定不在创建请求
// 结构内，天然为空/不带。policy_type 经 NormalizePolicyType 归一旧编号（stage4
// →stage3），”（待推断存量态）原样传空走内容推断。显式 mixed 由创建侧的
// 「存量混合策略不可新建」既有口径拒绝（迁移入口=拆分）。
func securityPolicyDuplicateRequest(p *models.SecurityPolicy) models.CreateSecurityPolicyRequest {
	return models.CreateSecurityPolicyRequest{
		Name: policyDuplicateName(p.Name), Description: p.Description, Mode: p.Mode,
		AnomalyThreshold: p.AnomalyThreshold, IPACLMode: p.IPACLMode,
		IPACLList: p.IPACLList, IPACLEnabled: p.IPACLEnabled,
		IPWhitelist: string(p.IPWhitelist), IPWhitelistEnabled: &p.IPWhitelistEnabled,
		IPBlacklist:   string(p.IPBlacklist),
		CRSRuleGroups: string(p.CRSRuleGroups), CRSExcludedRules: string(p.CRSExcludedRules), CustomRules: string(p.CustomRules),
		BlockPageID: p.BlockPageID, BlockStatusCode: p.BlockStatusCode, BlockResponseMode: p.BlockResponseMode,
		Enabled:        &p.Enabled,
		GeoIPCountries: string(p.GeoIPCountries), GeoIPMode: p.GeoIPMode,
		GeoIPCrawlerExempt: p.GeoIPCrawlerExempt, GeoIPCrawlerEngines: string(p.GeoIPCrawlerEngines),
		WAFCheckResponse: p.WAFCheckResponse, LogRequestBody: p.LogRequestBody,
		PolicyType: models.NormalizePolicyType(p.PolicyType), TrustDetection: p.TrustDetection,
		HumanVerifyMode: p.HumanVerifyMode, HumanVerifyType: p.HumanVerifyType, HumanVerifyTTL: p.HumanVerifyTTL, HumanExemptPaths: string(p.HumanExemptPaths),
		CCDetectEnabled: p.CCDetectEnabled, CCRPSLimit: p.CCRPSLimit, CCRPSWindow: p.CCRPSWindow,
		CC4xxRatio: &p.CC4xxRatio, CCMinRequests: p.CCMinRequests, CC4xxCount: p.CC4xxCount,
		CCSessionAnomaly: p.CCSessionAnomaly, CCSessionUAThreshold: p.CCSessionUAThreshold,
		CCTriggerAction: p.CCTriggerAction, CCQueueWaitSec: p.CCQueueWaitSec,
		CCPathRules: string(p.CCPathRules), QueueConfig: string(p.QueueConfig), CRSDirection: p.CRSDirection,
		IPACLListRefs: p.IPACLListRefs, IPWhitelistRefs: p.IPWhitelistRefs,
		ResponseHeadersXContentTypeOptions: p.ResponseHeadersXContentTypeOptions, ResponseHeadersReferrerPolicy: p.ResponseHeadersReferrerPolicy,
		ResponseHeadersXFrameOptions: p.ResponseHeadersXFrameOptions, ResponseHeadersHSTSEnabled: p.ResponseHeadersHSTSEnabled,
		ResponseHeadersHSTSMaxAge: p.ResponseHeadersHSTSMaxAge, ResponseHeadersHSTSIncludeSubdomains: p.ResponseHeadersHSTSIncludeSubdomains,
		ResponseHeadersCSPMode: p.ResponseHeadersCSPMode, ResponseHeadersCSPValue: p.ResponseHeadersCSPValue,
		ResponseHeadersCSPTemplate: p.ResponseHeadersCSPTemplate, ResponseHeadersCSPConfig: p.ResponseHeadersCSPConfig,
	}
}

// createSecurityPolicyInLock 创建写路径的共享实现（持 caddyOpMu 调用）：创建
// 端点与复制为自建（DuplicateSecurityPolicy）共用同一校验、事务、审计与渲染
// 推进。withDetail=true 时响应 Data 携带新行详情（形态同 GET 详情）。
func (h *Handlers) createSecurityPolicyInLock(c *gin.Context, req models.CreateSecurityPolicyRequest, withDetail bool, duplicateFromID ...int) {
	validated, ok := validateSecurityPolicyCreate(c, req)
	if !ok {
		return
	}
	tx, err := beginCaddyWriteTx(c)
	if err != nil {
		c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "security.dbTransactionBeginFailed"))
		return
	}
	defer tx.Rollback()
	id, data, ok := insertSecurityPolicyTx(c, tx, validated, withDetail, duplicateFromID...)
	if !ok {
		return
	}
	h.finishTxApply(c, tx, txApplyFinish{
		Resource: "安全策略", AuditAction: "创建",
		Notify:      &notify.Event{Type: notify.EvtPolicyChanged, Fields: map[string]string{"1": c.GetString("username"), "2": "创建了", "3": validated.req.Name}},
		AuditDetail: fmt.Sprintf("名称：%s（#%d）", validated.req.Name, id),
		SuccessMsg:  apimsg.T("security.policyCreated"),
		MessageKey:  "security.policyCreated",
		Data:        data,
	})
}

type validatedCreatePolicy struct {
	req          models.CreateSecurityPolicyRequest
	policyType   string
	typeInferred bool
	respHeaders  models.ResponseHeaderPolicyValues
}

// validateSecurityPolicyCreate 策略创建校验与归一（纯校验，不开事务）；云控单事务
// 批次与面板创建共用同一份校验，保证两条入口契约不分叉。
func validateSecurityPolicyCreate(c *gin.Context, req models.CreateSecurityPolicyRequest) (ret validatedCreatePolicy, ok bool) {
	if strings.TrimSpace(req.Name) == "" {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.policyNameRequired"))
		return
	}
	// DB 列无长度约束,超长名/描述随审计与列表响应放大。
	if utf8.RuneCountInString(req.Name) > securityNameMaxRunes {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.policyNameTooLong"))
		return
	}
	if utf8.RuneCountInString(req.Description) > securityDescriptionMaxRunes {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.policyDescriptionTooLong"))
		return
	}
	if req.Mode == "" {
		req.Mode = "off"
	}
	// JSON 列空串归一单源（与 Update 同一 helper、同一张字段表）——库内不出现
	// "" 与 "[]" 并存，扫描/渲染/去重口径单一。
	for _, val := range []*string{
		&req.IPACLList, &req.IPWhitelist, &req.IPBlacklist,
		&req.CRSRuleGroups, &req.CRSExcludedRules, &req.CustomRules,
		&req.GeoIPCountries, &req.IPACLListRefs, &req.IPWhitelistRefs,
	} {
		normalizeEmptyJSONList(val)
	}
	if req.GeoIPMode == "" {
		// 门（services.ValidateGeoIPCountries：非 off + 空名单 =
		// 「宣称启用但零强制」→ 400）下的缺省归一：未显式启用地域控制且名单为空
		// 时落 off（与渲染端 PolicyHasGeoIP「条目非空才发射」等价，行为不变）；
		// 带名单时沿用 deny 缺省（口径）。
		if geoIPCountriesEmpty(req.GeoIPCountries) {
			req.GeoIPMode = "off"
		} else {
			req.GeoIPMode = "deny"
		}
	}
	// ip_acl_mode 与 geoip_mode 同口径归一：启用态 ACL 携带空模式
	// 落库后，发射端仅 allow/deny 分支产出规则——零 ACL 生效而 UI 宣称已启用。
	if req.IPACLMode == "" {
		req.IPACLMode = "deny"
	}

	// 策略实体单职化（2026-09-20 约定「实体拆分」）：policy_type 可选——
	// 类型确定后（显式 stage1/stage2/stage3，或缺省按内容推断 models.InferPolicyType）
	// 阶段外字段归一零值；显式 mixed 拒绝（存量兼容组不可新建）。省略类型时
	// 「允许模式 + 空名单」的访问控制会被推断到别的阶段、再被归零静默解除，所以这种形状
	// 要求显式提交阶段 1（见 resolveCreatePolicyType）。类型仅作编辑约束与分组元数据，
	// 渲染侧仍按功能字段发射（行为零变化）。
	policyType, typeInferred, typeErr := resolveCreatePolicyType(&req)
	if typeErr != nil {
		c.JSON(http.StatusBadRequest, serviceErrResponse(http.StatusBadRequest, typeErr))
		return
	}
	responseHeaders := responseHeaderPolicyValuesFromCreate(&req)
	if validation := responseHeaders.Validate(); validation != nil {
		writeResponseHeadersValidationError(c, validation)
		return
	}
	responseHeaders = responseHeaders.Normalized()
	applyResponseHeaderPolicyValuesToCreate(&req, responseHeaders)
	// trust_detection 仅 stage0（信任名单）策略消费——
	// 非 stage0 类型（显式或内容推断）恒写 0，写侧强制 models.SecurityPolicy
	// 「仅 stage0 消费；其他类型恒 0」契约，防跨阶段字段漂移落库。
	if policyType != models.PolicyTypeStage0 {
		req.TrustDetection = false
	}
	// CRS 载荷校验必须位于类型归一**之后**（与 Update 同口径）：显式阶段
	// 类型的归零矩阵会把阶段外 CRS 字段改写为 "[]"，先校验会拿本应被丢弃的
	// 载荷报 400（旧实现顺序相反，同一输入 POST 400 / PUT 200）。
	for _, f := range []struct {
		name string
		val  *string
	}{
		{"crs_rule_groups", &req.CRSRuleGroups},
		{"crs_excluded_rules", &req.CRSExcludedRules},
	} {
		if err := validateAndNormalizeCRSField(f.name, f.val, true); err != nil {
			c.JSON(http.StatusBadRequest, models.APIResponse{Code: 400, Message: apimsg.ErrMsg(err)})
			return
		}
	}
	if err := validatePolicyCrawlerExemption(req.GeoIPCrawlerExempt, req.GeoIPCrawlerEngines, req.GeoIPMode); err != nil {
		c.JSON(http.StatusBadRequest, models.APIResponse{Code: 400, Message: apimsg.ErrMsg(err)})
		return
	}
	if err := services.ValidateGeoIPCountries(req.GeoIPCountries, req.GeoIPMode); err != nil {
		c.JSON(http.StatusBadRequest, models.APIResponse{Code: 400, Message: apimsg.ErrMsg(err)})
		return
	}
	for _, f := range []struct{ name, val string }{
		{"ip_acl_list", req.IPACLList},
		{"ip_whitelist", req.IPWhitelist},
		{"ip_blacklist", req.IPBlacklist},
	} {
		if err := validateIPCIDRList(f.name, f.val); err != nil {
			c.JSON(http.StatusBadRequest, models.APIResponse{Code: 400, Message: apimsg.ErrMsg(err)})
			return
		}
	}
	if err := validateSecurityPolicyEnums(req.Mode, req.IPACLMode, req.GeoIPMode, req.BlockStatusCode, req.AnomalyThreshold); err != nil {
		c.JSON(http.StatusBadRequest, models.APIResponse{Code: 400, Message: apimsg.ErrMsg(err)})
		return
	}
	// CC 触发动作三态校验（缺省归一 challenge；非法值响亮拒绝）。
	if !validCCTriggerAction(ccTriggerActionOrDefault(req.CCTriggerAction)) {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.invalidCcTriggerAction"))
		return
	}
	// 场景防护三列（批次 A）：形状校验并归一为紧凑 JSON（空串归列默认）；
	// request 方向与响应检查互斥（写侧拒绝该组合）。
	if err := validateAndNormalizeCCPathRules(&req.CCPathRules); err != nil {
		c.JSON(http.StatusBadRequest, serviceErrResponse(http.StatusBadRequest, err))
		return
	}
	if err := validateAndNormalizeQueueConfig(&req.QueueConfig); err != nil {
		c.JSON(http.StatusBadRequest, serviceErrResponse(http.StatusBadRequest, err))
		return
	}
	if err := validateAndNormalizeCRSDirection(&req.CRSDirection, req.WAFCheckResponse); err != nil {
		c.JSON(http.StatusBadRequest, serviceErrResponse(http.StatusBadRequest, err))
		return
	}
	// 配额限流已下线（2026-11-12 约定）：阶段 2 仅 CC 人机挑战；
	// allow 模式 + 空生效名单：渲染端把空 allow 集照常并入交集，交集为空即
	// 发射「@rx .* 恒拒」——空名单的运行时语义是**拒绝全部（fail-closed）**，
	// 不是放行。写入侧 400（与 UI 守卫同口径）是防「一次保存锁死全站」的
	// UX 门，不是渲染语义的前提：绕过本门落库的形态仍按恒拒渲染。
	// 判定口径为「内联 ∪ 引用名单**实际条目**并集」——引用一个空名单同样是
	// 空生效集合。
	// 门控读必须位于 BEGIN IMMEDIATE 事务内（此前在事务外，
	// ImportConfigBackup 不持 caddyOpMu，可在校验与 INSERT 之间清空被引用
	// 名单，于是请求被拒却没有任何写入）——与 Update 的同口径。
	if err := services.ValidateCustomRulesJSON(req.CustomRules); err != nil {
		c.JSON(http.StatusBadRequest, models.APIResponse{Code: 400, Message: apimsg.ErrMsg(err)})
		return
	}
	if _, err := parseIPListRefsPayload("ip_acl_list_refs", &req.IPACLListRefs); err != nil {
		c.JSON(http.StatusBadRequest, models.APIResponse{Code: 400, Message: apimsg.ErrMsg(err)})
		return
	}
	if _, err := parseIPListRefsPayload("ip_whitelist_refs", &req.IPWhitelistRefs); err != nil {
		c.JSON(http.StatusBadRequest, models.APIResponse{Code: 400, Message: apimsg.ErrMsg(err)})
		return
	}
	return validatedCreatePolicy{req: req, policyType: policyType, typeInferred: typeInferred, respHeaders: responseHeaders}, true
}

// insertSecurityPolicyTx 在调用方给定的事务与写锁内执行创建写入（不自建/提交事务、
// 不触发 Caddy 下发）；返回 false 时已写出错误响应，调用方回滚外层事务即可。
func insertSecurityPolicyTx(c *gin.Context, tx *sql.Tx, v validatedCreatePolicy, withDetail bool, duplicateFromID ...int) (retID int64, retData any, ok bool) {
	req := v.req
	policyType := v.policyType
	typeInferred := v.typeInferred
	responseHeaders := v.respHeaders
	aclRefsIDs, _ := parseIPListRefsPayload("ip_acl_list_refs", &req.IPACLListRefs)
	wlRefsIDs, _ := parseIPListRefsPayload("ip_whitelist_refs", &req.IPWhitelistRefs)
	// 引用校验与写入必须同事务：校验通过后、
	// INSERT 之前并发的 DeleteSecurityCustomRule/DeleteSecurityBlockPage 提交（此时
	// 尚无启用策略引用，删除合法）会让写入的启用策略携带悬空引用，发射端仅日志
	// 跳过、WAF 规则静默丢失。写锁来自 DSN 的 _txlock=immediate（glebarez 驱动
	// 忽略 TxOptions.Isolation，非只读 BeginTx 一律 BEGIN IMMEDIATE）：校验 SELECT
	// 即持写锁，并发的删除无法在校验与 INSERT 之间提交。
	// 全局数量上限（与自定义规则/IP 名单 200 同族双限额口径）：计数与插入
	// 同事务同锁（BEGIN IMMEDIATE），查询失败 fail-closed——无上限时导入/API
	// 可无界增长，列表按策略逐行消费（每策略 N 次查询 + 事件归因扫描）。
	var policyCount int
	if err := tx.QueryRowContext(caddyWriteCtx(c), "SELECT COUNT(*) FROM security_policies").Scan(&policyCount); err != nil {
		c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "security.policyCountQueryFailed"))
		return
	}
	if policyCount >= securityPolicyMaxGlobalCount {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.policyLimitReached", securityPolicyMaxGlobalCount))
		return
	}
	// 引用存在性单源门（拦截页 + 自定义规则 + IP 名单 refs + CRS 排除作用域
	// 名单）：校验与写入必须同事务，见下方 BEGIN IMMEDIATE 说明。
	if msg, err := validatePolicyReferenceExistence(tx, req.BlockPageID, req.CustomRules, req.CRSExcludedRules, aclRefsIDs, wlRefsIDs); err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	} else if msg != "" {
		c.JSON(http.StatusBadRequest, models.APIResponse{Code: 400, Message: msg})
		return
	}
	// 内置威胁名单引用门禁（2026-09-24 约定）：system=1 名单仅允许
	// IP ACL 黑名单（deny）引用；信任名单/白名单模式/CRS 排除一律拒绝。
	if msg, err := validateBuiltinThreatListRefs(tx, aclRefsIDs, wlRefsIDs, crsExcludedListRefs(req.CRSExcludedRules), req.IPACLMode); err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	} else if msg != "" {
		c.JSON(http.StatusBadRequest, models.APIResponse{Code: 400, Message: msg})
		return
	}
	// 空白名单保存已放开（2026-11 约定）：allow 模式允许空生效集合保存，
	// 用户确认「关联规则将拒绝所有请求」后即可落库——运行时语义不变（渲染层
	// 空 allow 集恒拒，fail-closed；名单侧清空 409 门仍防运行期静默锁站）。
	// 推断类型的阶段外归零放在全部校验之后、落库之前：非法的阶段外内容照常被上面的
	// 校验拒绝，合法的阶段外内容不随内容落库（与显式类型路径同口径）。此前推断路径
	// 不归零，CRS 组 / WAF 开关 / 默认为开的信任名单开关原样落库，这类策略在面板编辑
	// 向导里保存时被更新的矛盾载荷门 400 拒绝（面板回带的正是这些库内休眠值）。
	if typeInferred {
		applyStageZerosToCreate(&req, policyType)
		normalizeCCDetectCarrierCreate(&req)
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	values := securityPolicyInsertValues{
		name: req.Name, description: req.Description, mode: req.Mode, anomalyThreshold: max1(req.AnomalyThreshold, 5),
		ipACLMode: req.IPACLMode, ipACLList: req.IPACLList, ipACLEnabled: req.IPACLEnabled,
		ipWhitelist: req.IPWhitelist, ipWhitelistEnabled: policyWhitelistDefault(req.IPWhitelistEnabled), ipBlacklist: req.IPBlacklist,
		crsRuleGroups: req.CRSRuleGroups, crsExcludedRules: req.CRSExcludedRules, customRules: req.CustomRules,
		blockPageID: req.BlockPageID, blockStatusCode: req.BlockStatusCode, enabled: enabled,
		geoCountries: req.GeoIPCountries, geoMode: req.GeoIPMode,
		crawlerExempt: crawlerExemptBool(req.GeoIPCrawlerExempt, geoIPActive(req.GeoIPMode)), crawlerEngines: crawlerEnginesJSON(req.GeoIPCrawlerEngines),
		wafResp: req.WAFCheckResponse, logBody: req.LogRequestBody,
		aclRefs: req.IPACLListRefs, wlRefs: req.IPWhitelistRefs, updatedBy: int(contextUserID(c)), policyType: policyType, trustDetection: req.TrustDetection,
		humanMode: humanModeOrDefault(req.HumanVerifyMode), humanType: humanTypeOrDefault(req.HumanVerifyType), humanTTL: humanTTLOrDefault(req.HumanVerifyTTL),
		humanPaths: humanJSONOrDefault(req.HumanExemptPaths),
		ccEnabled:  req.CCDetectEnabled, ccRPS: ccRPSLimitOrDefault(req.CCRPSLimit), ccWindow: ccWindowOrDefault(req.CCRPSWindow),
		cc4xx: cc4xxRatioOrDefault(derefIntPtr(req.CC4xxRatio, db.DefaultCC4xxRatio)), ccMinRequests: ccMinRequestsOrDefault(req.CCMinRequests), cc4xxCount: cc4xxCountOrDefault(req.CC4xxCount), ccSessionAnomaly: req.CCSessionAnomaly, ccUASession: ccIntOrDefault(req.CCSessionUAThreshold, db.DefaultCCSessionUAThreshold),
		ccAction: ccTriggerActionOrDefault(req.CCTriggerAction), ccQueueWait: ccQueueWaitOrDefault(req.CCQueueWaitSec),
		blockResponseMode: normalizeBlockResponseMode(req.BlockResponseMode),
		responseHeaders:   responseHeaders,
		ccPathRules:       req.CCPathRules, queueConfig: req.QueueConfig, crsDirection: req.CRSDirection,
	}
	result, err := tx.ExecContext(caddyWriteCtx(c), securityPolicyInsertSQL(), values.args()...)
	if err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	id, _ := result.LastInsertId()
	if len(duplicateFromID) > 0 {
		if _, err := tx.ExecContext(caddyWriteCtx(c), `UPDATE security_policies SET rule_pack_refs=(SELECT COALESCE(rule_pack_refs,'[]') FROM security_policies WHERE id=?) WHERE id=?`, duplicateFromID[0], id); err != nil {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
			return
		}
	}
	// 复制端点的响应契约是新策略详情（计划第 4 节）：同事务回读刚插入的行。
	// 主键回读失败在创建路径不可能发生（Exec 成功后同事务按主键取行），失败
	// 时回落 {"id"}（行已创建，渲染/提交照常推进）。
	data := gin.H{"id": id}
	if withDetail {
		var row models.SecurityPolicy
		if scanErr := scanSecurityPolicyRow(tx.QueryRowContext(caddyWriteCtx(c), `SELECT `+securityPolicySelectColumns+` FROM security_policies WHERE id=?`, id), &row); scanErr == nil {
			if len(duplicateFromID) > 0 {
				if refErr := tx.QueryRowContext(caddyWriteCtx(c), `SELECT COALESCE(rule_pack_refs,'[]') FROM security_policies WHERE id=?`, id).Scan(&row.RulePackRefs); refErr != nil {
					c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", refErr))
					return
				}
			}
			data = gin.H{"policy": newSecurityPolicyDetail(&row), "bindings": []string{}}
		}
	}
	return id, data, true
}

// securityPolicyInsertColumns 是 security_policies 业务列写入投影的单一清单：
// Create 与混合策略拆分（insertChild）共用同一份列名与占位符——新增列只需
// 在此与 securityPolicyInsertValues 各落一处，两条写路径同步获得，杜绝
// 「Create 有列、拆分漏列」的静默回退（block_response_mode 曾漏拆分子策略）。
// 列序与 securityPolicyInsertValues 字段序逐位对应；updated_by 由调用方传入。
var securityPolicyInsertColumns = []string{
	"name", "description", "mode", "anomaly_threshold", "ip_acl_mode", "ip_acl_list", "ip_acl_enabled", "ip_whitelist", "ip_whitelist_enabled", "ip_blacklist",
	"crs_rule_groups", "crs_excluded_rules", "custom_rules", "block_page_id", "block_status_code", "enabled", "geoip_countries", "geoip_mode", "geoip_crawler_exempt", "geoip_crawler_engines", "waf_check_response", "log_request_body", "ip_acl_list_refs", "ip_whitelist_refs", "updated_by", "policy_type", "trust_detection",
	"human_verify_mode", "human_verify_type", "human_verify_ttl", "human_exempt_paths",
	"cc_detect_enabled", "cc_rps_limit", "cc_rps_window", "cc_4xx_ratio", "cc_min_requests", "cc_4xx_count", "cc_session_anomaly", "cc_session_ua_threshold", "cc_trigger_action", "cc_queue_wait_sec", "block_response_mode",
	"response_headers_x_content_type_options", "response_headers_referrer_policy", "response_headers_x_frame_options",
	"response_headers_hsts_enabled", "response_headers_hsts_max_age", "response_headers_hsts_include_subdomains",
	"response_headers_csp_mode", "response_headers_csp_value", "response_headers_csp_template", "response_headers_csp_config",
	"cc_path_rules", "queue_config", "crs_direction",
}

// securityPolicyInsertSQL 由列清单生成 INSERT 语句（占位符数量恒等于列数）。
func securityPolicyInsertSQL() string {
	return "INSERT INTO security_policies (" + strings.Join(securityPolicyInsertColumns, ", ") + ") VALUES (" +
		strings.TrimSuffix(strings.Repeat("?,", len(securityPolicyInsertColumns)), ",") + ")"
}

// securityPolicyInsertValues 与 securityPolicyInsertColumns 逐位对应的落库值。
// 按字段名构造（不用位置字面量）——列清单增删时漏配字段是编译错误而非静默错位。
type securityPolicyInsertValues struct {
	name, description, mode                           string
	anomalyThreshold                                  int
	ipACLMode                                         string
	ipACLList                                         string
	ipACLEnabled                                      bool
	ipWhitelist                                       string
	ipWhitelistEnabled                                bool
	ipBlacklist                                       string
	crsRuleGroups, crsExcludedRules                   string
	customRules                                       string
	blockPageID, blockStatusCode                      int
	enabled                                           bool
	geoCountries                                      string
	geoMode                                           string
	crawlerExempt                                     bool
	crawlerEngines                                    string
	wafResp, logBody                                  bool
	aclRefs, wlRefs                                   string
	updatedBy                                         int
	policyType                                        string
	trustDetection                                    bool
	humanMode, humanType                              string
	humanTTL                                          int
	humanPaths                                        string
	ccEnabled                                         bool
	ccRPS, ccWindow, cc4xx, ccMinRequests, cc4xxCount int
	ccSessionAnomaly                                  bool
	ccUASession                                       int
	ccAction                                          string
	ccQueueWait                                       int
	blockResponseMode                                 string
	responseHeaders                                   models.ResponseHeaderPolicyValues
	ccPathRules, queueConfig, crsDirection            string
}

func (v securityPolicyInsertValues) args() []any {
	return []any{
		v.name, v.description, v.mode, v.anomalyThreshold, v.ipACLMode, v.ipACLList, v.ipACLEnabled, v.ipWhitelist, v.ipWhitelistEnabled, v.ipBlacklist,
		v.crsRuleGroups, v.crsExcludedRules, v.customRules, v.blockPageID, v.blockStatusCode, v.enabled, v.geoCountries, v.geoMode, v.crawlerExempt, v.crawlerEngines, v.wafResp, v.logBody, v.aclRefs, v.wlRefs, v.updatedBy, v.policyType, v.trustDetection,
		v.humanMode, v.humanType, v.humanTTL, v.humanPaths,
		v.ccEnabled, v.ccRPS, v.ccWindow, v.cc4xx, v.ccMinRequests, v.cc4xxCount, v.ccSessionAnomaly, v.ccUASession, v.ccAction, v.ccQueueWait, v.blockResponseMode,
		v.responseHeaders.Headers.XContentTypeOptions, v.responseHeaders.Headers.ReferrerPolicy, v.responseHeaders.Headers.XFrameOptions,
		v.responseHeaders.Headers.HSTSEnabled, v.responseHeaders.Headers.HSTSMaxAge, v.responseHeaders.Headers.HSTSIncludeSubdomains,
		v.responseHeaders.Headers.CSPMode, v.responseHeaders.Headers.CSPValue, v.responseHeaders.CSPTemplate, v.responseHeaders.CSPConfig,
		v.ccPathRules, v.queueConfig, v.crsDirection,
	}
}

// geoipEntriesEqual：比较两个 geoip_countries JSON 数组的
// 集合相等性（顺序无关）——任一侧解析失败返回 false（保守走校验路径）。
func geoipEntriesEqual(a, b string) bool {
	parse := func(raw string) ([]string, bool) {
		var entries []string
		if err := json.Unmarshal([]byte(raw), &entries); err != nil {
			return nil, false
		}
		sort.Strings(entries)
		return entries, true
	}
	ea, okA := parse(a)
	eb, okB := parse(b)
	if !okA || !okB {
		return false
	}
	if len(ea) != len(eb) {
		return false
	}
	for i := range ea {
		if ea[i] != eb[i] {
			return false
		}
	}
	return true
}

// validateCRSLegacyEntryCharset 旧 []string 载荷的单条基础校验
// 空条目与字符集白名单（字母/数字/. /_/-）在 crs_rule_groups 与
// crs_excluded_rules 完全一致——此前两处循环逐字重复，新增字符规则需双改且
// 漏改即校验分叉。返回 trim 后的值供调用方做形态检查。
func validateCRSLegacyEntryCharset(fieldLabel, entry string) (string, error) {
	trimmed := strings.TrimSpace(entry)
	if trimmed == "" {
		return "", fmt.Errorf("%s 条目不能为空", fieldLabel)
	}
	for _, r := range trimmed {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-' {
			continue
		}
		return "", fmt.Errorf("%s 条目含非法字符（仅允许字母、数字、.、_、-）: %q", fieldLabel, entry)
	}
	return trimmed, nil
}

// validateCRSLegacyEntryNoSurroundingSpace 首尾空白校验
// 调用方在形态检查之后调用，保持「942 」仍先报组号形态错误的既有报错优先级。
func validateCRSLegacyEntryNoSurroundingSpace(fieldLabel, entry, trimmed string) error {
	if trimmed != entry {
		return fmt.Errorf("%s 条目不能包含首尾空白: %q", fieldLabel, entry)
	}
	return nil
}

// validateAndNormalizeCRSField 统一 Create/Update 两条路径的 crs_* 形状校验：
// 空串按归一为 "[]"，非空必须是合法载荷（防发射端解析失败静默置空）。
// crs_rule_groups：两位组号（进入 Include glob REQUEST-9<code>-*.conf）∪ 6 位
// CRS 规则 ID（须存在于本地规则索引，陈旧 → 400）。crs_excluded_rules：双格式
// ——旧 []string 沿用既有门（现状兼容，不加索引校验），新 []对象走
// validateCRSExcludedRulesPayload（组号/ID 存在性、scope 互斥字段、≤50 条）。
// checkIndices=false 仅用于备份导入「本次同时替换 CRS 规则树」的场景
// 此时 live 索引与落地后的规则树不是同一代，
// 存在性校验会误拒可自愈的旧备份；形状/字符集/初始化组守卫照常执行。
func validateAndNormalizeCRSField(name string, val *string, checkIndices bool) error {
	if val == nil {
		return nil
	}
	if strings.TrimSpace(*val) == "" {
		*val = "[]"
		return nil
	}
	if name == "crs_excluded_rules" {
		return validateCRSExcludedRulesPayload(val, checkIndices)
	}
	var entries []string
	if err := json.Unmarshal([]byte(*val), &entries); err != nil {
		return fmt.Errorf("%s 需为 JSON 数组字符串", name)
	}
	// crs_rule_groups 条数上限（与 crs_excluded_rules 50 条同族限量）：
	// 超大数组放大配置体积与生成时间，UI 选择器真实规模远低于 200。
	if name == "crs_rule_groups" && len(entries) > services.CRSRuleGroupsMaxEntries {
		return fmt.Errorf("%s 条目不能超过 %d 条", name, services.CRSRuleGroupsMaxEntries)
	}
	var index *services.CRSRuleIndex
	for _, entry := range entries {
		trimmed, err := validateCRSLegacyEntryCharset(name, entry)
		if err != nil {
			return err
		}
		// / 混合选择：组号恒为两位数字（发射端拼接 REQUEST-9<code>-*.conf）
		// 或 6 位 CRS 规则 ID（经本地索引定位父文件 Include + 补删）。"941"、
		// "REQUEST-942" 这类写法会 glob 零匹配——coraza 对空 Include 静默接受，
		// blocking 模式将无任何 CRS 规则生效且无任何报错。
		if name == "crs_rule_groups" && !services.IsCRSGroupCode(trimmed) {
			if !services.IsCRSRuleIDTarget(trimmed) {
				return fmt.Errorf("%s 条目必须是两位数字组号（如 942 组填 \"42\"）或 6 位 CRS 规则 ID（如 \"942100\"）: %q", name, entry)
			}
			if checkIndices {
				if index == nil {
					index = services.GetCRSRuleIndex()
				}
				if !index.Has(trimmed) {
					return fmt.Errorf("规则 ID 不存在于当前 CRS: %q", entry)
				}
			}
		}
		// 首尾空白条目（" 42"/"\t42"）trim 后能通过以上检查，但发射端
		// 拼接 glob 用原始值会产生零匹配——校验与发射必须对同一形态达成一致。
		// 放在形态检查之后："942 " 这类条目仍报组号形态错误。
		if err := validateCRSLegacyEntryNoSurroundingSpace(name, entry, trimmed); err != nil {
			return err
		}
		if name == "crs_rule_groups" && services.IsCRSGroupCode(trimmed) && !services.IsCRSInfraGroupCode(trimmed) && checkIndices {
			if index == nil {
				index = services.GetCRSRuleIndex()
			}
			if !index.HasGroup(trimmed) {
				return fmt.Errorf("规则组不存在于当前 CRS: %q", entry)
			}
		}
	}
	// 写入面规范化（v2.2.3）：剥离基础设施组（901/949/959 组号及其文件内
	// 规则 ID）——它们由发射面强制包含，开放配置只会制造「忘选即静默失效」的
	// 陷阱；剥离即「始终生效」的诚实表达。剥离后为空等价显式空选（"[]"=全量
	// glob），至少是一个可工作的策略，优于「仅选初始化组」的空转配置。
	if name == "crs_rule_groups" {
		// 去重（与渲染面 seenGroup 同口径）：重复组号/ID 会产生重复
		// Include，coraza 对重复注册规则 ID 直接编译拒绝。
		entries = services.DedupeCRSGroupEntries(entries)
		kept := entries[:0]
		for _, entry := range entries {
			if services.IsCRSInfraGroupCode(entry) || services.IsCRSInfraRuleID(entry) {
				continue
			}
			kept = append(kept, entry)
		}
		normalized, err := json.Marshal(kept)
		if err != nil {
			return fmt.Errorf("%s 规范化失败: %w", name, err)
		}
		*val = string(normalized)
	}
	return nil
}

// validateCRSExcludedRulesPayload 校验 crs_excluded_rules 双格式载荷（空串已在
// 调用方归一为 "[]"）。旧 []string 走字符集 + 首尾空白 +
// services.CRSExcludedEntryEffective 发射门，与发射端 scope=all 路径同款；
// checkIndices=true 时两位组号/6 位 ID 与新格式同一道索引存在性门（陈旧
// 排除永不命中=过度拦截方向的静默失效）。新 []对象逐条校验 target/scope/
// ips/listRefs；完全相同条目由读侧归一去重，此处放行。引用的 IP 列表存在性
// 在同事务内由 validateIPListRefsExistence 单批校验（见 crsExcludedListRefs 调用点）。
func validateCRSExcludedRulesPayload(val *string, checkIndices bool) error {
	raw := *val
	var legacy []string
	if err := json.Unmarshal([]byte(raw), &legacy); err == nil {
		// checkIndices=true 时旧格式与新格式同一门：两位组号/6 位 ID 必须
		// 存在于本地规则索引——陈旧 ID 落库后排除永不命中（用户以为已放行
		// 某类流量，实际仍被拦），属「过度拦截」方向的静默失效。文件名形态
		// 无法按组粒度核对存在性，维持形状门。checkIndices=false（导入同时
		// 替换 CRS 树）豁免通道承接可自愈的旧备份。
		var index *services.CRSRuleIndex
		for _, entry := range legacy {
			trimmed, err := validateCRSLegacyEntryCharset("crs_excluded_rules", entry)
			if err != nil {
				return err
			}
			// → 收紧：排除项必须是发射端实际会发射的
			// 形态（services.CRSExcludedEntryEffective——CRS 规则 ID「纯数字/
			// 数字-数字，900000-999999」或 CRS 文件名「REQUEST-9XX-*.conf」，文件
			// 名经 crsFilenameToRuleIDRange 映射为 ID 区间）。
			if err := validateCRSLegacyEntryNoSurroundingSpace("crs_excluded_rules", entry, trimmed); err != nil {
				return err
			}
			if !services.CRSExcludedEntryEffective(entry) {
				return fmt.Errorf("crs_excluded_rules 条目必须是 CRS 规则 ID（如 \"942100\"）或规则文件名（如 \"REQUEST-942-APPLICATION-ATTACK-SQLI.conf\"）: %q", entry)
			}
			// 排除守卫：基础设施组（901 初始化/949 请求评估/959 响应评估）由
			// 发射面强制包含——排除初始化会让守卫按 0 整段跳过、策略空转；
			// 排除 949/959 会让拦截模式静默退化为仅记录。无合法用途，保存即拒。
			if services.CRSExclusionTargetRemovesInfra(entry) {
				return fmt.Errorf("crs_excluded_rules 条目 %q 命中基础设施规则组（901 初始化 / 949 请求评估 / 959 响应评估）：这些规则为系统强制加载，不能排除", entry)
			}
			if checkIndices {
				if index == nil {
					index = services.GetCRSRuleIndex()
				}
				if services.IsCRSGroupCode(trimmed) {
					if !index.HasGroup(trimmed) {
						return fmt.Errorf("规则组不存在于当前 CRS: %q", entry)
					}
				} else if services.IsCRSRuleIDTarget(trimmed) && !index.Has(trimmed) {
					return fmt.Errorf("规则 ID 不存在于当前 CRS: %q", entry)
				}
			}
		}
		return nil
	}
	var entries []services.CRSExcludedEntry
	if err := json.Unmarshal([]byte(raw), &entries); err != nil {
		return fmt.Errorf("crs_excluded_rules 需为 JSON 数组字符串")
	}
	if len(entries) > services.CRSExcludedRulesMaxEntries {
		return fmt.Errorf("crs_excluded_rules 条目不能超过 %d 条", services.CRSExcludedRulesMaxEntries)
	}
	var index *services.CRSRuleIndex
	for i, entry := range entries {
		target := strings.TrimSpace(entry.Target)
		if target == "" {
			return fmt.Errorf("crs_excluded_rules 条目 #%d 的 target 不能为空", i+1)
		}
		for _, r := range target {
			if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-' {
				continue
			}
			return fmt.Errorf("crs_excluded_rules 条目 #%d 的 target 含非法字符（仅允许字母、数字、.、_、-）: %q", i+1, entry.Target)
		}
		// 同口径：首尾空白在校验/发射两侧对同一形态达成一致。
		if target != entry.Target {
			return fmt.Errorf("crs_excluded_rules 条目 #%d 的 target 不能包含首尾空白: %q", i+1, entry.Target)
		}
		scope := entry.Scope
		if scope == "" {
			scope = "all"
		}
		switch scope {
		case "all", "ip", "list", "path", "host":
		default:
			return fmt.Errorf("crs_excluded_rules 条目 #%d 的 scope 无效：%q（可选：all、ip、list、path、host）", i+1, entry.Scope)
		}
		if services.IsCRSGroupCode(target) {
			if checkIndices {
				if index == nil {
					index = services.GetCRSRuleIndex()
				}
				if !index.HasGroup(target) {
					return fmt.Errorf("规则组不存在于当前 CRS: %q", entry.Target)
				}
			}
		} else if services.IsCRSRuleIDTarget(target) {
			if checkIndices {
				if index == nil {
					index = services.GetCRSRuleIndex()
				}
				if !index.Has(target) {
					return fmt.Errorf("规则 ID 不存在于当前 CRS: %q", entry.Target)
				}
			}
		} else if !services.CRSExcludedEntryEffective(target) {
			return fmt.Errorf("crs_excluded_rules 条目 #%d 必须是两位组号、CRS 规则 ID（如 \"942100\"）或规则文件名（如 \"REQUEST-942-APPLICATION-ATTACK-SQLI.conf\"）: %q", i+1, entry.Target)
		} else if scope != "all" {
			// 作用域限定走运行时 ctl:ruleRemoveById 逐 ID 展开，遗留文件名/区间
			// 形态（映射为 ID 区间）无法展开——保存即拒，与发射端能力对齐。
			return fmt.Errorf("crs_excluded_rules 条目 #%d：target %q 为文件名/区间形态，仅支持 scope=all（作用域限定请使用两位组号或 6 位规则 ID）", i+1, entry.Target)
		}
		// 排除守卫：基础设施组（901 初始化/949 请求评估/959 响应评估）由发射面
		// 强制包含——排除初始化会让守卫按 0 整段跳过、策略空转；排除 949/959
		// 会让拦截模式静默退化为仅记录。无合法用途，保存即拒。
		if services.CRSExclusionTargetRemovesInfra(target) {
			return fmt.Errorf("crs_excluded_rules 条目 #%d 命中基础设施规则组（901 初始化 / 949 请求评估 / 959 响应评估）：这些规则为系统强制加载，不能排除", i+1)
		}
		ips := strings.TrimSpace(entry.IPs)
		// 作用域互斥矩阵闭合：每个 scope 只消费自己的目标字段，携带互补字段会
		// 原样落库但渲染端按 scope 不消费——保存成功、意图不生效的静默死配置。
		// scope=all/path 的既有拒绝保留原文案（测试/文档已钉），补齐 ip/list
		// 的互补字段与非 path 的 path。
		if scope != "path" && entry.Path != "" {
			return fmt.Errorf("crs_excluded_rules 条目 #%d：scope=%s 不允许携带 path（渲染端按 scope 不消费）", i+1, scope)
		}
		if scope != "host" && strings.TrimSpace(entry.Hosts) != "" {
			return fmt.Errorf("crs_excluded_rules 条目 #%d：scope=%s 不允许携带 hosts（渲染端按 scope 不消费）", i+1, scope)
		}
		switch scope {
		case "ip":
			if ips == "" {
				return fmt.Errorf("crs_excluded_rules 条目 #%d：scope=ip 必须填写 ips（逗号分隔的 IP/CIDR）", i+1)
			}
			if len(entry.ListRefs) > 0 {
				return fmt.Errorf("crs_excluded_rules 条目 #%d：scope=ip 不允许携带 listRefs（渲染端按 scope 不消费）", i+1)
			}
		case "list":
			if len(entry.ListRefs) == 0 {
				return fmt.Errorf("crs_excluded_rules 条目 #%d：scope=list 必须填写 listRefs（IP 地址列表 id）", i+1)
			}
			if ips != "" {
				return fmt.Errorf("crs_excluded_rules 条目 #%d：scope=list 不允许携带 ips（渲染端按 scope 不消费）", i+1)
			}
		case "all":
			if ips != "" || len(entry.ListRefs) > 0 {
				return fmt.Errorf("crs_excluded_rules 条目 #%d：scope=all 不允许携带 ips/listRefs", i+1)
			}
		case "host":
			if strings.TrimSpace(entry.Hosts) == "" || !services.ValidCRSExclusionHosts(entry.Hosts) {
				return fmt.Errorf("crs_excluded_rules 条目 #%d：scope=host 必须填写合法 hosts（逗号分隔站点域名）", i+1)
			}
			if ips != "" || len(entry.ListRefs) > 0 {
				return fmt.Errorf("crs_excluded_rules 条目 #%d：scope=host 不允许携带 ips/listRefs", i+1)
			}
		case "path":
			// path 作用域：path 必填、以 / 开头、≤256 字符、无空白/控制字符/
			// 双引号/反斜杠（双引号/反斜杠是 seclang 注入门——path 逐字拼进
			// "@beginsWith <path>" 操作数）；ips/listRefs 与 scope=all 同口径
			// 拒绝（渲染端不消费，落库即静默死数据）。形态真值与渲染守卫共用
			// services.ValidCRSExclusionPath。
			if entry.Path == "" {
				return fmt.Errorf("crs_excluded_rules 条目 #%d：scope=path 必须填写 path（URL 路径前缀）", i+1)
			}
			if !strings.HasPrefix(entry.Path, "/") {
				return fmt.Errorf("crs_excluded_rules 条目 #%d：path 必须以 / 开头：%q", i+1, entry.Path)
			}
			if utf8.RuneCountInString(entry.Path) > services.CRSExclusionPathMaxRunes {
				return fmt.Errorf("crs_excluded_rules 条目 #%d：path 不能超过 %d 字符（当前 %d）", i+1, services.CRSExclusionPathMaxRunes, utf8.RuneCountInString(entry.Path))
			}
			if !services.ValidCRSExclusionPath(entry.Path) {
				return fmt.Errorf("crs_excluded_rules 条目 #%d：path 不能包含空白/控制字符、双引号或反斜杠：%q", i+1, entry.Path)
			}
			if ips != "" || len(entry.ListRefs) > 0 {
				return fmt.Errorf("crs_excluded_rules 条目 #%d：scope=path 不允许携带 ips/listRefs", i+1)
			}
		}
		for _, item := range strings.Split(entry.IPs, ",") {
			item = strings.TrimSpace(item)
			if item == "" {
				continue
			}
			if !validIPOrCIDR(item) {
				return fmt.Errorf("crs_excluded_rules 条目 #%d 包含无效的 IP/CIDR：%s", i+1, item)
			}
		}
	}
	return nil
}

// crsExcludedListRefs 从 crs_excluded_rules 载荷收集全部引用的 IP 列表 id（去重；
// 旧格式/解析失败 → nil）。存在性校验与 ip_acl_list_refs 共用
// validateIPListRefsExistence（同事务单批 IN 查询）。
func crsExcludedListRefs(payload string) []int64 {
	var refs []int64
	seen := make(map[int64]struct{})
	for _, entry := range services.ParseCRSExcludedRules(payload) {
		for _, id := range entry.ListRefs {
			if _, dup := seen[id]; dup {
				continue
			}
			seen[id] = struct{}{}
			refs = append(refs, id)
		}
	}
	return refs
}

func (h *Handlers) UpdateSecurityPolicy(c *gin.Context) {
	// 导入窗口 fast-fail：security_policies 在导入全量替换清单内，且 Update
	// 取 caddyOpMu 只串行不 fast-fail——排队到导入提交后会按陈旧 id 把刚恢复
	// 的策略覆盖成本请求的旧表单（CRS 组/排除规则/CC 防护/名单引用被静默弱化）。
	if rejectWriteDuringImport(c, "backup.importInProgressSecurityPolicyWrite") {
		return
	}
	id := c.Param("id")
	if _, ok := parsePositiveNumericID(id); !ok {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.policyIdInvalid"))
		return
	}
	var req models.UpdateSecurityPolicyRequest
	if !guardConfiguredJSONBody(c) {
		return
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "common.invalidRequestParams"))
		return
	}
	h.caddyOpMu.Lock()
	defer h.caddyOpMu.Unlock()
	req, snap, ok := validateSecurityPolicyUpdate(c, req)
	if !ok {
		return
	}
	tx, err := beginCaddyWriteTx(c)
	if err != nil {
		c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "security.dbTransactionBeginFailed"))
		return
	}
	defer tx.Rollback()
	finish, ok := updateSecurityPolicyTx(c, tx, id, req, snap)
	if !ok {
		return
	}
	h.finishTxApply(c, tx, finish)
}

func validateSecurityPolicyUpdate(c *gin.Context, req models.UpdateSecurityPolicyRequest) (retReq models.UpdateSecurityPolicyRequest, retSnap *models.UpdateSecurityPolicyRequest, ok bool) {
	if req.Name != nil && strings.TrimSpace(*req.Name) == "" {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.policyNameRequired"))
		return
	}
	// 更新侧同封顶(指针字段仅在提供时校验)。
	if req.Name != nil && utf8.RuneCountInString(*req.Name) > securityNameMaxRunes {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.policyNameTooLong"))
		return
	}
	if req.Description != nil && utf8.RuneCountInString(*req.Description) > securityDescriptionMaxRunes {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.policyDescriptionTooLong"))
		return
	}
	// 显式空串按 Create 口径归一为 "[]"，保持列形状一致，避免库内 "" 与
	// "[]" 并存。**必须先归一后校验**（与 Create 同序）：空白串/空串先被
	// 归一为 "[]" 才能通过 CIDR 与 CRS 形状校验，旧顺序让同一输入 POST 200 /
	// PUT 400。GeoIPCountries 同口径。
	for _, val := range []**string{&req.IPACLList, &req.IPWhitelist, &req.IPBlacklist, &req.IPACLListRefs, &req.IPWhitelistRefs, &req.GeoIPCountries} {
		if *val != nil {
			normalizeEmptyJSONList(*val)
		}
	}
	for _, f := range []struct {
		name string
		val  *string
	}{
		{"ip_acl_list", req.IPACLList},
		{"ip_whitelist", req.IPWhitelist},
		{"ip_blacklist", req.IPBlacklist},
	} {
		if f.val != nil {
			if err := validateIPCIDRList(f.name, *f.val); err != nil {
				c.JSON(http.StatusBadRequest, models.APIResponse{Code: 400, Message: apimsg.ErrMsg(err)})
				return
			}
		}
	}
	// 显式空串会把枚举列清空：mode 为 "" 时汇总口径（mode!="off" 即计入 WAF）
	// 与发射口径（仅 blocking/detection 生效）随即漂移；geoip_mode 在创建时已
	// 归一为 allow/deny，空串属于域外值。不修改请直接省略字段，而不是传空串。
	// ip_acl_mode 同口径：空串落库后发射端仅 allow/deny 分支产出
	// 规则、零 ACL 生效，而 SecurityPolicyHasIPControl 仍按 enabled+list 非空
	// 宣称 IP 访问控制已启用。
	// 策略实体单职化（同 Create 口径）：显式 policy_type=stage1/2/3 → 阶段外
	// 字段指针强制设为类型零值（UPDATE 随之落零）；显式 mixed 拒绝；非法值
	// 拒绝。nil=按合并后内容重推断（Exec 后读合并行回写）。
	// 显式类型下的矛盾载荷判定可能要等读出库内现值才能下结论（回带的若是库内本就
	// 不产生效果的休眠值，见 updateOutOfStageConflictAgainst）：有冲突时留一份归零前的
	// 请求快照，归零照常进行，判定落在下方读出 stored 之后。
	var outOfStageSnapshot *models.UpdateSecurityPolicyRequest
	if req.PolicyType != nil {
		// 旧编号兼容：stage4（旧 WAF）写入归一为四阶段体系的 stage3。
		normalized := models.NormalizePolicyType(*req.PolicyType)
		req.PolicyType = &normalized
		switch *req.PolicyType {
		case "":
			// 空串等价「未提供」：GET 详情对 '' 存量行（导入/旧快照遗留）回传
			// policy_type:""，机器客户端 GET→PUT 回写时不得被 400 拒绝。
			// 置 nil 后走下方「按合并后内容重推断」路径，与 Create 的
			// case "" 同口径（面板编辑器总提交显式类型，不受影响）。
			req.PolicyType = nil
		case models.PolicyTypeStage0, models.PolicyTypeStage1, models.PolicyTypeStage2, models.PolicyTypeStage4, models.PolicyTypeStage3, models.PolicyTypeResponseHeaders:
			// 矛盾载荷显式拒绝，先于归零（与 Create 同口径）：静默归零后 200
			// 会让调用方以为阶段外字段已生效。带冲突的请求是否只是回带库内现值，
			// 要读出 stored 才知道——快照留到那时判定。
			if updateOutOfStageConflict(&req, *req.PolicyType) != "" {
				outOfStageSnapshot = new(models.UpdateSecurityPolicyRequest)
				*outOfStageSnapshot = req
			}
			// 阶段外字段归零矩阵单源（outOfStageZeroFamilies）——
			// Create/Update 共用同一份描述，逐字段赋值见 applyStageZerosToUpdate。
			applyStageZerosToUpdate(&req, *req.PolicyType)
		case models.PolicyTypeMixed:
			c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.hybridPolicyTypeNotAllowed"))
			return
		default:
			c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.invalidPolicyType", *req.PolicyType))
			return
		}
	}
	// refs 派生 ID 必须在类型归一**之后**解析——显式类型切换会把
	// 阶段外 refs 指针改写为 "[]"，旧顺序仍用切换前的 ID 做存在性/内置名单
	// 校验，合法的类型转换会因已被合法删除的列表而 400。此处按归一后的
	// 请求值重算（nil 字段保持 nil→不参与校验）。
	var aclRefsIDs, wlRefsIDs []int64
	for _, f := range []struct {
		name string
		val  *string
		ids  *[]int64
	}{
		{"ip_acl_list_refs", req.IPACLListRefs, &aclRefsIDs},
		{"ip_whitelist_refs", req.IPWhitelistRefs, &wlRefsIDs},
	} {
		*f.ids = nil
		if f.val == nil {
			continue
		}
		ids, err := parseIPListRefsPayload(f.name, f.val)
		if err != nil {
			c.JSON(http.StatusBadRequest, models.APIResponse{Code: 400, Message: apimsg.ErrMsg(err)})
			return
		}
		*f.ids = ids
	}

	for _, f := range []struct {
		name string
		val  *string
	}{
		{"mode", req.Mode},
		{"geoip_mode", req.GeoIPMode},
		{"ip_acl_mode", req.IPACLMode},
	} {
		if f.val != nil && strings.TrimSpace(*f.val) == "" {
			c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.fieldMustBeOmittedOrNonEmpty", f.name))
			return
		}
	}
	var mode, ipACLMode, geoIPMode string
	if req.Mode != nil {
		mode = *req.Mode
	}
	if req.IPACLMode != nil {
		ipACLMode = *req.IPACLMode
	}
	if req.GeoIPMode != nil {
		geoIPMode = *req.GeoIPMode
	}
	// anomaly_threshold 显式 0 按创建侧口径归一为 5：0 非合法枚举值。
	// 写侧归一即可——带外写入 <=0 的行由渲染层显性拒绝生成整份配置
	// （services/security.go buildCorazaDirectivesWithIndex 的
	// AnomalyThreshold <= 0 分支），
	// 不会静默回落到 CRS 默认阈值，也不会出现「UI 显示 0 但实际按 5 生效」。
	// 与 CreateSecurityPolicy 的 max1(req.AnomalyThreshold, 5) 同口径；nil 保持
	// 未提供语义，不参与写入。
	if req.AnomalyThreshold != nil && *req.AnomalyThreshold == 0 {
		*req.AnomalyThreshold = 5
	}
	blockStatusCode, anomalyThreshold := derefInt(req.BlockStatusCode), derefInt(req.AnomalyThreshold)
	if err := validateSecurityPolicyEnums(mode, ipACLMode, geoIPMode, blockStatusCode, anomalyThreshold); err != nil {
		c.JSON(http.StatusBadRequest, models.APIResponse{Code: 400, Message: apimsg.ErrMsg(err)})
		return
	}
	// CC 触发动作三态校验（nil=保持现值；显式非法拒绝，与 Create 同口径）。
	if req.CCTriggerAction != nil && !validCCTriggerAction(ccTriggerActionOrDefault(*req.CCTriggerAction)) {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.invalidCcTriggerAction"))
		return
	}
	return req, outOfStageSnapshot, true
}

// updateSecurityPolicyTx 在调用方给定事务内执行策略更新（提交与 Caddy 下发交由
// 调用方通过 finish 句柄统一收口）。
func updateSecurityPolicyTx(c *gin.Context, tx *sql.Tx, id string, req models.UpdateSecurityPolicyRequest, outOfStageSnapshot *models.UpdateSecurityPolicyRequest) (finishOut txApplyFinish, ok bool) {
	aclRefsIDs, _ := parseIPListRefsPayload("ip_acl_list_refs", req.IPACLListRefs)
	wlRefsIDs, _ := parseIPListRefsPayload("ip_whitelist_refs", req.IPWhitelistRefs)
	ipACLMode := ""
	if req.IPACLMode != nil {
		ipACLMode = *req.IPACLMode
	}
	// 下方三处门控读(CC 防护/ allow/GeoIP)原以裸连接
	// db.DB 读取,位于 BeginTx 之前——与同函数事务内读的标准漂移;
	// ImportConfigBackup 不持 caddyOpMu,构成并发写者, 窗口可落
	// allow+启用+空名单。三读移入 BEGIN IMMEDIATE 事务内,
	// 校验 SELECT 即持写锁,消除 TOCTOU(同三-3 镜像方向)。
	// 存量行单次读取：本端点在写锁内要拿同一策略行的六组字段（CC 防护 / ACL /
	// GeoIP / 引用 / 类型 / 审计 delta 基准），此前按门逐列各读一遍——同一行
	// 读 10 次（含 3 次全列扫描），整段都在 BEGIN IMMEDIATE 写锁内。收敛为
	// 事务开头一次全列投影，写后只保留必需的终态读（重推断 / 状态码归一 /
	// 审计名）。写锁已持，单次读与后续校验、审计基准零竞态。
	var stored models.SecurityPolicy
	if err := scanSecurityPolicyRow(tx.QueryRowContext(caddyWriteCtx(c), `SELECT `+securityPolicySelectColumns+` FROM security_policies WHERE id=?`, id), &stored); err != nil {
		// 不存在 404 / 其余 500（各门吞错会把读取失败误报成 400）。
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, apimsg.Envelope(404, "security.policyNotFound"))
		} else {
			c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "security.policyCurrentValuesLoadFailed"))
		}
		return
	}
	// 托管策略治理门：改参数与启用/停用同走本端点（enabled 是请求字段），未开
	// 「允许自定义」即拒绝；开启后放行。置于全部业务校验之前——锁定策略的任何
	// 提交都以治理门口径拒绝，不泄漏字段级校验差异。
	if rejectManagedScenarioPolicy(c, stored.ScenarioKey, id, true) {
		return
	}
	if req.PolicyType == nil && stored.PolicyType == models.PolicyTypeResponseHeaders {
		applyStageZerosToUpdate(&req, models.PolicyTypeResponseHeaders)
	}
	var updatedResponseHeaders *models.ResponseHeaderPolicyValues
	if responseHeadersUpdateRequested(&req) || stored.PolicyType == models.PolicyTypeResponseHeaders ||
		(req.PolicyType != nil && *req.PolicyType == models.PolicyTypeResponseHeaders) {
		responseHeaders := mergedResponseHeaderPolicyValues(&req, &stored)
		if validation := responseHeaders.Validate(); validation != nil {
			writeResponseHeadersValidationError(c, validation)
			return
		}
		responseHeaders = responseHeaders.Normalized()
		applyResponseHeaderPolicyValuesToUpdate(&req, responseHeaders)
		updatedResponseHeaders = &responseHeaders
	}
	if outOfStageSnapshot != nil {
		msg := ""
		if models.NormalizePolicyType(stored.PolicyType) == *outOfStageSnapshot.PolicyType {
			// 类型不变：回带库内现值、且库内这个值本就不产生效果（休眠值）的阶段外字段随保存归零；在役的仍然 400。
			msg = updateOutOfStageConflictAgainst(outOfStageSnapshot, &stored, *outOfStageSnapshot.PolicyType)
		} else {
			// 切换类型：同值也可能是当前阶段里生效中的配置，调用方得知道它会被丢掉——维持 400。
			msg = updateOutOfStageConflict(outOfStageSnapshot, *outOfStageSnapshot.PolicyType)
		}
		if msg != "" {
			c.JSON(http.StatusBadRequest, models.APIResponse{Code: 400, Message: msg})
			return
		}
	}
	effectivePolicyType := stored.PolicyType
	if req.PolicyType != nil {
		effectivePolicyType = *req.PolicyType
	}
	if effectivePolicyType == models.PolicyTypeResponseHeaders && updatedResponseHeaders != nil {
		conflict, tlsRule, gateErr := responseHeaderPolicyUpdateGate(caddyWriteCtx(c), tx, id, *updatedResponseHeaders)
		if gateErr != nil {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", gateErr))
			return
		}
		if conflict != nil {
			writeResponseHeaderBindingConflict(c, conflict)
			return
		}
		if tlsRule != "" {
			writeResponseHeaderHSTSTLSError(c, tlsRule)
			return
		}
	}
	// 各门改用有效值(请求缺失回落存量),与门同口径
	// ——此前 deref 裸值使部分更新误报 400,或把零值落库成宣称启用实际零强制。
	// 空白名单保存已放开（2026-11 约定，同 Create）：allow 模式空生效
	// 集合允许保存——运行时渲染层仍恒拒（fail-closed），本门取消后不再做
	// 事务内非空校验。
	// 存量读取复用事务开头的单次投影——翻转门需要存量 mode,
	// 且「只改 mode 不带条目」的更新同样要过 GeoIP 可用性门。
	storedGeoIP := rawJSONString(stored.GeoIPCountries)
	storedGeoIPMode := stored.GeoIPMode
	storedCrawlerExempt := stored.GeoIPCrawlerExempt
	storedCrawlerEngines := rawJSONString(stored.GeoIPCrawlerEngines)
	effectiveGeoIPMode := storedGeoIPMode
	if req.GeoIPMode != nil && *req.GeoIPMode != "" {
		effectiveGeoIPMode = *req.GeoIPMode
	}
	// 翻转门:off→非 off 时无论条目是否随请求、是否变化,一律过
	// live 校验(缺库不得启用)——「缺库时不得启用」优先于「未变更字段可
	// 编辑」豁免;条目取请求值??存量值。
	modeFlippedOn := storedGeoIPMode == "off" && effectiveGeoIPMode != "off"
	skipGeoIPValidation := false
	if !modeFlippedOn && req.GeoIPCountries != nil {
		// 地域条目与存量完全相同的更新跳过 live 校验——裁决
		// 语义是「缺库时不得启用」而非「缺库时不得编辑未变更字段」;条目真正变化
		// 时才落 fail-closed 门(缺库时改描述/开关不再 400)。
		skipGeoIPValidation = geoipEntriesEqual(*req.GeoIPCountries, storedGeoIP)
	}
	if !skipGeoIPValidation && (req.GeoIPCountries != nil || modeFlippedOn) {
		effCountries := storedGeoIP
		if req.GeoIPCountries != nil {
			effCountries = *req.GeoIPCountries
		}
		if err := services.ValidateGeoIPCountries(effCountries, effectiveGeoIPMode); err != nil {
			c.JSON(http.StatusBadRequest, models.APIResponse{Code: 400, Message: apimsg.ErrMsg(err)})
			return
		}
	}
	// v2.3.8 爬虫豁免（更新路径）：生效值=请求值覆盖存量（nil=保持）。
	// geoip 关闭且调用方未显式提交豁免位时，同步清除存量 orphan 位；
	// engines 单独提交也走注册表/JSON 校验，空串与 Create 同归一为默认集。
	effectiveCrawlerExempt := storedCrawlerExempt
	if req.GeoIPCrawlerExempt != nil {
		effectiveCrawlerExempt = *req.GeoIPCrawlerExempt
	}
	if effectiveGeoIPMode == "off" && req.GeoIPCrawlerExempt == nil && effectiveCrawlerExempt {
		falseVal := false
		req.GeoIPCrawlerExempt = &falseVal
		effectiveCrawlerExempt = false
	}
	if req.GeoIPCrawlerEngines != nil {
		normalized := crawlerEnginesJSON(*req.GeoIPCrawlerEngines)
		req.GeoIPCrawlerEngines = &normalized
	}
	if req.GeoIPCrawlerExempt != nil || req.GeoIPCrawlerEngines != nil || (req.GeoIPMode != nil && effectiveCrawlerExempt) {
		effEngines := storedCrawlerEngines
		if req.GeoIPCrawlerEngines != nil {
			effEngines = *req.GeoIPCrawlerEngines
		}
		if err := validatePolicyCrawlerExemption(effectiveCrawlerExempt, effEngines, effectiveGeoIPMode); err != nil {
			c.JSON(http.StatusBadRequest, models.APIResponse{Code: 400, Message: apimsg.ErrMsg(err)})
			return
		}
	}
	if req.CustomRules != nil {
		if err := services.ValidateCustomRulesJSON(*req.CustomRules); err != nil {
			c.JSON(http.StatusBadRequest, models.APIResponse{Code: 400, Message: apimsg.ErrMsg(err)})
			return
		}
		// 显式空串按 Create 口径归一为 "[]"，保持列形状一致，避免库内出现 ""
		// 与 "[]" 并存（Create 在 :438-440 归一）。
		if strings.TrimSpace(*req.CustomRules) == "" {
			empty := "[]"
			req.CustomRules = &empty
		}
	}
	// 引用存在性校验：显式提供的 block_page_id / custom_rules / IP 名单 refs
	// 必须指向存在的目标；未提供的字段不参与校验（保持存量列不变）。
	// crs_excluded_rules 的作用域名单在下方按显式提供口径单独校验。
	if msg, err := validatePolicyReferenceExistence(tx, derefInt(req.BlockPageID), derefStr(req.CustomRules), "", aclRefsIDs, wlRefsIDs); err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	} else if msg != "" {
		c.JSON(http.StatusBadRequest, models.APIResponse{Code: 400, Message: msg})
		return
	}
	// 重启用悬空引用门——仅含 {enabled:true} 的部分更新（REST 文档明示
	// 「只提交需要修改的字段」）不携带 block_page_id/custom_rules，derefInt/derefStr
	// 零值使上面的校验整体短路；禁用期间被删除的规则/拦截页（删除门只拦 enabled=1
	// 的策略）会随重启用静默激活：发射端仅 warn 跳过、WAF 规则静默丢失、拦截页
	// 退回 Caddy 默认错误页。指向启用的更新按「显式值 ?? 存量值」的有效形态过
	// 同一校验器；写锁已持（BEGIN IMMEDIATE），无 TOCTOU。
	if req.Enabled != nil && *req.Enabled {
		effectiveBlockPageID := derefInt(req.BlockPageID)
		if req.BlockPageID == nil {
			effectiveBlockPageID = stored.BlockPageID
		}
		effectiveCustomRules := derefStr(req.CustomRules)
		if req.CustomRules == nil {
			effectiveCustomRules = rawJSONString(stored.CustomRules)
		}
		if msg, err := validateSecurityPolicyReferences(tx, effectiveBlockPageID, effectiveCustomRules); err != nil {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
			return
		} else if msg != "" {
			c.JSON(http.StatusBadRequest, models.APIResponse{Code: 400, Message: msg})
			return
		}
		// IP 列表引用同口径：显式值 ?? 存量值的有效形态过同一校验器（禁用期间
		// 被删除的列表不得随重启用静默悬空）。
		effectiveACLRefs, effectiveWLRefs := aclRefsIDs, wlRefsIDs
		if req.IPACLListRefs == nil {
			effectiveACLRefs = parseIPListRefsIDs(stored.IPACLListRefs)
		}
		if req.IPWhitelistRefs == nil {
			effectiveWLRefs = parseIPListRefsIDs(stored.IPWhitelistRefs)
		}
		if msg, err := validateIPListRefsExistence(tx, effectiveACLRefs, effectiveWLRefs); err != nil {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
			return
		} else if msg != "" {
			c.JSON(http.StatusBadRequest, models.APIResponse{Code: 400, Message: msg})
			return
		}
		// crs_excluded_rules 的 scope=ip/list 引用同属有效引用面
		// （DeleteIPList 的引用扫描已计入；重启用门此前漏查 → 禁用期间被删的
		// 列表随重启用静默悬空，发射端仅 warn 跳过）。
		effectiveCRSExcluded := rawJSONString(stored.CRSExcludedRules)
		if req.CRSExcludedRules != nil {
			effectiveCRSExcluded = *req.CRSExcludedRules
		}
		if msg, err := validateIPListRefsExistence(tx, crsExcludedListRefs(effectiveCRSExcluded), nil); err != nil {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
			return
		} else if msg != "" {
			c.JSON(http.StatusBadRequest, models.APIResponse{Code: 400, Message: msg})
			return
		}
	}
	// crs_rule_groups / crs_excluded_rules：显式空串按 Create 口径归一为 "[]"，
	// 非空值必须是合法载荷（组号/规则 ID/文件名或新格式对象数组），防止任意串
	// 直写列后在发射端解析失败。
	for _, f := range []struct {
		name string
		val  *string
	}{
		{"crs_rule_groups", req.CRSRuleGroups},
		{"crs_excluded_rules", req.CRSExcludedRules},
	} {
		if err := validateAndNormalizeCRSField(f.name, f.val, true); err != nil {
			c.JSON(http.StatusBadRequest, models.APIResponse{Code: 400, Message: apimsg.ErrMsg(err)})
			return
		}
	}
	// 场景防护三列（批次 A）：形状校验并归一为紧凑 JSON（nil=保持现值）；
	// 方向 request 与响应检查的互斥按「显式值 ?? 存量值」终态判定。
	if err := validateAndNormalizeCCPathRules(req.CCPathRules); err != nil {
		c.JSON(http.StatusBadRequest, serviceErrResponse(http.StatusBadRequest, err))
		return
	}
	if err := validateAndNormalizeQueueConfig(req.QueueConfig); err != nil {
		c.JSON(http.StatusBadRequest, serviceErrResponse(http.StatusBadRequest, err))
		return
	}
	effectiveWAFResponse := stored.WAFCheckResponse
	if req.WAFCheckResponse != nil {
		effectiveWAFResponse = *req.WAFCheckResponse
	}
	effectiveCRSDirection := stored.CRSDirection
	if req.CRSDirection != nil {
		if err := validateAndNormalizeCRSDirection(req.CRSDirection, effectiveWAFResponse); err != nil {
			c.JSON(http.StatusBadRequest, serviceErrResponse(http.StatusBadRequest, err))
			return
		}
		effectiveCRSDirection = *req.CRSDirection
	}
	if effectiveCRSDirection == models.CRSDirectionRequest && effectiveWAFResponse {
		c.JSON(http.StatusBadRequest, serviceErrResponse(http.StatusBadRequest,
			&services.ValidationError{Key: "security.crsDirectionResponseCheckConflict"}))
		return
	}
	// 场景列阶段门（无显式类型的部分更新也生效——显式类型路径已被归零矩阵
	// 清空这些字段，不会走到这里）：复用阶段外冲突的矩阵与提示机制。
	if msg := sceneFieldsOutOfStageConflict(&req, effectiveScenePolicyType(stored.PolicyType, req.PolicyType)); msg != "" {
		c.JSON(http.StatusBadRequest, models.APIResponse{Code: 400, Message: msg})
		return
	}
	// crs_excluded_rules 作用域条目引用的 IP 列表存在性：仅校验显式提供的
	// 载荷（同事务单批，与上方 ip_acl_list_refs 同口径）；悬空引用的源头由
	// DeleteIPList 的引用扫描拦截。
	if req.CRSExcludedRules != nil {
		if msg, err := validateIPListRefsExistence(tx, crsExcludedListRefs(*req.CRSExcludedRules), nil); err != nil {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
			return
		} else if msg != "" {
			c.JSON(http.StatusBadRequest, models.APIResponse{Code: 400, Message: msg})
			return
		}
	}
	// 内置威胁名单引用门禁（2026-09-24 约定，update 口径）：system=1 名单
	// 仅允许 IP ACL 黑名单（deny）引用。请求值 ?? 存量值合并后判定——只改模式
	// （deny→allow）而存量引用携带内置名单、或只改引用为内置名单而存量模式为
	// allow，都必须拦截。
	if req.IPACLListRefs != nil || req.IPWhitelistRefs != nil || req.IPACLMode != nil || req.CRSExcludedRules != nil {
		effMode := stored.IPACLMode
		if ipACLMode != "" {
			effMode = ipACLMode
		}
		effACLRefs, effWLRefs := aclRefsIDs, wlRefsIDs
		if req.IPACLListRefs == nil {
			effACLRefs = parseIPListRefsIDs(stored.IPACLListRefs)
		}
		if req.IPWhitelistRefs == nil {
			effWLRefs = parseIPListRefsIDs(stored.IPWhitelistRefs)
		}
		var effCRSRefs []int64
		if req.CRSExcludedRules != nil {
			effCRSRefs = crsExcludedListRefs(*req.CRSExcludedRules)
		} else {
			// 未提交 CRS 排除列表时按存量判定：只改 ip_acl_mode=allow 的请求
			// 仍须看到存量 scope=ip/list 引用的内置名单（否则「先存内置名单、
			// 后翻模式」可绕过禁令）。
			effCRSRefs = crsExcludedListRefs(rawJSONString(stored.CRSExcludedRules))
		}
		if msg, err := validateBuiltinThreatListRefs(tx, effACLRefs, effWLRefs, effCRSRefs, effMode); err != nil {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
			return
		} else if msg != "" {
			c.JSON(http.StatusBadRequest, models.APIResponse{Code: 400, Message: msg})
			return
		}
	}
	// 阶段外 ACL 启用门：显式 stage0/2/3 策略且自身阶段特征在位
	// （信任/CC 防护/WAF 内容非空）时，PUT {ip_acl_enabled:true} 会使与原
	// 阶段特征并存→重推断把类型改写 mixed（类型与内容漂移）——UPDATE 前
	// 拒绝。空壳单职策略（无任何阶段特征，落推断零组桶 stage3）首次启用
	// ACL 走既有重推断路径（单组→stage1 或维持零组桶），不拦；stage1 是
	// ACL 所属阶段不拦；mixed/空串存量兼容态保持现状。指针语义：nil（缺省）
	// 与显式 false 均不拦；存量 ACL 已启用时真值为幂等不拦。
	if req.IPACLEnabled != nil && *req.IPACLEnabled {
		if !stored.IPACLEnabled {
			// 门条件按有效类型（effType=显式 policy_type ?? 存量类型）+「合并后
			// 终态特征」判定：特征集必须取「存量行叠加本请求」的合并模型——
			// 同一请求内关停自身阶段特征（如 stage2 human_verify_mode:off +
			// stage3 mode:off）再启用 ACL 时，合并终态只剩 G1，重推断落
			// stage1 不产生 mixed 漂移，按存量特征误拒会把一步合法转换卡死。
			// 显式切换 stage1 时阶段外字段已由归零矩阵落零（req 指针即零值，
			// 叠加后合并模型自然反映），一步「类型切换+启用 ACL」不误拒；
			// 自身阶段特征在合并后仍在位（缺省类型不动 CC 防护/WAF）才拦——
			// 该形态 UPDATE 后会重推断成 mixed（类型与内容漂移）。
			effType := stored.PolicyType
			if req.PolicyType != nil {
				effType = *req.PolicyType
			}
			merged := stored
			merged.IPACLEnabled = true // 本分支语义即「启用 ACL」
			if req.IPACLList != nil {
				merged.IPACLList = *req.IPACLList
			}
			if req.IPACLListRefs != nil {
				merged.IPACLListRefs = *req.IPACLListRefs
			}
			if req.IPWhitelistEnabled != nil {
				merged.IPWhitelistEnabled = *req.IPWhitelistEnabled
			}
			if req.IPWhitelist != nil {
				merged.IPWhitelist = json.RawMessage(*req.IPWhitelist)
			}
			if req.IPWhitelistRefs != nil {
				merged.IPWhitelistRefs = *req.IPWhitelistRefs
			}
			if req.IPBlacklist != nil {
				merged.IPBlacklist = json.RawMessage(*req.IPBlacklist)
			}
			if req.GeoIPMode != nil {
				merged.GeoIPMode = *req.GeoIPMode
			}
			if req.GeoIPCountries != nil {
				merged.GeoIPCountries = json.RawMessage(*req.GeoIPCountries)
			}
			if req.Mode != nil {
				merged.Mode = *req.Mode
			}
			if req.CustomRules != nil {
				merged.CustomRules = json.RawMessage(*req.CustomRules)
			}
			if req.HumanVerifyMode != nil {
				merged.HumanVerifyMode = *req.HumanVerifyMode
			}
			if req.CCDetectEnabled != nil {
				merged.CCDetectEnabled = *req.CCDetectEnabled
			}
			fs := models.PolicyTypeFeatures(&merged)
			ownStageFeature := (effType == models.PolicyTypeStage0 && fs.G0) ||
				(effType == models.PolicyTypeStage2 && fs.G2) ||
				(effType == models.PolicyTypeStage3 && fs.G3)
			if ownStageFeature {
				c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.ipAccessControlNotSupportedOnStage", strings.TrimPrefix(effType, "stage")))
				return
			}
		}
	}
	// CC 检测载体归一（与 UI ccFormFromIntervention 同口径，见
	// normalizeCCDetectCarrierCreate）：终态 human_verify_mode=off 时保留
	// cc_detect_enabled 只会「宣称防护、零强制」。按「终态 CC × 终态 human」
	// 判定（cc 指针缺省=保留现值；human 指针缺省=沿用存量）：终态载体消失时
	// 强制随写 cc=0（审计 delta 如实记录该归一）。
	{
		finalCC := stored.CCDetectEnabled
		if req.CCDetectEnabled != nil {
			finalCC = *req.CCDetectEnabled
		}
		finalHumanOff := humanModeOrDefault(stored.HumanVerifyMode) == "off"
		if req.HumanVerifyMode != nil {
			finalHumanOff = humanModeOrDefault(*req.HumanVerifyMode) == "off"
		}
		if finalCC && finalHumanOff {
			off := false
			req.CCDetectEnabled = &off
		}
	}
	// 审计真 delta 的存量基准（2026-09-25 约定 A 方案）复用事务开头的
	// 单次投影：写锁已持、与写入零竞态——changedFields 只记「提交值≠存量值」。
	query := "UPDATE security_policies SET updated_at=datetime('now')"
	var args []interface{}
	addStr := func(field string, val *string) {
		if val != nil {
			query += fmt.Sprintf(", %s=?", field)
			args = append(args, *val)
		}
	}
	addInt := func(field string, val *int) {
		if val != nil {
			query += fmt.Sprintf(", %s=?", field)
			args = append(args, *val)
		}
	}
	addBool := func(field string, val *bool) {
		if val != nil {
			query += fmt.Sprintf(", %s=?", field)
			args = append(args, *val)
		}
	}
	addStr("name", req.Name)
	addStr("description", req.Description)
	addStr("mode", req.Mode)
	addInt("anomaly_threshold", req.AnomalyThreshold)
	addStr("ip_acl_mode", req.IPACLMode)
	addStr("ip_acl_list", req.IPACLList)
	addBool("ip_acl_enabled", req.IPACLEnabled)
	addBool("ip_whitelist_enabled", req.IPWhitelistEnabled)
	addStr("ip_whitelist", req.IPWhitelist)
	addStr("ip_blacklist", req.IPBlacklist)

	addStr("crs_rule_groups", req.CRSRuleGroups)
	addStr("crs_excluded_rules", req.CRSExcludedRules)
	addStr("custom_rules", req.CustomRules)
	addStr("geoip_countries", req.GeoIPCountries)
	addStr("geoip_mode", req.GeoIPMode)
	// v2.3.8 爬虫豁免（指针语义：nil=保持现值）
	addBool("geoip_crawler_exempt", req.GeoIPCrawlerExempt)
	addStr("geoip_crawler_engines", req.GeoIPCrawlerEngines)
	addBool("waf_check_response", req.WAFCheckResponse)
	addBool("log_request_body", req.LogRequestBody)
	addStr("ip_acl_list_refs", req.IPACLListRefs)
	addStr("ip_whitelist_refs", req.IPWhitelistRefs)
	addStr("policy_type", req.PolicyType)
	addStr("human_verify_mode", mapStrPtr(req.HumanVerifyMode, humanModeOrDefault))
	addStr("human_verify_type", mapStrPtr(req.HumanVerifyType, humanTypeOrDefault))
	addInt("human_verify_ttl", mapIntPtr(req.HumanVerifyTTL, humanTTLOrDefault))
	addStr("human_exempt_paths", mapStrPtr(req.HumanExemptPaths, humanJSONOrDefault))
	addBool("cc_detect_enabled", req.CCDetectEnabled)
	addInt("cc_rps_limit", mapIntPtr(req.CCRPSLimit, ccRPSLimitOrDefault))
	addInt("cc_rps_window", mapIntPtr(req.CCRPSWindow, ccWindowOrDefault))
	addInt("cc_4xx_ratio", mapIntPtr(req.CC4xxRatio, cc4xxRatioOrDefault))
	addInt("cc_min_requests", mapIntPtr(req.CCMinRequests, ccMinRequestsOrDefault))
	addInt("cc_4xx_count", mapIntPtr(req.CC4xxCount, cc4xxCountOrDefault))
	addBool("cc_session_anomaly", req.CCSessionAnomaly)
	addInt("cc_session_ua_threshold", mapIntPtr(req.CCSessionUAThreshold, func(v int) int { return ccIntOrDefault(v, db.DefaultCCSessionUAThreshold) }))
	addStr("cc_trigger_action", mapStrPtr(req.CCTriggerAction, ccTriggerActionOrDefault))
	addInt("cc_queue_wait_sec", mapIntPtr(req.CCQueueWaitSec, ccQueueWaitOrDefault))
	addStr("cc_path_rules", req.CCPathRules)
	addStr("queue_config", req.QueueConfig)
	addStr("crs_direction", req.CRSDirection)

	if req.BlockPageID != nil {
		query += ", block_page_id=?"
		args = append(args, *req.BlockPageID)
	}
	if req.BlockStatusCode != nil {
		query += ", block_status_code=?"
		args = append(args, *req.BlockStatusCode)
	}
	if req.BlockResponseMode != nil {
		query += ", block_response_mode=?"
		args = append(args, normalizeBlockResponseMode(*req.BlockResponseMode))
	}
	addStr("response_headers_x_content_type_options", req.ResponseHeadersXContentTypeOptions)
	addStr("response_headers_referrer_policy", req.ResponseHeadersReferrerPolicy)
	addStr("response_headers_x_frame_options", req.ResponseHeadersXFrameOptions)
	addBool("response_headers_hsts_enabled", req.ResponseHeadersHSTSEnabled)
	addInt("response_headers_hsts_max_age", req.ResponseHeadersHSTSMaxAge)
	addBool("response_headers_hsts_include_subdomains", req.ResponseHeadersHSTSIncludeSubdomains)
	addStr("response_headers_csp_mode", req.ResponseHeadersCSPMode)
	addStr("response_headers_csp_value", req.ResponseHeadersCSPValue)
	addStr("response_headers_csp_template", req.ResponseHeadersCSPTemplate)
	addStr("response_headers_csp_config", req.ResponseHeadersCSPConfig)
	// 缺省类型提交按存量类型归一——存量 stage1/2/3 策略
	// 显式携带 trust_detection=true 时强制写 0（跨阶段漂移不落库；nil 缺省
	// 不强制写，保留现值语义不变）。mixed 与 ''（待推断存量态，mixed 语义）
	// 不在此归一：迁移拆分路径（insertChild）已显式传值，存量行由「更新迁移」
	// 或重推断收敛。
	if req.TrustDetection != nil && req.PolicyType == nil {
		switch stored.PolicyType {
		case models.PolicyTypeStage1, models.PolicyTypeStage2, models.PolicyTypeStage3, models.PolicyTypeResponseHeaders:
			falseTD := false
			req.TrustDetection = &falseTD
		}
	}
	addBool("trust_detection", req.TrustDetection)
	addBool("enabled", req.Enabled)
	query += ", updated_by=? WHERE id=?"
	args = append(args, int(contextUserID(c)), id)
	result, err := tx.ExecContext(caddyWriteCtx(c), query, args...)
	if err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	if !rowsAffectedOrRespond(c, result, "security.policyNotFound") {
		return
	}
	// 缺省（nil）提交按合并后内容重推断 policy_type（类型与内容不漂移；
	// 显式提交已由上方归一携带，无需重推断）。同时兜住导入/旧快照落库的
	// '' 存量态——下次编辑即归一。重推断命中时 policy_type 列被改写，结果
	// 暂存并落审计 delta（「实际变动的字段都记」原则此前
	// 在此破例）。
	var reinferredFrom, reinferredTo string
	if req.PolicyType == nil {
		var merged models.SecurityPolicy
		if err := scanSecurityPolicyRow(tx.QueryRowContext(caddyWriteCtx(c), `SELECT `+securityPolicySelectColumns+` FROM security_policies WHERE id=?`, id), &merged); err == nil {
			inferred := models.InferPolicyType(&merged)
			// 单职策略的「顺手加别的阶段」部分更新（如给 stage1 再开 CC 防护/
			// WAF）会把类型静默升格为 mixed，随即锁死「可绑定新规则」资格
			// （mixed 仅支持更新迁移）——与 Create 侧同口径在落库前拒绝，
			// 而不是先写后改。mixed 与 ''（待推断存量态，mixed 语义）不拦：
			// 重推断对它们只做归一。此处尚未提交（失败即回滚），无中间态。
			if inferred == models.PolicyTypeMixed && merged.PolicyType != models.PolicyTypeMixed && merged.PolicyType != "" {
				// 存量内容本就跨阶段（旧的脏行/导入残留）时，重推断只是把类型
				// 归一到内容实际形态，不构成本次请求引入的漂移——放行（否则
				// 这类行永远只能靠整表单迁移修）。
				if models.InferPolicyType(&stored) != models.PolicyTypeMixed {
					c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.policySpansMultipleStages"))
					return
				}
			}
			if inferred != merged.PolicyType {
				if _, err := tx.ExecContext(caddyWriteCtx(c), "UPDATE security_policies SET policy_type=? WHERE id=?", inferred, id); err != nil {
					c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "security.policyTypeUpdateFailed"))
					return
				}
				reinferredFrom, reinferredTo = merged.PolicyType, inferred
			}
		} else {
			// 重推断读失败不得静默跳过——policy_type 停留旧值（含 '' 存量态）
			// 且审计 delta 不含类型变更；告警留痕并披露「类型未校正」（不 500
			// 回滚：主更新已就绪，类型校正可下次编辑收敛——可用性优先 约定，
			// 与同函数审计名读取失败的留痕口径一致）。
			services.Logf("warn", "更新策略 #%s 后重推断读取失败（policy_type 未按合并内容校正，审计不含类型变更）: %v", id, err)
		}
	}
	// 最终类型可能刚由内容重推断得到；必须用落库后的终态再次执行响应策略
	// 唯一绑定与 HSTS/TLS 门，不能只看请求前的 stored.PolicyType。
	var finalResponsePolicy models.SecurityPolicy
	if err := scanSecurityPolicyRow(tx.QueryRowContext(caddyWriteCtx(c), `SELECT `+securityPolicySelectColumns+` FROM security_policies WHERE id=?`, id), &finalResponsePolicy); err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	if finalResponsePolicy.PolicyType == models.PolicyTypeResponseHeaders {
		conflict, tlsRule, gateErr := responseHeaderPolicyUpdateGate(caddyWriteCtx(c), tx, id, finalResponsePolicy.ResponseHeaderPolicyValues())
		if gateErr != nil {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", gateErr))
			return
		}
		if conflict != nil {
			writeResponseHeaderBindingConflict(c, conflict)
			return
		}
		if tlsRule != "" {
			writeResponseHeaderHSTSTLSError(c, tlsRule)
			return
		}
	}

	// 写侧拦截状态码归一与 Create 同口径（单源 normalizeBlockStatusCode）：
	// 以写入后读回的终态判定——页面 id 是显式提交 ?? 存量。此前只有「显式
	// policy_type ∧ 显式 block_page_id=0」才归零，PUT {"block_status_code":404}
	// 这类部分更新会落库一个不会被渲染消费的值。读取失败只告警不阻断（主更新
	// 已就绪，下次编辑收敛；与同函数审计名读取失败的留痕口径一致）。
	var finalBlockPageID, finalBlockStatus int
	if err := tx.QueryRowContext(caddyWriteCtx(c), "SELECT COALESCE(block_page_id,0), COALESCE(block_status_code,0) FROM security_policies WHERE id=?", id).Scan(&finalBlockPageID, &finalBlockStatus); err != nil {
		services.Logf("warn", "更新策略 #%s 后读取拦截状态码终态失败（未执行写侧归一）: %v", id, err)
	} else if normalized := normalizeBlockStatusCode(finalBlockStatus, finalBlockPageID); normalized != finalBlockStatus {
		if _, err := tx.ExecContext(caddyWriteCtx(c), "UPDATE security_policies SET block_status_code=? WHERE id=?", normalized, id); err != nil {
			c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "security.blockStatusCodeUpdateFailed"))
			return
		}
		// 审计 delta 以实际落库值为准：归零同样是本次写入的真实变更。
		normalizedVal := normalized
		req.BlockStatusCode = &normalizedVal
	}
	// 审计 delta 与落库值同源：人机/CC 字段的写侧归一（mapIntPtr/mapStrPtr）
	// 返回新指针、不改 req——delta 若取请求原始值会记录从未落库的「变更」
	// （cc_rps_limit=-5 落 40 却记录 40→-5）。UPDATE 已执行完毕，此处把 req
	// 指针收敛到与 addInt/addStr 完全相同的归一终值（同一组 helper，单源），
	// 下方 delta 即按实际落库值判定。
	req.HumanVerifyMode = mapStrPtr(req.HumanVerifyMode, humanModeOrDefault)
	req.HumanVerifyType = mapStrPtr(req.HumanVerifyType, humanTypeOrDefault)
	req.HumanVerifyTTL = mapIntPtr(req.HumanVerifyTTL, humanTTLOrDefault)
	req.HumanExemptPaths = mapStrPtr(req.HumanExemptPaths, humanJSONOrDefault)
	req.CCRPSLimit = mapIntPtr(req.CCRPSLimit, ccRPSLimitOrDefault)
	req.CCRPSWindow = mapIntPtr(req.CCRPSWindow, ccWindowOrDefault)
	req.CC4xxRatio = mapIntPtr(req.CC4xxRatio, cc4xxRatioOrDefault)
	req.CCMinRequests = mapIntPtr(req.CCMinRequests, ccMinRequestsOrDefault)
	req.CC4xxCount = mapIntPtr(req.CC4xxCount, cc4xxCountOrDefault)
	req.CCSessionUAThreshold = mapIntPtr(req.CCSessionUAThreshold, func(v int) int { return ccIntOrDefault(v, db.DefaultCCSessionUAThreshold) })
	req.CCTriggerAction = mapStrPtr(req.CCTriggerAction, ccTriggerActionOrDefault)
	req.CCQueueWaitSec = mapIntPtr(req.CCQueueWaitSec, ccQueueWaitOrDefault)
	// 审计用 username（非数字 ID）+ 真 delta 变更详情（2026-09-25 约定
	// A 方案）：只记「提交值≠存量值」的字段（旧值→新值），IP 弹窗一键操作和
	// 策略编辑页共用此端点，操作人/具体改了什么/IP 是什么必须在日志可追溯；
	// 同值全量提交（编辑页未改点保存）落「（无字段变化）」而非全字段噪音。
	var policyName string
	// 策略名读取失败不得静默——审计详情会退化为
	// 「策略「」(#id)」，操作人/对象归因不可读；与同域失败留痕口径一致。
	if err := tx.QueryRowContext(caddyWriteCtx(c), "SELECT name FROM security_policies WHERE id=?", id).Scan(&policyName); err != nil {
		services.Logf("warn", "更新策略 #%s 审计名读取失败（审计详情以空名记录）: %v", id, err)
	}
	auditDetail := fmt.Sprintf("策略“%s”(#%s)", policyName, id)
	var changedFields []string
	if reinferredTo != "" {
		changedFields = append(changedFields, fmt.Sprintf("策略类型：%s→%s（按内容重推断）", reinferredFrom, reinferredTo))
	}
	clip := func(v string) string {
		if len(v) > 60 {
			return fmt.Sprintf("（%d 字节）", len(v))
		}
		return v
	}
	deltaStr := func(label string, nv *string, ov string) {
		if nv != nil && *nv != ov {
			changedFields = append(changedFields, fmt.Sprintf("%s：%s→%s", label, clip(ov), clip(*nv)))
		}
	}
	deltaInt := func(label string, nv *int, ov int) {
		if nv != nil && *nv != ov {
			changedFields = append(changedFields, fmt.Sprintf("%s：%d→%d", label, ov, *nv))
		}
	}
	deltaBool := func(label string, nv *bool, ov bool) {
		if nv != nil && *nv != ov {
			changedFields = append(changedFields, fmt.Sprintf("%s：%v→%v", label, ov, *nv))
		}
	}
	// ID 引用→名称（2026-09-25 约定）：refs/自定义规则/拦截页在审计里
	// 以名称呈现。解析失败（JSON 畸形/查询失败）回落原始文本——审计可读性
	// 不阻断写路径。
	refNameCache := map[string]map[int]string{}
	loadRefNames := func(table string, ids []int) map[int]string {
		names := refNameCache[table]
		if names == nil {
			names = map[int]string{}
			refNameCache[table] = names
		}
		var missing []int
		for _, id := range ids {
			if _, ok := names[id]; !ok {
				missing = append(missing, id)
			}
		}
		if len(missing) == 0 {
			return names
		}
		placeholders := strings.TrimSuffix(strings.Repeat("?,", len(missing)), ",")
		args := make([]interface{}, len(missing))
		for i, id := range missing {
			args[i] = id
		}
		rows, err := tx.QueryContext(caddyWriteCtx(c), `SELECT id, COALESCE(name,'') FROM `+table+` WHERE id IN (`+placeholders+`)`, args...)
		if err == nil {
			for rows.Next() {
				var id int
				var name string
				if rows.Scan(&id, &name) == nil {
					names[id] = name
				}
			}
			rows.Close()
		}
		for _, id := range missing {
			if _, ok := names[id]; !ok {
				names[id] = ""
			}
		}
		return names
	}
	namesOfRefs := func(table, refsJSON string) string {
		var ids []int
		if err := json.Unmarshal([]byte(refsJSON), &ids); err != nil {
			return clip(refsJSON)
		}
		if len(ids) == 0 {
			return "（空）"
		}
		names := loadRefNames(table, ids)
		out := make([]string, 0, len(ids))
		for _, refID := range ids {
			if name := names[refID]; name != "" {
				out = append(out, name)
			} else {
				out = append(out, fmt.Sprintf("#%d", refID))
			}
		}
		return strings.Join(out, "、")
	}
	deltaRefs := func(label, table string, nv *string, ov string) {
		if nv != nil && *nv != ov {
			changedFields = append(changedFields, fmt.Sprintf("%s：%s→%s", label, namesOfRefs(table, ov), namesOfRefs(table, *nv)))
		}
	}
	blockPageName := func(pageID int) string {
		if pageID == 0 {
			return "（无）"
		}
		var name string
		if err := tx.QueryRowContext(caddyWriteCtx(c), `SELECT COALESCE(name,'') FROM security_block_pages WHERE id=?`, pageID).Scan(&name); err != nil || name == "" {
			return fmt.Sprintf("#%d", pageID)
		}
		return name
	}
	deltaStr("名称", req.Name, stored.Name)
	deltaStr("描述", req.Description, stored.Description)
	deltaStr("WAF 模式", req.Mode, stored.Mode)
	deltaInt("异常分阈值", req.AnomalyThreshold, stored.AnomalyThreshold)
	deltaStr("名单模式", req.IPACLMode, stored.IPACLMode)
	deltaStr("内联名单", req.IPACLList, stored.IPACLList)
	deltaBool("访问控制开关", req.IPACLEnabled, stored.IPACLEnabled)
	deltaBool("信任名单启用", req.IPWhitelistEnabled, stored.IPWhitelistEnabled)
	deltaStr("策略类型", req.PolicyType, stored.PolicyType)
	deltaBool("信任检测", req.TrustDetection, stored.TrustDetection)
	// 人机验证（阶段 3）：UPDATE 列 ↔ delta 覆盖同步（守卫测试锁定）。
	// 存量行空值就地归一为 schema 默认（off/slider/db.DefaultHumanVerifyTTL/
	// "[]"，归一值单源治理常量）——否则阶段归零写入的显式默认值 vs 存量空串
	// 产生「→off」幽灵 delta（审计误报变更）。
	// 归一直接落在 stored 字段上（守卫以 stored.<Field> 选择器锚定 delta 覆盖，
	// 用局部变量会脱离静态对账面）。
	if stored.HumanVerifyMode == "" {
		stored.HumanVerifyMode = "off"
	}
	if stored.HumanVerifyType == "" {
		stored.HumanVerifyType = "slider"
	}
	if stored.HumanVerifyTTL == 0 {
		stored.HumanVerifyTTL = db.DefaultHumanVerifyTTL
	}
	if len(stored.HumanExemptPaths) == 0 {
		stored.HumanExemptPaths = json.RawMessage("[]")
	}
	deltaStr("人机验证模式", req.HumanVerifyMode, stored.HumanVerifyMode)
	deltaStr("人机验证方式", req.HumanVerifyType, stored.HumanVerifyType)
	deltaInt("人机验证有效期", req.HumanVerifyTTL, stored.HumanVerifyTTL)
	deltaStr("人机验证豁免路径", req.HumanExemptPaths, string(stored.HumanExemptPaths))
	deltaBool("CC 检测启用", req.CCDetectEnabled, stored.CCDetectEnabled)
	deltaInt("CC 请求速率阈值", req.CCRPSLimit, stored.CCRPSLimit)
	deltaInt("CC 窗口秒数", req.CCRPSWindow, stored.CCRPSWindow)
	deltaInt("CC 4xx 比例", req.CC4xxRatio, stored.CC4xxRatio)
	deltaInt("CC 窗口最小请求数", req.CCMinRequests, stored.CCMinRequests)
	deltaInt("CC 4xx 次数阈值", req.CC4xxCount, stored.CC4xxCount)
	deltaBool("CC 多 UA", req.CCSessionAnomaly, stored.CCSessionAnomaly)
	deltaInt("CC 会话 UA 阈值", req.CCSessionUAThreshold, stored.CCSessionUAThreshold)
	deltaStr("CC 触发动作", req.CCTriggerAction, stored.CCTriggerAction)
	deltaStr("CC 路径规则", req.CCPathRules, string(stored.CCPathRules))
	deltaStr("等待室配置", req.QueueConfig, string(stored.QueueConfig))
	deltaStr("CRS 方向", req.CRSDirection, stored.CRSDirection)
	deltaInt("CC 排队等待秒数", req.CCQueueWaitSec, stored.CCQueueWaitSec)
	deltaStr("信任名单", req.IPWhitelist, string(stored.IPWhitelist))
	deltaStr("旧版黑名单", req.IPBlacklist, string(stored.IPBlacklist))
	deltaRefs("名单引用", "security_ip_lists", req.IPACLListRefs, stored.IPACLListRefs)
	deltaRefs("信任名单列表引用", "security_ip_lists", req.IPWhitelistRefs, stored.IPWhitelistRefs)
	deltaStr("CRS 规则组", req.CRSRuleGroups, string(stored.CRSRuleGroups))
	deltaStr("CRS 排除", req.CRSExcludedRules, string(stored.CRSExcludedRules))
	deltaRefs("自定义规则", "security_custom_rules", req.CustomRules, string(stored.CustomRules))
	deltaStr("GeoIP 名单", req.GeoIPCountries, string(stored.GeoIPCountries))
	deltaStr("GeoIP 模式", req.GeoIPMode, stored.GeoIPMode)
	// v2.3.8 爬虫豁免审计（UPDATE 列集合 ↔ delta 覆盖集全等约束）
	deltaBool("爬虫豁免", req.GeoIPCrawlerExempt, stored.GeoIPCrawlerExempt)
	deltaStr("豁免引擎", req.GeoIPCrawlerEngines, string(stored.GeoIPCrawlerEngines))
	deltaBool("响应体检测", req.WAFCheckResponse, stored.WAFCheckResponse)
	deltaBool("请求体落日志", req.LogRequestBody, stored.LogRequestBody)
	deltaStr("响应内容类型保护", req.ResponseHeadersXContentTypeOptions, stored.ResponseHeadersXContentTypeOptions)
	deltaStr("响应来源引用策略", req.ResponseHeadersReferrerPolicy, stored.ResponseHeadersReferrerPolicy)
	deltaStr("响应框架保护", req.ResponseHeadersXFrameOptions, stored.ResponseHeadersXFrameOptions)
	deltaBool("HSTS 启用", req.ResponseHeadersHSTSEnabled, stored.ResponseHeadersHSTSEnabled)
	deltaInt("HSTS 最大时长", req.ResponseHeadersHSTSMaxAge, stored.ResponseHeadersHSTSMaxAge)
	deltaBool("HSTS 子域", req.ResponseHeadersHSTSIncludeSubdomains, stored.ResponseHeadersHSTSIncludeSubdomains)
	deltaStr("CSP 模式", req.ResponseHeadersCSPMode, stored.ResponseHeadersCSPMode)
	deltaStr("CSP 文本", req.ResponseHeadersCSPValue, stored.ResponseHeadersCSPValue)
	deltaStr("CSP 模板", req.ResponseHeadersCSPTemplate, stored.ResponseHeadersCSPTemplate)
	deltaStr("CSP 向导配置", req.ResponseHeadersCSPConfig, stored.ResponseHeadersCSPConfig)
	if req.BlockPageID != nil && *req.BlockPageID != stored.BlockPageID {
		changedFields = append(changedFields, fmt.Sprintf("拦截页：%s→%s", blockPageName(stored.BlockPageID), blockPageName(*req.BlockPageID)))
	}
	deltaInt("拦截状态码", req.BlockStatusCode, stored.BlockStatusCode)
	if req.BlockResponseMode != nil {
		if *req.BlockResponseMode != stored.BlockResponseMode {
			if normalizeBlockResponseMode(*req.BlockResponseMode) != normalizeBlockResponseMode(stored.BlockResponseMode) {
				changedFields = append(changedFields, fmt.Sprintf("拦截响应：%s→%s", normalizeBlockResponseMode(stored.BlockResponseMode), normalizeBlockResponseMode(*req.BlockResponseMode)))
			}
		}
	}
	deltaBool("启用", req.Enabled, stored.Enabled)
	// 策略形态变更后当场收口它已绑定的 TCP 规则：TCP 在 L4 不支持 CC 防护/WAF。
	// 此前清理只在 TCP 规则保存/启用/复制、导入与启动迁移时触发，把已绑 TCP
	// 规则的策略改成携带这些能力的形态后绑定一直残留到下一次无关写入（审计
	// 也落在那条操作上）。与规则写同一份谓词单源，同事务提交，归因到本次更新。
	// 清理前先取受影响的 TCP 规则清单：绑定行删除后就无从追查是哪些规则失去了防护。
	prunedRuleIDs, pruneErr := tcpUnsupportedBoundRuleIDs(caddyWriteCtx(c), tx)
	if pruneErr != nil {
		services.Logf("error", "UpdateSecurityPolicy TCP binding preview error for policy %s: %v", id, pruneErr)
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", pruneErr))
		return
	}
	droppedTCP, pruneErr := pruneTCPUnsupportedBindings(caddyWriteCtx(c), tx)
	if pruneErr != nil {
		services.Logf("error", "UpdateSecurityPolicy TCP binding cleanup error for policy %s: %v", id, pruneErr)
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", pruneErr))
		return
	}
	// 收口片段排在字段变更之前：审计明细有长度上限，排在尾部时极端长的字段清单
	// 会把它截掉——「哪些规则失去了防护」比字段明细更不能丢。
	tcpPruneNote := ""
	if droppedTCP > 0 {
		tcpPruneNote = fmt.Sprintf("已解除 %d 条 TCP 规则绑定（CC 防护/WAF 不适用于 TCP）", droppedTCP)
		if listed := formatAuditRuleIDList(prunedRuleIDs); listed != "" {
			tcpPruneNote += "，规则：" + listed
		}
	}
	if tcpPruneNote != "" {
		auditDetail += "；" + tcpPruneNote
	}
	if len(changedFields) > 0 {
		auditDetail += "；" + strings.Join(changedFields, "；")
	} else if tcpPruneNote != "" {
		auditDetail += "；字段无变化"
	} else {
		auditDetail += "（无字段变化）"
	}
	return txApplyFinish{
		Resource: "安全策略", AuditAction: "更新",
		AuditDetail: auditDetail,
		// 解除条数随响应披露：REST/MCP 调用方不必翻审计日志就知道绑定被收口。
		Data:       gin.H{"tcp_bindings_dropped": droppedTCP},
		Notify:     &notify.Event{Type: notify.EvtPolicyChanged, Fields: map[string]string{"1": c.GetString("username"), "2": "更新了", "3": policyName}},
		SuccessMsg: apimsg.T("security.policyUpdated"),
		MessageKey: "security.policyUpdated",
	}, true
}

func (h *Handlers) DeleteSecurityPolicy(c *gin.Context) {
	if rejectWriteDuringImport(c, "backup.importInProgressSecurityPolicyWrite") {
		return
	}
	if _, ok := parsePositiveNumericID(c.Param("id")); !ok {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.invalidPolicyId"))
		return
	}
	h.caddyOpMu.Lock()
	defer h.caddyOpMu.Unlock()

	id := c.Param("id")
	// 绑定清理与策略删除必须同事务：绑定删除失败时回滚，避免留下
	// 指向已删策略的悬挂绑定（旧行为会静默忽略清理错误）。
	// 写锁来自 DSN 的 _txlock=immediate（glebarez 驱动对非只读 BeginTx 一律
	// BEGIN IMMEDIATE，忽略 TxOptions.Isolation）：COUNT/DELETE/清理之间不存在
	// 并发绑定插队的写窗口。
	tx, err := beginCaddyWriteTx(c)
	if err != nil {
		c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "security.dbTransactionBeginFailed"))
		return
	}
	defer tx.Rollback()
	// 名称必须在两条 DELETE 之前读取（同一事务读自己的未提交视图）：删除后
	// 再查恒空，通知/审计只能回落「#id」。若改回 db.DB 读则依赖连接池快照
	// 隔离的偶然性（共享缓存/单连接形态直接失效）。
	var policyDisplayName string
	var policyScenarioKey string
	if err := tx.QueryRow(`SELECT COALESCE(name,''), COALESCE(scenario_key,'') FROM security_policies WHERE id=?`, id).Scan(&policyDisplayName, &policyScenarioKey); err != nil && !errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	// 托管策略删除一律拒绝（与「允许自定义」无关）：场景的停用/解绑走场景应用
	// 链路，托管行不提供删除出口。
	if rejectManagedScenarioPolicy(c, policyScenarioKey, id, false) {
		return
	}
	result, err := tx.Exec("DELETE FROM security_policies WHERE id=?", id)
	if err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	if !rowsAffectedOrRespond(c, result, "security.policyNotFound") {
		return
	}
	if _, err := tx.Exec("DELETE FROM security_policy_bindings WHERE policy_id=?", id); err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "security.policyBindingCleanupFailed", err))
		return
	}
	h.finishTxApply(c, tx, txApplyFinish{
		Resource: "安全策略", AuditAction: "删除",
		Notify:      &notify.Event{Type: notify.EvtPolicyChanged, Fields: map[string]string{"1": c.GetString("username"), "2": "删除了", "3": displayNameOrID(policyDisplayName, id)}},
		AuditDetail: fmt.Sprintf("策略 #%s", id),
		SuccessMsg:  apimsg.T("security.policyDeleted"),
		MessageKey:  "security.policyDeleted",
	})
}

// maxBindingsPerRule 单规则安全策略绑定上限（2026-11-18 约定 8→10）：所有写
// 路径同源此常量——BindRuleToPolicy additive、SetRuleSecurityPolicies 原子替换、
// BatchBindSecurityPolicies 提交集与 merge 合并、SplitSecurityPolicy 重映射、
// BulkUpdatePolicyBindings 的 bind 侧（补齐——此前 bulk 缺此门）。
// 前端 web/src/utils/securityStages.ts 的 MAX_POLICIES_PER_RULE（SecurityBindingEditor/
// SecurityPolicies 消费）与 mcpserver setRuleSecurityPoliciesSchema 的 maxItems
// 为镜像口径，调整时须同步。
// 与 services.MaxSecurityBindingsPerRule 同值（跨包一致性由 TestMaxBindingsPerRuleMatchesServicesConst 钉住）。
const maxBindingsPerRule = 16

// maxBatchBindRules 批量绑定端点（POST /security/policies/batch-bind）单次规则
// 数上限：与 BulkUpdatePolicyBindings 的 100 同口径，
// 前端 SECURITY_BULK_LIMITS.policyBindings 为其镜像。判据按 normalizeRuleIDs
// 归一后集合计数（空白/重复 id 不占额度），超限 400 整体拒绝——不得带着写锁
// （BEGIN IMMEDIATE + caddyOpMu）逐规则执行 N×3~4 次查询。
const maxBatchBindRules = 100

func (h *Handlers) BindRuleToPolicy(c *gin.Context) {
	if rejectWriteDuringImport(c, "backup.importInProgressSecurityPolicyBinding") {
		return
	}
	policyID := c.Param("id")
	// 规范数字 ID 门（同族删除/名单写路径一致）：SQLite INTEGER 亲和会让
	// "5.0" 命中行 5，而 Atoi("5.0") 失败得到 0 使 mixed 门禁失效。
	if _, ok := parsePositiveNumericID(policyID); !ok {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.policyIdInvalid"))
		return
	}
	var req struct {
		RuleCaddyID string `json:"rule_caddy_id" binding:"required"`
	}
	if !guardConfiguredJSONBody(c) {
		return
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "common.invalidRequestParams"))
		return
	}
	h.caddyOpMu.Lock()
	defer h.caddyOpMu.Unlock()
	// 绑定/解绑必须同事务：存在性校验与写入同事务执行，避免检查与 INSERT 之间
	// 规则/策略被并发删除产生悬挂绑定（无 FK，经集群同步扩散）；INSERT
	// 失败时旧绑定已被 DELETE 删除，需回滚恢复。
	// 写锁来自 DSN 的 _txlock=immediate（glebarez 驱动忽略 TxOptions.Isolation，
	// 非只读 BeginTx 一律 BEGIN IMMEDIATE）：COUNT 校验即持写锁，并发的策略删除
	// 无法在 COUNT 与 DELETE/INSERT 之间提交，闭合 D 遗留的窄写窗口
	// 澄清注释）。
	tx, err := beginCaddyWriteTx(c)
	if err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	defer tx.Rollback()
	var policyExists int
	var policyType string
	// 先判 err 再判 COUNT：DB 瞬时故障（锁/IO）时 policyExists 未赋值，
	// 合并判断会把故障误报为「策略不存在」，前端无法区分重试与真 404——与
	// DeleteSecurityBlockPage 的 ErrNoRows 先判口径一致。
	if err := tx.QueryRowContext(caddyWriteCtx(c), "SELECT COUNT(*), COALESCE(MAX(policy_type),'') FROM security_policies WHERE id=?", policyID).Scan(&policyExists, &policyType); err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	if policyExists == 0 {
		c.JSON(http.StatusNotFound, apimsg.Envelope(404, "security.policyNotFound"))
		return
	}
	// 混合策略仅可更新迁移（2026-09-20 约定）：兼容旧版形态，不得新绑定到
	// 规则——存量混合绑定保持有效，迁移入口=策略页「更新迁移」（拆分单职策略）。
	// 判定与其余三个写路径共用 rejectMixedPolicies。
	policyIDInt, _ := strconv.Atoi(policyID)
	if msg, err := rejectMixedPolicies(caddyWriteCtx(c), tx, []int{policyIDInt}); err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	} else if msg != nil {
		c.JSON(http.StatusBadRequest, models.APIResponse{Code: 400, Message: *msg})
		return
	}
	// CC 防护策略唯一绑定（2026-09-20 约定）：该规则已绑定其他 CC 防护（阶段 2）策略时
	// 拒绝第二条（幂等重绑同一条放行）。
	if policyType == models.PolicyTypeStage2 {
		var otherStage2 int
		if err := tx.QueryRowContext(caddyWriteCtx(c), `SELECT COUNT(*) FROM security_policy_bindings b JOIN security_policies p ON p.id=b.policy_id
			WHERE b.rule_caddy_id=? AND p.policy_type='stage2' AND p.id != ?`, req.RuleCaddyID, policyID).Scan(&otherStage2); err != nil {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
			return
		}
		if otherStage2 > 0 {
			c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.ruleAlreadyHasCcPolicy"))
			return
		}
	}
	// 绑定前校验规则真实存在：悬挂绑定虽在 JOIN 中不可见，但会经集群同步传播
	// 并污染 GetAllSecurityBindings 消费方。与策略校验同口径先判
	// err 再判存在性：DB 瞬时故障（锁/IO）时不得把故障误报为「规则不存在」400，
	// 客户端无法区分重试与真 400。protocol 同行判定——TCP 规则可绑阶段 0/1
	// 特征策略，含 G2（CC 防护）/G3（WAF）特征的策略由 tcpSecurityBindingGate
	// 能力门拒绝（契约 C4，见下方调用）。
	target, err := loadRuleBindingTarget(caddyWriteCtx(c), tx, req.RuleCaddyID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	if !target.exists {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "rule.ruleNotFound"))
		return
	}
	if target.http && policyType == models.PolicyTypeResponseHeaders {
		conflict, conflictErr := existingResponseHeaderBinding(caddyWriteCtx(c), tx, req.RuleCaddyID, policyIDInt)
		if conflictErr != nil {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", conflictErr))
			return
		}
		if conflict != nil {
			writeResponseHeaderBindingConflict(c, conflict)
			return
		}
		_, hsts, _, selectionErr := responseHeaderPolicySelection(caddyWriteCtx(c), tx, []int{policyIDInt})
		if selectionErr != nil {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", selectionErr))
			return
		}
		if hsts && !target.enableTLS {
			writeResponseHeaderHSTSTLSError(c, req.RuleCaddyID)
			return
		}
	}
	if !target.http {
		// L4 阶段 0/1（契约 C4）：TCP 规则可绑定 stage0/stage1 特征策略；
		// 含 G2（CC 防护）/G3（WAF）特征的策略仍拒绝（能力门单源）。
		if rej, gateErr := tcpSecurityBindingGate(caddyWriteCtx(c), tx, []int{policyIDInt}); gateErr != nil {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", gateErr))
			return
		} else if rej != nil {
			c.JSON(http.StatusBadRequest, apimsg.Envelope(http.StatusBadRequest, "security.tcpPolicyCapabilityUnsupported", rej.PolicyName, rej.PolicyID))
			return
		}
	}
	// 上限守卫：POST additive 与 PUT 同上限——一规则最多绑定
	// maxBindingsPerRule 条策略。重绑已存在的 (rule,policy) 对保持幂等 200
	// （INSERT OR IGNORE 不产生新行），仅当该对尚未绑定且兄弟绑定已达上限时
	// 拒绝；COUNT 与 INSERT 同事务（写锁由 _txlock=immediate 在 BEGIN 处获取），
	// 并发绑定无法在校验与写入间插队。
	var alreadyBound int
	if err := tx.QueryRowContext(caddyWriteCtx(c), "SELECT COUNT(*) FROM security_policy_bindings WHERE rule_caddy_id=? AND policy_id=?", req.RuleCaddyID, policyID).Scan(&alreadyBound); err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	if alreadyBound == 0 {
		var siblingCount int
		if err := tx.QueryRowContext(caddyWriteCtx(c), "SELECT COUNT(*) FROM security_policy_bindings WHERE rule_caddy_id=?", req.RuleCaddyID).Scan(&siblingCount); err != nil {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
			return
		}
		if siblingCount >= maxBindingsPerRule {
			c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.rulePolicyBindLimitReached", maxBindingsPerRule))
			return
		}
	}
	// v2.2.0 多策略绑定：POST bind 改为 additive——仅 INSERT OR IGNORE，不再
	// 清空 rule 的兄弟绑定；全量替换走 PUT /security/rules/:caddy_id/policies。
	// INSERT OR IGNORE 保留幂等（重复绑定同一 (rule,policy) 不报错、不重复行）。
	// 绑定顺序（2026-11 约定）：additive 绑定追加到链末
	// （rank = 该规则现有 max(rank)+1；rank=0 遗留行按 0 参与——旧语义下它
	// 本就排在全部显式 rank 之前）。
	if _, err := tx.ExecContext(caddyWriteCtx(c), "INSERT OR IGNORE INTO security_policy_bindings (rule_caddy_id, policy_id, rank) SELECT ?, ?, COALESCE(MAX(rank),0)+1 FROM security_policy_bindings WHERE rule_caddy_id=?", req.RuleCaddyID, policyID, req.RuleCaddyID); err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	h.finishTxApply(c, tx, txApplyFinish{
		Resource: "安全策略", AuditAction: "更新",
		AuditDetail: fmt.Sprintf("绑定规则 %s 到策略 #%s", req.RuleCaddyID, policyID),
		Notify:      &notify.Event{Type: notify.EvtPolicyChanged, Fields: map[string]string{"1": c.GetString("username"), "2": "绑定了规则", "3": fmt.Sprintf("#%s 绑定规则 %s", policyID, req.RuleCaddyID)}},
		SuccessMsg:  apimsg.T("security.rulePolicyBound"),
		MessageKey:  "security.rulePolicyBound",
	})
}

// SetRuleSecurityPolicies（v2.2.0）：PUT /security/rules/:caddy_id/policies
// 原子替换一规则的全部策略绑定。校验与替换核心在 setRulePoliciesInTx
// （与批量端点 /security/rules/policies/batch 同源——单实现）。
func (h *Handlers) SetRuleSecurityPolicies(c *gin.Context) {
	if rejectWriteDuringImport(c, "backup.importInProgressSecurityPolicyBinding") {
		return
	}
	ruleCaddyID := c.Param("caddy_id")
	var req struct {
		PolicyIDs []int `json:"policy_ids"`
	}
	if !guardConfiguredJSONBody(c) {
		return
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "common.invalidRequestParams"))
		return
	}
	h.caddyOpMu.Lock()
	defer h.caddyOpMu.Unlock()
	tx, err := beginCaddyWriteTx(c)
	if err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	defer tx.Rollback()
	// 审计串与写入共用同一归一集合——此前审计用原始
	// req.PolicyIDs（重复项保留），提交 [1,1,2] 时审计记 [1,1,2] 而库内为
	// [1,2]，取证时无法从审计还原最终绑定集。
	policyIDs := normalizePolicyIDs(req.PolicyIDs)
	target, targetErr := loadRuleBindingTarget(caddyWriteCtx(c), tx, ruleCaddyID)
	if targetErr != nil {
		c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "security.policyBindingsReadWriteFailed"))
		return
	}
	// 托管策略解绑门（原子替换）：现有托管绑定不在提交集内即拒绝；托管项保留
	// 在提交集内的替换不是解绑，放行。
	if scenarioKey, managedID, hit, gateErr := scenarioUnbindTargetTx(caddyWriteCtx(c), tx, []string{ruleCaddyID}, policyIDs); gateErr != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", gateErr))
		return
	} else if hit {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(http.StatusBadRequest, "security.scenarioPolicyLocked", scenarioKey, managedID))
		return
	}
	conflict, hstsTLSConflict, gateErr := responseHeaderRuleReplacementGate(caddyWriteCtx(c), tx, ruleCaddyID, target, policyIDs)
	if gateErr != nil {
		c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "security.policyBindingsReadWriteFailed"))
		return
	}
	if conflict != nil {
		writeResponseHeaderBindingConflict(c, conflict)
		return
	}
	if hstsTLSConflict {
		writeResponseHeaderHSTSTLSError(c, ruleCaddyID)
		return
	}
	if msg, rej, err := setRulePoliciesInTx(caddyWriteCtx(c), tx, ruleCaddyID, policyIDs); err != nil {
		// DB 故障（锁/IO）映射 500 而非 400 裸串外泄。
		c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "security.policyBindingsReadWriteFailed"))
		return
	} else if rej != nil {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(http.StatusBadRequest, "security.tcpPolicyCapabilityUnsupported", rej.PolicyName, rej.PolicyID))
		return
	} else if msg != "" {
		c.JSON(http.StatusBadRequest, models.APIResponse{Code: 400, Message: msg})
		return
	}
	idStrs := make([]string, len(policyIDs))
	for i, id := range policyIDs {
		idStrs[i] = strconv.Itoa(id)
	}
	summary := strings.Join(idStrs, ",")
	if summary == "" {
		summary = "全部解除"
	}
	h.finishTxApply(c, tx, txApplyFinish{
		Resource: "安全策略", AuditAction: "更新",
		AuditDetail: fmt.Sprintf("设置规则 %s 的安全策略为 [%s]", ruleCaddyID, summary),
		Notify:      &notify.Event{Type: notify.EvtPolicyChanged, Fields: map[string]string{"1": c.GetString("username"), "2": "设置了规则绑定", "3": fmt.Sprintf("规则 %s 绑定集", ruleCaddyID)}},
		SuccessMsg:  apimsg.T("security.rulePolicyUpdated"),
		MessageKey:  "security.rulePolicyUpdated",
	})
}

// normalizePolicyIDs 策略 ID 去重（保序）单实现
// 绑定上限判定、存在性校验、写入与审计串必须共用归一后集合——上限按原始长度
// 判定会让 [1,1,…] 重复项被误判超限，审计按原始数组判定则与库内终态分叉。
func normalizePolicyIDs(ids []int) []int {
	seen := make(map[int]struct{}, len(ids))
	unique := make([]int, 0, len(ids))
	for _, id := range ids {
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		unique = append(unique, id)
	}
	return unique
}

// ruleBindingTarget 是「规则能否承载安全链绑定」的判定结论（单源判定，
// 呈现口径留在各入口）。
type ruleBindingTarget struct {
	exists    bool
	protocol  string
	http      bool // protocol == "http"：安全链（WAF/ACL/CC 防护）只挂在 HTTP 路由上
	enableTLS bool
}

// loadRuleBindingTarget 读取规则绑定目标的存在性与协议（lb_rules 单行）：
// SetRuleSecurityPolicies / BindRuleToPolicy / BulkUpdatePolicyBindings /
// BatchBindSecurityPolicies 四个入口共用同一判定。呈现差异（400 文案 vs
// skipped 分项、unbind 对不存在规则的幂等放行）留在调用方。
func loadRuleBindingTarget(ctx context.Context, tx *sql.Tx, ruleCaddyID string) (ruleBindingTarget, error) {
	var exists int
	var protocol string
	var enableTLS bool
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*), COALESCE(MAX(protocol),''), COALESCE(MAX(enable_tls),0) FROM lb_rules WHERE caddy_id=?", ruleCaddyID).Scan(&exists, &protocol, &enableTLS); err != nil {
		return ruleBindingTarget{}, err
	}
	return ruleBindingTarget{exists: exists > 0, protocol: protocol, http: protocol == "http", enableTLS: enableTLS}, nil
}

type responseHeaderBindingInfo struct {
	RuleCaddyID        string `json:"rule_caddy_id"`
	ExistingPolicyID   int    `json:"existing_policy_id"`
	ExistingPolicyName string `json:"existing_policy_name"`
}

// responseHeaderPolicySelection 返回提交集中的响应策略数量、首条身份与 HSTS 状态。
func responseHeaderPolicySelection(ctx context.Context, tx *sql.Tx, policyIDs []int) (int, bool, responseHeaderBindingInfo, error) {
	uniqueIDs := normalizePolicyIDs(policyIDs)
	if len(uniqueIDs) == 0 {
		return 0, false, responseHeaderBindingInfo{}, nil
	}
	placeholders := make([]string, len(uniqueIDs))
	args := make([]any, len(uniqueIDs))
	for i, id := range uniqueIDs {
		placeholders[i] = "?"
		args[i] = id
	}
	rows, err := tx.QueryContext(ctx, "SELECT id,name,COALESCE(response_headers_hsts_enabled,0) FROM security_policies WHERE policy_type=? AND id IN ("+strings.Join(placeholders, ",")+") ORDER BY id", append([]any{models.PolicyTypeResponseHeaders}, args...)...)
	if err != nil {
		return 0, false, responseHeaderBindingInfo{}, err
	}
	defer rows.Close()
	count := 0
	hsts := false
	first := responseHeaderBindingInfo{}
	for rows.Next() {
		var id int
		var name string
		var enabled bool
		if err := rows.Scan(&id, &name, &enabled); err != nil {
			return 0, false, responseHeaderBindingInfo{}, err
		}
		if count == 0 {
			first.ExistingPolicyID, first.ExistingPolicyName = id, name
		}
		count++
		hsts = hsts || enabled
	}
	return count, hsts, first, rows.Err()
}

func existingResponseHeaderBinding(ctx context.Context, tx *sql.Tx, ruleCaddyID string, excludePolicyID int) (*responseHeaderBindingInfo, error) {
	var info responseHeaderBindingInfo
	err := tx.QueryRowContext(ctx, `SELECT b.rule_caddy_id,p.id,p.name FROM security_policy_bindings b
		JOIN security_policies p ON p.id=b.policy_id
		WHERE b.rule_caddy_id=? AND p.policy_type=? AND p.id != ? ORDER BY p.id LIMIT 1`, ruleCaddyID, models.PolicyTypeResponseHeaders, excludePolicyID).
		Scan(&info.RuleCaddyID, &info.ExistingPolicyID, &info.ExistingPolicyName)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &info, nil
}

func writeResponseHeaderBindingConflict(c *gin.Context, info *responseHeaderBindingInfo) {
	if info == nil {
		return
	}
	c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.responseHeadersPolicyConflict", info.RuleCaddyID, info.ExistingPolicyID, info.ExistingPolicyName).WithData(info))
}

func writeResponseHeaderHSTSTLSError(c *gin.Context, ruleCaddyID string) {
	c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.responseHeadersHSTSTLSRequired", ruleCaddyID))
}

func responseHeaderPolicyUpdateGate(ctx context.Context, tx *sql.Tx, policyID string, values models.ResponseHeaderPolicyValues) (*responseHeaderBindingInfo, string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT b.rule_caddy_id,COALESCE(r.enable_tls,0) FROM security_policy_bindings b
		LEFT JOIN lb_rules r ON r.caddy_id=b.rule_caddy_id WHERE b.policy_id=? ORDER BY b.rule_caddy_id`, policyID)
	if err != nil {
		return nil, "", err
	}
	type boundTarget struct {
		ruleCaddyID string
		enableTLS   bool
	}
	targets := []boundTarget{}
	for rows.Next() {
		var target boundTarget
		if err := rows.Scan(&target.ruleCaddyID, &target.enableTLS); err != nil {
			rows.Close()
			return nil, "", err
		}
		targets = append(targets, target)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, "", err
	}
	if err := rows.Close(); err != nil {
		return nil, "", err
	}
	parsedPolicyID, _ := strconv.Atoi(policyID)
	// 冲突检测单查询收敛（原「每条绑定规则一次点查」是 N+1：B 条绑定时每轮门
	// 1+B 次查询，两轮门共 2(B+1) 次，全部在全局写锁内的写事务上）。两轮门
	// 本身是终态重推断后的有意复核，保留；这里只把点查收敛为一次自联集合查询，
	// 查询数不再随绑定数线性增长。排序（规则 id、策略 id）与逐规则点查的
	// 「首个违规目标 × 该目标最低冲突策略」选择完全一致。
	var info responseHeaderBindingInfo
	err = tx.QueryRowContext(ctx, `SELECT b2.rule_caddy_id, p.id, p.name
		FROM security_policy_bindings b1
		JOIN security_policy_bindings b2 ON b2.rule_caddy_id=b1.rule_caddy_id AND b2.policy_id<>b1.policy_id
		JOIN security_policies p ON p.id=b2.policy_id
		WHERE b1.policy_id=? AND p.policy_type=?
		ORDER BY b2.rule_caddy_id, p.id
		LIMIT 1`, parsedPolicyID, models.PolicyTypeResponseHeaders).
		Scan(&info.RuleCaddyID, &info.ExistingPolicyID, &info.ExistingPolicyName)
	if errors.Is(err, sql.ErrNoRows) {
		info = responseHeaderBindingInfo{}
	} else if err != nil {
		return nil, "", err
	}
	// 与逐规则点查同优先序：按绑定序（rule_caddy_id 升序）遍历目标，命中
	// 冲突的目标优先于其后目标的 HSTS/TLS 违规；同一目标冲突先于 HSTS。
	for _, target := range targets {
		if info.RuleCaddyID == target.ruleCaddyID {
			return &info, "", nil
		}
		if values.Headers.HSTSEnabled == 1 && !target.enableTLS {
			return nil, target.ruleCaddyID, nil
		}
	}
	return nil, "", nil
}

// responseHeaderRuleReplacementGate 校验规则侧原子替换：提交集至多一条响应策略；
// 已删除的旧响应绑定不参与冲突，HSTS 仍要求目标规则 TLS。
func responseHeaderRuleReplacementGate(ctx context.Context, tx *sql.Tx, ruleCaddyID string, target ruleBindingTarget, policyIDs []int) (*responseHeaderBindingInfo, bool, error) {
	count, hsts, first, err := responseHeaderPolicySelection(ctx, tx, policyIDs)
	if err != nil || count == 0 {
		return nil, false, err
	}
	first.RuleCaddyID = ruleCaddyID
	if count > 1 {
		return &first, false, nil
	}
	return nil, hsts && target.http && !target.enableTLS, nil
}

// tcpBindingRejection TCP 绑定能力门的拒绝事实（取首个违规策略，确定性=id
// 升序）。信封路径（bind / PUT 规则绑定）以稳定键 + 参数装配 400；分项
// reason 路径（bulk / batch-bind / 拆分重映射）用 message() 渲染同一单源
// 文案，不各自维护第二份中文副本。
type tcpBindingRejection struct {
	PolicyName string
	PolicyID   int
}

func (r *tcpBindingRejection) message() string {
	return apimsg.Tf("security.tcpPolicyCapabilityUnsupported", r.PolicyName, r.PolicyID)
}

// tcpSecurityBindingGate 是 TCP 规则绑定的能力门单源（契约 C4）：TCP 渲染链
// 只消费阶段 0/1 特征（信任/IP ACL/黑名单/GeoIP，buildTCPSecurityRoutes），
// 含 G2（CC 防护）/G3（WAF）/响应安全头特征的策略绑定 TCP 即「UI 宣称受保护、
// 运行态零强制」——整族 400 拒绝（拒绝事实按策略名/ID 点名，稳定键
// security.tcpPolicyCapabilityUnsupported，展示文案归前端词条）。在调用方
// 事务视图内整行装载（securityPolicySelectColumns + scanSecurityPolicy 单源）
// 并按 models.PolicyTypeFeatures 判组。返回 nil=放行；非 nil=拒绝事实；
// err=数据库错误（调用方映射 500）。HTTP 规则不走本门（策略族全量合法）。
func tcpSecurityBindingGate(ctx context.Context, tx *sql.Tx, policyIDs []int) (*tcpBindingRejection, error) {
	uniqueIDs := normalizePolicyIDs(policyIDs)
	if len(uniqueIDs) == 0 {
		return nil, nil
	}
	const chunkLimit = 500 // 32766 绑定变量上限分块（与 validateIPListRefsExistence 同型）
	for start := 0; start < len(uniqueIDs); start += chunkLimit {
		end := start + chunkLimit
		if end > len(uniqueIDs) {
			end = len(uniqueIDs)
		}
		chunk := uniqueIDs[start:end]
		placeholders := make([]string, len(chunk))
		args := make([]interface{}, len(chunk))
		for i, id := range chunk {
			placeholders[i] = "?"
			args[i] = id
		}
		rows, err := tx.QueryContext(ctx, "SELECT "+securityPolicySelectColumns+" FROM security_policies WHERE id IN ("+strings.Join(placeholders, ",")+") ORDER BY id", args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var p models.SecurityPolicy
			if scanErr := scanSecurityPolicy(rows, &p); scanErr != nil {
				rows.Close()
				return nil, scanErr
			}
			fs := models.PolicyTypeFeatures(&p)
			if fs.G2 || fs.G3 || fs.GResponse || p.PolicyType == models.PolicyTypeResponseHeaders {
				rows.Close()
				return &tcpBindingRejection{PolicyName: p.Name, PolicyID: p.ID}, nil
			}
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, err
		}
		rows.Close()
	}
	return nil, nil
}

// pruneTCPUnsupportedBindings 是「TCP 规则上 L4 不支持绑定」清理的 handlers
// 侧单源包装（SQL 字面量=db.TCPRuleUnsupportedBindingPruneSQL，与启动迁移/
// 导入事务/终态收口族共用同一份谓词）。返回删除条数；计数读失败按 0 计并
// WARN（DELETE 已成功，错误不得独吞——与悬挂绑定清理同口径）。
func pruneTCPUnsupportedBindings(ctx context.Context, tx *sql.Tx) (int64, error) {
	result, err := tx.ExecContext(ctx, db.TCPRuleUnsupportedBindingPruneSQL)
	if err != nil {
		return 0, fmt.Errorf("清理 TCP 规则 L4 不支持的安全策略绑定失败: %w", err)
	}
	dropped, countErr := result.RowsAffected()
	if countErr != nil {
		services.Logf("warn", "清理 TCP 规则 L4 不支持的安全策略绑定：读取影响行数失败（按 0 计，清理动作已成功）: %v", countErr)
		return 0, nil
	}
	return dropped, nil
}

// tcpUnsupportedBoundRuleIDs 返回将被 pruneTCPUnsupportedBindings 清理的绑定所属
// TCP 规则（caddy_id 去重升序，与清理语句同一份谓词）。策略更新的主体不是规则：
// 清理前先取清单写进审计——清理后绑定行已不在，事后无从追查是哪些规则失去了防护。
func tcpUnsupportedBoundRuleIDs(ctx context.Context, tx *sql.Tx) ([]string, error) {
	rows, err := tx.QueryContext(ctx, db.TCPRuleUnsupportedBindingRuleIDsSQL)
	if err != nil {
		return nil, fmt.Errorf("查询待清理的 TCP 规则绑定失败: %w", err)
	}
	defer rows.Close()
	ids := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// formatAuditRuleIDList 审计点名的规则清单：最多 20 条（与迁移审计
// formatMigrationRuleIDs 同上限，避免单条审计明细失控），超出只点名前 20 条并写
// 总数；空清单返回空串（调用方不拼「规则：」引导词）。
func formatAuditRuleIDList(ids []string) string {
	const maxListed = 20
	if len(ids) == 0 {
		return ""
	}
	if len(ids) <= maxListed {
		return strings.Join(ids, "、")
	}
	return fmt.Sprintf("%s 等 %d 条", strings.Join(ids[:maxListed], "、"), len(ids))
}

// bindingCountExcluding 统计单规则上「除 excludePolicyID 之外」的绑定数——
// 绑定上限判定与拆分重映射的合并判定单源（合并后是否超 maxBindingsPerRule）。
func bindingCountExcluding(ctx context.Context, tx *sql.Tx, ruleCaddyID string, excludePolicyID int) (int, error) {
	var count int
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM security_policy_bindings WHERE rule_caddy_id=? AND policy_id != ?", ruleCaddyID, excludePolicyID).Scan(&count); err != nil {
		return 0, err
	}
	return count, nil
}

// bindingCountsExcluding 是 bindingCountExcluding 的批量形态（策略侧批量绑定
// 一次取回 N 条规则的排他绑定数，避免逐规则往返）。
func bindingCountsExcluding(ctx context.Context, tx *sql.Tx, ruleCaddyIDs []string, excludePolicyID int) (map[string]int, error) {
	counts := make(map[string]int, len(ruleCaddyIDs))
	if len(ruleCaddyIDs) == 0 {
		return counts, nil
	}
	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(ruleCaddyIDs)), ",")
	args := make([]any, 0, len(ruleCaddyIDs)+1)
	for _, id := range ruleCaddyIDs {
		args = append(args, id)
	}
	args = append(args, excludePolicyID)
	rows, err := tx.QueryContext(ctx, "SELECT rule_caddy_id, COUNT(*) FROM security_policy_bindings WHERE rule_caddy_id IN ("+placeholders+") AND policy_id != ? GROUP BY rule_caddy_id", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var ruleCaddyID string
		var count int
		if err := rows.Scan(&ruleCaddyID, &count); err != nil {
			return nil, err
		}
		counts[ruleCaddyID] = count
	}
	return counts, rows.Err()
}

// setRulePoliciesInTx 校验并原子替换单规则的策略绑定集（DELETE+按去重序
// INSERT OR IGNORE），供单条端点 SetRuleSecurityPolicies 使用
// 单实现）。返回 (userMsg, tcpRej, err)：err 非 nil=数据库错误（调用方映射
// 500「读取/写入策略绑定失败」，不得把 DB 故障裸串当 400 外泄）；tcpRej
// 非 nil=TCP 绑定能力门拒绝（调用方以稳定键 + 参数装配 400）；userMsg
// 非空=面向用户的 400 校验消息。
// 校验族：规则存在且 HTTP、去重后 ≤maxBindingsPerRule、策略全部存在、
// 不含 mixed、stage2 至多一条。
func setRulePoliciesInTx(ctx context.Context, tx *sql.Tx, ruleCaddyID string, policyIDs []int) (string, *tcpBindingRejection, error) {
	// 上限判定须先去重：[1,1,2,3,4,5] 为 5 条唯一策略，不得因原始数组
	// 长度 6 误判超限。去重同时避免同一 id 重复计数导致存在性校验误判
	// （INSERT OR IGNORE 本来就会去重，但 COUNT 必须与去重后的集合对齐）。
	uniqueIDs := normalizePolicyIDs(policyIDs)
	if len(uniqueIDs) > maxBindingsPerRule {
		return fmt.Sprintf("最多绑定 %d 条策略", maxBindingsPerRule), nil, nil
	}
	// 与 BindRuleToPolicy 同事务口径：存在性校验 + DELETE + 有序 INSERT 同事务，
	// 写锁由 _txlock=immediate 在 BEGIN 处获取，避免校验与写入之间规则/策略被
	// 并发删除产生悬挂绑定。
	target, err := loadRuleBindingTarget(ctx, tx, ruleCaddyID)
	if err != nil {
		return "", nil, err
	}
	if !target.exists {
		return "规则不存在", nil, nil
	}
	if !target.http {
		// L4 阶段 0/1（契约 C4）：TCP 绑定走能力门（G2/G3/响应安全头特征拒绝）。
		// 门通过后必须继续走到下方共享写入段——提前 return 会让绑定静默
		// 丢失却返回 200（端到端实证实锤的 P0，修复含回归测试）。
		if rej, gateErr := tcpSecurityBindingGate(ctx, tx, uniqueIDs); gateErr != nil {
			return "", nil, gateErr
		} else if rej != nil {
			return "", rej, nil
		}
	}
	if len(uniqueIDs) > 0 {
		placeholders := make([]string, len(uniqueIDs))
		args := make([]interface{}, len(uniqueIDs))
		for i, id := range uniqueIDs {
			placeholders[i] = "?"
			args[i] = id
		}
		var found int
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM security_policies WHERE id IN ("+strings.Join(placeholders, ",")+")", args...).Scan(&found); err != nil {
			return "", nil, err
		}
		if found != len(uniqueIDs) {
			return "部分策略不存在", nil, nil
		}
	}
	// 混合策略仅可更新迁移（同上约定）：绑定集含 mixed 即拒绝（历史
	// 共用 rejectMixedPolicies）。
	if msg, err := rejectMixedPolicies(ctx, tx, uniqueIDs); err != nil {
		return "", nil, err
	} else if msg != nil {
		return *msg, nil, nil
	}
	// CC 防护策略唯一绑定：提交集含 ≥2 条 stage2 即拒绝（存量多条绑定不受影响，
	// 收敛后提交即可）。
	if len(uniqueIDs) > 0 {
		stage2Count, err := countStage2Policies(tx, ctx, uniqueIDs)
		if err != nil {
			return "", nil, err
		}
		if stage2Count > 1 {
			return "每条规则最多绑定一条 CC 防护策略，请从提交集中移除多余的 CC 防护策略", nil, nil
		}
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM security_policy_bindings WHERE rule_caddy_id=?", ruleCaddyID); err != nil {
		return "", nil, err
	}
	// 绑定顺序（2026-11 约定）：PUT 提交序即执行序——rank = 请求序 1..N。
	// 读路径一致按 (rank ASC, policy_id ASC) 排序；请求序成为唯一执行序载体。
	for ordinal, id := range uniqueIDs {
		if _, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO security_policy_bindings (rule_caddy_id, policy_id, rank) VALUES (?, ?, ?)", ruleCaddyID, id, ordinal+1); err != nil {
			return "", nil, err
		}
	}
	return "", nil, nil
}

// normalizeRuleIDs 归一规则 id 列表：TrimSpace + 去重 + 丢弃空串（历史
// bulk 绑定端点的 bind/unbind 列表经此归一后再进入校验与写入——
// 空白/重复 id 不得逐字进入 SQL 或审计计数。
func normalizeRuleIDs(ids []string) []string {
	if len(ids) == 0 {
		return nil
	}
	out := make([]string, 0, len(ids))
	seen := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	return out
}

// maxBulkBindings 面板批量绑定端点单次可提交的绑定条数上限；云端 bind_all_sites
// 适配层（cloud_sync.go）按同一上限分批——单一事实源，两处不得各写一份。
const maxBulkBindings = 100

// BulkUpdatePolicyBindings（约定）：POST /security/policies/:id/bindings/bulk
// {"bind":["lb_a"],"unbind":["lb_c"]}——「策略保存/绑定规则弹框（策略模式）」
// 前端此前逐规则调 bind/unbind 单条端点，每条独立全链渲染+validate+/load
// （N×~500ms，后端配置锁串行化）。单事务批量增删**本策略**的绑定行，不触碰
// 兄弟绑定（并发安全语义：additive/精确删除），全程恰好一次
// finishTxApply（单渲染）。任一规则校验失败=400 整体拒绝且事务回滚；
// bind+unbind 合计上限 100；幂等（重复 bind/未绑定的 unbind 均无害）。
// bind 侧与单条 bind/batch-bind 端点同源两道规则级门：maxBindingsPerRule 上限、
// stage2 唯一绑定。
func (h *Handlers) BulkUpdatePolicyBindings(c *gin.Context) {
	if rejectWriteDuringImport(c, "backup.importInProgressSecurityPolicyBinding") {
		return
	}
	policyID, err := strconv.Atoi(c.Param("id"))
	if err != nil || policyID <= 0 {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.invalidPolicyId"))
		return
	}
	var req struct {
		Bind   []string         `json:"bind"`
		Unbind []string         `json:"unbind"`
		Orders map[string][]int `json:"orders"`
	}
	if !guardConfiguredJSONBody(c) {
		return
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "common.invalidRequestParams"))
		return
	}
	h.caddyOpMu.Lock()
	defer h.caddyOpMu.Unlock()
	// 规则 id 归一（TrimSpace）+ 去重：空白/重复 id 不得进入
	// 校验与写入；去重后的集合同时作为两道规则级门与写入的输入。
	bindIDs := normalizeRuleIDs(req.Bind)
	unbindIDs := normalizeRuleIDs(req.Unbind)
	// 数量上限按**归一后**集合判定——同端点其余校验
	// （冲突检测、计数、规则级门）都用归一后集合；先按原始长度判定会让 101 个
	// 重复/空白项（归一后仅 1 条规则）被误拒。
	if len(bindIDs)+len(unbindIDs) > maxBulkBindings {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.bulkBindingUpdateTooManyRules", maxBulkBindings))
		return
	}
	// 禁止同一规则同时出现在 bind 与 unbind（语义冲突）。
	unbindSet := make(map[string]struct{}, len(unbindIDs))
	for _, id := range unbindIDs {
		unbindSet[id] = struct{}{}
	}
	for _, id := range bindIDs {
		if _, clash := unbindSet[id]; clash {
			c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.ruleInBothBindAndUnbind", id))
			return
		}
	}
	// orders（绑定顺序批量应用，2026-11 约定）：键与 bind/unbind 冲突同样
	// 400；规则数计入同一 maxBulkBindings 预算。键与 bind/unbind 同口径
	// TrimSpace 归一——取值必须遍历原 map（trim 后键回查原 map 对带空白键
	// 恒 miss，合法顺序被误判「序列为空」400）；trim 碰撞（"lb_x"/" lb_x "）
	// 按排序后首个原键取值（确定性，重复项语义同 normalizeRuleIDs 去重）。
	rawOrderKeys := make([]string, 0, len(req.Orders))
	for rule := range req.Orders {
		rawOrderKeys = append(rawOrderKeys, rule)
	}
	sort.Strings(rawOrderKeys)
	normalizedOrders := map[string][]int{}
	for _, raw := range rawOrderKeys {
		rule := strings.TrimSpace(raw)
		if rule == "" {
			continue
		}
		if _, dup := normalizedOrders[rule]; dup {
			continue
		}
		if _, clash := unbindSet[rule]; clash {
			c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.ruleInBothUnbindAndOrders", rule))
			return
		}
		for _, id := range bindIDs {
			if id == rule {
				c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.ruleInBothBindAndOrders", rule))
				return
			}
		}
		ids := normalizePolicyIDs(req.Orders[raw])
		if len(ids) == 0 {
			c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.rulePolicyOrderListEmpty", rule))
			return
		}
		if len(ids) > maxBindingsPerRule {
			c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.rulePolicyOrderListTooLong", rule, maxBindingsPerRule))
			return
		}
		normalizedOrders[rule] = ids
	}
	orderRules := make([]string, 0, len(normalizedOrders))
	for rule := range normalizedOrders {
		orderRules = append(orderRules, rule)
	}
	sort.Strings(orderRules)
	if len(bindIDs)+len(unbindIDs)+len(normalizedOrders) > maxBulkBindings {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.bulkBindingUpdateTooManyRules", maxBulkBindings))
		return
	}
	tx, err := beginCaddyWriteTx(c)
	if err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	defer tx.Rollback()
	// 策略存在性 + 类型（mixed 判定与 stage2 唯一门消费）+ 托管身份（解绑门消费）。
	var policyExists int
	var policyType string
	var policyScenarioKey string
	if err := tx.QueryRowContext(caddyWriteCtx(c), "SELECT COUNT(*), COALESCE(MAX(policy_type),''), COALESCE(MAX(scenario_key),'') FROM security_policies WHERE id=?", policyID).Scan(&policyExists, &policyType, &policyScenarioKey); err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	if policyExists == 0 {
		c.JSON(http.StatusNotFound, apimsg.Envelope(404, "security.policyNotFound"))
		return
	}
	// 托管策略解绑门（bind/orders 不移除绑定，不触发）：unbind 列表非空即拒绝。
	if len(unbindIDs) > 0 && rejectManagedScenarioPolicy(c, policyScenarioKey, strconv.Itoa(policyID), false) {
		return
	}
	if policyType == models.PolicyTypeResponseHeaders {
		_, hsts, _, selectionErr := responseHeaderPolicySelection(caddyWriteCtx(c), tx, []int{policyID})
		if selectionErr != nil {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", selectionErr))
			return
		}
		for _, ruleCaddyID := range bindIDs {
			target, targetErr := loadRuleBindingTarget(caddyWriteCtx(c), tx, ruleCaddyID)
			if targetErr != nil {
				c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", targetErr))
				return
			}
			if !target.http {
				continue
			}
			conflict, conflictErr := existingResponseHeaderBinding(caddyWriteCtx(c), tx, ruleCaddyID, policyID)
			if conflictErr != nil {
				c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", conflictErr))
				return
			}
			if conflict != nil {
				writeResponseHeaderBindingConflict(c, conflict)
				return
			}
			if hsts && !target.enableTLS {
				writeResponseHeaderHSTSTLSError(c, ruleCaddyID)
				return
			}
		}
	}
	// 混合策略仅可更新迁移（与单条 bind 端点同口径；历史 共用判定）。
	if msg, err := rejectMixedPolicies(caddyWriteCtx(c), tx, []int{policyID}); err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	} else if msg != nil {
		c.JSON(http.StatusBadRequest, models.APIResponse{Code: 400, Message: *msg})
		return
	}
	// bind 侧补齐单条 bind / batch-bind 端点同源的两道规则级
	// 门——(a) 该规则现有绑定数（不含本策略）≥maxBindingsPerRule；(b) 本策略为
	// stage2 且该规则已绑其他 stage2。批量化预取：一次 IN 查询取全部涉及规则的
	// 「不含本策略」绑定计数，本策略为 stage2 时再一次 IN 查询取「已含其他
	// stage2 绑定」的规则集合——避免逐规则 2N 次查询（bulk 上限 100 条）。
	bindCounts := map[string]int{}
	boundToPolicy := map[string]struct{}{}
	otherStage2Rules := map[string]struct{}{}
	if len(bindIDs) > 0 {
		placeholders := make([]string, len(bindIDs))
		args := make([]interface{}, 0, len(bindIDs)+1)
		for i, id := range bindIDs {
			placeholders[i] = "?"
			args = append(args, id)
		}
		args = append(args, policyID)
		// 已绑定本策略的规则集合：bind 上限门只对「新增绑定」生效——与单条
		// bind 端点同口径（已绑定即幂等 200）。存量超限规则（旧版本导入/历史
		// 数据，绑定数≥11）在 bulk 里重复提交本策略时不得 400，否则同批无关
		// 规则的变更也整体失败。
		boundRows, err := tx.QueryContext(caddyWriteCtx(c), "SELECT rule_caddy_id FROM security_policy_bindings WHERE rule_caddy_id IN ("+strings.Join(placeholders, ",")+") AND policy_id = ?", args...)
		if err != nil {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
			return
		}
		for boundRows.Next() {
			var rid string
			if err := boundRows.Scan(&rid); err != nil {
				boundRows.Close()
				c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
				return
			}
			boundToPolicy[rid] = struct{}{}
		}
		boundRows.Close()
		if err := boundRows.Err(); err != nil {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
			return
		}
		bindCounts, err = bindingCountsExcluding(caddyWriteCtx(c), tx, bindIDs, policyID)
		if err != nil {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
			return
		}
		if policyType == models.PolicyTypeStage2 {
			sibArgs := make([]interface{}, 0, len(bindIDs)+1)
			for _, id := range bindIDs {
				sibArgs = append(sibArgs, id)
			}
			sibArgs = append(sibArgs, policyID)
			sibRows, err := tx.QueryContext(caddyWriteCtx(c), "SELECT DISTINCT b.rule_caddy_id FROM security_policy_bindings b JOIN security_policies p ON p.id=b.policy_id WHERE b.rule_caddy_id IN ("+strings.Join(placeholders, ",")+") AND b.policy_id != ? AND p.policy_type='stage2'", sibArgs...)
			if err != nil {
				c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
				return
			}
			for sibRows.Next() {
				var rid string
				if err := sibRows.Scan(&rid); err != nil {
					sibRows.Close()
					c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
					return
				}
				otherStage2Rules[rid] = struct{}{}
			}
			sibRows.Close()
			if err := sibRows.Err(); err != nil {
				c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
				return
			}
		}
	}
	// 审计计数以「实变行数」（INSERT/DELETE affected 汇总）为准，而非请求原始
	// 长度——重复 bind / 未绑定 unbind 不产生变化即不计入。
	boundChanged, unboundChanged := 0, 0
	touchedRules := map[string]bool{}
	// 逐规则校验存在且 HTTP（单条 bind 端点同口径），并即时执行增删。返回
	// (userMsg, err)：DB 故障→500，校验失败→400。
	applyOne := func(ruleCaddyID string, bind bool) (string, error) {
		target, err := loadRuleBindingTarget(caddyWriteCtx(c), tx, ruleCaddyID)
		if err != nil {
			return "", err
		}
		if !target.exists {
			if !bind {
				// unbind 目标规则已不存在=目标态（无该绑定）已达成——幂等放行
				//（bind 目标不存在仍是错误：无法达成）。
				return "", nil
			}
			return "规则不存在: " + ruleCaddyID, nil
		}
		if bind && !target.http {
			// L4 阶段 0/1（契约 C4）：TCP 绑定走能力门；拒绝=分项 reason。
			if rej, gateErr := tcpSecurityBindingGate(caddyWriteCtx(c), tx, []int{policyID}); gateErr != nil {
				return "", gateErr
			} else if rej != nil {
				return ruleCaddyID + ": " + rej.message(), nil
			}
		}
		if bind {
			if _, already := boundToPolicy[ruleCaddyID]; !already && bindCounts[ruleCaddyID] >= maxBindingsPerRule {
				return fmt.Sprintf("%s: 最多绑定 %d 条策略", ruleCaddyID, maxBindingsPerRule), nil
			}
			if policyType == models.PolicyTypeStage2 {
				if _, has := otherStage2Rules[ruleCaddyID]; has {
					return ruleCaddyID + ": 每条规则最多绑定一条 CC 防护策略，请先解绑现有 CC 防护策略", nil
				}
			}
			// bulk 绑定追加到链末（与单条 bind 同口径）。
			res, err := tx.ExecContext(caddyWriteCtx(c), "INSERT OR IGNORE INTO security_policy_bindings (rule_caddy_id, policy_id, rank) SELECT ?, ?, COALESCE(MAX(rank),0)+1 FROM security_policy_bindings WHERE rule_caddy_id=?", ruleCaddyID, policyID, ruleCaddyID)
			if err != nil {
				return "", err
			}
			n, err := res.RowsAffected()
			if err != nil {
				return "", err
			}
			boundChanged += int(n)
			if n > 0 {
				touchedRules[ruleCaddyID] = true
			}
			return "", nil
		}
		res, err := tx.ExecContext(caddyWriteCtx(c), "DELETE FROM security_policy_bindings WHERE rule_caddy_id=? AND policy_id=?", ruleCaddyID, policyID)
		if err != nil {
			return "", err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return "", err
		}
		unboundChanged += int(n)
		if n > 0 {
			touchedRules[ruleCaddyID] = true
		}
		return "", nil
	}
	for _, ruleCaddyID := range bindIDs {
		msg, err := applyOne(ruleCaddyID, true)
		if err != nil {
			c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "security.policyBindingsReadWriteFailed"))
			return
		}
		if msg != "" {
			c.JSON(http.StatusBadRequest, models.APIResponse{Code: 400, Message: msg})
			return
		}
	}
	for _, ruleCaddyID := range unbindIDs {
		msg, err := applyOne(ruleCaddyID, false)
		if err != nil {
			c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "security.policyBindingsReadWriteFailed"))
			return
		}
		if msg != "" {
			c.JSON(http.StatusBadRequest, models.APIResponse{Code: 400, Message: msg})
			return
		}
	}
	// orders：按提交序整体重建各规则绑定（与 PUT /security/rules/:id/policies
	// 同语义同门：存在性/HTTP 能力门/上限/CC 防护唯一，setRulePoliciesInTx 单源）。
	// 顺序与现状一致 → unchanged（零写入，不推 cluster_version）；单规则校验
	// 失败进 skipped 不整体拒绝（FE 策略保存批量移动场景，坏规则不拖垮好规则）。
	orderedChanged, orderedUnchanged := 0, 0
	type skippedRule struct {
		RuleID string `json:"rule_id"`
		Reason string `json:"reason"`
	}
	skipped := make([]skippedRule, 0)
	// 顺序留痕：实际应用的规则×全量有序 policy 序列进入审计
	// 详情与响应 Data——单规则 PUT 端点一直全序留痕（「设置规则 X 的安全策略
	// 为 [..]」），bulk 此前只有计数，取证时无法还原各规则终态顺序。详情超长
	// 由 services 侧 auditDetailMaxBytes(4KiB) 单源净化截断护栏兜底。
	type appliedOrder struct {
		RuleID    string `json:"rule_id"`
		PolicyIDs []int  `json:"policy_ids"`
	}
	appliedOrders := make([]appliedOrder, 0, len(normalizedOrders))
	for _, ruleCaddyID := range orderRules {
		ids, ok := normalizedOrders[ruleCaddyID]
		if !ok {
			continue
		}
		current := make([]int, 0, len(ids))
		curRows, err := tx.QueryContext(caddyWriteCtx(c), "SELECT policy_id FROM security_policy_bindings WHERE rule_caddy_id=? ORDER BY rank ASC, policy_id ASC", ruleCaddyID)
		if err != nil {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
			return
		}
		for curRows.Next() {
			var pid int
			if err := curRows.Scan(&pid); err != nil {
				curRows.Close()
				c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
				return
			}
			current = append(current, pid)
		}
		curRows.Close()
		if err := curRows.Err(); err != nil {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
			return
		}
		sameOrder := len(current) == len(ids)
		if sameOrder {
			for i := range ids {
				if current[i] != ids[i] {
					sameOrder = false
					break
				}
			}
		}
		if sameOrder {
			orderedUnchanged++
			continue
		}
		// 托管策略解绑门（与单规则 PUT / 批量 replace 同源）：orders 全量序列省略
		// 该规则已绑托管策略属于托管解绑——该规则进 skipped 且不动其现有绑定，
		// 不随本批其他规则换序一并静默解绑。
		if scenarioKey, managedID, hit, gateErr := scenarioUnbindTargetTx(caddyWriteCtx(c), tx, []string{ruleCaddyID}, ids); gateErr != nil {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", gateErr))
			return
		} else if hit {
			skipped = append(skipped, skippedRule{ruleCaddyID, fmt.Sprintf("托管策略 #%d（场景 %s）不可通过省略解绑", managedID, scenarioKey)})
			continue
		}
		target, targetErr := loadRuleBindingTarget(caddyWriteCtx(c), tx, ruleCaddyID)
		if targetErr != nil {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", targetErr))
			return
		}
		conflict, hstsTLSConflict, gateErr := responseHeaderRuleReplacementGate(caddyWriteCtx(c), tx, ruleCaddyID, target, ids)
		if gateErr != nil {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", gateErr))
			return
		}
		if conflict != nil {
			skipped = append(skipped, skippedRule{ruleCaddyID, apimsg.Tf("security.responseHeadersPolicyConflict", conflict.RuleCaddyID, conflict.ExistingPolicyID, conflict.ExistingPolicyName)})
			continue
		}
		if hstsTLSConflict {
			skipped = append(skipped, skippedRule{ruleCaddyID, apimsg.Tf("security.responseHeadersHSTSTLSRequired", ruleCaddyID)})
			continue
		}
		msg, rej, err := setRulePoliciesInTx(caddyWriteCtx(c), tx, ruleCaddyID, ids)
		if err != nil {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
			return
		}
		if rej != nil {
			skipped = append(skipped, skippedRule{ruleCaddyID, rej.message()})
			continue
		}
		if msg != "" {
			skipped = append(skipped, skippedRule{ruleCaddyID, msg})
			continue
		}
		orderedChanged++
		touchedRules[ruleCaddyID] = true
		appliedOrders = append(appliedOrders, appliedOrder{RuleID: ruleCaddyID, PolicyIDs: ids})
	}
	auditDetail := fmt.Sprintf("策略 %d 批量更新绑定：绑定 %d 条、解绑 %d 条、顺序应用 %d 条（不变 %d 条，跳过 %d 条）",
		policyID, boundChanged, unboundChanged, orderedChanged, orderedUnchanged, len(skipped))
	if len(appliedOrders) > 0 {
		segments := make([]string, 0, len(appliedOrders))
		for _, applied := range appliedOrders {
			idStrs := make([]string, len(applied.PolicyIDs))
			for i, id := range applied.PolicyIDs {
				idStrs[i] = strconv.Itoa(id)
			}
			segments = append(segments, applied.RuleID+"→["+strings.Join(idStrs, ",")+"]")
		}
		auditDetail += "；顺序应用：" + strings.Join(segments, "; ")
	}
	bulkData := gin.H{
		"bound": boundChanged, "unbound": unboundChanged,
		"ordered": orderedChanged, "unchanged": orderedUnchanged,
		"skipped": skipped, "orders": appliedOrders,
	}
	// 进 skipped 的冲突规则若带请求前就存在的存量违规绑定，全量渲染不变量门
	// 会连坐整批；仅当全局违规全部落在本次未实改规则上时退化提交落库合法项，
	// 置「已保存未生效」横幅并返回 skipped 明细（本次实改规则违规仍整批回滚）。
	if len(touchedRules) > 0 {
		if globalErr := services.ValidateResponseHeaderBindingInvariants(tx, ""); globalErr != nil {
			untouchedOnly := true
			for rid := range touchedRules {
				if services.ValidateResponseHeaderBindingInvariants(tx, rid) != nil {
					untouchedOnly = false
					break
				}
			}
			if untouchedOnly {
				if err := commitTx(tx); err != nil {
					recovery := h.recoverCommittedViewAfterCommitFailure(tx)
					h.recordPostCommitRestoreFailure(commitSaveFailedSubject, err, recovery.runtime, recovery.db)
					joined := errors.Join(err, recovery.err())
					recordAudit(c, "更新失败", "安全策略", services.FormatAuditDetail(services.AuditTextPart("audit.commitUncertain"), services.AuditRawPart(services.RedactCaddyAdminEndpoint(joined.Error())), services.AuditResultPart("failure")))
					c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "common.commitResultUncertainWithDetail", services.RedactCaddyAdminEndpoint(joined.Error())))
					return
				}
				h.recordCaddyApplySavedNotLive(globalErr)
				recordAudit(c, "更新", "安全策略", services.AuditRawDetail(auditDetail))
				c.JSON(http.StatusOK, apimsg.Envelope(0, "security.savedButCaddyApplyFailed", apimsg.T("security.policyBindingsBulkUpdated"), services.RedactCaddyAdminEndpoint(globalErr.Error())).WithData(bulkData))
				return
			}
		}
	}
	h.finishTxApply(c, tx, txApplyFinish{
		Resource: "安全策略", AuditAction: "更新",
		AuditDetail: auditDetail,
		SuccessMsg:  apimsg.T("security.policyBindingsBulkUpdated"),
		MessageKey:  "security.policyBindingsBulkUpdated",
		Data:        bulkData,
	})
}

// BatchBindSecurityPolicies 批量绑定安全策略（规则列表多选浮动操作条）：
// {rule_ids:[], policy_ids:[], mode:"merge"|"replace"}。单事务：策略存在性
// 一次校验；逐规则存在（否则进 skipped+reason；TCP 规则走绑定能力门，
// 含 CC 防护/WAF 特征的策略进 skipped）；merge=现有
// ∪请求去重后不超 maxBindingsPerRule（超限进 skipped）、replace=直接采用请求集
// （同上限）；逐规则
// DELETE（replace 或绑定变化时）+INSERT OR IGNORE；全程一次 finishTxApply
// （单渲染——批量绑定的成本模型与逐条调 PUT /security/rules/:id/policies
// N 次渲染对齐）。响应 {bound:n, skipped:[{rule_id,reason}]}。
// 历史 rule_ids 归一后上限 maxBatchBindRules（100），超限 400
// 整体拒绝——同族 BulkUpdatePolicyBindings / batch-block-pages 均有上限。
func (h *Handlers) BatchBindSecurityPolicies(c *gin.Context) {
	if rejectWriteDuringImport(c, "backup.importInProgressSecurityPolicyBinding") {
		return
	}
	var req struct {
		RuleIDs   []string `json:"rule_ids"`
		PolicyIDs []int    `json:"policy_ids"`
		Mode      string   `json:"mode"`
	}
	if !guardConfiguredJSONBody(c) {
		return
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "common.invalidRequestParams"))
		return
	}
	h.caddyOpMu.Lock()
	defer h.caddyOpMu.Unlock()
	if req.Mode == "" {
		req.Mode = "merge"
	}
	if req.Mode != "merge" && req.Mode != "replace" {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.invalidBatchBindMode"))
		return
	}
	req.RuleIDs = normalizeRuleIDs(req.RuleIDs)
	if len(req.RuleIDs) == 0 {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "rule.idsRequired"))
		return
	}
	// 单次规则数上限与兄弟批量端点同口径（归一后计数）
	// ——无上限时数万条 rule_ids 会在写锁内逐规则查询/写入，阻塞全部主库配置写。
	if len(req.RuleIDs) > maxBatchBindRules {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.batchBindTooManyRules", maxBatchBindRules))
		return
	}
	// 去重后上限判定（同 SetRuleSecurityPolicies 的口径）
	uniqueIDs := normalizePolicyIDs(req.PolicyIDs)
	if len(uniqueIDs) > maxBindingsPerRule {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.rulePolicyBatchBindLimitReached", maxBindingsPerRule))
		return
	}
	tx, err := beginCaddyWriteTx(c)
	if err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	defer tx.Rollback()
	// 策略存在性一次校验（不全在→400 整体拒绝）
	if len(uniqueIDs) > 0 {
		placeholders := make([]string, len(uniqueIDs))
		args := make([]interface{}, len(uniqueIDs))
		for i, id := range uniqueIDs {
			placeholders[i] = "?"
			args[i] = id
		}
		var found int
		if err := tx.QueryRowContext(caddyWriteCtx(c), "SELECT COUNT(*) FROM security_policies WHERE id IN ("+strings.Join(placeholders, ",")+")", args...).Scan(&found); err != nil {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
			return
		}
		if found != len(uniqueIDs) {
			c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.somePoliciesNotFound"))
			return
		}
	}
	// 混合策略仅可更新迁移（同 SetRuleSecurityPolicies 约定）：批量绑定集含
	// mixed 即 400 整体拒绝（共用 rejectMixedPolicies）。
	if msg, err := rejectMixedPolicies(caddyWriteCtx(c), tx, uniqueIDs); err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	} else if msg != nil {
		c.JSON(http.StatusBadRequest, models.APIResponse{Code: 400, Message: *msg})
		return
	}
	// 托管策略解绑门（replace=全量替换会移除未提交的托管绑定，任一目标规则命中
	// 即整批拒绝；merge 合并后是现有绑定的超集，不存在解绑，不进入判定）。
	if req.Mode == "replace" {
		if scenarioKey, managedID, hit, gateErr := scenarioUnbindTargetTx(caddyWriteCtx(c), tx, req.RuleIDs, uniqueIDs); gateErr != nil {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", gateErr))
			return
		} else if hit {
			c.JSON(http.StatusBadRequest, apimsg.Envelope(http.StatusBadRequest, "security.scenarioPolicyLocked", scenarioKey, managedID))
			return
		}
	}
	// CC 防护策略唯一绑定：提交集含 ≥2 条 stage2 即 400（存量多条绑定不受影响，
	// 收敛后提交即可）。
	if len(uniqueIDs) > 0 {
		stage2Count, err := countStage2Policies(tx, caddyWriteCtx(c), uniqueIDs)
		if err != nil {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
			return
		}
		if stage2Count > 1 {
			c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.multipleCcPoliciesInBatchBind"))
			return
		}
	}
	type skippedRule struct {
		RuleID string `json:"rule_id"`
		Reason string `json:"reason"`
	}
	bound := 0
	unchanged := 0
	skipped := make([]skippedRule, 0)
	for _, ruleCaddyID := range req.RuleIDs {
		ruleCaddyID = strings.TrimSpace(ruleCaddyID)
		if ruleCaddyID == "" {
			continue
		}
		target, terr := loadRuleBindingTarget(caddyWriteCtx(c), tx, ruleCaddyID)
		if terr != nil {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", terr))
			return
		}
		if !target.exists {
			skipped = append(skipped, skippedRule{ruleCaddyID, "规则不存在"})
			continue
		}
		if !target.http {
			// L4 阶段 0/1（契约 C4）：TCP 绑定走能力门；拒绝进 skipped 分项
			//（与 split 重映射同文案同口径）。
			rej, terr := tcpSecurityBindingGate(caddyWriteCtx(c), tx, uniqueIDs)
			if terr != nil {
				c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", terr))
				return
			}
			if rej != nil {
				skipped = append(skipped, skippedRule{ruleCaddyID, rej.message()})
				continue
			}
		}

		existingRows, err := tx.QueryContext(caddyWriteCtx(c), "SELECT policy_id FROM security_policy_bindings WHERE rule_caddy_id=? ORDER BY rank, policy_id", ruleCaddyID)
		if err != nil {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
			return
		}
		var existing []int
		for existingRows.Next() {
			var pid int
			if err := existingRows.Scan(&pid); err != nil {
				existingRows.Close()
				c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
				return
			}
			existing = append(existing, pid)
		}
		// ⑬：迭代失败显式 500——漏查会把「部分
		// 读取（空 existing）」当成功继续 merge/写入，静默丢绑定差异。
		if err := existingRows.Err(); err != nil {
			existingRows.Close()
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
			return
		}
		existingRows.Close()
		final := uniqueIDs
		if req.Mode == "merge" {
			merged := make([]int, 0, len(existing)+len(uniqueIDs))
			mergeSeen := map[int]struct{}{}
			for _, id := range append(append([]int{}, existing...), uniqueIDs...) {
				if _, dup := mergeSeen[id]; dup {
					continue
				}
				mergeSeen[id] = struct{}{}
				merged = append(merged, id)
			}
			if len(merged) > maxBindingsPerRule {
				skipped = append(skipped, skippedRule{ruleCaddyID, fmt.Sprintf("合并后超过 %d 条策略上限", maxBindingsPerRule)})
				continue
			}
			final = merged
		}
		// CC 防护策略唯一绑定（merge 路径）：合并后单规则含 ≥2 条 stage2 → 该规则
		// 进 skipped（保持原绑定不动，与绑定上限同口径；replace 已由提交集门拦截）。
		if req.Mode == "merge" {
			stage2Count, err := countStage2Policies(tx, caddyWriteCtx(c), final)
			if err != nil {
				c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
				return
			}
			if stage2Count > 1 {
				skipped = append(skipped, skippedRule{ruleCaddyID, "每条规则最多绑定一条 CC 防护策略"})
				continue
			}
		}
		conflict, hstsTLSConflict, gateErr := responseHeaderRuleReplacementGate(caddyWriteCtx(c), tx, ruleCaddyID, target, final)
		if gateErr != nil {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", gateErr))
			return
		}
		if conflict != nil {
			writeResponseHeaderBindingConflict(c, conflict)
			return
		}
		if hstsTLSConflict {
			writeResponseHeaderHSTSTLSError(c, ruleCaddyID)
			return
		}
		// 绑定无变化（merge 幂等）时跳过写入；replace 恒重写（语义即全量替换）
		changed := req.Mode == "replace" || len(final) != len(existing)
		if !changed {
			for i, id := range final {
				if i >= len(existing) || existing[i] != id {
					changed = true
					break
				}
			}
		}
		if changed {
			if _, err := tx.ExecContext(caddyWriteCtx(c), "DELETE FROM security_policy_bindings WHERE rule_caddy_id=?", ruleCaddyID); err != nil {
				c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
				return
			}
			// replace=请求序、merge=现有秩优先+新项追加（final 顺序即合并序）；
			// rank 按 final 位置重编 1..N，保持同规则内稠密有序。
			for ordinal, id := range final {
				if _, err := tx.ExecContext(caddyWriteCtx(c), "INSERT OR IGNORE INTO security_policy_bindings (rule_caddy_id, policy_id, rank) VALUES (?, ?, ?)", ruleCaddyID, id, ordinal+1); err != nil {
					c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
					return
				}
			}
		}
		// bound 只计真实写入（DELETE+INSERT 发生）；幂等 merge（目标集与现
		// 绑定逐条一致）零写入计 unchanged——与同族 batch-block-pages 的
		// bound/unchanged 双计数口径一致，取证时区分真实变更与零写入。
		if changed {
			bound++
		} else {
			unchanged++
		}
	}
	idStrs := make([]string, len(uniqueIDs))
	for i, id := range uniqueIDs {
		idStrs[i] = strconv.Itoa(id)
	}
	h.finishTxApply(c, tx, txApplyFinish{
		Resource: "安全策略", AuditAction: "更新",
		AuditDetail: fmt.Sprintf("批量绑定安全策略 [%s]（%s）：成功 %d 条，不变 %d 条，跳过 %d 条", strings.Join(idStrs, ","), req.Mode, bound, unchanged, len(skipped)),
		Notify:      &notify.Event{Type: notify.EvtPolicyChanged, Fields: map[string]string{"1": c.GetString("username"), "2": "批量绑定了规则", "3": fmt.Sprintf("批量绑定 [%s]", strings.Join(idStrs, ","))}},
		SuccessMsg:  apimsg.T("security.bulkBindCompleted"),
		MessageKey:  "security.bulkBindCompleted",
		Data:        gin.H{"bound": bound, "unchanged": unchanged, "skipped": skipped},
	})
}

// splitChildSpec 是一次「混合策略拆分」要落库的单职子策略：阶段、名称与
// insertChild 写入的全部业务列（爬虫豁免列在构造时按阶段归一）。
type splitChildSpec struct {
	policyType       string
	name             string
	mode             string
	aclMode          string
	aclList          string
	aclEnabled       bool
	whitelist        json.RawMessage
	wlEnabled        bool
	blacklist        json.RawMessage
	crsGroups        string
	crsExcluded      string
	customRules      string
	blockPageID      int
	blockStatus      int
	blockResp        string
	geoCountries     json.RawMessage
	geoMode          string
	crawlerExempt    bool
	crawlerEngines   string
	wafResp          bool
	logBody          bool
	aclRefs          string
	wlRefs           string
	trustDetection   bool
	humanMode        string
	humanType        string
	humanTTL         int
	humanPaths       string
	ccEnabled        bool
	ccRPS            int
	ccWindow         int
	cc4xx            int
	ccMinRequests    int
	cc4xxCount       int
	ccSessionAnomaly bool
	ccUASession      int
	ccAction         string
	ccQueueWait      int
}

// splitChildIdentity 是子策略的可比较身份：落库列全集，仅排除操作者痕迹
// （updated_by）与时间戳。重试拆分时「配置完全一致」才允许复用既有子策略。
// 全部为标量，可直接用 == 比较（Slice/Map 字段不进身份）。字段集与
// securityPolicyInsertColumns 机械对齐（splitChildIdentityColumnFields +
// parity 守卫）——人机/CC 十字段曾缺席，管理员改过的 stage2 子策略被重试
// 拆分静默复用。
type splitChildIdentity struct {
	policyType       string
	name             string
	description      string
	mode             string
	anomalyThr       int
	aclMode          string
	aclList          string
	aclEnabled       bool
	whitelist        string
	wlEnabled        bool
	blacklist        string
	crsGroups        string
	crsExcluded      string
	customRules      string
	blockPageID      int
	blockStatus      int
	blockResp        string
	enabled          bool
	geoCountries     string
	geoMode          string
	crawlerExempt    bool
	crawlerEngines   string
	wafResp          bool
	logBody          bool
	aclRefs          string
	wlRefs           string
	trustDetection   bool
	humanMode        string
	humanType        string
	humanTTL         int
	humanPaths       string
	ccEnabled        bool
	ccRPS            int
	ccWindow         int
	cc4xx            int
	ccMinRequests    int
	cc4xxCount       int
	ccSessionAnomaly bool
	ccUASession      int
	ccAction         string
	ccQueueWait      int
}

// splitChildIdentityColumnFields 是 insert 列名 → splitChildIdentity 字段名的
// 唯一映射（parity 守卫的键源）。updated_by 是操作者痕迹，豁免不进身份。
var splitChildIdentityColumnFields = map[string]string{
	"name": "name", "description": "description", "mode": "mode", "anomaly_threshold": "anomalyThr",
	"ip_acl_mode": "aclMode", "ip_acl_list": "aclList", "ip_acl_enabled": "aclEnabled",
	"ip_whitelist": "whitelist", "ip_whitelist_enabled": "wlEnabled", "ip_blacklist": "blacklist",
	"crs_rule_groups": "crsGroups", "crs_excluded_rules": "crsExcluded", "custom_rules": "customRules",
	"block_page_id": "blockPageID", "block_status_code": "blockStatus", "enabled": "enabled",
	"geoip_countries": "geoCountries", "geoip_mode": "geoMode",
	"geoip_crawler_exempt": "crawlerExempt", "geoip_crawler_engines": "crawlerEngines",
	"waf_check_response": "wafResp", "log_request_body": "logBody",
	"ip_acl_list_refs": "aclRefs", "ip_whitelist_refs": "wlRefs",
	"policy_type": "policyType", "trust_detection": "trustDetection",
	"human_verify_mode": "humanMode", "human_verify_type": "humanType", "human_verify_ttl": "humanTTL", "human_exempt_paths": "humanPaths",
	"cc_detect_enabled": "ccEnabled", "cc_rps_limit": "ccRPS", "cc_rps_window": "ccWindow", "cc_4xx_ratio": "cc4xx",
	"cc_min_requests": "ccMinRequests", "cc_4xx_count": "cc4xxCount",
	"cc_session_anomaly": "ccSessionAnomaly", "cc_session_ua_threshold": "ccUASession",
	"cc_trigger_action": "ccAction", "cc_queue_wait_sec": "ccQueueWait",
	"block_response_mode": "blockResp",
}

// splitChildIdentityExemptColumns 不进身份的 insert 列（列名 → 理由）。
var splitChildIdentityExemptColumns = map[string]string{
	"updated_by": "操作者痕迹：重试拆分由不同操作者发起不得构成配置冲突",
	// 场景防护三列（批次 A）：仅显式写路径可携带显式值；mixed 存量行为
	// 补列默认值，拆分子策略恒写默认，不构成配置差异。
	"cc_path_rules": "mixed 存量行为补列默认值；拆分子策略恒写默认",
	"queue_config":  "mixed 存量行为补列默认值；拆分子策略恒写默认",
	"crs_direction": "mixed 存量行为补列默认值；拆分子策略恒写默认",
	"response_headers_x_content_type_options":  "含响应组件的 mixed 在拆分前显式拒绝；请求阶段子策略恒写零值",
	"response_headers_referrer_policy":         "含响应组件的 mixed 在拆分前显式拒绝；请求阶段子策略恒写零值",
	"response_headers_x_frame_options":         "含响应组件的 mixed 在拆分前显式拒绝；请求阶段子策略恒写零值",
	"response_headers_hsts_enabled":            "含响应组件的 mixed 在拆分前显式拒绝；请求阶段子策略恒写零值",
	"response_headers_hsts_max_age":            "含响应组件的 mixed 在拆分前显式拒绝；请求阶段子策略恒写零值",
	"response_headers_hsts_include_subdomains": "含响应组件的 mixed 在拆分前显式拒绝；请求阶段子策略恒写零值",
	"response_headers_csp_mode":                "含响应组件的 mixed 在拆分前显式拒绝；请求阶段子策略恒写零值",
	"response_headers_csp_value":               "含响应组件的 mixed 在拆分前显式拒绝；请求阶段子策略恒写零值",
	"response_headers_csp_template":            "含响应组件的 mixed 在拆分前显式拒绝；请求阶段子策略恒写零值",
	"response_headers_csp_config":              "含响应组件的 mixed 在拆分前显式拒绝；请求阶段子策略恒写零值",
}

// splitChildIdentityParityGaps 返回身份字段集相对 insert 列清单的缺口（空=通过）：
// insert 列未登记映射（新增列漏改身份）或映射指向不存在的字段即红。
func splitChildIdentityParityGaps(columns []string, identityType reflect.Type) []string {
	var gaps []string
	mapped := make(map[string]bool, len(columns))
	for _, column := range columns {
		if _, exempt := splitChildIdentityExemptColumns[column]; exempt {
			continue
		}
		field, ok := splitChildIdentityColumnFields[column]
		if !ok {
			gaps = append(gaps, "身份比较缺列 "+column+"（未登记 column→field 映射）")
			continue
		}
		if _, ok := identityType.FieldByName(field); !ok {
			gaps = append(gaps, "身份比较缺列 "+column+"（映射字段 "+field+" 不存在于 splitChildIdentity）")
			continue
		}
		mapped[field] = true
	}
	for i := 0; i < identityType.NumField(); i++ {
		name := identityType.Field(i).Name
		if !mapped[name] {
			gaps = append(gaps, "身份字段 "+name+" 不在 insert 列映射（残留/拼错）")
		}
	}
	sort.Strings(gaps)
	return gaps
}

// errSplitChildConflict 表示已存在同名同阶段但配置不同的策略：拆分必须显式
// 冲突而不是静默复用（否则会把管理员另行创建/改动过的策略纳入本次迁移）。
var errSplitChildConflict = errors.New("同名同阶段策略配置不一致")

func splitChildIdentityOfSpec(p *models.SecurityPolicy, spec splitChildSpec) splitChildIdentity {
	return splitChildIdentity{
		policyType: spec.policyType, name: spec.name,
		description: p.Description, mode: spec.mode, anomalyThr: p.AnomalyThreshold,
		aclMode: spec.aclMode, aclList: spec.aclList, aclEnabled: spec.aclEnabled,
		whitelist: string(spec.whitelist), wlEnabled: spec.wlEnabled, blacklist: string(spec.blacklist),
		crsGroups: spec.crsGroups, crsExcluded: spec.crsExcluded, customRules: spec.customRules,
		blockPageID: spec.blockPageID, blockStatus: spec.blockStatus, blockResp: spec.blockResp, enabled: p.Enabled,
		geoCountries: string(spec.geoCountries), geoMode: spec.geoMode,
		crawlerExempt: spec.crawlerExempt, crawlerEngines: spec.crawlerEngines,
		wafResp: spec.wafResp, logBody: spec.logBody,
		aclRefs: spec.aclRefs, wlRefs: spec.wlRefs, trustDetection: spec.trustDetection,
		humanMode: spec.humanMode, humanType: spec.humanType, humanTTL: spec.humanTTL, humanPaths: spec.humanPaths,
		ccEnabled: spec.ccEnabled, ccRPS: spec.ccRPS, ccWindow: spec.ccWindow, cc4xx: spec.cc4xx,
		ccSessionAnomaly: spec.ccSessionAnomaly, ccUASession: spec.ccUASession,
		ccAction: spec.ccAction, ccQueueWait: spec.ccQueueWait,
	}
}

func splitChildIdentityOfPolicy(stored *models.SecurityPolicy) splitChildIdentity {
	return splitChildIdentity{
		policyType: stored.PolicyType, name: stored.Name,
		description: stored.Description, mode: stored.Mode, anomalyThr: stored.AnomalyThreshold,
		aclMode: stored.IPACLMode, aclList: stored.IPACLList, aclEnabled: stored.IPACLEnabled,
		whitelist: string(stored.IPWhitelist), wlEnabled: stored.IPWhitelistEnabled, blacklist: string(stored.IPBlacklist),
		crsGroups: string(stored.CRSRuleGroups), crsExcluded: string(stored.CRSExcludedRules), customRules: string(stored.CustomRules),
		blockPageID: stored.BlockPageID, blockStatus: stored.BlockStatusCode, blockResp: normalizeBlockResponseMode(stored.BlockResponseMode), enabled: stored.Enabled,
		geoCountries: string(stored.GeoIPCountries), geoMode: stored.GeoIPMode,
		crawlerExempt: stored.GeoIPCrawlerExempt, crawlerEngines: string(stored.GeoIPCrawlerEngines),
		wafResp: stored.WAFCheckResponse, logBody: stored.LogRequestBody,
		aclRefs: stored.IPACLListRefs, wlRefs: stored.IPWhitelistRefs, trustDetection: stored.TrustDetection,
		humanMode: stored.HumanVerifyMode, humanType: stored.HumanVerifyType, humanTTL: stored.HumanVerifyTTL, humanPaths: string(stored.HumanExemptPaths),
		ccEnabled: stored.CCDetectEnabled, ccRPS: stored.CCRPSLimit, ccWindow: stored.CCRPSWindow, cc4xx: stored.CC4xxRatio,
		ccMinRequests: stored.CCMinRequests, cc4xxCount: stored.CC4xxCount,
		ccSessionAnomaly: stored.CCSessionAnomaly, ccUASession: stored.CCSessionUAThreshold,
		ccAction: stored.CCTriggerAction, ccQueueWait: stored.CCQueueWaitSec,
	}
}

// resolveSplitChild 查找首轮拆分已创建的同名同阶段子策略：配置完全一致则返回
// 其 ID（复用，不再插入），配置不一致返回 errSplitChildConflict，无同名行返回
// 0。查询用 List/Get 同一列投影（COALESCE 口径一致），身份比较覆盖 insertChild
// 写入的全部业务列。
func resolveSplitChild(ctx context.Context, tx *sql.Tx, p *models.SecurityPolicy, spec splitChildSpec) (int, error) {
	rows, err := tx.QueryContext(ctx, `SELECT `+securityPolicySelectColumns+` FROM security_policies WHERE name=? AND policy_type=? ORDER BY id`, spec.name, spec.policyType)
	if err != nil {
		return 0, fmt.Errorf("查询同名子策略: %w", err)
	}
	defer rows.Close()
	want := splitChildIdentityOfSpec(p, spec)
	conflict := false
	for rows.Next() {
		var stored models.SecurityPolicy
		if err := scanSecurityPolicy(rows, &stored); err != nil {
			return 0, fmt.Errorf("读取同名子策略: %w", err)
		}
		if splitChildIdentityOfPolicy(&stored) == want {
			return stored.ID, nil
		}
		conflict = true
	}
	if err := rows.Err(); err != nil {
		return 0, fmt.Errorf("遍历同名子策略: %w", err)
	}
	if conflict {
		return 0, errSplitChildConflict
	}
	return 0, nil
}

// SplitSecurityPolicy 混合策略一键拆分迁移（2026-09-20 约定）：仅 mixed
// 策略可用——按特征组生成「原名（阶段 N）」单职子策略（空组不生成；阶段 1/2/3
// 子策略继承拦截页与拦截状态码——2026-09-25 约定 stage2 可配拦截页），
// 全量重映射绑定（每条规则删原绑定+插全部子策略绑定；协议门
// loadRuleBindingTarget 判非 HTTP 规则/规则不存在的进 skipped、合并后超
// maxBindingsPerRule 上限的规则进 skipped
// 并保留原绑定），无 skipped 才删除原策略（仍有规则引用时保留并在响应
// 标记）。单事务一次
// finishTxApply（单渲染）。
func (h *Handlers) SplitSecurityPolicy(c *gin.Context) {
	if rejectWriteDuringImport(c, "backup.importInProgressSecurityPolicyWrite") {
		return
	}
	// 非规范数字 ID 家族门——SQLite INTEGER 亲和会让
	// "5.0" 命中行 5，使本端点绕过同族一致的输入门（Delete/Unbind/更新端点
	// 均在此 400）。
	if _, ok := parsePositiveNumericID(c.Param("id")); !ok {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.invalidPolicyId"))
		return
	}
	h.caddyOpMu.Lock()
	defer h.caddyOpMu.Unlock()

	id := c.Param("id")
	tx, err := beginCaddyWriteTx(c)
	if err != nil {
		c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "security.dbTransactionBeginFailed"))
		return
	}
	defer tx.Rollback()
	var p models.SecurityPolicy
	if err := scanSecurityPolicyRow(tx.QueryRowContext(caddyWriteCtx(c), `SELECT `+securityPolicySelectColumns+` FROM security_policies WHERE id=?`, id), &p); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, apimsg.Envelope(404, "security.policyNotFound"))
			return
		}
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	// 托管策略治理门：拆分会删除原行并把全部绑定重映射到子策略（等价删除+解绑），
	// 与删除同门一律拒绝，先于 mixed 前置检查——托管行的拆分请求统一以治理门
	// 口径拒绝。
	if rejectManagedScenarioPolicy(c, p.ScenarioKey, id, false) {
		return
	}
	if p.PolicyType != models.PolicyTypeMixed {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.splitOnlyForHybridPolicy"))
		return
	}
	features := models.PolicyTypeFeatures(&p)
	if features.GResponse {
		// 旧拆分器只理解请求阶段；显式拒绝并保留原策略与绑定，禁止删掉
		// response_headers_* 组件后提交一个看似成功的 WAF-only 拆分。
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.splitResponseHeadersUnsupported"))
		return
	}
	operator := int(contextUserID(c))
	type createdPolicy struct {
		ID         int    `json:"id"`
		Name       string `json:"name"`
		PolicyType string `json:"policy_type"`
	}
	created := make([]createdPolicy, 0, 3)
	newIDs := make([]int, 0, 3)
	// 爬虫豁免同随子策略的阶段归一——仅地域拦截启用形态的子策略保留豁免位；
	// 阶段外子策略（geo_mode=off）恒 0/[]，避免拆分把开关复制给所有子策略、
	// 类型往返后静默复活。
	completeChild := func(spec splitChildSpec) splitChildSpec {
		geoipActive := geoIPActive(spec.geoMode)
		spec.crawlerExempt = crawlerExemptBool(p.GeoIPCrawlerExempt, geoipActive)
		spec.crawlerEngines = "[]"
		if geoipActive {
			spec.crawlerEngines = string(p.GeoIPCrawlerEngines)
		}
		// CC(stage2) 子策略携带人机/CC 配置；其他阶段子策略一律落零值（与
		// applyStageZerosToCreate 的跨阶段归零同口径，避免拆分产物带死配置）。
		// 归一落在 spec 上：insertChild 落库与 splitChildIdentityOfSpec 身份
		// 比较共用同一终值（此前身份结构不含这十字段，重试拆分静默复用管理员
		// 改过的 stage2 子策略）。
		spec.humanMode, spec.humanType, spec.humanTTL, spec.humanPaths = "off", "slider", db.DefaultHumanVerifyTTL, "[]"
		spec.ccEnabled, spec.ccRPS, spec.ccWindow, spec.cc4xx, spec.ccSessionAnomaly, spec.ccUASession = false, db.DefaultCCRPSLimit, db.DefaultCCRPSWindow, db.DefaultCC4xxRatio, false, db.DefaultCCSessionUAThreshold
		spec.ccMinRequests, spec.cc4xxCount = db.DefaultCCMinRequests, db.DefaultCC4xxCount
		spec.ccAction, spec.ccQueueWait = "challenge", 0
		if models.NormalizePolicyType(spec.policyType) == models.PolicyTypeStage2 {
			spec.humanMode, spec.humanType, spec.humanTTL, spec.humanPaths = p.HumanVerifyMode, p.HumanVerifyType, p.HumanVerifyTTL, string(p.HumanExemptPaths)
			spec.ccEnabled, spec.ccRPS, spec.ccWindow, spec.cc4xx, spec.ccSessionAnomaly, spec.ccUASession = p.CCDetectEnabled, p.CCRPSLimit, p.CCRPSWindow, p.CC4xxRatio, p.CCSessionAnomaly, p.CCSessionUAThreshold
			spec.ccMinRequests, spec.cc4xxCount = p.CCMinRequests, p.CC4xxCount
			spec.ccAction, spec.ccQueueWait = p.CCTriggerAction, p.CCQueueWaitSec
		}
		return spec
	}
	insertChild := func(spec splitChildSpec) (int, error) {
		// 列投影与 Create 共用单一清单（securityPolicyInsertColumns）——
		// block_response_mode 等列随清单同步落库，拆分不再可能漏列。
		values := securityPolicyInsertValues{
			name: spec.name, description: p.Description, mode: spec.mode, anomalyThreshold: p.AnomalyThreshold,
			ipACLMode: spec.aclMode, ipACLList: spec.aclList, ipACLEnabled: spec.aclEnabled,
			ipWhitelist: string(spec.whitelist), ipWhitelistEnabled: spec.wlEnabled, ipBlacklist: string(spec.blacklist),
			crsRuleGroups: spec.crsGroups, crsExcludedRules: spec.crsExcluded, customRules: spec.customRules,
			blockPageID: spec.blockPageID, blockStatusCode: spec.blockStatus, enabled: p.Enabled,
			geoCountries: string(spec.geoCountries), geoMode: spec.geoMode, crawlerExempt: spec.crawlerExempt, crawlerEngines: spec.crawlerEngines,
			wafResp: spec.wafResp, logBody: spec.logBody, aclRefs: spec.aclRefs, wlRefs: spec.wlRefs,
			updatedBy: operator, policyType: spec.policyType, trustDetection: spec.trustDetection,
			humanMode: spec.humanMode, humanType: spec.humanType, humanTTL: spec.humanTTL, humanPaths: spec.humanPaths,
			ccEnabled: spec.ccEnabled, ccRPS: spec.ccRPS, ccWindow: spec.ccWindow, cc4xx: spec.cc4xx, ccSessionAnomaly: spec.ccSessionAnomaly, ccUASession: spec.ccUASession,
			ccAction: spec.ccAction, ccQueueWait: spec.ccQueueWait,
			blockResponseMode: spec.blockResp,
			responseHeaders:   (models.ResponseHeaderPolicyValues{}).Normalized(),
			// 拆分子策略恒写场景列默认值（mixed 存量行不含这些列的显式配置，
			// 见 splitChildIdentityExemptColumns 豁免理由）。
			ccPathRules: "[]", queueConfig: "{}", crsDirection: models.CRSDirectionBoth,
		}
		result, err := tx.ExecContext(caddyWriteCtx(c), securityPolicyInsertSQL(), values.args()...)
		if err != nil {
			return 0, err
		}
		childID, _ := result.LastInsertId()
		return int(childID), nil
	}
	stageSuffix := map[string]string{models.PolicyTypeStage0: "（阶段 0）", models.PolicyTypeStage1: "（阶段 1）", models.PolicyTypeStage2: "（阶段 2）", models.PolicyTypeStage3: "（阶段 3）"}
	// 信任名单 → 阶段 0 子策略（2026-09-20 约定）：trust_detection 恒 1
	// （保留检测记录=迁移前 DetectionOnly 语义的行为保持；用户可在子策略上
	// 改直通）。阶段 1 子策略不再携带信任字段（信任已归属阶段 0）。
	// 2026-09-21 口径修正：拆分谓词按「条目非空」判定而非 features.G0（后者
	// 另含 ip_whitelist_enabled 门）——信任开关关闭的存量混合策略拆分时不
	// 再静默丢信任条目，stage0 子策略原样携带禁用态（前端预演 hasTrustEntries
	// 同口径）。类型推断/回填不受此影响（InferPolicyType 仍用启用门）。
	trustEntriesNonEmpty := func() bool {
		for _, raw := range []string{string(p.IPWhitelist), p.IPWhitelistRefs} {
			var entries []json.RawMessage
			if err := json.Unmarshal([]byte(raw), &entries); err == nil && len(entries) > 0 {
				return true
			}
		}
		return false
	}()
	if utf8.RuneCountInString(p.Name)+utf8.RuneCountInString(stageSuffix[models.PolicyTypeStage3]) > securityNameMaxRunes {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.splitChildPolicyNameTooLong"))
		return
	}
	// 拆分的校验面（与 Create 共享的三门，非「完全同门」）：①按本次将落库的
	// 子策略字段并集做引用存在性校验（拦截页/自定义规则/IP 名单 refs/CRS 排除
	// 作用域名单）；②内置威胁名单禁令；③全局策略数量上限。Create 的语义校验
	// （枚举、GeoIP 条目、CIDR 列表、自定义规则 JSON、爬虫豁免、
	// CRS 字段）在此不重复执行：子策略是原策略列值的原样复制，这些列在原始
	// 写入路径（Create/Update 写侧校验）已过同款门；历史/带外写入的脏值由
	// 渲染层 fail-visible 兜底。对复制值再跑一遍只会把这些存量脏值从
	// 「渲染层拒绝生成配置」升级成「拆分端点整体不可用」，把迁移通道也堵死。
	// 渲染层仍是最后闸门。
	// 禁用态混合策略的引用可悬空（删除门只拦启用策略，
	// security_regression_13 钉住），直接复制给子策略会让 ACL/信任合并集静默
	// 缩窄为 inline-only、自定义拦截/拦截页静默缺席，且归因困难（启用门在
	// 「另一次操作」才报错）。拒绝拆分并指引先修原策略——不产生半截子策略。
	// 子策略 ACL 模式归一：空 ip_acl_mode 为存量脏值，与 Create 的缺省归一
	// （deny）同口径。校验与落库共用同一形态——校验用归一值、写入用原值会让
	// 「存量为空」的策略拆出 ip_acl_mode='' 的子策略（写入形态与校验结论脱节）。
	childACLMode := "deny"
	if features.G1 && p.IPACLMode != "" {
		childACLMode = p.IPACLMode
	}
	if trustEntriesNonEmpty || features.G1 || features.G2 || features.G3 {
		childCustomRules := ""
		childCRSExcluded := ""
		childBlockPageID := 0
		var childACLRefs, childWLRefs []int64
		if features.G3 {
			childCustomRules = rawJSONString(p.CustomRules)
			childCRSExcluded = rawJSONString(p.CRSExcludedRules)
		}
		if features.G1 {
			childACLRefs = parseIPListRefsIDs(p.IPACLListRefs)
		}
		if trustEntriesNonEmpty {
			childWLRefs = parseIPListRefsIDs(p.IPWhitelistRefs)
		}
		// 拦截页只有阶段 1/2/3 子策略携带（阶段 0 子策略恒 0）——仅当相应子
		// 策略会落库时才校验原策略的拦截页引用。
		if features.G1 || features.G2 || features.G3 {
			childBlockPageID = p.BlockPageID
		}
		if msg, err := validatePolicyReferenceExistence(tx, childBlockPageID, childCustomRules, childCRSExcluded, childACLRefs, childWLRefs); err != nil {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
			return
		} else if msg != "" {
			c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.splitAbortedInvalidSourceReferences", msg))
			return
		}
		if msg, err := validateBuiltinThreatListRefs(tx, childACLRefs, childWLRefs, crsExcludedListRefs(childCRSExcluded), childACLMode); err != nil {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
			return
		} else if msg != "" {
			c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.splitAbortedInvalidSourceReferences", msg))
			return
		}
	}
	// 本次拆分要落库的子策略（阶段顺序）。先解析「首轮是否已创建同名同阶段
	// 子策略」再计数与插入，使拆分可重入：部分规则被跳过时原策略保留（明确的
	// 恢复契约），管理员腾出位置后重试必须接着使用首轮子策略——每轮复制一套
	// 会挤占 200 条策略额度，并让策略列表/绑定出现同名歧义。
	specs := make([]splitChildSpec, 0, 4)
	if trustEntriesNonEmpty {
		specs = append(specs, completeChild(splitChildSpec{
			policyType: models.PolicyTypeStage0, name: p.Name + stageSuffix[models.PolicyTypeStage0],
			mode: "off", aclMode: "deny", aclList: "[]",
			whitelist: p.IPWhitelist, wlEnabled: p.IPWhitelistEnabled,
			blacklist:    json.RawMessage("[]"),
			crsGroups:    "[]",
			crsExcluded:  "[]",
			customRules:  "[]",
			blockResp:    "auto",
			geoCountries: json.RawMessage("[]"), geoMode: "off",
			aclRefs: "[]", wlRefs: p.IPWhitelistRefs,
			trustDetection: true,
		}))
	}
	if features.G1 {
		specs = append(specs, completeChild(splitChildSpec{
			policyType: models.PolicyTypeStage1, name: p.Name + stageSuffix[models.PolicyTypeStage1],
			mode: "off", aclMode: childACLMode, aclList: p.IPACLList, aclEnabled: p.IPACLEnabled,
			whitelist: json.RawMessage("[]"), blacklist: p.IPBlacklist,
			crsGroups: "[]", crsExcluded: "[]", customRules: "[]",
			blockPageID: p.BlockPageID, blockStatus: p.BlockStatusCode, blockResp: normalizeBlockResponseMode(p.BlockResponseMode),
			geoCountries: p.GeoIPCountries, geoMode: p.GeoIPMode,
			aclRefs: p.IPACLListRefs, wlRefs: "[]",
		}))
	}
	humanOn := p.HumanVerifyMode != "" && p.HumanVerifyMode != "off"
	if features.G2 || humanOn {
		// stage2 子策略继承原策略拦截页与拦截状态码（约定：2026-09-25
		// 起 stage2 可配拦截页，拆分不得丢页）；block_status_code 与 Create/Update
		// 保留口径对齐——继承 p.BlockStatusCode（normalizeBlockStatusCode 无页归零、
		// 有页保留），不再恒 0。阶段 2 挑战/封禁响应码由 lb_human 插件决定，策略侧
		// 配码仅在绑定拦截页的直接封禁归因路径被渲染消费。
		specs = append(specs, completeChild(splitChildSpec{
			policyType: models.PolicyTypeStage2, name: p.Name + stageSuffix[models.PolicyTypeStage2],
			mode: "off", aclMode: "deny", aclList: "[]",
			whitelist: json.RawMessage("[]"), blacklist: json.RawMessage("[]"),
			crsGroups: "[]", crsExcluded: "[]", customRules: "[]",
			blockPageID: p.BlockPageID, blockStatus: p.BlockStatusCode, blockResp: normalizeBlockResponseMode(p.BlockResponseMode),
			geoCountries: json.RawMessage("[]"), geoMode: "off",
			aclRefs: "[]", wlRefs: "[]",
		}))
	}
	if features.G3 {
		specs = append(specs, completeChild(splitChildSpec{
			policyType: models.PolicyTypeStage3, name: p.Name + stageSuffix[models.PolicyTypeStage3],
			mode: p.Mode, aclMode: "deny", aclList: "[]",
			whitelist: json.RawMessage("[]"), blacklist: json.RawMessage("[]"),
			crsGroups: rawJSONString(p.CRSRuleGroups), crsExcluded: rawJSONString(p.CRSExcludedRules), customRules: rawJSONString(p.CustomRules),
			blockPageID: p.BlockPageID, blockStatus: p.BlockStatusCode, blockResp: normalizeBlockResponseMode(p.BlockResponseMode),
			geoCountries: json.RawMessage("[]"), geoMode: "off",
			wafResp: p.WAFCheckResponse, logBody: p.LogRequestBody,
			aclRefs: "[]", wlRefs: "[]",
		}))
	}
	// 「无可拆特征组」400 判定紧随 specs 构造（此前位于子策略插入与绑定规则
	// 查询之后——空特征策略会先空转一次绑定查询，且阅读顺序暗示判定依赖
	// 那些查询结果，实际只依赖 features/trustEntriesNonEmpty）。
	if !trustEntriesNonEmpty && !features.G1 && !features.G2 && !features.G3 && !humanOn {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.hybridPolicyNotSplittable"))
		return
	}
	// 解析既有子策略：配置完全一致 → 复用首轮 ID（不重复插入）；同名同阶段但
	// 配置不同 → 冲突 409，且在任何插入之前整体中止（不留半截子策略、不静默
	// 复用管理员另行创建/改动过的同名策略）。
	resolvedIDs := make([]int, len(specs))
	pendingInsert := 0
	for index, spec := range specs {
		existingID, err := resolveSplitChild(caddyWriteCtx(c), tx, &p, spec)
		if err != nil {
			if errors.Is(err, errSplitChildConflict) {
				c.JSON(http.StatusConflict, apimsg.Envelope(409, "security.splitAbortedChildPolicyConflict", spec.name))
				return
			}
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
			return
		}
		resolvedIDs[index] = existingID
		if existingID == 0 {
			pendingInsert++
		}
	}
	// 全局数量上限（与 Create 同口径）：一次拆分最多新建 4 条子策略，
	// 计数与插入同事务同锁（BEGIN IMMEDIATE），查询失败 fail-closed——否则
	// 「策略总数未到上限」的检查点可被拆分批量绕开（200 条混合策略一次拆成
	// 800 条子策略）。复用的首轮子策略已在库内计数，只对真正新增的行计入额度。
	if pendingInsert > 0 {
		var policyCount int
		if err := tx.QueryRowContext(caddyWriteCtx(c), "SELECT COUNT(*) FROM security_policies").Scan(&policyCount); err != nil {
			c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "security.policyCountQueryFailed"))
			return
		}
		if policyCount+pendingInsert > securityPolicyMaxGlobalCount {
			c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.splitWouldExceedPolicyLimit", securityPolicyMaxGlobalCount, pendingInsert, policyCount))
			return
		}
	}
	reusedCount := 0
	for index, spec := range specs {
		childID := resolvedIDs[index]
		if childID == 0 {
			insertedID, err := insertChild(spec)
			if err != nil {
				c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
				return
			}
			childID = insertedID
		} else {
			reusedCount++
		}
		created = append(created, createdPolicy{ID: childID, Name: spec.name, PolicyType: spec.policyType})
		newIDs = append(newIDs, childID)
	}
	// 商业规则包选择随 WAF（stage3）子策略走：它只对内容防护阶段有意义，拆分后
	// 落到 stage3 子策略上（复用首轮子策略时同样覆盖——它承接的正是本策略的
	// WAF 特征）。同事务；非 WAF 阶段子策略不携带。
	for index, spec := range specs {
		if spec.policyType != models.PolicyTypeStage3 {
			continue
		}
		if _, err := tx.ExecContext(caddyWriteCtx(c), `UPDATE security_policies SET rule_pack_refs=(SELECT COALESCE(rule_pack_refs,'[]') FROM security_policies WHERE id=?) WHERE id=?`,
			p.ID, newIDs[index]); err != nil {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
			return
		}
	}
	// 全量重映射：逐规则删原绑定+插全部子策略绑定；合并后超上限进 skipped
	// （保留原绑定不动，防止静默丢防护）。
	boundRules := []string{}
	ruleRows, err := tx.QueryContext(caddyWriteCtx(c), "SELECT rule_caddy_id FROM security_policy_bindings WHERE policy_id=? ORDER BY rule_caddy_id", p.ID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	for ruleRows.Next() {
		var ruleID string
		if err := ruleRows.Scan(&ruleID); err != nil {
			ruleRows.Close()
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
			return
		}
		boundRules = append(boundRules, ruleID)
	}
	// ⑬：迭代失败显式 500——漏查会以「零绑定
	// 规则」走完全量重映射并删除原策略，静默丢防护绑定。
	if err := ruleRows.Err(); err != nil {
		ruleRows.Close()
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	ruleRows.Close()
	type skippedRule struct {
		RuleID string `json:"rule_id"`
		Reason string `json:"reason"`
	}
	remapped := 0
	skipped := make([]skippedRule, 0)
	for _, ruleID := range boundRules {
		// 协议门（与四个绑定写路径同一单源判定 loadRuleBindingTarget）：TCP
		// 渲染链只消费阶段 0/1 特征（buildTCPSecurityRoutes：信任/IP ACL/
		// 黑名单/GeoIP）——拆分产出含 G2（CC 防护）/G3（WAF）特征的子策略复制
		// 绑定到 TCP 规则即「UI 宣称受保护、运行态零强制」+ 挤占
		// maxBindingsPerRule 额度——进 skipped 保留原绑定（与上限/stage2 门
		// 同口径）。带外形态：正常写路径已有协议门，非 HTTP 绑定行只能来自
		// 旧版本遗留/带外直写；规则行已删的悬挂绑定同门跳过，避免把悬挂行
		// 复制成 N 份子策略绑定污染绑定消费方。
		target, terr := loadRuleBindingTarget(caddyWriteCtx(c), tx, ruleID)
		if terr != nil {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", terr))
			return
		}
		if !target.exists {
			skipped = append(skipped, skippedRule{ruleID, "规则不存在"})
			continue
		}
		if !target.http {
			// L4 阶段 0/1（契约 C4）：TCP 规则可重映射 stage0/stage1 子策略；
			// 拆分产出含 G2/G3 特征子策略（=源策略 features.G2/G3）时进
			// skipped 保留原绑定（能力门单源，与四个绑定写路径同口径）。
			if features.G2 || features.G3 {
				skipped = append(skipped, skippedRule{ruleID, (&tcpBindingRejection{PolicyName: p.Name, PolicyID: p.ID}).message()})
				continue
			}
		}
		existingCount, cerr := bindingCountExcluding(caddyWriteCtx(c), tx, ruleID, p.ID)
		if cerr != nil {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", cerr))
			return
		}
		if existingCount+len(newIDs) > maxBindingsPerRule {
			skipped = append(skipped, skippedRule{ruleID, fmt.Sprintf("合并后超过 %d 条策略上限（%d+%d）", maxBindingsPerRule, existingCount, len(newIDs))})
			continue
		}
		// CC 防护策略唯一门：拆分产出 stage2 子策略（features.G2）时，
		// 该规则现存的其他绑定若已含 stage2（mixed 存量 [mixed,stage2] 并存
		// 形态合法——BindRuleToPolicy 唯一门不追溯存量），直接重映射会出现
		// 单规则双 CC 防护——进 skipped 保留原绑定（与绑定上限同口径），解除现有
		// stage2 绑定后可重新拆分。
		if features.G2 {
			var otherStage2 int
			if err := tx.QueryRowContext(caddyWriteCtx(c), `SELECT COUNT(*) FROM security_policy_bindings b JOIN security_policies sp ON sp.id=b.policy_id
				WHERE b.rule_caddy_id=? AND sp.policy_type='stage2' AND b.policy_id != ?`, ruleID, p.ID).Scan(&otherStage2); err != nil {
				c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
				return
			}
			if otherStage2 > 0 {
				skipped = append(skipped, skippedRule{ruleID, "已有绑定的 CC 防护策略（每条规则最多一条 CC 防护策略）"})
				continue
			}
		}
		if _, err := tx.ExecContext(caddyWriteCtx(c), "DELETE FROM security_policy_bindings WHERE rule_caddy_id=? AND policy_id=?", ruleID, p.ID); err != nil {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
			return
		}
		for _, childID := range newIDs {
			// 拆分迁移重建子绑定：追加到链末（同 additive 口径）。
			if _, err := tx.ExecContext(caddyWriteCtx(c), "INSERT OR IGNORE INTO security_policy_bindings (rule_caddy_id, policy_id, rank) SELECT ?, ?, COALESCE(MAX(rank),0)+1 FROM security_policy_bindings WHERE rule_caddy_id=?", ruleID, childID, ruleID); err != nil {
				c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
				return
			}
		}
		remapped++
	}
	// 仍有规则引用时保留原策略（skipped 规则的原绑定仍在生效），否则删除。
	deletedOriginal := false
	if len(skipped) == 0 {
		if _, err := tx.ExecContext(caddyWriteCtx(c), "DELETE FROM security_policies WHERE id=?", p.ID); err != nil {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
			return
		}
		deletedOriginal = true
	}
	h.finishTxApply(c, tx, txApplyFinish{
		Resource: "安全策略", AuditAction: "更新",
		AuditDetail: fmt.Sprintf("拆分迁移混合策略“%s”(#%d)：创建 %d 条单职策略（复用首轮 %d 条），重映射 %d 条规则，跳过 %d 条", p.Name, p.ID, len(created), reusedCount, remapped, len(skipped)),
		Notify:      &notify.Event{Type: notify.EvtPolicyChanged, Fields: map[string]string{"1": c.GetString("username"), "2": "拆分了混合策略", "3": p.Name}},
		SuccessMsg:  apimsg.T("security.policySplitMigrated"),
		MessageKey:  "security.policySplitMigrated",
		Data:        gin.H{"created": created, "reused": reusedCount, "remapped": remapped, "skipped": skipped, "deleted_original": deletedOriginal},
	})
}

func (h *Handlers) UnbindRuleFromPolicy(c *gin.Context) {
	if rejectWriteDuringImport(c, "backup.importInProgressSecurityPolicyBinding") {
		return
	}
	policyID := c.Param("id")
	if _, ok := parsePositiveNumericID(policyID); !ok {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.policyIdInvalid"))
		return
	}
	h.caddyOpMu.Lock()
	defer h.caddyOpMu.Unlock()

	ruleCaddyID := c.Param("caddy_id")
	tx, err := beginCaddyWriteTx(c)
	if err != nil {
		c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "security.transactionBeginFailed"))
		return
	}
	defer tx.Rollback()
	// 托管策略解绑一律拒绝（幂等形态同样拒绝：绑定调整只能走场景应用链路）。
	var policyScenarioKey string
	if err := tx.QueryRowContext(caddyWriteCtx(c), `SELECT COALESCE(scenario_key,'') FROM security_policies WHERE id=?`, policyID).Scan(&policyScenarioKey); err != nil && !errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	if rejectManagedScenarioPolicy(c, policyScenarioKey, policyID, false) {
		return
	}
	res, err := tx.ExecContext(caddyWriteCtx(c), "DELETE FROM security_policy_bindings WHERE rule_caddy_id=? AND policy_id=?", ruleCaddyID, policyID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	affected, aerr := res.RowsAffected()
	if aerr != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "security.writeResultReadFailed", aerr))
		return
	}
	if affected == 0 {
		// 幂等入口保留 200，但无变更不得写「已解除」审计：重复提交/并发解绑
		// 会制造一条未发生的绑定解除记录（审计是取证面，虚假变更为害）。
		_ = tx.Rollback()
		c.JSON(http.StatusOK, models.APIResponse{Code: 0, Message: apimsg.T("security.ruleNotBoundToPolicy"), MessageKey: "security.ruleNotBoundToPolicy", Data: gin.H{"changed": false}})
		return
	}
	h.finishTxApply(c, tx, txApplyFinish{
		Resource: "安全策略", AuditAction: "更新",
		AuditDetail: fmt.Sprintf("解除规则 %s 与策略 #%s 的绑定", ruleCaddyID, policyID),
		Notify:      &notify.Event{Type: notify.EvtPolicyChanged, Fields: map[string]string{"1": c.GetString("username"), "2": "解绑了规则", "3": fmt.Sprintf("#%s 解绑规则 %s", policyID, ruleCaddyID)}},
		SuccessMsg:  apimsg.T("security.rulePolicyUnbound"),
		MessageKey:  "security.rulePolicyUnbound",
		Data:        gin.H{"changed": true},
	})
}

func (h *Handlers) GetSecurityPolicyBindings(c *gin.Context) {
	ruleCaddyID := c.Param("caddy_id")
	// v2.2.0：返回 []policy ASC（一规则可绑多策略）；无绑定时返回空数组而非 null，
	// 前端 `.length`/`.map` 不需要空值分支。
	rows, err := db.DB.Query("SELECT policy_id FROM security_policy_bindings WHERE rule_caddy_id=? ORDER BY rank ASC, policy_id ASC", ruleCaddyID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	policyIDs := []int{}
	for rows.Next() {
		var id int
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
			return
		}
		policyIDs = append(policyIDs, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	rows.Close()
	policies := make([]models.SecurityPolicy, 0, len(policyIDs))
	for _, policyID := range policyIDs {
		var p models.SecurityPolicy
		// 与 securityPolicySelectColumns 逐列同序投影（COALESCE 默认值），
		// 任一可空列 NULL 不再使整接口 500；WHERE enabled=1 语义不变（NULL-enabled
		// 仍被 SQL 过滤）。
		if err := scanSecurityPolicyRow(db.DB.QueryRow(`SELECT `+securityPolicySelectColumns+`
			FROM security_policies WHERE id=? AND enabled=1`, policyID), &p); err != nil {
			if err == sql.ErrNoRows {
				// 策略被并发删除或被禁用：跳过该项，保持数组与绑定表一致
				continue
			}
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
			return
		}
		policies = append(policies, p)
	}
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: policies})
}

// ip2RegionDisplaySuffixes 省市展示短名的后缀剥离表（长后缀优先匹配）：
// 广东省→广东、广西壮族自治区→广西、深圳市→深圳。
var ip2RegionDisplaySuffixes = []string{"壮族自治区", "回族自治区", "维吾尔自治区", "自治区", "特别行政区", "省", "市"}

// ip2RegionShortenName 剥离行政区后缀得到展示短名；无后缀或剥离后为空则原样返回。
func ip2RegionShortenName(name string) string {
	for _, suffix := range ip2RegionDisplaySuffixes {
		if strings.HasSuffix(name, suffix) && len(name) > len(suffix) {
			return strings.TrimSuffix(name, suffix)
		}
	}
	return name
}

// formatIP2RegionLocation 把 ip2region 原始 region（"国家|省|市|ISP|国家代码"）
// 格式化为展示文本：中国 → "中国·广东·深圳·电信"（运营商有值且非 "0" 时追加，
// v4 xdb 第 4 段为 ISP——实测 114.114.114.114=中国|江苏省|南京市|0|CN、
// 180.101.245.246=中国|江苏省|南京市|电信|CN）；海外 → "国家·省州·城市·ISP(IDC)"
// 精确拼接（2026-09-13 约定，弹框展示完整精度，列表侧由前端 compactLocation
// 精简；v2.3.7 修正起国家段经 geoipnames.CountryChinese 中文化——事件列表/
// 弹框显示「美国·California」，未收录国名回退英文原名）；Reserved → "保留地址"；
// 未知/畸形 → ""。
func formatIP2RegionLocation(region string) string {
	fields := strings.Split(region, "|")
	if len(fields) < 5 || fields[0] == "" || fields[0] == "0" {
		return ""
	}
	if fields[0] == "Reserved" {
		return "保留地址"
	}
	if fields[0] != "中国" {
		// 海外精确化(2026-09-13 约定):与国内同构拼接非 0 段
		// 国家·省州·城市·ISP(IDC)——弹框展示完整精度;列表仍由前端
		// compactLocation 精简(海外取首段即国家)。国家段中文化
		// (v2.3.7 修正):仅展示层翻译,X-LB-GeoIP-Loc 发射链不动。
		parts := []string{geoipnames.CountryChinese(fields[0])}
		for _, f := range fields[1:4] {
			if f != "" && f != "0" {
				parts = append(parts, f)
			}
		}
		return strings.Join(parts, "·")
	}
	parts := []string{"中国"}
	for _, f := range fields[1:3] {
		f = strings.TrimSpace(f)
		if f == "" || f == "0" {
			continue
		}
		parts = append(parts, ip2RegionShortenName(f))
	}
	if isp := strings.TrimSpace(fields[3]); isp != "" && isp != "0" {
		parts = append(parts, isp)
	}
	return strings.Join(parts, "·")
}

// regionLocationParts 从 ip2region 原始 region 结构化产出 (国家, 省简称)，
// 供威胁大屏省级聚合使用。**不得**解析 formatIP2RegionLocation 的展示串：
// ISP-only 行（中国|0|0|阿里|CN）展示为「中国·阿里」，二次按「·」拆分会把
// ISP 当成省名污染省级统计。海外返回中文化国家名
// （与展示口径一致），不产出省份；Reserved/畸形返回空。
func regionLocationParts(region string) (country, province string) {
	fields := strings.Split(region, "|")
	if len(fields) < 5 || fields[0] == "" || fields[0] == "0" {
		return "", ""
	}
	if fields[0] == "Reserved" {
		return "", ""
	}
	if fields[0] != "中国" {
		return geoipnames.CountryChinese(fields[0]), ""
	}
	if p := strings.TrimSpace(fields[1]); p != "" && p != "0" {
		province = ip2RegionShortenName(p)
	}
	return "中国", province
}

// isReservedIP 判定保留/私网/回环/链路本地/未指定/组播及特殊用途地址
// （判据单源在 services.IsReservedClientIP：攻击光流环的入环过滤与本节
// 各消费面必须逐点相等，否则会出现「入口不排、出口才排」的配额挤占）。
func isReservedIP(ip string) bool { return services.IsReservedClientIP(ip) }

// isMissingOrReservedIP 统一威胁事件消费面的无地址/保留地址过滤：
// 空串与纯空白不是可归属的真实来源，且不得绕过保留地址排除口径。
func isMissingOrReservedIP(ip string) bool {
	return strings.TrimSpace(ip) == "" || isReservedIP(ip)
}

// ruleTriggeredFamilyPrefixes 触发规则筛选的 family 标签 → ID 精确值集合
// （单 ID 族全部由 legacyRuleFamilies 派生——族归属只有一处定义；
// 「WAF 规则（CRS）」为复合 GLOB 条件单独处理，不在此表；「自定义规则」无
// LIKE 前缀可表达长度约束，由 customRuleFamilyCondition 整体承载）。本表与
// ruleTriggeredFilterSQL 的单段解析、ruleTriggeredMultiFilterSQL 的逐段结构化
// 判定共用，改动需与前端筛选选项/triggeredLabel 显示标签、categorizeAttack
// 总览口径三侧同步。
var ruleTriggeredFamilyPrefixes = buildRuleTriggeredFamilyPrefixes()

func buildRuleTriggeredFamilyPrefixes() map[string][]string {
	// 形态条件族与多字符 CRS 前缀族保持手写；单 ID 族（信任名单/IP 访问
	// 控制/地域拦截/请求体异常/CC 防护 429 存量）由 id→家族表派生。
	families := map[string][]string{
		// v2.3.8 触发类型扩展：爬虫Bot（810000-899999 全段）形态条件由
		// crawlerFamilyCondition 承载（互斥 6 位 GLOB）。旧两位前缀
		// "81"/"85" 生成 rule_triggered='81' 精确匹配，永不命中 6 位真实 id。
		"爬虫Bot": {},
		// WAF·自定义（customRuleFamilyCondition 复用）；「自定义规则」同条件。
		"WAF·自定义": {},
		"自定义规则":   {},
		// CC 防护（人机挑战+限流拒绝）：非数字 rule_triggered（human_*/
		// cc_rate_reject），形态条件由 humanFamilyCondition 承载，与数字规则 id 族互斥。
		"CC 防护": {},
		"评分拦截":  {"949", "959"},
		"协议异常":  {"920"},
		"协议攻击":  {"921"},
	}
	ids := make([]int, 0, len(legacyRuleFamilies))
	for id := range legacyRuleFamilies {
		ids = append(ids, id)
	}
	// 排序保证生成的 SQL 条件与参数顺序稳定（映射遍历顺序随机）。
	sort.Ints(ids)
	for _, id := range ids {
		key := legacyRuleFamilies[id].key
		families[key] = append(families[key], strconv.Itoa(id))
	}
	return families
}

// customRuleFamilyCondition 自定义规则族的 ID 形态条件——与 attackFamilyClassOf
// 的自定义判定（收敛单一事实源，两个 Go 视图函数共用）严格同口径：5 位任意
// 数字 ID、6 位 1xxxxx-7xxxxx、≥7 位且以 1 开头的旧内嵌合成 ID，以及
// ≥7 位的 OR 条件分支 ID（当前首数字 3-6）。8xxxxx/9xxxxx 由地域爬虫与 CRS 段独占。
// appendFamilyPrefixCondition(2026-09-10 ):单数字族(id 2/3/4/5/7/8/11)
// 为精确匹配——LIKE 前缀会让自定义规则 5 位 ID(24567 等)交叉命中 IP/地域族;
// 多字符前缀(949/959/920/921)对应 6 位 CRS ID,保持前缀语义。
func appendFamilyPrefixCondition(ors *[]string, args *[]any, prefix string) {
	// 单数字族（2/3/4/5/7/8）与两位完整 id 族（14，历史威胁情报库段）为精确匹配——
	// LIKE 前缀会让自定义规则 5 位 ID（24567/14xxxx 等）交叉命中 IP 访问控制族。
	// 3 字符前缀不全是 CRS 族——CC 防护的 429 存量是精确 ID，
	// 旧实现无条件 prefix+"___" 生成 LIKE '429___'，永不命中。CRS 六位 ID
	// 恒以 9 开头（920/921/949/959 族），据此区分：9 开头仍长度锚定，其余
	// 3 字符按精确匹配。
	if len(prefix) == 1 || len(prefix) == 2 || (len(prefix) == 3 && !strings.HasPrefix(prefix, "9")) {
		*ors = append(*ors, "rule_triggered = ?")
		*args = append(*args, prefix)
		return
	}
	// 3 字符前缀族（920/921/949/959）恒对应 6 位 CRS id——LIKE 前缀不约束长度会
	// 交叉命中 5 位自定义规则发射 id（crID≥82000 时发射 92000-99999，历史
	// 与 categorizeAttack「len==5 先行归自定义」对齐）：追加三个下划线
	// 锚定总长 6 位。
	*ors = append(*ors, "rule_triggered LIKE ?")
	*args = append(*args, prefix+"___")
}

const customRuleFamilyCondition = "(((rule_triggered GLOB '[0-9][0-9][0-9][0-9][0-9]' OR rule_triggered GLOB '[1-7][0-9][0-9][0-9][0-9][0-9]' OR rule_triggered GLOB '1[0-9][0-9][0-9][0-9][0-9][0-9]*' OR rule_triggered GLOB '[3-6][0-9][0-9][0-9][0-9][0-9][0-9]*')) AND NOT (rule_triggered GLOB '150[0-9][0-9][0-9][0-9]' OR rule_triggered GLOB '151[0-9][0-9][0-9][0-9]'))"

// aclPrecheckFamilyConditionShape 阶段 1 预检逐策略 ACL deny/黑名单链段
// （services: aclPrecheckRuleBase+policyID / blacklistPrecheckRuleBase+
// policyID）的 SQL 形态：7 位 150xxxx/151xxxx。段界单一事实源=
// services.IsACLPrecheckRuleID，本 GLOB 为 SQL 文本形态，段基址调整时须与
// 谓词同步修订。与 customRuleFamilyCondition 的 ≥7 位 1 开头合成分支同形态，
// 自定义族条件必须显式排除本段（否则 IP 名单拦截事件会被「WAF·自定义」
// 筛选吞掉）。
const aclPrecheckFamilyConditionShape = "(rule_triggered GLOB '150[0-9][0-9][0-9][0-9]' OR rule_triggered GLOB '151[0-9][0-9][0-9][0-9]')"

// geoipFamilyCondition 地域拦截族的预检精确段形态条件（阶段化模型：
// buildIPPrecheckDirectives 逐策略链 id=800000+policyID）——6 位 8xxxxx。
// 段界单一事实源=services.IsGeoIPPrecheckID；本 GLOB 为 SQL 文本形态,
// 段基址调整时须与谓词同步修订。
// 旧共享 id:8 由 ruleTriggeredFamilyPrefixes「地域拦截」表单值精确匹配覆盖。
const geoipFamilyCondition = "rule_triggered GLOB '80[0-9][0-9][0-9][0-9]'"

// crawlerFamilyCondition 爬虫两族（豁免 [810000,850000) + 伪装 [850000,900000)）
// 的 SQL 形态：6 位 8 开头且第二位非 0——与 geoipFamilyCondition('80....') 互斥，
// 与 services 侧 encode/decodePrecheckRuleID 段界单一事实源同步。
const crawlerFamilyCondition = "rule_triggered GLOB '8[1-9][0-9][0-9][0-9][0-9]'"

// humanFamilyCondition CC 防护（人机挑战+限流拒绝）族形态条件：ingest-human
// 写入非数字 rule_triggered（human_challenge/human_failed/cc_rate_reject，
// 历史含 human_pass）——GLOB 'human_*' + cc_rate_reject 精确整族覆盖，与数字
// 规则 id 族互斥。pass 已不落库（2026-11-13），GLOB 仍兼容存量。
const humanFamilyCondition = "(rule_triggered GLOB 'human_*' OR rule_triggered = 'cc_rate_reject')"

// ruleTriggeredPartStructured 报告一段筛选输入是否可按结构化路径解析（family
// 精确/family 部分前缀/WAF 规则（CRS）或其前缀/纯数字）——只能走消息关键词
// 路径（含逗号的消息词）的段返回 false，多值拆分据此决定整串回退。
func ruleTriggeredPartStructured(input string) bool {
	if input == "" {
		return false
	}
	if input == "WAF 规则（CRS）" || strings.HasPrefix("WAF 规则（CRS）", input) {
		return true
	}
	// 前端事件页多选筛选值为「WAF·CRS」（SecurityEvents.vue
	// 筛选项/triggeredLabel），旧实现只识别显示标签「WAF 规则（CRS）」——多值任一段
	// 不可结构化即整串回退字面量 LIKE，而 rule_triggered 只存规则 ID，查询恒空
	// （正向）/排除失效（反向）。两个标签必须同等结构化。
	if input == "WAF·CRS" || strings.HasPrefix("WAF·CRS", input) {
		return true
	}
	if _, ok := ruleTriggeredFamilyPrefixes[input]; ok {
		return true
	}
	for label := range ruleTriggeredFamilyPrefixes {
		if strings.HasPrefix(label, input) {
			return true
		}
	}
	for _, r := range input {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// ruleTriggeredMultiFilterSQL 逗号多值筛选：单值与 ruleTriggeredFilterSQL 逐字节
// 一致；多值逐段复用单段解析后以 OR 连接（args 顺序保持段序）。任一段只能走消息
// 关键词路径时整串回退单输入（保护「sqlmap, brute force」这类含逗号消息词）。
// 正/反向共用：反向由调用方对返回片段套 NOT。
func ruleTriggeredMultiFilterSQL(input string, args *[]any) string {
	if !strings.Contains(input, ",") {
		return ruleTriggeredFilterSQL(input, args)
	}
	// 尾随/连续逗号产生的空段必须先剔除——空段不可
	// 结构化会令整串回退字面量 LIKE（静默错结果），而不是按剩余有效段 OR。
	rawParts := strings.Split(input, ",")
	parts := make([]string, 0, len(rawParts))
	for _, p := range rawParts {
		if p = strings.TrimSpace(p); p != "" {
			parts = append(parts, p)
		}
	}
	if len(parts) == 0 {
		return ruleTriggeredFilterSQL(input, args)
	}
	for _, p := range parts {
		if !ruleTriggeredPartStructured(p) {
			return ruleTriggeredFilterSQL(input, args)
		}
	}
	ors := make([]string, 0, len(parts))
	for _, p := range parts {
		ors = append(ors, ruleTriggeredFilterSQL(p, args))
	}
	if len(ors) == 0 {
		return ruleTriggeredFilterSQL(input, args)
	}
	return "(" + strings.Join(ors, " OR ") + ")"
}

// ruleTriggeredFilterSQL 构建触发规则筛选条件：family 标签（含部分输入）映射为
// ID 前缀/形态集合 OR 匹配，否则退回「精确/前缀/消息」子串。返回的片段自带外层
// 括号，正向用 AND 拼接、反向由调用方套 NOT（rule_triggered_exclude 复用同映射）。
// family 口径与前端筛选选项/triggeredLabel 显示标签一一对应，改动需三侧同步。
func ruleTriggeredFilterSQL(input string, args *[]any) string {
	// WAF 规则（CRS）：全部 6 位 CRS 规则 ID（恒 9xxxxx——含 920/921 协议族与
	// 949/959 评估族——用户心智模型「CRS 即 WAF 规则」；细分仍可输入细标签
	// （评分拦截/协议异常）或规则 ID 前缀过滤，family 映射全部保留）。GLOB
	// 限 9 开头：GeoIP 预检段 800xxx 同为 6 位数字，不限会被本族误吞。
	const wafCRSCondition = "rule_triggered GLOB '9[0-9][0-9][0-9][0-9][0-9]'"
	if input == "WAF 规则（CRS）" || input == "WAF·CRS" {
		return "(" + wafCRSCondition + ")"
	}
	if prefixes, isFamily := ruleTriggeredFamilyPrefixes[input]; isFamily {
		ors := make([]string, 0, len(prefixes)+1)
		for _, p := range prefixes {
			appendFamilyPrefixCondition(&ors, args, p)
		}
		// 自定义规则族无 LIKE 前缀（表内为空集），以长度约束条件整体并入；
		// 地域拦截族并入预检精确段形态条件（800xxx，旧 id:8 由前缀表精确覆盖）。
		if input == "自定义规则" || input == "WAF·自定义" {
			ors = append(ors, customRuleFamilyCondition)
		}
		if input == "地域拦截" {
			ors = append(ors, geoipFamilyCondition)
		}
		if input == "爬虫Bot" {
			ors = append(ors, crawlerFamilyCondition)
		}
		if input == "CC 防护" || input == "CC防护" {
			// 双筛选键同归（有空格人机族键 / 无空格 legacy 429 键）：human_*
			// + cc_rate_reject + 429 存量同族，两键口径不得分叉。
			ors = append(ors, humanFamilyCondition, "rule_triggered = '429'")
		}
		if input == "IP 访问控制" {
			// 阶段 1 预检逐策略 ACL deny/黑名单链（1500000+/1510000+ 段）与
			// 历史固定 id 2/4/7 同族。
			ors = append(ors, aclPrecheckFamilyConditionShape)
		}
		return "(" + strings.Join(ors, " OR ") + ")"
	}
	// family 标签的部分输入：宽匹配（前缀命中任一 family 即并入其前缀集合）。
	matched := false
	ors := make([]string, 0, 6)
	for label, ps := range ruleTriggeredFamilyPrefixes {
		if strings.HasPrefix(label, input) {
			matched = true
			for _, p := range ps {
				appendFamilyPrefixCondition(&ors, args, p)
			}
		}
	}
	// 两个 WAF 标签（显示标签 + 紧凑标签）任一前缀命中即并入同一条 CRS 形态
	// 条件——各自 append 会让输入 "W" 这类同时命中两者的前缀拼出重复谓词
	// `((GLOB '9…') OR (GLOB '9…'))`。
	if strings.HasPrefix("WAF 规则（CRS）", input) || strings.HasPrefix("WAF·CRS", input) {
		matched = true
		ors = append(ors, wafCRSCondition)
	}
	if matched {
		if strings.HasPrefix("自定义规则", input) || strings.HasPrefix("WAF·自定义", input) {
			ors = append(ors, customRuleFamilyCondition)
		}
		if strings.HasPrefix("地域拦截", input) {
			ors = append(ors, geoipFamilyCondition)
		}
		if strings.HasPrefix("爬虫Bot", input) {
			ors = append(ors, crawlerFamilyCondition)
		}
		if strings.HasPrefix("CC 防护", input) || strings.HasPrefix("CC防护", input) {
			ors = append(ors, humanFamilyCondition, "rule_triggered = '429'")
		}
		if strings.HasPrefix("IP 访问控制", input) {
			ors = append(ors, aclPrecheckFamilyConditionShape)
		}
		if len(ors) > 0 {
			return "(" + strings.Join(ors, " OR ") + ")"
		}
		// 前缀命中的 family 前缀集为空且无可并入的形态条件：不得返回 "()"，
		// 落到下方消息关键词路径（保守但语法合法）。
	}
	// 纯数字输入（CRS 规则 ID）：「精确 OR 前缀」匹配避免双 % 全字段扫描；
	// 其余按消息关键词双 LIKE（rule_msg 无结构可言）。
	allDigits := len(input) > 0
	for _, r := range input {
		if r < '0' || r > '9' {
			allDigits = false
			break
		}
	}
	if allDigits {
		*args = append(*args, input, input+"%", "%"+escapeLikePattern(input)+"%")
		return "(rule_triggered = ? OR rule_triggered LIKE ? OR rule_msg LIKE ? ESCAPE '\\')"
	}
	*args = append(*args, "%"+escapeLikePattern(input)+"%", "%"+escapeLikePattern(input)+"%")
	return "(rule_triggered LIKE ? ESCAPE '\\' OR rule_msg LIKE ? ESCAPE '\\')"
}

// GetIPEventCount 返回指定 IP 近 N 天(默认 30)的安全事件计数——IP 弹框
// 快捷拉黑时的上下文展示(约定)。走 idx_security_events_ip_time
// 索引范围 COUNT,单 IP 时间窗毫秒级;权限与事件列表一致(business 组)。
func (h *Handlers) GetIPEventCount(c *gin.Context) {
	ip := strings.TrimSpace(c.Query("ip"))
	if ip == "" {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.ipParamRequired"))
		return
	}
	days := 30
	if raw := strings.TrimSpace(c.Query("days")); raw != "" {
		// 与分页参数同口径：非整数显式 400（静默回落会让拼写错误无信号），
		// <1 沿用默认、>365 钳到上限。
		v, err := strconv.Atoi(raw)
		if err != nil {
			c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.invalidDaysParam"))
			return
		}
		if v >= 1 {
			if v > 365 {
				v = 365
			}
			days = v
		}
	}
	var count int
	if db.MetricsDB == nil {
		// MetricsDB 未装配（测试/嵌入形态）：按 0 返回而非 panic
		c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: map[string]int{"count": 0}})
		return
	}
	if err := db.MetricsDB.QueryRow(`SELECT COUNT(*) FROM security_events WHERE client_ip=? AND event_time >= datetime('now', '-' || ? || ' days')`, ip, days).Scan(&count); err != nil {
		c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "security.eventCountQueryFailed"))
		return
	}
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: map[string]int{"count": count}})
}

// geoIPCountriesEmpty 报告 geoip_countries 载荷是否为空名单（非法 JSON 视为空，
// 形状错误随后由 ValidateGeoIPCountries 显式 400）。
func geoIPCountriesEmpty(raw string) bool {
	var entries []string
	if err := json.Unmarshal([]byte(raw), &entries); err != nil {
		return true
	}
	return len(entries) == 0
}

// parsePaginationParam 是分页列表的统一解析口径（安全事件/CRS 列表、审计日志、
// 证书任务共用）：缺省或数值 <1 时沿用默认值；给出但非整数时 400（静默回落
// 会让调用方拼写错误完全无信号）；超上限钳到上限（防 *pageSize 溢出为负致
// SQLite OFFSET 报错，也让「page_size 传大」有可预期结果而非退回默认值）。
// 深翻页另有显式拒绝的端点（审计日志 page 超阈值 400），属该端点自身策略。
func parsePaginationParam(c *gin.Context, name string, def, cap int) (int, bool) {
	raw := strings.TrimSpace(c.Query(name))
	if raw == "" {
		return def, true
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.invalidPaginationParams"))
		return 0, false
	}
	if v < 1 {
		return def, true
	}
	if v > cap {
		v = cap
	}
	return v, true
}

func (h *Handlers) ListSecurityEvents(c *gin.Context) {
	// page 上限 1000：SQLite OFFSET 线性丢弃，page_size=100 × page=100000 的
	// 深翻页单请求扫近千万行（秒级 CPU/IO，任意登录用户可触发且无端点级
	// 限流）。1000 页 × 100 条 = 覆盖最近 10 万事件，足够「跳末页」交互；
	// 更深的历史翻查走筛选/导出语义而非深 OFFSET。
	page, ok := parsePaginationParam(c, "page", 1, 1000)
	if !ok {
		return
	}
	pageSize, ok := parsePaginationParam(c, "page_size", 20, 100)
	if !ok {
		return
	}
	// 解析器已保证 1≤page≤cap、1≤pageSize≤cap（<1 回默认值，>cap 钳到
	// cap——契约见 TestListSecurityEvents_pageSizeClampsToCap）。
	offset := (page - 1) * pageSize

	where := " WHERE 1=1"
	var args []interface{}
	if action := c.Query("action"); action != "" {
		where += " AND action=?"
		args = append(args, action)
	}
	// event_type 类型筛选（L4 阶段 0/1，契约 C5）：tcp=精确匹配；waf 与其他
	// 值按 COALESCE(event_type,'waf') 比较——摄取口径「缺失按 waf」，带外
	// NULL/空串行归 waf 而不是静默消失。
	if eventType := strings.TrimSpace(c.Query("event_type")); eventType != "" {
		where += " AND COALESCE(event_type,'waf')=?"
		args = append(args, eventType)
	}
	if ip := strings.TrimSpace(c.Query("ip")); ip != "" {
		// 前端输入为完整 IP：精确匹配，避免 LIKE 子串把 1.2.3.4 匹配到 11.2.3.40
		// TrimSpace 与同级过滤器同口径(复制粘贴首尾空格不再静默空页)。
		where += " AND client_ip = ?"
		args = append(args, ip)
	}
	if ruleID := c.Query("rule_caddy_id"); ruleID != "" {
		where += " AND rule_caddy_id=?"
		args = append(args, ruleID)
	}
	// （用户需求）：事件日志三列（负载规则/触发规则/策略）服务端筛选
	// ——r1 匹配事件时规则名快照（rule_name，跨删改名存活），policy 匹配策略名
	// 快照（policy_name）。快照列为摄取时落库的冗余文本，LIKE 子串即可（无索引，
	// 页级分页下可接受）。
	if ruleName := strings.TrimSpace(c.Query("rule_name")); ruleName != "" {
		where += " AND rule_name LIKE ? ESCAPE '\\'"
		args = append(args, "%"+escapeLikePattern(ruleName)+"%")
	}
	if policyName := strings.TrimSpace(c.Query("policy_name")); policyName != "" {
		where += " AND policy_name LIKE ? ESCAPE '\\'"
		args = append(args, "%"+escapeLikePattern(policyName)+"%")
	}

	// rule_triggered 筛选对齐表格显示语义——列显示的是 family 标签
	// 或原始 ID；用户按显示文本筛选时纯 ID LIKE 必然搜不到。输入按 family 标签
	// 映射为 ID 前缀集合 OR 匹配，否则退回 ID/消息子串。rule_triggered_exclude
	// 复用同一映射整体取反（大多数事件为单一类型时筛掉它看其余）。
	if ruleTriggered := strings.TrimSpace(c.Query("rule_triggered")); ruleTriggered != "" {
		where += " AND " + ruleTriggeredMultiFilterSQL(ruleTriggered, &args)
	}
	if exclude := strings.TrimSpace(c.Query("rule_triggered_exclude")); exclude != "" {
		// rule_triggered 允许 NULL；NOT(NULL) 仍为 NULL 会把行从「排除」
		// 结果里吞掉。仅在反向条件内按空串比较，
		// 正向筛选 SQL 保持原形状（既有钉测/索引口径不变）。
		cond := strings.ReplaceAll(ruleTriggeredMultiFilterSQL(exclude, &args), "rule_triggered", "COALESCE(rule_triggered,'')")
		where += " AND NOT (" + cond + ")"
	}

	// （用户需求）：URI 筛选（子串）。
	if uri := strings.TrimSpace(c.Query("uri")); uri != "" {
		where += " AND uri LIKE ? ESCAPE '\\'"
		args = append(args, "%"+escapeLikePattern(uri)+"%")
	}
	// 时间范围按配置时区解析（event_time 为 UTC），换算后比对；日期-only 补全天边界
	loc := services.CurrentLocation()
	parseBoundary := func(raw, endOfDay string) (string, bool, error) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return "", false, nil
		}
		if len(raw) == 10 {
			raw += " " + endOfDay
		}
		t, err := time.ParseInLocation("2006-01-02 15:04:05", raw, loc)
		if err != nil {
			return "", false, errors.New("时间格式无效（需 YYYY-MM-DD[ HH:MM:SS]）")
		}
		return t.UTC().Format("2006-01-02 15:04:05"), true, nil
	}
	// 提供了时间参数却解析失败时直接拒绝：静默忽略会把拼写错误的区间
	// 当成「无边界」返回全量数据，误导排查方向。
	startBoundary, hasStart, err := parseBoundary(c.Query("start_time"), "00:00:00")
	if err != nil {
		c.JSON(http.StatusBadRequest, models.APIResponse{Code: 400, Message: apimsg.ErrMsg(err)})
		return
	}
	endBoundary, hasEnd, err := parseBoundary(c.Query("end_time"), "23:59:59")
	if err != nil {
		c.JSON(http.StatusBadRequest, models.APIResponse{Code: 400, Message: apimsg.ErrMsg(err)})
		return
	}
	// 同为合法时间且开始晚于结束时直接拒绝：语义错误的区间否则只会静默返回空页
	if hasStart && hasEnd && startBoundary > endBoundary {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.startTimeCannotBeAfterEndTime"))
		return
	}
	if db.MetricsDB == nil {
		// MetricsDB 未装配：返回空列表而非 panic。键与成功
		// 路径同形状（events——历史修正，此前误用 list 键）；
		// page/page_size 回显请求值（与成功路径一致，前端/Agent 的分页
		// 字段假设不因降级失真）。
		c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: map[string]any{"events": []any{}, "total": 0, "page": page, "page_size": pageSize, "includes_reserved": true, "ingestion": services.SecurityEventsIngestionHealthSnapshot()}})
		return
	}
	// event_time 恒为 'YYYY-MM-DD HH:MM:SS' UTC 字符串，参数同形 —— 直接字符串比较
	// 即可走 idx_security_events_time 索引；两侧包 datetime() 会使索引失效。
	if hasStart {
		where += " AND event_time >= ?"
		args = append(args, startBoundary)
	}
	if hasEnd {
		where += " AND event_time <= ?"
		args = append(args, endBoundary)
	}

	var total int
	if err := db.MetricsDB.QueryRow("SELECT COUNT(*) FROM security_events"+where, args...).Scan(&total); err != nil {
		services.Logf("error", "security events: count query failed: %v", err)
		c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "security.eventsQueryFailed"))
		return
	}

	queryArgs := append(args, pageSize, offset)
	// 事件表这些列 schema 可空（仅 DEFAULT、无 NOT NULL），
	// 带外/异常写入显式 NULL 会让整页 500——列表投影统一 COALESCE，与策略/拦截页/
	// 自定义规则的 NULL 容忍口径一致（security_null_coalesce_test.go）。
	// request_body / request_headers 在 SQL 侧只取截断上限（+1 探针）——
	// 此前整列（上行落库上限 64KB/字段）取回再在 Go 侧截到 16KB，
	// 100 行 × 2 字段最多传输 ~12.8MB 只为返回 ≤1.6MB；列表弹框只消费截断内容。
	// request_headers 是 map[string][]string 的 JSON 文本，超限行的前缀必然
	// 是半截 JSON：Go 侧只重序列化前缀中**完整**的成员（见
	// truncateEventListHeaders），被切断的键数由 securityEventListHeadersTotalSQL
	// 在 SQL 侧数出总键数后相减得出——前端仍按 _lb_list_dropped_headers 展示
	// 「已隐藏 N 个头」。
	rulePackIndex := buildRulePackRuleIndex()
	rows, err := db.MetricsDB.Query(`SELECT e.id, e.event_time, COALESCE(e.rule_caddy_id,''), COALESCE(e.policy_id,0), COALESCE(e.client_ip,''), COALESCE(e.method,''), COALESCE(e.uri,''), COALESCE(e.event_type,''), COALESCE(e.rule_triggered,''), COALESCE(e.rule_msg,''), COALESCE(e.action,''), COALESCE(e.anomaly_score, 0),
		COALESCE(e.rule_name,''), COALESCE(e.policy_name,''), COALESCE(e.duration_us,0), COALESCE(e.precheck_us,0), `+securityEventListFieldSQL("e.request_headers")+`, `+securityEventListHeadersTotalSQL("e.request_headers")+`, `+securityEventListFieldSQL("e.request_body")+`, COALESCE(e.cc_evidence,'')
		FROM security_events e`+where+" ORDER BY e.event_time DESC, e.id DESC LIMIT ? OFFSET ?", queryArgs...)
	if err != nil {
		// 与计数/扫描分支同口径：泛化文案 + 服务端留痕（不向登录用户泄露
		// 存储层错误文本）。
		services.Logf("error", "security events: list query failed: %v", err)
		c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "security.eventsQueryFailed"))
		return
	}
	defer rows.Close()

	var events []models.SecurityEvent
	for rows.Next() {
		var e models.SecurityEvent
		// headersTotalKeys 是该行 request_headers 的全部键数（SQL 侧数出）；
		// 前缀被切断时用它减去已解码键数得到被隐藏的键数。
		var headersTotalKeys int
		var ccEvidence string
		// Scan 失败必须中止：否则部分零值的事件行会被当作真实事件返回
		if err := rows.Scan(&e.ID, &e.EventTime, &e.RuleCaddyID, &e.PolicyID, &e.ClientIP, &e.Method, &e.URI, &e.EventType, &e.RuleTriggered, &e.RuleMsg, &e.Action, &e.AnomalyScore, &e.RuleName, &e.PolicyName, &e.DurationUs, &e.PrecheckUs, &e.RequestHeaders, &headersTotalKeys, &e.RequestBody, &ccEvidence); err != nil {
			services.Logf("error", "security events: scan failed: %v", err)
			c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "security.eventsQueryFailed"))
			return
		}
		if ccEvidence != "" {
			e.CCEvidence = json.RawMessage(ccEvidence)
		}
		if len(e.CCEvidence) > 0 && !json.Valid(e.CCEvidence) {
			e.CCEvidence = nil
		}
		e.IPLocation = enrichIPLocation(e.ClientIP)
		// 触发类型必须在 Scan 成功后、append 前接线——
		// 旧实现把赋值放在错误分支里，成功路径恒为空串（前端列全空）。
		e.TriggerType = triggerTypeForRule(e.RuleTriggered)
		attributeRulePackEvent(&e, rulePackIndex)
		// 列表响应字节上限：100 行 × 64KB 头/体可 >15MB。
		// 列表侧二次截断到 16KB/字段（详情弹框仍可看到截断标记）。
		// 头只重序列化前缀中完整的成员（被切断的键计入隐藏数）；体按 base64 4 对齐。
		e.RequestHeaders = truncateEventListHeaders(e.RequestHeaders, headersTotalKeys)
		e.RequestBody = truncateEventListBody(e.RequestBody)
		// 请求头/体含凭证明文（Cookie/Authorization/请求体），
		// 此前对任意登录用户/只读 Key 原样返回，掩码仅在前端——服务端脱敏。
		maskSecurityEventRequestContextIfNeeded(c, &e)
		events = append(events, e)
	}
	if err := rows.Err(); err != nil {
		services.Logf("error", "security events: rows iteration failed: %v", err)
		c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "security.eventsQueryFailed"))
		return
	}
	if events == nil {
		events = []models.SecurityEvent{}
	}
	if err := services.AttachSecurityEventHits(db.MetricsDB, events); err != nil {
		services.Logf("error", "security events: attach hits failed: %v", err)
		c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "security.eventsQueryFailed"))
		return
	}
	// includes_reserved 披露口径：事件列表 total/events 含私网/保留地址
	//（与安全总览同键披露；威胁大屏 rollup 排除——三面口径对称可见，
	// 跨面比数不等时该字段即解释）。
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: gin.H{"events": events, "total": total, "page": page, "page_size": pageSize, "includes_reserved": true, "ingestion": services.SecurityEventsIngestionHealthSnapshot()}})
}

// escapeLikePattern 使用户筛选输入在 SQL LIKE 中保持字面量子串语义；
// 调用方负责包裹 % 并在 SQL 中声明 ESCAPE '\\'。
func escapeLikePattern(value string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(value)
}

const securityEventListFieldCap = 16 * 1024

// securityEventListFieldSQL 事件列表的大字段投影：SQL 侧只取截断上限 +1 个
// **字节**（CAST AS BLOB 让 SUBSTR 按字节计）。+1 是超限探针——
// truncateEventListField 据此判定「原值更长」并追加截断标记；Go 侧再按 rune
// 边界回退到整字符，响应形态与「整列取回再截断」一致。
// 不用字符口径（SUBSTR 直接作用于 TEXT）：多字节内容会按 16K 字符取回最多
// ~64KB，而响应只保留 16KB 字节，4× 无谓传输随页面行数放大。
func securityEventListFieldSQL(column string) string {
	return "COALESCE(SUBSTR(CAST(" + column + " AS BLOB),1," + strconv.Itoa(securityEventListFieldCap+1) + "),'')"
}

func truncateEventListField(value string) string {
	if len(value) <= securityEventListFieldCap {
		return value
	}
	cut := securityEventListFieldCap
	for cut > 0 && !utf8.RuneStart(value[cut]) {
		cut--
	}
	return value[:cut] + "\n...[TRUNCATED]"
}

// securityEventListHeadersTotalSQL 与 securityEventListFieldSQL 配套：只在
// 该列超限且为合法 JSON 时数出全部键数（否则 0）。被切断的键数 = 总键数 −
// Go 侧从前缀解出的键数——SQL 侧不传输键内容，只回一个整数。
// 超限判定必须与截断同口径（字节）：length(TEXT) 是字符数，多字节头值
// （非 ASCII 自定义头/未编码中文 Referer）会「字节超限而字符不超限」——
// 用字符口径判定就返回 0，列表弹框丢弃被切断的成员却不写隐藏计数。
func securityEventListHeadersTotalSQL(column string) string {
	capText := strconv.Itoa(securityEventListFieldCap)
	return "CASE WHEN length(CAST(COALESCE(" + column + ",'') AS BLOB)) > " + capText +
		" AND json_valid(" + column + ") THEN (SELECT COUNT(*) FROM json_each(" + column + ")) ELSE 0 END"
}

// truncateEventListHeaders 请求头列表侧截断：request_headers 是
// map[string][]string 的 JSON 文本。SQL 侧只取 securityEventListFieldCap+1 字节
// ——超限行的入参必然是被切断的前缀。这里把前缀中**完整**的成员逐个解出后
// 重新序列化（前端仍拿到合法 JSON 头表），被切断的键数按
// totalKeys − 已解出键数记入 securityEventListDroppedHeadersKey（列表 16KB
// 裁剪计数）——与采集 64KB 裁剪的 securityEventDroppedHeadersKey 分离，前端
// 按来源展示不同文案。
// 前缀本身解不出任何完整成员（首个值就超限）或非 JSON 形态（带外写入/历史
// 脏行）时退回字节截断 + 截断标记——前端降级为原文展示并亮截断横幅。
func truncateEventListHeaders(value string, totalKeys int) string {
	if len(value) <= securityEventListFieldCap {
		return value
	}
	headers, ok := decodeCompleteHeaderMembers(value)
	if !ok {
		return truncateEventListField(value)
	}
	// 前缀本身已用满 cap，追加丢弃计数会溢出——按体积降序丢条目直到放得下
	// （保留最多信息量；通常只需丢 1 个）。丢不下的键数并入丢弃计数。
	marshalWithinCap := func(headers map[string][]string) (string, bool) {
		payload := make(map[string][]string, len(headers)+1)
		for key, values := range headers {
			payload[key] = values
		}
		if dropped := totalKeys - len(headers); dropped > 0 {
			payload[securityEventListDroppedHeadersKey] = []string{strconv.Itoa(dropped)}
		}
		raw, err := json.Marshal(payload)
		if err != nil || len(raw) > securityEventListFieldCap {
			return "", false
		}
		return string(raw), true
	}
	if raw, ok := marshalWithinCap(headers); ok {
		return raw
	}
	type sizedKey struct {
		key  string
		size int
	}
	// 采集/列表侧计数键不参与丢弃（它们是写侧保留键，丢了对前端毫无信息量）。
	order := make([]sizedKey, 0, len(headers))
	for key, values := range headers {
		if key == securityEventDroppedHeadersKey || key == securityEventListDroppedHeadersKey {
			continue
		}
		keyJSON, _ := json.Marshal(key)
		valueJSON, _ := json.Marshal(values)
		order = append(order, sizedKey{key: key, size: len(keyJSON) + len(valueJSON) + 2})
	}
	sort.Slice(order, func(i, j int) bool {
		if order[i].size != order[j].size {
			return order[i].size > order[j].size
		}
		return order[i].key < order[j].key
	})
	for _, entry := range order {
		delete(headers, entry.key)
		if raw, ok := marshalWithinCap(headers); ok {
			return raw
		}
	}
	// 连只剩计数键都超限（病态形态）：退回字节截断。
	return truncateEventListField(value)
}

// decodeCompleteHeaderMembers 流式解出 JSON 对象前缀中完整的 key→[]string
// 成员：截断点落在成员中间时，json.Decoder 在该成员处报错，此前的完整成员
// 保留。ok=false 表示未解出任何成员（含非对象/脏行），调用方退回字节截断。
func decodeCompleteHeaderMembers(prefix string) (map[string][]string, bool) {
	dec := json.NewDecoder(strings.NewReader(prefix))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return nil, false
	}
	headers := make(map[string][]string)
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			break
		}
		key, ok := keyTok.(string)
		if !ok {
			break
		}
		var values []string
		if err := dec.Decode(&values); err != nil {
			break
		}
		headers[key] = values
	}
	if len(headers) == 0 {
		return nil, false
	}
	return headers, true
}

// securityEventDroppedHeadersKey 与摄取侧写侧的丢弃计数合成键同源（采集
// 64KB 上限：快照插件与落库裁剪共用）——引用 services 导出常量，跨包字符串
// 契约不得各写一份字面量（改一侧另一边会静默漂移，列表裁剪会把采集计数键
// 当普通头统计/丢弃且不会编译失败）。
const securityEventDroppedHeadersKey = services.SecurityEventsDroppedHeadersKey

// securityEventListDroppedHeadersKey 是列表侧 16KB 裁剪的丢弃计数合成键——
// 与采集 64KB 的 securityEventDroppedHeadersKey 分离：头数多但总量 <64KB
// 的事件在列表弹框同样会被裁剪，并入同一键会让前端把 16KB 列表裁剪误标为
// 「超出 64KB 采集上限」。
const securityEventListDroppedHeadersKey = "_lb_list_dropped_headers"

// truncateEventListBody 请求体列表侧截断：base64/base64-truncated
// 载荷必须按 4 字符对齐切分（否则前端 atob 抛错、正文整块退化为原文），
// 切分后统一前缀为 base64-truncated: 让展示层渲染「已截断」横幅；文本
// （含 utf8: 转义前缀）沿用 rune 边界截断 + 尾部标记。
func truncateEventListBody(value string) string {
	if len(value) <= securityEventListFieldCap {
		return value
	}
	if payload, ok := strings.CutPrefix(value, "base64:"); ok {
		return truncateEventBase64Payload(payload)
	}
	if payload, ok := strings.CutPrefix(value, "base64-truncated:"); ok {
		return truncateEventBase64Payload(payload)
	}
	return truncateEventListField(value)
}

func truncateEventBase64Payload(payload string) string {
	const prefix = "base64-truncated:"
	budget := securityEventListFieldCap - len(prefix)
	if budget < 4 {
		budget = 4
	}
	cut := budget - budget%4
	if cut > len(payload) {
		cut = len(payload) - len(payload)%4
	}
	return prefix + payload[:cut]
}

// securityEventSensitiveHeaderNames 与前端 CTX_SENSITIVE_HEADERS 同源。
// 名单覆盖常见第三方凭据头（API Key/访问令牌/CSRF/上游透传令牌）——
// 仅 4 个经典头会让被拦请求携带的上游凭据对非管理员与只读 API Key 原样可读。
var securityEventSensitiveHeaderNames = map[string]struct{}{
	"cookie":                    {},
	"authorization":             {},
	"set-cookie":                {},
	"proxy-authorization":       {},
	"x-api-key":                 {},
	"x-auth-token":              {},
	"x-csrf-token":              {},
	"x-xsrf-token":              {},
	"x-forwarded-access-token":  {},
	"x-amz-security-token":      {},
	"x-goog-api-key":            {},
	"x-ms-authentication-token": {},
}

// maskSecurityEventRequestContextIfNeeded 服务端脱敏：非管理员会话
// 与非管理员读写 API Key 之外（只读 Key 同样）不返回请求头敏感值原文，请求体
// 整体置空——事件详情弹框的掩码此前只在前端，业务组任意登录用户可直接取原始
// JSON（与 DNS 凭证/TLS 私钥对非 admin 掩码的既有口径分叉）。
// 头的键集合与 `_lb_dropped_headers` 合成项保留（前端仍显示头名与丢弃计数）。
func maskSecurityEventRequestContextIfNeeded(c *gin.Context, e *models.SecurityEvent) {
	if c.GetString("role") == "admin" && !(c.GetString("auth_type") == "api_key" && c.GetBool("api_key_read_only")) {
		return
	}
	e.RequestBody = ""
	if strings.TrimSpace(e.RequestHeaders) == "" {
		return
	}
	var headers map[string]any
	if err := json.Unmarshal([]byte(e.RequestHeaders), &headers); err != nil {
		// 不可解析时不返回原文（防御性 fail-closed）。
		e.RequestHeaders = "{}"
		return
	}
	for name := range headers {
		if _, sensitive := securityEventSensitiveHeaderNames[strings.ToLower(name)]; !sensitive {
			continue
		}
		headers[name] = []string{"••••••"}
	}
	masked, err := json.Marshal(headers)
	if err != nil {
		e.RequestHeaders = "{}"
		return
	}
	e.RequestHeaders = string(masked)
}

// attackFamilyClass 攻击族 ID 形态分类——收敛的单一事实源
// categorizeAttack（概览具体分类）与 stageCategorizeAttack（阶段五桶）此前各
// 复写同一组形态谓词（5 位自定义/≥7 位 1 开头合成/11/14/8/2/4/5/7/3/12/msg
// 关键词门），判定顺序分叉已出过一次事故；固定 id 的族归属统一由
// legacyRuleFamilies 一张表提供（筛选表与触发类型映射同源派生）。
// SQL 筛选侧（ruleTriggeredFamilyPrefixes/customRuleFamilyCondition/
// geoipFamilyCondition）为 GLOB 文本形态，受引擎约束保持独立（同步义务不变）。
//
// 判定顺序即两视图既有同构顺序：5 位自定义先行（防 9 前缀遮蔽）→ ≥7 位
// 1 开头合成 → 精确 id/msg 族（msg 门先于信任分支）。9 开头 CRS
// 段不在此判定——概览视图需按 3 位前缀细分（crsAttackLabel）且未列名前缀须
// 继续落 msg/id 门，由调用侧承载（语义钉见
// TestCategorizeAttack_familyMapping / TestStageCategorizeAttack_buckets 的
// 960100 用例对）。
type attackFamilyClass int

const (
	attackFamilyOther       attackFamilyClass = iota
	attackFamilyCustomRule                    // 自定义规则：5 位任意数字 / ≥7 位 1 开头合成
	attackFamilyBodyAnomaly                   // id 11 请求体异常
	attackFamilyGeoIP                         // id 8 / 6 位 80xxxx / msg「GeoIP 区域拦截」
	attackFamilyCrawler                       // 6 位 8[1-9]xxxx（爬虫豁免/伪装）
	attackFamilyIPACL                         // msg「IP 黑/白名单/访问控制」/ id 2/4/7
	attackFamilyTrust                         // id 3/5/12 信任名单
	attackFamilyRateLimit                     // id 429：退役配额限流的存量事件（归 CC 防护展示）
)

// legacyRuleFamily 阶段化模型之前的固定 SecRule id 的族归属。
type legacyRuleFamily struct {
	// key 是事件列表触发类型/筛选族键的权威词（triggerTypeForRule 与
	// ruleTriggeredFamilyPrefixes 的 map 键同词）。
	key   string
	class attackFamilyClass
}

// legacyRuleFamilies 固定 SecRule id → 族 的单一事实源：事件列表触发类型
// （triggerTypeForRule）、总览攻击族分桶（attackFamilyClassOf）、事件页族
// 筛选（ruleTriggeredFamilyPrefixes 由本表派生）、大屏命中规则标签
// （describeThreatRuleNameWithNames）四处口径均由此派生。此前四处各自
// 复写 id 字面量，id:5（绕过模式占位的信任名单 DetectionOnly 规则，发射
// 动作恒 pass,nolog）在三处被记成 IP 访问控制。
var legacyRuleFamilies = map[int]legacyRuleFamily{
	2:  {key: "IP 访问控制", class: attackFamilyIPACL},
	3:  {key: "信任名单", class: attackFamilyTrust},
	4:  {key: "IP 访问控制", class: attackFamilyIPACL},
	5:  {key: "信任名单", class: attackFamilyTrust},
	7:  {key: "IP 访问控制", class: attackFamilyIPACL},
	8:  {key: "地域拦截", class: attackFamilyGeoIP},
	11: {key: "请求体异常", class: attackFamilyBodyAnomaly},
	12: {key: "信任名单", class: attackFamilyTrust},
	// 14 = v2.3.x 威胁情报库预检拦截的历史段。2026-11-25 约定：威胁库不做
	// 独立归因，「威胁情报库」不再是触发类型——存量行并入「IP 访问控制」（与
	// 逐策略 ACL deny 链同族），用户通过策略名识别威胁库策略。
	14:  {key: "IP 访问控制", class: attackFamilyIPACL},
	429: {key: "CC防护", class: attackFamilyRateLimit},
}

// legacyRuleFamilyOf 返回固定 id 的族归属（表外 id 得零值：key ""、
// class attackFamilyOther）。
func legacyRuleFamilyOf(id int) legacyRuleFamily { return legacyRuleFamilies[id] }

// ruleTriggeredAllDigits 报告 triggered 是否全为 ASCII 数字（非空）——
// 5/6 位形谓词与 SQL GLOB '[0-9]' 同口径的校验单源（带外/集群写入的
// 非数字形态不得被长度+首字符判据误归族）。
func ruleTriggeredAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := range s {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// attackFamilyClassOf 共享形态谓词——两个 Go 视图函数的唯一分类入口。
// 预检 8xxxxx 段的家族/边界经 services.DecodePrecheckRuleID 单一事实源
// 解码（段界字面量禁止在 handlers 复写——历史分叉：n>800000 vs n>=800000）。
func attackFamilyClassOf(ruleTriggered, ruleMsg string) attackFamilyClass {
	// 预检家族经 services.PrecheckRuleFamilyOf 单一事实源判定（段界字面量
	// 禁止在 handlers 复写——历史分叉：n>800000 vs n>=800000）；非数字/段外
	// ID 得 Unknown，不影响后续形态分支。
	precheckFamily := services.PrecheckRuleFamilyUnknown
	legacyFamily := legacyRuleFamily{}
	customORBranch := false
	// 数值段解析仅对规范十进制形开放：宽松 Atoi 接受 +3000001/03000001
	// 符号/前导零形，而 SQL GLOB '[3-6][0-9]…'（首位 3-6，拒前导零）与前端
	// ^\d 正则拒收——带外行不得经数值段归族（视图/筛选分叉）。规范形=全
	// ASCII 数字且无前导零（"0" 除外）；非规范形保持 Unknown/零值，仅
	// msg/前缀分支仍可归族（与收敛前同口径）。
	canonicalDecimal := ruleTriggeredAllDigits(ruleTriggered) && (ruleTriggered == "0" || ruleTriggered[0] != '0')
	if canonicalDecimal {
		if n, perr := strconv.Atoi(ruleTriggered); perr == nil {
			precheckFamily = services.PrecheckRuleFamilyOf(n)
			legacyFamily = legacyRuleFamilyOf(n)
			customORBranch = n >= services.CustomRuleORConditionIDBase
		}
	}
	switch {
	case precheckFamily == services.PrecheckRuleFamilyACLDeny || precheckFamily == services.PrecheckRuleFamilyBlacklist:
		// 阶段 1 预检逐策略 ACL deny / 黑名单链（1500000+policyID /
		// 1510000+policyID）归 IP 访问控制——必须先于「≥7 位 1 开头合成」
		// 自定义分支（同 7 位形态，漏判会把 IP 名单拦截记成自定义规则，
		// 总览攻击族与阶段桶双错）。
		return attackFamilyIPACL
	case len(ruleTriggered) == 5 && ruleTriggeredAllDigits(ruleTriggered):
		// 5 位 ID 恒为自定义规则(发射 id=crID+10000 落 10000-99999;
		// CRS 恒 6 位)——先于 9 前缀判定,crID≥82000 发射 92000-99999 时不再被
		// 遮蔽误标;与 customRuleFamilyCondition GLOB '[0-9]'×5 同口径
		//（全数字校验：带外非数字形态不得误归自定义族）。
		return attackFamilyCustomRule
	case len(ruleTriggered) == 6 && ruleTriggered[0] >= '1' && ruleTriggered[0] <= '7' && ruleTriggeredAllDigits(ruleTriggered):
		// DB 自定义规则 id 10000-789999 发射为 id+10000，6 位 1xxxxx-7xxxxx
		// 是真实可达形态；8xxxxx/9xxxxx 分别由地域爬虫与 CRS 分支独占。
		// 全数字校验与 GLOB '[1-7][0-9]'×5 同口径。
		return attackFamilyCustomRule
	case customORBranch:
		// OR 条件分支使用独立高段，展示与筛选仍归同一自定义规则族。
		return attackFamilyCustomRule
	case strings.HasPrefix(ruleTriggered, "1") && len(ruleTriggered) >= 7 && ruleTriggeredAllDigits(ruleTriggered):
		// 自定义规则触发 id 的第二种形状：自此无 id 规则的合成 id 1000000+n
		// （7 位，1000000-1999999）。6 位自定义 ID 已由上方分支覆盖；本分支
		// 仅判无 id 规则的合成 ID。本口径是「自定义规则」ID 形态的
		// 权威：SQL 筛选族 customRuleFamilyCondition 与前端
		// triggeredLabel 须与本分支保持一致。
		return attackFamilyCustomRule
	case legacyFamily.class == attackFamilyRateLimit:
		// 429 精确命中（退役配额限流的存量事件；新 CC 防护事件为 human_*/
		// cc_rate_reject，可达性实证见 categorizeAttack 的生产者声明）。
		return attackFamilyRateLimit
	case strings.HasPrefix(ruleTriggered, "human_") || strings.HasPrefix(ruleTriggered, "cc_"):
		// CC 防护人机事件（human_challenge/human_failed）与限流拒绝
		// （cc_rate_reject）归 CC 防护族——与退役 429 存量同族。此前落
		// attackFamilyOther（「其他」），CC reject 站点「拦截很多但攻击类型
		// 全是其他」，与 429 退役前事故同形。ingest/autoban 侧已明确这些
		// token 属 CC 拦截，分类/筛选须同口径。
		return attackFamilyRateLimit
	case legacyFamily.class == attackFamilyBodyAnomaly:
		return attackFamilyBodyAnomaly
	case precheckFamily == services.PrecheckRuleFamilyCrawlerExempt || precheckFamily == services.PrecheckRuleFamilyCrawlerSpoof:
		// 爬虫两族 [810000,900000) 与地域段 [800000,810000) 互斥（段界由
		// services 单一事实源保证）。
		return attackFamilyCrawler
	case legacyFamily.class == attackFamilyGeoIP || precheckFamily == services.PrecheckRuleFamilyGeoIP || strings.Contains(ruleMsg, "GeoIP 区域拦截"):
		// 8 = 旧共享 GeoIP id（策略引擎时代历史事件）；预检 GeoIP 族 = 逐策略
		// 精确段 800000+policyID（阶段化模型，buildIPPrecheckDirectives 逐策略链）。
		return attackFamilyGeoIP
	case strings.Contains(ruleMsg, "IP 黑名单") || strings.Contains(ruleMsg, "IP 白名单") || strings.Contains(ruleMsg, "IP 访问控制") ||
		strings.Contains(ruleMsg, "威胁情报库拦截") || legacyFamily.class == attackFamilyIPACL:
		// 末项「威胁情报库拦截」是 v2.3.x 预检拦截的历史消息：只带消息、编号
		// 已不可解析的存量行同样并入 IP 访问控制（与编号 14 同族）。
		return attackFamilyIPACL
	case legacyFamily.class == attackFamilyTrust:
		// 信任预检 id:3/5/12（id→家族单一事实源）——置于 msg 门之后：带
		// 「IP 黑/白名单」消息的历史行仍归 IP 访问控制（既有钉），裸 id 形态
		//（当前发射为 pass,nolog 永不产事件——防御性归族）归信任名单。
		return attackFamilyTrust
	default:
		return attackFamilyOther
	}
}

// crsAttackLabel CRS 段按 3 位规则组前缀的具体分类标签；未列名前缀返回 ""
// （调用侧继续走共享形态门——概览视图 fall-through 语义）。调用前须先排除
// 5 位自定义 ID（categorizeAttack 的 len==5 先行分支）。
func crsAttackLabel(ruleTriggered string) string {
	switch {
	case strings.HasPrefix(ruleTriggered, "942"):
		return "SQL注入"
	case strings.HasPrefix(ruleTriggered, "941"):
		return "XSS"
	case strings.HasPrefix(ruleTriggered, "930"):
		return "文件包含"
	case strings.HasPrefix(ruleTriggered, "931"):
		return "文件读取"
	case strings.HasPrefix(ruleTriggered, "932"):
		return "命令注入"
	case strings.HasPrefix(ruleTriggered, "933"):
		return "PHP注入"
	case strings.HasPrefix(ruleTriggered, "934"):
		return "通用攻击"
	case strings.HasPrefix(ruleTriggered, "920"):
		return "协议异常"
	case strings.HasPrefix(ruleTriggered, "921"):
		return "协议攻击"
	case strings.HasPrefix(ruleTriggered, "922"):
		// 已装 CRS v4 组补具体分类——
		// REQUEST-922-MULTIPART-ATTACK（922100/922110 等，waf/crs/rules/ 实证），
		// 此前落兜底「其他」。
		return "Multipart 攻击"
	case strings.HasPrefix(ruleTriggered, "911"):
		return "方法限制"
	case strings.HasPrefix(ruleTriggered, "912"):
		return "协议攻击（CRS v3 遗留标签）"
	case strings.HasPrefix(ruleTriggered, "915"):
		return "请求体限制"
	case strings.HasPrefix(ruleTriggered, "913"):
		return "扫描探测"
	case strings.HasPrefix(ruleTriggered, "943"):
		return "会话固定"
	case strings.HasPrefix(ruleTriggered, "999"):
		return "通用排除（CRS 后）"
	case strings.HasPrefix(ruleTriggered, "944"):
		return "Java 攻击"
	case strings.HasPrefix(ruleTriggered, "950"):
		return "响应信息泄露"
	case strings.HasPrefix(ruleTriggered, "951"):
		return "响应 SQL 泄露"
	// 已装 CRS v4 响应侧四组补具体分类——
	// REQUEST-952/954/956 族（952011/954012/956011 等）与
	// RESPONSE-955-WEB-SHELLS（955011 等），waf/crs/rules/ 目录实证，
	// 此前均落兜底「其他」。
	case strings.HasPrefix(ruleTriggered, "952"):
		return "响应 Java 泄露"
	case strings.HasPrefix(ruleTriggered, "953"):
		return "响应 PHP 泄露"
	case strings.HasPrefix(ruleTriggered, "954"):
		return "响应 IIS 泄露"
	case strings.HasPrefix(ruleTriggered, "955"):
		return "Web Shell"
	case strings.HasPrefix(ruleTriggered, "956"):
		return "响应 Ruby 泄露"
	case strings.HasPrefix(ruleTriggered, "959"):
		return "响应阻断评估"
	case strings.HasPrefix(ruleTriggered, "949"):
		return "请求阻断评估"
	default:
		return ""
	}
}

func categorizeAttack(ruleTriggered, ruleMsg string) string {
	// 429（退役配额限流的存量事件）归 CC 防护族：此前落 attackFamilyOther
	// （「其他」），纯限流站点于是显示「拦截很多但攻击类型几乎全是其他」。
	// 429 是精确 ID，无前缀歧义。
	//
	// 可达性（实证）：阶段 2 配额限流退役后不再产生新的 429 行——CC 防护改由
	// lb_human 插件响应，事件 id 为 human_*/cc_rate_reject；但退役前的存量 429
	// 行仍在库中（本地库实测 72 行，2026-10-15~10-16），本分支对这些行仍然生效，不是死码。
	// 分类口径变更会改变 rollup 固化结果——必须同步递增
	// threatRollupClassifierVersion（见 security_threat_screen.go 代际注释）。
	// 5 位 ID 恒为自定义规则——先于 3 位前缀判定,crID≥82000
	// 发射 92000-99999 时不再被 9 前缀遮蔽误标。
	if len(ruleTriggered) == 5 && ruleTriggeredAllDigits(ruleTriggered) {
		return "自定义规则"
	}
	if label := crsAttackLabel(ruleTriggered); label != "" {
		return label
	}
	// 9 开头但未列名 3 位前缀的 CRS 段：继续走共享形态门（收敛前
	// fall-through 同口径——历史脏数据 msg 命中 IP 黑白名单仍归 IP 访问控制）。
	switch attackFamilyClassOf(ruleTriggered, ruleMsg) {
	case attackFamilyRateLimit:
		return "CC防护"
	case attackFamilyCustomRule:
		return "自定义规则"
	case attackFamilyBodyAnomaly:
		return "请求体异常"
	case attackFamilyGeoIP:
		return "地域拦截"
	case attackFamilyCrawler:
		return "爬虫Bot"
	case attackFamilyIPACL:
		return "IP 访问控制"
	case attackFamilyTrust:
		return "信任名单"
	default:
		return "其他"
	}
}

// stageCategorizeAttack 阶段六桶归并（约定：攻击类型分布默认按
// 阶段展示，取消勾选切回 categorizeAttack 具体分类）——与触发阶段口径一致：
//
//	信任名单（id 3/12）/ IP 访问控制（黑白名单 2/4/5/7 + 地域 8/8xxxxx +
//	威胁库 14/msg）/ WAF（CRS 9xxxxx + 自定义 5 位与 1 开头 ≥7 位合成）/
//	请求体异常（id 11）/ CC 防护（429 存量精确）/ 其他。
//
// human_*（新 CC 防护人机挑战）为 action=challenged，被攻击面谓词整类排除，
// 不进总览攻击分布；cc_rate_reject 为 action=blocked，经 attackFamilyClassOf
// 归 CC 防护桶（事件列表 CC 防护族筛选另由 humanFamilyCondition 承载）。
//
// ID 形态判定收敛至 attackFamilyClassOf 单一事实源，
// 本函数只做类→桶映射。与概览视图的唯一有意分叉：9 开头 CRS 段整段归 WAF
// （含未列名前缀，不 fall-through 到 msg 门）；概览视图未列名前缀继续走
// msg/id 门。与 family 筛选表（ruleTriggeredFamilyPrefixes/
// customRuleFamilyCondition/geoipFamilyCondition）SQL 侧口径同步义务不变。
func stageCategorizeAttack(ruleTriggered, ruleMsg string) string {
	// 429 存量独立成桶：与事件列表的 CC 防护归类同口径，此前落「其他」——
	// 同一事件在列表与总览口径分叉。退役后新事件为 human_*/cc_rate_reject
	//（不经本函数的数字 id 形态判定）；分类口径变更须递增 threatRollupClassifierVersion。
	class := attackFamilyClassOf(ruleTriggered, ruleMsg)
	// WAF=自定义规则类+CRS 9 前缀段（categorizeAttack 的 crsAttackLabel 细分段
	// 此处整段归一）。msg 门命中的 9 开头形态同样归 WAF（不 fall-through）。
	if class == attackFamilyCustomRule || strings.HasPrefix(ruleTriggered, "9") {
		return "WAF"
	}
	switch class {
	case attackFamilyRateLimit:
		return "CC防护"
	case attackFamilyBodyAnomaly:
		return "请求体异常"
	case attackFamilyGeoIP, attackFamilyCrawler, attackFamilyIPACL:
		return "IP 访问控制"
	case attackFamilyTrust:
		return "信任名单"
	default:
		return "其他"
	}
}

// joinDistinctFamilies renders a per-IP attack_type: distinct families ordered by
// frequency desc (name asc on ties), joined by 、. An empty map (no events) yields "".
func joinDistinctFamilies(counts map[string]int) string {
	families := make([]string, 0, len(counts))
	for family := range counts {
		families = append(families, family)
	}
	sort.Slice(families, func(i, j int) bool {
		if counts[families[i]] != counts[families[j]] {
			return counts[families[i]] > counts[families[j]]
		}
		return families[i] < families[j]
	})
	return strings.Join(families, "、")
}

func overlayCRSOverviewUpdateStatus(stored string, snapshot *services.CRSUpdateStatusSnapshot) string {
	if snapshot != nil && services.IsActiveCRSStatus(snapshot.Status) {
		return snapshot.Status
	}
	// 库值直读面与 status 快照面同口径：活动态只属执行进程，从节点上的
	// 残留活动态按角色投影为 failed（单源 services.ProjectActiveUpdateStatusForLocalRole，
	// 不写库）。不投影时总览徽标与「更新」弹框对同一行给出相反结论。
	projected, _ := services.ProjectActiveUpdateStatusForLocalRole(stored, "")
	return projected
}

// securityOverviewSevenDayStartUTC 返回近 7 天窗口起点（UTC 规范串）：
// 覆盖判定用「本地日界逐日回退 6 天」而非「UTC 时刻 −6×24h」——DST 周界上
// 两者差 1h，单一平移会让 backfill_incomplete（窗口前段不可重建提示）在切换
// 周误报/漏报。与 loadSecurityOverviewAggregates 的日桶构造同口径。
func securityOverviewSevenDayStartUTC(todayStart time.Time) string {
	return todayStart.AddDate(0, 0, -6).UTC().Format("2006-01-02 15:04:05")
}

func (h *Handlers) GetSecurityOverview(c *gin.Context) {
	// 日界按配置时区计算：event_time 为 UTC，「今日」与 7 日趋势桶均以
	// 配置时区的本地日期为准（printf modifier 将 UTC 事件时间平移到本地后取日期）。
	loc := services.CurrentLocation()
	now := time.Now().In(loc)
	todayStart := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, loc)
	todayStartUTC := todayStart.UTC().Format("2006-01-02 15:04:05")
	sevenDayStartUTC := securityOverviewSevenDayStartUTC(todayStart)
	rawCoverageFrom := ""
	backfillIncomplete := false

	var overview models.SecurityOverview
	overview.CRSAvailable, overview.IP2RegionAvailable = services.SecurityLibraryStatus()
	// 任一查询失败都必须在结束时显式报错：否则 metrics 库故障会静默返回
	// 全零面板，与「无攻击」不可区分。
	var firstErr error
	trackErr := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	todayFromRollup := false
	if db.MetricsDB != nil {
		// 今日计数与威胁大屏同源（分钟 rollup）：行帽触顶时原始表只剩
		// 最近若干分钟，直算静默少计；rollup 覆盖不足/固化陈旧时回退
		// 原始表直算（fromRollup=false → includes_reserved 披露含私网）。
		// 近 7 天聚合的读路径下沉（rollup 优先）为纯性能优化——新维度表
		// 写入侧含保留/私网地址，统计口径与原始表一致，不影响该披露。
		blocked, detected, fromRollup, err := securityOverviewTodayCounts(db.MetricsDB, todayStart, now)
		trackErr(err)
		overview.TodayBlocked, overview.TodayDetected, todayFromRollup = blocked, detected, fromRollup
		// 人机计数与今日拦截/检测同源（分钟 rollup）；人机就绪标记缺失（升级回填
		// 未完成）时人机表不完整，必须回退原始表直算。
		humanReady, okHumanReady, rerr := loadThreatRollupRawState(db.MetricsDB, threatRollupHumanReadyKey)
		trackErr(rerr)
		challenged, failed, err := securityOverviewTodayHumanCounts(db.MetricsDB, todayStart, todayFromRollup && okHumanReady && humanReady == "1")
		trackErr(err)
		overview.TodayChallenged, overview.TodayHumanFail = challenged, failed
		coverageFrom, err := threatRawCoverageStart(db.MetricsDB)
		trackErr(err)
		rawCoverageFrom = coverageFrom
		backfillIncomplete = rawCoverageFrom != "" && rawCoverageFrom > sevenDayStartUTC
	}
	// 活跃策略=启用且任一阶段特征非空：旧口径
	// `mode!='off'` 滞留阶段化前语义——stage1/stage2 策略 mode 恒归一 off，
	// 纯 stage1/2 部署显示 0。空策略（无任何特征）不计。
	// 谓词 enabled=1 与生成路径一致：正常写入路径恒显式落 enabled（schema
	// 默认 TRUE），enabled IS NULL 只可能来自带外改库/旧备份还原。这类行在
	// 生成路径不发射、在绑定视图按禁用呈现，而列表/详情投影按 schema 默认
	// 呈现启用——口径差异系带外边角，不在本查询折算 NULL 行（避免为一条
	// 不可达路径引入三面新口径）。
	policyRows, perr := db.DB.Query("SELECT " + securityPolicySelectColumns + " FROM security_policies WHERE enabled=1")
	if perr != nil {
		trackErr(perr)
	} else {
		active := 0
		for policyRows.Next() {
			var p models.SecurityPolicy
			if err := scanSecurityPolicy(policyRows, &p); err != nil {
				// 行 scan 失败不得静默跳行——计入
				// firstErr 走显式报错口径（全零面板与「无攻击」不可区分）。
				trackErr(err)
				continue
			}
			fs := models.PolicyTypeFeatures(&p)
			// 响应安全头（GResponse）与四阶段特征同集合：只配响应头的启用
			// 策略是真实生效的活跃策略，漏计会让兼容口径虚报 0。
			if fs.G0 || fs.G1 || fs.G2 || fs.G3 || fs.GResponse {
				active++
			}
		}
		trackErr(policyRows.Err()) // 迭代失败显式报错
		policyRows.Close()
		overview.ActivePolicies = active
	}

	overview.CRSVersion = services.CRSBundledVersion
	overview.UpdateStatus = "idle"
	var crsVersion, crsUpdateStatus string
	// 查询失败纳入 trackErr（对齐 ActivePolicies 口径与本函数
	// 自述标准「任一查询失败都必须显式报错」）。无行（ErrNoRows）是全新安装的
	// 合法状态，保持 200 捆绑版本回落（fallsBackToBundledCRSVersion 钉住），
	// 不计入故障。
	if err := db.DB.QueryRow(`SELECT version, COALESCE(update_status,'idle') FROM security_crs_version WHERE id=1`).Scan(&crsVersion, &crsUpdateStatus); err == nil {
		if crsVersion != "" {
			overview.CRSVersion = crsVersion
		}
		overview.UpdateStatus = crsUpdateStatus
	} else if !errors.Is(err, sql.ErrNoRows) {
		trackErr(err)
	}
	var crsSnapshot *services.CRSUpdateStatusSnapshot
	if mgr := services.GetCRSUpdateManager(); mgr != nil {
		snapshot := mgr.StatusSnapshot()
		crsSnapshot = &snapshot
	}
	overview.UpdateStatus = overlayCRSOverviewUpdateStatus(overview.UpdateStatus, crsSnapshot)

	// 7-day trend: always the full today-6 … today slice (local dates), zero-filled.
	// 日桶由 loadSecurityOverviewAggregates 按 today 携带的时区逐日本地边界
	// 构造（DST 正确），本函数只传 loc.String() 作缓存键身份，不拼偏移。
	// MetricsDB 未装配：主库字段（活跃策略/库状态）照常返回，metrics 面板零值
	// 200 而非 panic（对齐家族：ListSecurityEvents/
	// GetIPEventCount/GetRuleStageStats 同口径）。
	if db.MetricsDB == nil {
		overview.Trend = []models.SecurityTrendPoint{}
		overview.TopIPs = []models.SecurityTopIP{}
		overview.AttackTypes = []models.SecurityAttackType{}
		overview.AttackTypesStage = []models.SecurityAttackType{}
		if firstErr != nil {
			services.Logf("error", "security overview: query failed: %v", firstErr)
			c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "security.overviewQueryFailed"))
			return
		}
		c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: securityOverviewResponse{
			SecurityOverview:   overview,
			RawCoverageFrom:    rawCoverageFrom,
			BackfillIncomplete: backfillIncomplete,
			RawCoverageLimited: backfillIncomplete,
			IncludesReserved:   true,
			Ingestion:          services.SecurityEventsIngestionHealthSnapshot(),
		}})
		return
	}
	// 近 7 天聚合（趋势/Top10 IP/攻击族）走 SWR 进程内缓存：未过期条目零
	// 查询返回；过期条目立即返回旧快照并触发后台刷新（水位增量/rollup 全量，
	// 数据滞后 ≤ 刷新周期），避免每次轮询对原始表执行多趟 7 天全窗口扫描。
	agg, aggErr := loadSecurityOverviewAggregates(db.MetricsDB, now, todayStartUTC, loc.String())
	trackErr(aggErr)
	overview.Trend = agg.trend
	overview.TopIPs = agg.topIPs
	overview.AttackTypes = agg.attackTypes
	overview.AttackTypesStage = agg.attackTypesStage
	// 日界窗口计数与正常请求差分（30s 聚合缓存体同源）：today_blocked_tcp
	// 自逐请求直算下沉进缓存（同款原始表窗口，口径不变）；昨日窗口与正常
	// 请求字段口径披露见 models.SecurityOverview 对应字段注释。
	overview.TodayBlockedTCP = agg.todayBlockedTCP
	overview.TodayDetectedTCP = agg.todayDetectedTCP // L4 信任检测（trust_detect）经摄取升格产 tcp+trust
	overview.YesterdayBlocked = agg.yesterdayBlocked
	overview.YesterdayBlockedTCP = agg.yesterdayBlockedTCP
	overview.YesterdayDetected = agg.yesterdayDetected
	overview.YesterdayDetectedTCP = agg.yesterdayDetectedTCP // L4 信任检测（trust_detect）经摄取升格产 tcp+trust
	// 正常请求主数值 = HTTP + TCP 合计（未拦截且未检测的全部放行流量，含规则
	// 未匹配的直连语义边界见 models/apidocs 披露）；HTTP/TCP 拆分行各自单列。
	overview.NormalToday = agg.normalTodayHTTP + agg.normalTodayTCP
	overview.NormalTodayHTTP = agg.normalTodayHTTP
	overview.NormalTodayTCP = agg.normalTodayTCP
	overview.NormalYesterday = agg.normalYesterdayHTTP + agg.normalYesterdayTCP
	overview.NormalYesterdayHTTP = agg.normalYesterdayHTTP
	overview.NormalYesterdayTCP = agg.normalYesterdayTCP

	if firstErr != nil {
		services.Logf("error", "security overview: query failed: %v", firstErr)
		c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "security.overviewQueryFailed"))
		return
	}
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: securityOverviewResponse{
		SecurityOverview:   overview,
		RawCoverageFrom:    rawCoverageFrom,
		BackfillIncomplete: backfillIncomplete,
		RawCoverageLimited: backfillIncomplete,
		// includes_reserved 仅描述今日两项的路径分叉：今日计数走 rollup 时
		// 与大屏同口径排除私网/保留地址（false）；回退原始表直算时含私网
		// （true，旧口径）。trend/top_ips/attack_types 两路径恒含保留地址
		// （新维度表写入侧同口径），不在该字段披露范围内。
		IncludesReserved: !todayFromRollup,
		Ingestion:        services.SecurityEventsIngestionHealthSnapshot(),
	}})
}

func (h *Handlers) GetCRSInfo(c *gin.Context) {
	crsOK, _ := services.SecurityLibraryStatus()
	info := models.CRSInfo{
		Version:       services.CRSBundledVersion,
		ServerVersion: getCaddyVersion(),
		AutoUpdate:    true,
		Available:     crsOK,
		// 默认 nil=未知(latest 缓存未知/版本解析失败时三态化,
		// 不再 fail-open 宣称「已是最新」)。
		UpdateStatus: "idle",
	}
	var stored struct {
		version, updatedAt, updateStatus, message, nextUpdate, lastChecked, trigger string
		autoUpdate                                                                  bool
	}
	err := db.DB.QueryRow(`SELECT version, COALESCE(updated_at,''), COALESCE(update_status,'idle'),
		COALESCE(message,''), COALESCE(next_update,''), COALESCE(last_checked,''), COALESCE(trigger,''), COALESCE(auto_update,1)
		FROM security_crs_version WHERE id=1`).
		Scan(&stored.version, &stored.updatedAt, &stored.updateStatus, &stored.message,
			&stored.nextUpdate, &stored.lastChecked, &stored.trigger, &stored.autoUpdate)
	// 仅行缺失(新安装)合法回落默认;真实 DB 故障 500
	// 可见——此前一律吞错,用户看到假默认值。
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "security.crsVersionInfoLoadFailed"))
		return
	}
	if err == nil {
		if stored.version != "" {
			info.Version = stored.version
		}
		info.UpdatedAt = stored.updatedAt
		// 库值按角色投影（与 crsstatus 读侧快照单源同函数）：从节点上的
		// 活动态残留不改写库，只在本端点呈现 failed + 归属文案，避免规则库
		// 卡片显示「更新中」而「立即更新」弹框显示「本节点不执行该任务」。
		info.UpdateStatus, info.Message = services.ProjectActiveUpdateStatusForLocalRole(stored.updateStatus, stored.message)
		info.LastChecked = stored.lastChecked
		info.Trigger = stored.trigger
		info.AutoUpdate = stored.autoUpdate
		if stored.autoUpdate {
			info.NextUpdate = stored.nextUpdate
		}
	}
	if mgr := services.GetCRSUpdateManager(); mgr != nil {
		if snap := mgr.StatusSnapshot(); services.IsActiveCRSStatus(snap.Status) {
			info.UpdateStatus = snap.Status
			info.Trigger = snap.Trigger
			info.Message = snap.Message
		}
		info.RuleCount = mgr.RuleCount()
		mgr.RefreshLatestAsync()
		if latest, known := mgr.LatestVersionCached(); known {
			if cmp, cmpErr := services.CompareCRSVersions(latest, info.Version); cmpErr == nil {
				latestFlag := cmp <= 0
				info.IsLatest = &latestFlag
			}
		}
	} else {
		if count, countErr := services.CountSecRulesLive(); countErr == nil {
			info.RuleCount = count
		}
	}
	info.ScheduleDays, info.ScheduleTime = services.CRSSchedule()
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: info})
}

func (h *Handlers) UpdateCRSAutoUpdate(c *gin.Context) {
	// 版本表 auto_update 在导入全量替换范围内（security_crs_version 等四表）：
	// 窗口内写会被导入覆盖或撞写锁 500——与同族 global_config/版本表写者
	// 同口径 409 fast-fail（见 libAutoUpdate，先于 body 解析）。
	autoUpdate, ok := h.libAutoUpdate(c, libAutoUpdateSpec{
		ImportKey:      "backup.importInProgressUpdateRuleLibAutoUpdate",
		InvalidMessage: "common.invalidRequestParams",
	}, services.SetCRSAutoUpdate)
	if !ok {
		return
	}
	recordAudit(c, "更新", "CRS规则库", services.AuditRawDetail("自动更新已"+enabledStateLabel(autoUpdate)) /* audit-detail raw */)
	notify.Publish(notify.Event{Type: notify.EvtLibSettingsChanged, Fields: map[string]string{"1": c.GetString("username"), "2": "CRS/IP 库", "3": "自动更新开关"}})
	c.JSON(http.StatusOK, apimsg.Envelope(0, "security.updated"))
}

// updateLibSchedule 三库定时调度端点共享骨架：载荷校验（星期集去重后非空、
// HH:MM）→ 主节点门（与 UpdateCRSAutoUpdate 同口径）→ 保存即重排
// next_update。成功返回归一后的星期集与时间；审计与 200 响应由各端点自行
// 完成——recordAudit 的事件对象须字面量（audit_vocabulary_test 卡口）。
func (h *Handlers) updateLibSchedule(c *gin.Context, save func([]int, string) error) ([]int, string, bool) {
	// 三库排程（CRS/IP2Region/威胁库/爬虫库共用骨架）写版本表/源表的排程列，
	// 均在导入全量替换范围内——窗口内保存会被导入覆盖（用户以为已改排程）
	// 或撞写锁 500，与同族写端点同口径 409 fast-fail。
	if rejectWriteDuringImport(c, "backup.importInProgressUpdateTaskSchedule") {
		return nil, "", false
	}
	var req struct {
		Days []int  `json:"days"`
		Time string `json:"time"`
	}
	if !guardConfiguredJSONBody(c) {
		return nil, "", false
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "common.invalidRequestParams"))
		return nil, "", false
	}
	days := services.NormalizeScheduleDays(req.Days)
	if len(days) == 0 {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.scheduleDayRequired"))
		return nil, "", false
	}
	if !services.ValidScheduleHHMM(req.Time) {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.invalidScheduleTimeFormat"))
		return nil, "", false
	}
	if !requireMasterNode(c) {
		return nil, "", false
	}
	if err := save(days, req.Time); err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return nil, "", false
	}
	return days, req.Time, true
}

// libAutoUpdateSpec 三库「自动更新」开关端点的差异面：导入写门文案、审计
// 对象/明细、错误响应前缀与非法载荷文案。骨架（导入 409 → body 解析 →
// 主节点门 → 保存 → 审计 → 200）单源，差异全部经此结构表达。
type libAutoUpdateSpec struct {
	// ImportKey 导入窗口内的 409 词条键（响应正文按动作各一键，参数不能是
	// 动作词——英文界面会残留中文）。
	ImportKey      string
	InvalidMessage string
}

// libAutoUpdate 执行三库「自动更新」开关写入的共享骨架，返回已落库的开关值
// （ok=false 表示已写好响应）。审计与 200 响应由各端点自行完成——recordAudit
// 的事件对象须字面量（audit_vocabulary 门禁不认动态对象）。
//
// 导入门必须先于 body 解析：三张表（security_crs_version /
// security_ip2region_version / security_threat_sources）都在导入全量替换
// 清单内，窗口内写入要么被导入静默覆盖、要么撞写锁 500，两者都比 409 差。
func (h *Handlers) libAutoUpdate(c *gin.Context, spec libAutoUpdateSpec, save func(bool) error) (bool, bool) {
	if rejectWriteDuringImport(c, spec.ImportKey) {
		return false, false
	}
	var req struct {
		// 指针语义——缺字段/null 绑定成功时得到 nil（显式 400），
		// 非指针 bool 会静默取 false 并写库（脚本/MCP 部分更新或键名漂移
		// 可无提示停止安全规则自动更新，审计却记录为用户主动关闭）。
		AutoUpdate *bool `json:"auto_update"`
	}
	if !guardConfiguredJSONBody(c) {
		return false, false
	}
	if err := c.ShouldBindJSON(&req); err != nil || req.AutoUpdate == nil {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, spec.InvalidMessage))
		return false, false
	}
	// 与 Start*Update 同口径主节点门——从节点版本行/源行在同步段内，
	// 本地写会被下次快照覆盖。
	if !requireMasterNode(c) {
		return false, false
	}
	if err := save(*req.AutoUpdate); err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "security.libAutoUpdateSaveFailed", err))
		return false, false
	}
	return *req.AutoUpdate, true
}

// startLibUpdate 三库手动更新触发端点共享骨架（主节点门 → 任务引擎装配门 →
// 单飞 409 → 引擎受理）。执行体由任务引擎注册的执行器承载，端点零旁路。
func (h *Handlers) startLibUpdate(c *gin.Context, taskID, family, displayName string) {
	// 手动更新仅限主节点（从节点本地更新会造成磁盘/DB 分叉：主节点下次集群
	// 同步把状态行覆盖回主节点口径，而从节点的启动对账是 master-only）。
	if !requireMasterNode(c) {
		return
	}
	te := services.TaskEngine()
	if te == nil {
		respondTaskEngineUnavailable(c)
		return
	}
	// 四个库合并为一个排程任务且任务体单飞：任一库在途，合并任务就是在途。
	if te.IsTaskInFlight(services.SecurityLibraryUpdateTaskID) {
		c.JSON(http.StatusConflict, apimsg.Envelope(409, "security.taskRunningRetryLater"))
		return
	}
	op := auditOperator(c)
	// 四个规则 / 情报库合并为一个排程任务：这里先登记「只更新这一个库」，再触发合并任务
	//（taskID 是库名，不是引擎任务 id——直接拿它触发会报「任务未注册」）。登记只对下一次
	// 手动触发生效，任务体单飞，所以不会串到别的库上。
	if err := services.RequestManualLibraryUpdate(taskID); err != nil {
		respondTaskTriggerAdmissionError(c, err)
		return
	}
	// 响应前同步预占位；暂停/停止/角色/单飞拒绝不得伪报 200 running。
	// 任务体审计仍按自记族单记口径。
	if err := services.TriggerTaskAsync(te, services.SecurityLibraryUpdateTaskID, services.TriggerAuditContext{
		Operator: op, Family: family, Name: displayName,
	}); err != nil {
		respondTaskTriggerAdmissionError(c, err)
		return
	}
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: gin.H{"status": "running", "trigger": "manual"}})
}

// libUpdateStatus 三库「更新状态」端点共享骨架：manager 未装配 → 500；否则按
// project 把快照投影为响应体。三库快照类型不同（威胁库为任务级状态对象），
// 差异只体现在投影函数，端点壳、nil 门与响应包装单源。
func libUpdateStatus[S any](c *gin.Context, serviceLabel string, mgr *S, project func(*S) any) {
	if mgr == nil {
		c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "security.libUpdateServiceNotInitialized", serviceLabel))
		return
	}
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: project(mgr)})
}

// libUpdateLogs 三库更新日志端点共享骨架：单一日志数据源（2026-09-29 用户
// 约定）——任务日志文件即更新日志，规则集页弹框与任务监控日志弹框同文件同
// 内容（含生命周期行）。
func libUpdateLogs(c *gin.Context, taskID string) {
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: map[string]string{"content": readUpdateLogWithRotation(taskengine.TaskLogPath(taskID))}})
}

var scheduleWeekdayLabels = []string{"", "一", "二", "三", "四", "五", "六", "日"}

func scheduleDaysLabel(days []int) string {
	parts := make([]string, 0, len(days))
	for _, d := range days {
		if d >= 1 && d <= 7 {
			parts = append(parts, scheduleWeekdayLabels[d])
		}
	}
	return strings.Join(parts, "、")
}

// UpdateCRSSchedule 保存 CRS 定时更新排程（星期多选 + 时间；保存即重排）。
func (h *Handlers) UpdateCRSSchedule(c *gin.Context) {
	days, hhmm, ok := h.updateLibSchedule(c, services.SetCRSSchedule)
	if !ok {
		return
	}
	recordAudit(c, "更新", "CRS规则库", services.AuditRawDetail(fmt.Sprintf("定时更新设置：每周%s %s", scheduleDaysLabel(days), hhmm)) /* audit-detail raw */)
	notify.Publish(notify.Event{Type: notify.EvtLibSettingsChanged, Fields: map[string]string{"1": c.GetString("username"), "2": "CRS/IP 库", "3": "定时设置"}})
	c.JSON(http.StatusOK, apimsg.Envelope(0, "security.updated"))
}

func (h *Handlers) StartCRSUpdate(c *gin.Context) {
	// V2（约定）：手动触发统一经任务引擎——task_runs/单飞/历史归一
	// （曾直调 manager.StartUpdate rc.RunID=0，历史零记录、引擎旁路）。
	h.startLibUpdate(c, "crs", "CRS规则库", "CRS 更新")
}

func (h *Handlers) GetCRSUpdateStatus(c *gin.Context) {
	libUpdateStatus(c, "CRS", services.GetCRSUpdateManager(), func(mgr *services.CRSUpdateManager) any {
		snap := mgr.StatusSnapshot()
		return gin.H{
			"status":      snap.Status,
			"trigger":     snap.Trigger,
			"started_at":  snap.StartedAt,
			"finished_at": snap.FinishedAt,
			"message":     snap.Message,
			"version":     snap.Version,
		}
	})
}

// updateLogMaxBytes 更新日志响应体上限（单代）。两代拼接后同受此上限约束，
// 否则「.1 副本 + 当前文件」会把响应体放大到两倍（各代独立 128KiB 截断）。
const updateLogMaxBytes = 128 * 1024

// truncateLogTail 保留文本末尾 maxBytes 字节（日志看的是最近输出）。截断点
// 回退到 UTF-8 字符边界，避免把多字节字符切成半个（前端按文本渲染）。
func truncateLogTail(text string, maxBytes int) string {
	if maxBytes <= 0 || len(text) <= maxBytes {
		return text
	}
	cut := len(text) - maxBytes
	for cut < len(text) && text[cut]&0xC0 == 0x80 {
		cut++
	}
	return text[cut:]
}

// readUpdateLogWithRotation 读更新日志（含上一代 .1 轮转副本，旧代在前）——
// CRS/IP2Region/威胁三库更新日志端点共用。单份读取失败留 warn（文件不存在
// 不算错误），不因历史副本不可读丢掉当前文件内容。
func readUpdateLogWithRotation(path string) string {
	content, err := readLogTailFile(path)
	if err != nil {
		services.Logf("warn", "读取更新日志失败（%s）: %v", path, err)
	}
	oldData, oldErr := readLogTailFile(path + ".1")
	if oldErr != nil {
		services.Logf("warn", "读取更新日志轮转副本失败（%s.1）: %v", path, oldErr)
	}
	if oldData != "" {
		content = oldData + content
	}
	return truncateLogTail(content, updateLogMaxBytes)
}

func (h *Handlers) GetCRSUpdateLogs(c *gin.Context) {
	libUpdateLogs(c, "crs")
}

func (h *Handlers) GetIP2RegionInfo(c *gin.Context) {
	_, ipOK := services.SecurityLibraryStatus()
	ipVersion, _ := services.GetIP2RegionVersion()
	info := models.IP2RegionInfo{
		Available: ipOK,
		Version:   ipVersion,
		DbSize:    services.GetIP2RegionEntryCount(),
		// 行缺失兜底与 schema/种子默认对齐（TRUE）。
		AutoUpdate:   true,
		UpdateStatus: "idle",
	}
	err := db.DB.QueryRow(`SELECT COALESCE(updated_at,''), COALESCE(update_status,'idle'), COALESCE(message,''), COALESCE(trigger,''), COALESCE(last_checked,''), COALESCE(next_update,''), COALESCE(auto_update,1)
		FROM security_ip2region_version WHERE id=1`).
		Scan(&info.UpdatedAt, &info.UpdateStatus, &info.Message, &info.Trigger, &info.LastChecked, &info.NextUpdate, &info.AutoUpdate)
	// 同 GetCRSInfo——真实 DB 故障 500,仅缺行回落。
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "security.ip2regionVersionInfoLoadFailed"))
		return
	}
	// 同 GetCRSInfo：库值活动态按角色投影（读侧单源、不写库）——从节点的
	// 残留活动态不得让 IP 库卡片显示「更新中」。
	info.UpdateStatus, info.Message = services.ProjectActiveUpdateStatusForLocalRole(info.UpdateStatus, info.Message)
	if err == nil && info.Version == "" {
		info.Version = "unknown"
	}
	// 与 GetCRSInfo 同口径：自动更新关闭时不回传残留的未来排程——否则 UI
	// 显示「下次更新」时间却永不触发（排程只在 auto_update=1 时武装）。
	if err == nil && !info.AutoUpdate {
		info.NextUpdate = ""
	}
	if mgr := services.GetIP2RegionUpdateManager(); mgr != nil {
		if snap := mgr.StatusSnapshot(); services.IsActiveIP2RegionStatus(snap.Status) {
			info.UpdateStatus = snap.Status
			info.Trigger = snap.Trigger
			info.Message = snap.Message
		}
	}
	info.ScheduleDays, info.ScheduleTime = services.IP2RegionSchedule()
	// IPv6 数据源五字段（关闭=未启用配置态，非错误；从节点投影同 v4 口径——
	// 活动态任务态不落在只读节点展示里，v6_update_status 只承载源终态）。
	info.V6Enabled = services.IsIP2RegionV6Enabled()
	info.V6Version, _ = services.GetIP2RegionV6Version()
	info.V6DbSize = services.GetIP2RegionV6EntryCount()
	info.V6UpdateStatus = "idle"
	// 与 v4 同口径：真实 DB 故障 500，仅缺行回落（吞错会把存储故障伪装成
	// 「v6 从未更新」的正常展示态）。
	if err := db.DB.QueryRow(`SELECT COALESCE(v6_updated_at,''), COALESCE(v6_update_status,'idle'), COALESCE(v6_message,'')
		FROM security_ip2region_version WHERE id=1`).
		Scan(&info.V6UpdatedAt, &info.V6UpdateStatus, &info.V6Message); err != nil && !errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "security.ip2regionVersionInfoLoadFailed"))
		return
	}
	if info.V6Version == "" {
		info.V6Version = "unknown"
	}
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: info})
}

// SetIP2RegionV6Enabled IPv6 数据源用户开关（单任务双源形态的 v6 侧唯一写面）：
// 保存后立即重载 Caddy——xdb_v6_path 是渲染面键（buildGeoipHandler/
// geoipMatcherSet/l4SecSampleHandler），不重载则开关与运行配置分叉到下次
// 任意重载。开关落库成功而重载失败时返回 200+警告（配置已持久化，重载可
// 手动收敛；与更新任务「Caddy 侧待下次重载生效」同语义），500 会误导用户
// 以为开关未保存。
func (h *Handlers) SetIP2RegionV6Enabled(c *gin.Context) {
	// security_ip2region_version 在导入全量替换范围内：窗口内切换会被导入的
	// 整表替换静默回滚（开关「自己弹回」），或撞写锁 30s 后 500——与同表
	// auto-update/schedule 端点同族 409 fast-fail。门先于 body 解析。
	if rejectWriteDuringImport(c, "backup.importInProgressToggleIPv6GeoDB") {
		return
	}
	// 与同族写端点同口径：超限请求体在绑定解析前按「请求体过大」413 拒绝
	// （guardConfiguredJSONBody 家族），不得把超限交给 ShouldBindJSON 折成
	// 400 的另一类结果。
	if !guardConfiguredJSONBody(c) {
		return
	}
	var req struct {
		Enabled *bool `json:"enabled"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || req.Enabled == nil {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "common.invalidRequestParams"))
		return
	}
	enabled := *req.Enabled
	if err := services.SetIP2RegionV6Enabled(enabled); err != nil {
		// 5xx 固定文案（business 组政策同口径，虽挂 admin 组）：DB 错误细节
		// 由服务层 SetIP2RegionV6Enabled 的 error 日志留痕，响应不拼接。
		c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "security.ipv6ToggleSaveFailed"))
		return
	}
	// 开关变化改变 v4+v6 并集树（v6 段并入/移出选项树与校验 known 集）。
	services.WriteIP2RegionTreeCacheForToggle()
	recordAudit(c, "更新", "IP数据库", services.AuditRawDetail("IPv6 地理库已"+enabledStateLabel(enabled)) /* audit-detail raw */)
	// 开关已落库：库设置变更事件随「已保存」事实发布，重载成功与否都发（与默认策略
	// 应用的退化分支同口径——此前只在重载成功后发，订阅方会因一次重载失败漏掉这次变更）。
	notifyPublish(notify.Event{Type: notify.EvtLibSettingsChanged, Fields: map[string]string{"1": c.GetString("username"), "2": "CRS/IP 库", "3": "IPv6 开关"}})
	applyErr := h.applyCaddyConfigE()
	if applyErr != nil {
		// 200 注记面向任意登录用户：/load 传输错误恒含 admin 地址，与
		// finishTxApply 退化提交注记同口径经 RedactCaddyAdminEndpoint 脱敏
		//（详情由 applyCaddyConfigE 的日志/横幅留痕）。脱敏包裹必须内联在
		// 响应写点（okFailureNoteLeaks 按写点实参识别脱敏出口）。
		c.JSON(http.StatusOK, apimsg.Envelope(0, "security.savedButCaddyReloadFailed", services.RedactCaddyAdminEndpoint(applyErr.Error())))
		return
	}
	c.JSON(http.StatusOK, apimsg.Envelope(0, "security.updated"))
}

// ip2RegionRegionsResponse regions 响应体：地域树 + country_names_cn 并行
// 字段。树结构（provinces/cities/countries）保持旧形态（存量消费方零破坏）；
// zh 映射是 geoipnames 二进制静态表（非 xdb 派生态），在响应层透传而不入树
// ——regions.json 缓存体积与重建逻辑零改动。
type ip2RegionRegionsResponse struct {
	services.IP2RegionRegionTree
	// CountryNamesCN：海外国家英文→中文映射（单源 geoipnames.CountryNamesCN
	// 全表透传，v2.3.7 修正）——前端级联「海外国家」子节点中文标签；缺失时
	// 前端回退英文标签（向后兼容）。
	CountryNamesCN map[string]string `json:"country_names_cn"`
}

func (h *Handlers) GetIP2RegionRegions(c *gin.Context) {
	// 与校验端（ValidateGeoIPCountries）同源：live searcher 优先、缓存兜底，
	// 避免带外替换 xdb 后两端分叉。
	// 返回级联结构——provinces 保持旧形态（数组，存量消费方
	// 兼容），cities 为省→城市集映射（区域精确到市；海外为一级条目无城市）。
	tree := services.GetIP2RegionRegionTree()
	if tree == nil {
		tree = &services.IP2RegionRegionTree{
			Provinces: services.GetIP2RegionProvinceList(),
			Cities:    map[string][]string{},
			Countries: []string{},
		}
	}
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: ip2RegionRegionsResponse{
		IP2RegionRegionTree: *tree,
		CountryNamesCN:      geoipnames.CountryNamesCN,
	}})
}

func (h *Handlers) UpdateIP2RegionAutoUpdate(c *gin.Context) {
	// 版本表 auto_update 在导入全量替换范围内（security_ip2region_version 在
	// configBackupTables）：窗口内写会被导入静默覆盖（用户以为已关，实际仍
	// 自动更新，或反之）或撞写锁 30s 后 500——与 CRS/威胁库同族 409 fast-fail。
	autoUpdate, ok := h.libAutoUpdate(c, libAutoUpdateSpec{
		ImportKey:      "backup.importInProgressUpdateIPLibraryAutoUpdate",
		InvalidMessage: "common.invalidRequestParams",
	}, services.SetIP2RegionAutoUpdate)
	if !ok {
		return
	}
	recordAudit(c, "更新", "IP数据库", services.AuditRawDetail("自动更新已"+enabledStateLabel(autoUpdate)) /* audit-detail raw */)
	notify.Publish(notify.Event{Type: notify.EvtLibSettingsChanged, Fields: map[string]string{"1": c.GetString("username"), "2": "CRS/IP 库", "3": "自动更新开关"}})
	c.JSON(http.StatusOK, apimsg.Envelope(0, "security.updated"))
}

// UpdateIP2RegionSchedule 保存 IP2Region 定时更新排程（星期多选 + 时间；
// 保存即重排）。
func (h *Handlers) UpdateIP2RegionSchedule(c *gin.Context) {
	days, hhmm, ok := h.updateLibSchedule(c, services.SetIP2RegionSchedule)
	if !ok {
		return
	}
	recordAudit(c, "更新", "IP数据库", services.AuditRawDetail(fmt.Sprintf("定时更新设置：每周%s %s", scheduleDaysLabel(days), hhmm)) /* audit-detail raw */)
	notify.Publish(notify.Event{Type: notify.EvtLibSettingsChanged, Fields: map[string]string{"1": c.GetString("username"), "2": "CRS/IP 库", "3": "定时设置"}})
	c.JSON(http.StatusOK, apimsg.Envelope(0, "security.updated"))
}

func (h *Handlers) StartIP2RegionUpdate(c *gin.Context) {
	// 同 StartCRSUpdate——手动更新仅限主节点，统一经任务引擎。
	h.startLibUpdate(c, "ip2region", "IP数据库", "IP2Region 更新")
}

func (h *Handlers) GetIP2RegionUpdateStatus(c *gin.Context) {
	libUpdateStatus(c, "IP2Region", services.GetIP2RegionUpdateManager(), func(mgr *services.IP2RegionUpdateManager) any {
		snap := mgr.StatusSnapshot()
		return gin.H{
			"status":      snap.Status,
			"trigger":     snap.Trigger,
			"started_at":  snap.StartedAt,
			"finished_at": snap.FinishedAt,
			"message":     snap.Message,
			"version":     snap.Version,
		}
	})
}

func (h *Handlers) GetIP2RegionUpdateLogs(c *gin.Context) {
	libUpdateLogs(c, "ip2region")
}

// BuildCorazaDirectives is in services/security.go to avoid circular dependency
// (services can't import handlers).

// GetAllSecurityBindings（v2.2.0）：一规则可绑多策略——返回 map[string][]BindingInfo，
// 每规则的绑定按执行序（rank ASC，请求序承载；rank=0 遗留行由 policy_id 次序键
// 兜底）排序；取代旧的 map[string]BindingInfo 单值覆盖形态。
func (h *Handlers) GetAllSecurityBindings(c *gin.Context) {
	// mode/enabled 与生成投影同默认值 COALESCE：NULL 列
	// 修复前触发 Scan 报错静默丢绑定，而生成路径照常应用该策略。enabled 归一为 0
	// 而非 schema 默认 1——生成路径以 WHERE enabled=1 把 NULL 当禁用，UI 标签须
	// 与后端行为一致（区别于 List 详情的 COALESCE(enabled,1)：那里无 WHERE 过滤）。
	rows, err := db.DB.Query(`SELECT b.rule_caddy_id, p.id, p.name, COALESCE(p.mode,'off'), COALESCE(p.enabled,0), COALESCE(p.block_page_id, 0), CASE WHEN p.block_status_code > 0 THEN p.block_status_code ELSE 403 END, COALESCE(p.is_default_policy,0)
		FROM security_policy_bindings b JOIN security_policies p ON b.policy_id = p.id
		ORDER BY b.rule_caddy_id ASC, b.rank ASC, b.policy_id ASC`)
	if err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	defer rows.Close()
	// block_page_id：前端据此计算「首个启用且配置了拦截页面的策略」，
	// 与后端生成口径（首个 enabled 且 block_page_id>0）一致。block_status_code
	//（拦截页归因）：前端冲突提示与 Rules 页锁形弹框展示「页名(状态码)」，
	// NULL/0 归一 403（CASE WHEN，非 COALESCE——库存未设置为 0 非 NULL）与
	// 生成路径（buildBlockPageAttributionRoute 的 0→403）同口径。
	type BindingInfo struct {
		PolicyID int    `json:"policy_id"`
		Name     string `json:"name"`
		// NameKey 预置策略显示名稳定码（默认策略才有；用户自建策略为空串）。
		NameKey         string `json:"name_key"`
		Mode            string `json:"mode"`
		Enabled         bool   `json:"enabled"`
		BlockPageID     int    `json:"block_page_id"`
		BlockStatusCode int    `json:"block_status_code"`
	}
	result := map[string][]BindingInfo{}
	for rows.Next() {
		var ruleCaddyID string
		var b BindingInfo
		var isDefault int
		if err := rows.Scan(&ruleCaddyID, &b.PolicyID, &b.Name, &b.Mode, &b.Enabled, &b.BlockPageID, &b.BlockStatusCode, &isDefault); err != nil {
			// 单行扫描失败跳过：不写入零值绑定（policy_id=0/mode="" 会把该规则
			// 错误呈现为「已绑定到空策略」）；迭代错误由下方 rows.Err() 兜底。
			services.Logf("warn", "security bindings: 跳过扫描失败行（规则绑定可能缺失）: %v", err)
			continue
		}
		b.NameKey = defaultPresetPolicyKey(isDefault != 0, b.Name)
		result[ruleCaddyID] = append(result[ruleCaddyID], b)
	}
	if err := rows.Err(); err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: result})
}

// scanSecurityPolicyInto 是 Row/Rows 两形态的唯一扫描实现（历史
// 此前双份拷贝,加列疏漏成为静默错位扫描而非编译错误)。
func scanSecurityPolicyInto(scan func(dest ...any) error, p *models.SecurityPolicy) error {
	var ipWhitelist, ipBlacklist, crsRuleGroups, crsExcludedRules, customRules, geoipCountries, crawlerEnginesJSON string
	var humanExemptPaths string
	var ccPathRules, queueConfig, policyAuxConfig string
	if err := scan(&p.ID, &p.Name, &p.Description, &p.Mode, &p.AnomalyThreshold, &p.IPACLMode, &p.IPACLList, &p.IPACLEnabled, &p.IPWhitelistEnabled, &ipWhitelist, &ipBlacklist,
		&crsRuleGroups, &crsExcludedRules, &customRules, &p.BlockPageID, &p.BlockStatusCode, &p.Enabled, &p.UpdatedBy, &p.CreatedAt, &p.UpdatedAt, &geoipCountries, &p.GeoIPMode, &p.GeoIPCrawlerExempt, &crawlerEnginesJSON, &p.WAFCheckResponse, &p.LogRequestBody, &p.IPACLListRefs, &p.IPWhitelistRefs, &p.PolicyType, &p.TrustDetection,
		&p.HumanVerifyMode, &p.HumanVerifyType, &p.HumanVerifyTTL, &humanExemptPaths,
		&p.CCDetectEnabled, &p.CCRPSLimit, &p.CCRPSWindow, &p.CC4xxRatio, &p.CCMinRequests, &p.CC4xxCount, &p.CCSessionAnomaly, &p.CCSessionUAThreshold,
		&p.CCTriggerAction, &p.CCQueueWaitSec,
		&p.BlockResponseMode,
		&p.ResponseHeadersXContentTypeOptions, &p.ResponseHeadersReferrerPolicy, &p.ResponseHeadersXFrameOptions,
		&p.ResponseHeadersHSTSEnabled, &p.ResponseHeadersHSTSMaxAge, &p.ResponseHeadersHSTSIncludeSubdomains,
		&p.ResponseHeadersCSPMode, &p.ResponseHeadersCSPValue, &p.ResponseHeadersCSPTemplate, &p.ResponseHeadersCSPConfig,
		&ccPathRules, &queueConfig, &p.CRSDirection,
		&p.ScenarioKey, &p.ManagedHash, &policyAuxConfig); err != nil {
		return err
	}
	p.CCPathRules = json.RawMessage(ccPathRules)
	p.QueueConfig = json.RawMessage(queueConfig)
	p.PolicyAuxConfig = json.RawMessage(policyAuxConfig)
	p.IPWhitelist = json.RawMessage(ipWhitelist)
	p.IPBlacklist = json.RawMessage(ipBlacklist)
	p.CRSRuleGroups = json.RawMessage(crsRuleGroups)
	p.CRSExcludedRules = json.RawMessage(crsExcludedRules)
	p.CustomRules = json.RawMessage(customRules)
	p.GeoIPCountries = json.RawMessage(geoipCountries)
	p.GeoIPCrawlerEngines = json.RawMessage(crawlerEnginesJSON)
	p.HumanExemptPaths = json.RawMessage(humanExemptPaths)
	return nil
}

func scanSecurityPolicyRow(row *sql.Row, p *models.SecurityPolicy) error {
	return scanSecurityPolicyInto(row.Scan, p)
}

func scanSecurityPolicy(rows *sql.Rows, p *models.SecurityPolicy) error {
	return scanSecurityPolicyInto(rows.Scan, p)
}

func max1(a, b int) int {
	if a > 0 {
		return a
	}
	return b
}

func rawJSONString(raw json.RawMessage) string {
	if len(raw) == 0 {
		return "[]"
	}
	return string(raw)
}

type securityPolicyDetail struct {
	ID                 int    `json:"id"`
	Name               string `json:"name"`
	NameKey            string `json:"name_key"`
	Description        string `json:"description"`
	Mode               string `json:"mode"`
	AnomalyThreshold   int    `json:"anomaly_threshold"`
	IPACLMode          string `json:"ip_acl_mode"`
	IPACLList          string `json:"ip_acl_list"`
	IPACLEnabled       bool   `json:"ip_acl_enabled"`
	IPWhitelistEnabled bool   `json:"ip_whitelist_enabled"`
	IPWhitelist        string `json:"ip_whitelist"`
	IPBlacklist        string `json:"ip_blacklist"`
	CRSRuleGroups      string `json:"crs_rule_groups"`
	CRSExcludedRules   string `json:"crs_excluded_rules"`
	CustomRules        string `json:"custom_rules"`
	BlockPageID        int    `json:"block_page_id"`
	BlockStatusCode    int    `json:"block_status_code"`
	BlockResponseMode  string `json:"block_response_mode"`
	Enabled            bool   `json:"enabled"`
	CreatedAt          string `json:"created_at"`
	UpdatedAt          string `json:"updated_at"`
	GeoIPCountries     string `json:"geoip_countries"`
	GeoIPMode          string `json:"geoip_mode"`
	// 爬虫豁免两列必须出现在详情 DTO——前端编辑策略时读取并按此
	// 回写；缺席会恒回写 false/默认三引擎，静默关闭豁免。
	GeoIPCrawlerExempt  bool   `json:"geoip_crawler_exempt"`
	GeoIPCrawlerEngines string `json:"geoip_crawler_engines"`
	WAFCheckResponse    bool   `json:"waf_check_response"`
	LogRequestBody      bool   `json:"log_request_body"`
	IPACLListRefs       string `json:"ip_acl_list_refs"`
	IPWhitelistRefs     string `json:"ip_whitelist_refs"`
	// RulePackRefs 商业规则包选择：以 JSON 数组原样输出（与写入接口的返回同形；
	// 恒为数组，空选择为 []）。
	RulePackRefs                         json.RawMessage `json:"rule_pack_refs"`
	PolicyType                           string          `json:"policy_type"`
	TrustDetection                       bool            `json:"trust_detection"`
	HumanVerifyMode                      string          `json:"human_verify_mode"`
	HumanVerifyType                      string          `json:"human_verify_type"`
	HumanVerifyTTL                       int             `json:"human_verify_ttl"`
	HumanExemptPaths                     string          `json:"human_exempt_paths"`
	CCDetectEnabled                      bool            `json:"cc_detect_enabled"`
	CCRPSLimit                           int             `json:"cc_rps_limit"`
	CCRPSWindow                          int             `json:"cc_rps_window"`
	CC4xxRatio                           int             `json:"cc_4xx_ratio"`
	CCMinRequests                        int             `json:"cc_min_requests"`
	CC4xxCount                           int             `json:"cc_4xx_count"`
	CCSessionAnomaly                     bool            `json:"cc_session_anomaly"`
	CCSessionUAThreshold                 int             `json:"cc_session_ua_threshold"`
	CCTriggerAction                      string          `json:"cc_trigger_action"`
	CCQueueWaitSec                       int             `json:"cc_queue_wait_sec"`
	CCPathRules                          string          `json:"cc_path_rules"`
	QueueConfig                          string          `json:"queue_config"`
	CRSDirection                         string          `json:"crs_direction"`
	ResponseHeadersXContentTypeOptions   string          `json:"response_headers_x_content_type_options"`
	ResponseHeadersReferrerPolicy        string          `json:"response_headers_referrer_policy"`
	ResponseHeadersXFrameOptions         string          `json:"response_headers_x_frame_options"`
	ResponseHeadersHSTSEnabled           bool            `json:"response_headers_hsts_enabled"`
	ResponseHeadersHSTSMaxAge            int             `json:"response_headers_hsts_max_age"`
	ResponseHeadersHSTSIncludeSubdomains bool            `json:"response_headers_hsts_include_subdomains"`
	ResponseHeadersCSPMode               string          `json:"response_headers_csp_mode"`
	ResponseHeadersCSPValue              string          `json:"response_headers_csp_value"`
	ResponseHeadersCSPTemplate           string          `json:"response_headers_csp_template"`
	ResponseHeadersCSPConfig             string          `json:"response_headers_csp_config"`
	// 场景托管身份（只由场景应用链写入，不进 Create/Update 请求结构）。
	ScenarioKey     string          `json:"scenario_key"`
	ManagedHash     string          `json:"managed_hash"`
	PolicyAuxConfig json.RawMessage `json:"policy_aux_config"`
}

func newSecurityPolicyDetail(p *models.SecurityPolicy) securityPolicyDetail {
	auxCfg := p.PolicyAuxConfig
	if len(auxCfg) == 0 {
		auxCfg = json.RawMessage("{}")
	}
	return securityPolicyDetail{
		ID:                  p.ID,
		Name:                p.Name,
		NameKey:             p.NameKey,
		Description:         p.Description,
		Mode:                p.Mode,
		AnomalyThreshold:    p.AnomalyThreshold,
		IPACLMode:           p.IPACLMode,
		IPACLList:           p.IPACLList,
		IPACLEnabled:        p.IPACLEnabled,
		IPWhitelistEnabled:  p.IPWhitelistEnabled,
		IPWhitelist:         rawJSONString(p.IPWhitelist),
		IPBlacklist:         rawJSONString(p.IPBlacklist),
		CRSRuleGroups:       rawJSONString(p.CRSRuleGroups),
		CRSExcludedRules:    rawJSONString(p.CRSExcludedRules),
		CustomRules:         rawJSONString(p.CustomRules),
		BlockPageID:         p.BlockPageID,
		BlockStatusCode:     p.BlockStatusCode,
		BlockResponseMode:   normalizeBlockResponseMode(p.BlockResponseMode),
		Enabled:             p.Enabled,
		CreatedAt:           p.CreatedAt,
		UpdatedAt:           p.UpdatedAt,
		GeoIPCountries:      rawJSONString(p.GeoIPCountries),
		GeoIPMode:           p.GeoIPMode,
		GeoIPCrawlerExempt:  p.GeoIPCrawlerExempt,
		GeoIPCrawlerEngines: rawJSONString(p.GeoIPCrawlerEngines),
		WAFCheckResponse:    p.WAFCheckResponse,
		LogRequestBody:      p.LogRequestBody,
		IPACLListRefs:       p.IPACLListRefs,
		IPWhitelistRefs:     p.IPWhitelistRefs,
		RulePackRefs:        json.RawMessage(rulePackRefsOrDefault(p.RulePackRefs)),
		PolicyType:          models.NormalizePolicyType(p.PolicyType),
		TrustDetection:      p.TrustDetection,
		HumanVerifyMode:     p.HumanVerifyMode,
		HumanVerifyType:     p.HumanVerifyType,
		HumanVerifyTTL:      p.HumanVerifyTTL,
		HumanExemptPaths:    string(p.HumanExemptPaths),
		CCDetectEnabled:     p.CCDetectEnabled, CCRPSLimit: p.CCRPSLimit, CCRPSWindow: p.CCRPSWindow,
		CC4xxRatio: p.CC4xxRatio, CCMinRequests: p.CCMinRequests, CC4xxCount: p.CC4xxCount, CCSessionAnomaly: p.CCSessionAnomaly, CCSessionUAThreshold: p.CCSessionUAThreshold,
		CCTriggerAction: p.CCTriggerAction, CCQueueWaitSec: p.CCQueueWaitSec,
		CCPathRules: rawJSONString(p.CCPathRules), QueueConfig: rawJSONString(p.QueueConfig),
		CRSDirection:                       models.CRSDirectionOrDefault(p.CRSDirection),
		ResponseHeadersXContentTypeOptions: p.ResponseHeadersXContentTypeOptions, ResponseHeadersReferrerPolicy: p.ResponseHeadersReferrerPolicy,
		ResponseHeadersXFrameOptions: p.ResponseHeadersXFrameOptions, ResponseHeadersHSTSEnabled: p.ResponseHeadersHSTSEnabled,
		ResponseHeadersHSTSMaxAge: p.ResponseHeadersHSTSMaxAge, ResponseHeadersHSTSIncludeSubdomains: p.ResponseHeadersHSTSIncludeSubdomains,
		ResponseHeadersCSPMode: p.ResponseHeadersCSPMode, ResponseHeadersCSPValue: p.ResponseHeadersCSPValue,
		ResponseHeadersCSPTemplate: p.ResponseHeadersCSPTemplate, ResponseHeadersCSPConfig: p.ResponseHeadersCSPConfig,
		ScenarioKey: p.ScenarioKey, ManagedHash: p.ManagedHash, PolicyAuxConfig: auxCfg,
	}
}

// validateSecurityPolicyEnums 写入侧枚举白名单：mode / ip_acl_mode / geoip_mode
// 与拦截状态码、异常阈值必须落在发射端支持的取值内——「UI 宣称启用、实际零
// 强制」的同型漂移在此拒绝（配额限流已下线，其 rps/burst 形状校验随之退役）。
// 拦截状态码不含 429：429 是 HTTP 请求频次保护（登录/MFA/集群/MCP 端点）的
// 语义，安全链拦截页若用 429 会与之混淆；存量 429 行由 services 侧
// legacySecurityEnumBackfills 归一为 403。
func validateSecurityPolicyEnums(mode, ipACLMode, geoIPMode string, blockStatusCode, anomalyThreshold int) error {
	validBlockStatus := map[int]bool{400: true, 401: true, 403: true, 404: true, 503: true}
	if blockStatusCode != 0 && !validBlockStatus[blockStatusCode] {
		return fmt.Errorf("拦截状态码必须为 400/401/403/404/503 之一，当前值 %d", blockStatusCode)
	}
	if anomalyThreshold != 0 {
		// 2026-09-09:新增 15 档(3 条严重命中);1/3 保留兼容存量(UI 已改按
		// 命中条数语义呈现 5/10/15/20)。CRS 计分:严重+5/错误+4/警告+3。
		validThresholds := map[int]bool{1: true, 3: true, 5: true, 10: true, 15: true, 20: true}
		if !validThresholds[anomalyThreshold] {
			return fmt.Errorf("异常阈值必须为 1/3/5/10/15/20 之一，当前值 %d", anomalyThreshold)
		}
	}
	switch mode {
	// custom_only(2026-09-09 约定):CRS 不生效,仅自定义规则。
	case "", "off", "detection", "blocking", "custom_only":
	default:
		return fmt.Errorf("mode 必须为 off、detection、blocking 或 custom_only，当前值 %s", mode)
	}
	switch ipACLMode {
	case "", "allow", "deny", "绕过":
	default:
		return fmt.Errorf("ip_acl_mode 必须为 allow、deny 或 绕过，当前值 %s", ipACLMode)
	}
	switch geoIPMode {
	// "off" 是区域控制关闭态（名单保留不清单），与 WAF mode/ip_acl 同为三态。
	case "", "off", "allow", "deny":
	default:
		return fmt.Errorf("geoip_mode 必须为 off、allow 或 deny，当前值 %s", geoIPMode)
	}
	return nil
}

// resolveCreatePolicyType 解析创建请求的策略类型（策略实体单职化）：显式
// stage0/stage1/stage2/stage3 合法；缺省（""）按归一后内容推断
// (models.InferPolicyType 单一事实源）；显式 mixed 与非法值报错（mixed 为存量
// 兼容组，不可新建）。旧编号 stage4 经 models.NormalizePolicyType 归一为 stage3
// 后落库（读侧归一只做展示，写侧不得把退役编号原样存入）。
// 显式类型时由本函数内部调用 applyStageZerosToCreate 归一阶段外字段；推断类型
// （第二个返回值 true）的归零由调用方放在全部校验之后、落库之前——非法的阶段外
// 内容照常被校验拒绝，不能因为「反正要丢弃」就放行。
func resolveCreatePolicyType(req *models.CreateSecurityPolicyRequest) (string, bool, error) {
	switch req.PolicyType {
	case "":
		policyType := models.InferPolicyType(&models.SecurityPolicy{
			Mode: req.Mode, AnomalyThreshold: req.AnomalyThreshold,
			IPACLMode: req.IPACLMode, IPACLList: req.IPACLList, IPACLEnabled: req.IPACLEnabled,
			IPWhitelistEnabled: policyWhitelistDefault(req.IPWhitelistEnabled), IPWhitelist: json.RawMessage(req.IPWhitelist),
			IPBlacklist: json.RawMessage(req.IPBlacklist),
			CustomRules: json.RawMessage(req.CustomRules),
			GeoIPMode:   req.GeoIPMode, GeoIPCountries: json.RawMessage(req.GeoIPCountries),
			IPACLListRefs: req.IPACLListRefs, IPWhitelistRefs: req.IPWhitelistRefs,
			HumanVerifyMode: req.HumanVerifyMode, CCDetectEnabled: req.CCDetectEnabled,
			ResponseHeadersXContentTypeOptions: req.ResponseHeadersXContentTypeOptions, ResponseHeadersReferrerPolicy: req.ResponseHeadersReferrerPolicy,
			ResponseHeadersXFrameOptions: req.ResponseHeadersXFrameOptions, ResponseHeadersHSTSEnabled: req.ResponseHeadersHSTSEnabled,
			ResponseHeadersHSTSMaxAge: req.ResponseHeadersHSTSMaxAge, ResponseHeadersHSTSIncludeSubdomains: req.ResponseHeadersHSTSIncludeSubdomains,
			ResponseHeadersCSPMode: req.ResponseHeadersCSPMode, ResponseHeadersCSPValue: req.ResponseHeadersCSPValue,
			ResponseHeadersCSPTemplate: req.ResponseHeadersCSPTemplate, ResponseHeadersCSPConfig: req.ResponseHeadersCSPConfig,
		})
		if policyType == models.PolicyTypeMixed {
			return "", false, fmt.Errorf("策略内容跨多个阶段，请显式按阶段类型（信任名单/IP 访问控制/CC 防护/WAF）分别创建")
		}
		// 「允许模式 + 空名单」的访问控制线上恒拒全部来源，而内容特征判定不把它算作阶段 1
		// 能力（名单为空）：推断会落到别的阶段，阶段外归零就把这道恒拒静默丢掉。这种形状
		// 必须显式按阶段 1 提交。名单载荷畸形时不算「空名单」，留给后面的解析报真实原因。
		listEmpty := req.IPACLList == "" || jsonListPayloadIsEmptyArray(req.IPACLList)
		refsEmpty := req.IPACLListRefs == "" || jsonListPayloadIsEmptyArray(req.IPACLListRefs)
		if req.IPACLEnabled && req.IPACLMode == "allow" && listEmpty && refsEmpty {
			return "", false, &services.ValidationError{Key: "security.policyAclAllowEmptyNeedsStage1"}
		}
		// 缺省类型推断路径与显式类型路径同口径归一拦截状态码：无页策略的
		// deny 恒 403，落库非零值会让详情/列表宣称一个不生效的状态码
		// （旧实现只对显式类型调用归一，API/MCP 省略 policy_type 即可落 404）。
		req.BlockStatusCode = normalizeBlockStatusCode(req.BlockStatusCode, req.BlockPageID)
		return policyType, true, nil
	case models.PolicyTypeStage0, models.PolicyTypeStage1, models.PolicyTypeStage2, models.PolicyTypeStage4, models.PolicyTypeStage3, models.PolicyTypeResponseHeaders:
		// 创建路径的显式类型 = 「按该阶段类型落库」的全量归一契约（编辑器提交
		// 完整表单、单测按全字段建策略均依赖它）；矛盾载荷的显式拒绝只落在
		// 更新路径（那里部分更新 + 显式类型才会出现「保留旧值 vs 静默丢弃」的
		// 二义），见 updateOutOfStageConflict。
		normalized := models.NormalizePolicyType(req.PolicyType)
		applyStageZerosToCreate(req, normalized)
		normalizeCCDetectCarrierCreate(req)
		return normalized, false, nil
	case models.PolicyTypeMixed:
		return "", false, fmt.Errorf("混合策略为存量兼容形态，请按阶段类型（信任名单/IP 访问控制/CC 防护/WAF）创建")
	default:
		return "", false, fmt.Errorf("无效的策略类型：%s（可选 stage0/stage1/stage2/stage3）", req.PolicyType)
	}
}

// normalizeCCDetectCarrierCreate CC 检测载体归一（与 UI ccFormFromIntervention
// 同口径）：lb_human 只在 human_verify_mode 非 off 时发射（buildHumanHandler
// 对 off 返 nil），cc_detect_enabled=true 而 human_verify_mode=off 的组合只在
// 渲染层静默失效——「宣称防护、零强制」（仅 API/MCP/导入可造；UI 表单恒成对
// 归一）。写侧收敛为一致形态：终态 human off 的策略不落 cc_detect_enabled=1。
func normalizeCCDetectCarrierCreate(req *models.CreateSecurityPolicyRequest) {
	if ccCarrierDetectSuppressedByHumanMode(req.HumanVerifyMode) {
		req.CCDetectEnabled = false
	}
}

// ccCarrierDetectSuppressedByHumanMode 报告 human 验证终态是否使 CC 检测载体
// 失效（human_verify_mode 为 off/空/缺省 ⇒ cc_detect_enabled 不得为 1）。写侧
// （normalizeCCDetectCarrierCreate/Update 载体段）与导入侧共用的单源判据，
// 判读口径收敛 humanModeOrDefault。
func ccCarrierDetectSuppressedByHumanMode(humanMode string) bool {
	return humanModeOrDefault(humanMode) == "off"
}

// stageZeroFamily 是「阶段外字段归零」矩阵的元素。Create 与
// Update 两条写路径共用同一份矩阵描述，字段族的具体赋值由各自 applier 完成——
// 新增阶段字段只需在族定义与该族 applier 落一处，不再维护两份逐字段 switch
// （IPWhitelistEnabled nil/false 漂移即双份实现产物）。
type stageZeroFamily int

const (
	stageZeroModeOff         stageZeroFamily = iota // mode → off（阶段 0/1/2 无 WAF 引擎面）
	stageZeroCRSText                                // crs_rule_groups / crs_excluded_rules / custom_rules
	stageZeroWAFFlags                               // waf_check_response / log_request_body
	stageZeroIPACL                                  // ip_acl_enabled / list / list_refs
	stageZeroIPWhitelist                            // ip_whitelist_enabled / list / refs
	stageZeroIPBlacklist                            // ip_blacklist
	stageZeroGeoIP                                  // geoip_mode / geoip_countries
	stageZeroGeoIPCrawler                           // geoip_crawler_exempt / geoip_crawler_engines
	stageZeroHuman                                  // human_verify_* 五列 + cc_*（阶段 2 CC 防护专属）
	stageZeroBlockPageAll                           // block_page_id + block_status_code
	stageZeroTrustDetection                         // trust_detection（stage0 专属）
	stageZeroResponseHeaders                        // response_headers_*（响应安全头策略专属）
)

// outOfStageZeroFamilies 返回该阶段必须归零的字段族——矩阵唯一出处
// （四阶段，2026-11-12 约定）：
//   - stage0 仅保留信任名单 + trust_detection（直通/保留检测，无拦截页）；
//   - stage1 保留 IP ACL/黑名单/GeoIP/爬虫豁免/拦截页；
//   - stage2 = CC 防护：保留人机挑战 + cc_* 阈值 + 挑战页（配额限流已下线）；
//   - stage3 = 内容防护(WAF)：保留 mode/CRS/自定义规则/拦截页，人机/CC/
//     名单/地域全部归零；
//   - stage4 为旧编号，按 stage3 处理（读兼容）。
func outOfStageZeroFamilies(policyType string) []stageZeroFamily {
	policyType = models.NormalizePolicyType(policyType)
	switch policyType {
	case models.PolicyTypeStage0:
		return []stageZeroFamily{stageZeroModeOff, stageZeroCRSText, stageZeroWAFFlags, stageZeroIPACL, stageZeroIPBlacklist, stageZeroGeoIP, stageZeroGeoIPCrawler, stageZeroBlockPageAll, stageZeroHuman, stageZeroResponseHeaders}
	case models.PolicyTypeStage1:
		return []stageZeroFamily{stageZeroModeOff, stageZeroCRSText, stageZeroWAFFlags, stageZeroIPWhitelist, stageZeroTrustDetection, stageZeroHuman, stageZeroResponseHeaders}
	case models.PolicyTypeStage2:
		// CC 防护：突刺/4xx/多UA 阈值、人机挑战与豁免保留；挑战页沿用策略
		// block_page_id（2026-09-25 约定可配），故拦截页/状态码不归零。
		return []stageZeroFamily{stageZeroModeOff, stageZeroCRSText, stageZeroWAFFlags, stageZeroIPACL, stageZeroIPWhitelist, stageZeroIPBlacklist, stageZeroGeoIP, stageZeroGeoIPCrawler, stageZeroTrustDetection, stageZeroResponseHeaders}
	case models.PolicyTypeStage3:
		// 内容防护（WAF）：保留 mode/CRS/自定义规则/拦截页；人机、CC、
		// 名单、地域、信任检测全部归零。
		return []stageZeroFamily{stageZeroIPACL, stageZeroIPWhitelist, stageZeroIPBlacklist, stageZeroGeoIP, stageZeroGeoIPCrawler, stageZeroTrustDetection, stageZeroHuman, stageZeroResponseHeaders}
	case models.PolicyTypeResponseHeaders:
		return []stageZeroFamily{stageZeroModeOff, stageZeroCRSText, stageZeroWAFFlags, stageZeroIPACL, stageZeroIPWhitelist, stageZeroIPBlacklist, stageZeroGeoIP, stageZeroGeoIPCrawler, stageZeroBlockPageAll, stageZeroTrustDetection, stageZeroHuman}
	}
	return nil
}

// normalizeBlockResponseMode 把策略级拦截响应方式归一到
// auto|html|json 三值：auto=按请求头自动选择（浏览器 HTML / API JSON）。
// 空值与非法值一律 auto（fail-safe：保持历史自动行为）。
func normalizeBlockResponseMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "html":
		return "html"
	case "json":
		return "json"
	default:
		return "auto"
	}
}

// normalizeBlockStatusCode 写侧拦截状态码归一口径（Create/Update 单一事实源）：
// 状态码只在「已绑定自定义拦截页」时被渲染消费——无页策略的 deny 恒 403
// （blockStatusForPolicy 仅对有有效页的策略分配合成码）。无页形态落零，
// 避免详情/列表宣称一个不生效的值。
func normalizeBlockStatusCode(statusCode int, blockPageID int) int {
	if blockPageID == 0 {
		return 0
	}
	return statusCode
}

// aclDeniesEverything 「允许模式 + 空生效名单」的访问控制：否定算子配空集恒命中，线上恒拒
// 全部来源（IP 预检与策略引擎都这么发射，不看策略类型）。
func aclDeniesEverything(enabled bool, mode, list, refs string) bool {
	return enabled && mode == "allow" && !jsonListPayloadNonEmpty(list) && !jsonListPayloadNonEmpty(refs)
}

// applyStageZerosToCreate 把阶段外字段归一为零值（类型与内容不漂移；归一先于内容校验，
// 归一后的空内容天然通过各形状校验）。
// stage0 仅保留信任名单+trust_detection（直通/保留检测二选一，无拦截页）；
// stage1 保留 IP ACL/黑名单/GeoIP+拦截页（信任已归属阶段 0，一律清除）；
// stage2 保留 CC 防护（人机挑战 + cc_* 阈值 + 挑战页——2026-09-25 约定可配）；
// stage3 保留 WAF+拦截页。
// mode 归 off（阶段 0/1/2 策略无 WAF 引擎面）。
//
// IPWhitelistEnabled 赋 &falseVal 而非 nil——nil 经
// policyWhitelistDefault 落默认 1，与 Update 路径（false → 0）形状漂移。
func applyStageZerosToCreate(req *models.CreateSecurityPolicyRequest, policyType string) {
	falseVal := false
	for _, family := range outOfStageZeroFamilies(policyType) {
		switch family {
		case stageZeroModeOff:
			req.Mode = "off"
		case stageZeroCRSText:
			req.CRSRuleGroups, req.CRSExcludedRules, req.CustomRules = "[]", "[]", "[]"
			req.CRSDirection = models.CRSDirectionBoth
		case stageZeroWAFFlags:
			req.WAFCheckResponse, req.LogRequestBody = false, false
		case stageZeroIPACL:
			req.IPACLEnabled = false
			req.IPACLList, req.IPACLListRefs = "[]", "[]"
		case stageZeroIPWhitelist:
			req.IPWhitelistEnabled = &falseVal
			req.IPWhitelist, req.IPWhitelistRefs = "[]", "[]"
		case stageZeroHuman:
			req.HumanVerifyMode, req.HumanVerifyType = "off", "slider"
			req.HumanVerifyTTL = db.DefaultHumanVerifyTTL
			req.HumanExemptPaths = "[]"
			req.CCDetectEnabled = false
			req.CCRPSLimit = db.DefaultCCRPSLimit
			req.CCRPSWindow = db.DefaultCCRPSWindow
			req.CC4xxRatio = new(db.DefaultCC4xxRatio)
			req.CCMinRequests = db.DefaultCCMinRequests
			req.CC4xxCount = db.DefaultCC4xxCount
			req.CCSessionAnomaly = false
			req.CCSessionUAThreshold = db.DefaultCCSessionUAThreshold
			req.CCTriggerAction = "challenge"
			req.CCQueueWaitSec = 0
			req.CCPathRules, req.QueueConfig = "[]", "{}"
		case stageZeroIPBlacklist:
			req.IPBlacklist = "[]"
		case stageZeroGeoIP:
			req.GeoIPMode, req.GeoIPCountries = "off", "[]"
		case stageZeroGeoIPCrawler:
			req.GeoIPCrawlerExempt, req.GeoIPCrawlerEngines = false, "[]"
		case stageZeroBlockPageAll:
			req.BlockPageID, req.BlockStatusCode, req.BlockResponseMode = 0, 0, ""
		case stageZeroTrustDetection:
			req.TrustDetection = false
		case stageZeroResponseHeaders:
			req.ResponseHeadersXContentTypeOptions, req.ResponseHeadersReferrerPolicy, req.ResponseHeadersXFrameOptions = models.SecurityHeadersOff, models.SecurityHeadersOff, models.SecurityHeadersOff
			req.ResponseHeadersHSTSEnabled, req.ResponseHeadersHSTSMaxAge, req.ResponseHeadersHSTSIncludeSubdomains = false, 0, false
			req.ResponseHeadersCSPMode, req.ResponseHeadersCSPValue = models.SecurityHeadersOff, ""
			req.ResponseHeadersCSPTemplate, req.ResponseHeadersCSPConfig = models.ResponseHeadersCSPTemplateCustom, "{}"
		}
	}
	// 无自定义页面时状态码不被渲染消费；写侧归一，避免 UI 宣称生效
	// （与 Update 的写后归一单源，见 normalizeBlockStatusCode）。
	req.BlockStatusCode = normalizeBlockStatusCode(req.BlockStatusCode, req.BlockPageID)
}

// applyStageZerosToUpdate 按同一矩阵把更新请求的阶段外字段指针赋为零值
// （UPDATE 随之落零）。只有矩阵描述的族被触碰，未列字段保持调用方原值。
// 每字段一次 new(expr) 分配独立变量：归零矩阵各字段不得共享同一局部变量
// （别名会让将来任何 `*req.X = v` 形态的归一同时改写多个落库字段，且在
// review 中不可见）。
func applyStageZerosToUpdate(req *models.UpdateSecurityPolicyRequest, policyType string) {
	for _, family := range outOfStageZeroFamilies(policyType) {
		switch family {
		case stageZeroModeOff:
			req.Mode = new("off")
		case stageZeroCRSText:
			req.CRSRuleGroups, req.CRSExcludedRules, req.CustomRules = new("[]"), new("[]"), new("[]")
			req.CRSDirection = new(models.CRSDirectionBoth)
		case stageZeroWAFFlags:
			req.WAFCheckResponse, req.LogRequestBody = new(false), new(false)
		case stageZeroIPACL:
			req.IPACLEnabled = new(false)
			req.IPACLList, req.IPACLListRefs = new("[]"), new("[]")
		case stageZeroIPWhitelist:
			req.IPWhitelistEnabled = new(false)
			req.IPWhitelist, req.IPWhitelistRefs = new("[]"), new("[]")
		case stageZeroHuman:
			req.HumanVerifyMode, req.HumanVerifyType = new("off"), new("slider")
			req.HumanVerifyTTL = new(db.DefaultHumanVerifyTTL)
			req.HumanExemptPaths = new("[]")
			req.CCDetectEnabled = new(false)
			req.CCRPSLimit = new(db.DefaultCCRPSLimit)
			req.CCRPSWindow = new(db.DefaultCCRPSWindow)
			req.CC4xxRatio = new(db.DefaultCC4xxRatio)
			req.CCMinRequests = new(db.DefaultCCMinRequests)
			req.CC4xxCount = new(db.DefaultCC4xxCount)
			req.CCSessionAnomaly = new(false)
			req.CCSessionUAThreshold = new(db.DefaultCCSessionUAThreshold)
			req.CCTriggerAction = new("challenge")
			req.CCQueueWaitSec = new(0)
			req.CCPathRules, req.QueueConfig = new("[]"), new("{}")
		case stageZeroIPBlacklist:
			req.IPBlacklist = new("[]")
		case stageZeroGeoIP:
			req.GeoIPMode, req.GeoIPCountries = new("off"), new("[]")
		case stageZeroGeoIPCrawler:
			req.GeoIPCrawlerExempt, req.GeoIPCrawlerEngines = new(false), new("[]")
		case stageZeroBlockPageAll:
			req.BlockPageID, req.BlockStatusCode, req.BlockResponseMode = new(0), new(0), new("")
		case stageZeroTrustDetection:
			req.TrustDetection = new(false)
		case stageZeroResponseHeaders:
			req.ResponseHeadersXContentTypeOptions, req.ResponseHeadersReferrerPolicy, req.ResponseHeadersXFrameOptions = new(models.SecurityHeadersOff), new(models.SecurityHeadersOff), new(models.SecurityHeadersOff)
			req.ResponseHeadersHSTSEnabled, req.ResponseHeadersHSTSMaxAge, req.ResponseHeadersHSTSIncludeSubdomains = new(false), new(0), new(false)
			req.ResponseHeadersCSPMode, req.ResponseHeadersCSPValue = new(models.SecurityHeadersOff), new("")
			req.ResponseHeadersCSPTemplate, req.ResponseHeadersCSPConfig = new(models.ResponseHeadersCSPTemplateCustom), new("{}")
		}
	}
}

// stageZeroFamilyConflictHint 返回「阶段外字段显式生效」提示中的字段描述。
func stageZeroFamilyConflictHint(f stageZeroFamily) string {
	switch f {
	case stageZeroModeOff:
		return "WAF 模式（mode）"
	case stageZeroCRSText:
		return "CRS 规则组/排除规则/自定义规则"
	case stageZeroWAFFlags:
		return "WAF 响应检查/请求体记录"
	case stageZeroIPACL:
		return "IP 访问控制（ip_acl_enabled）"
	case stageZeroIPWhitelist:
		return "信任名单（ip_whitelist_enabled）"
	case stageZeroIPBlacklist:
		return "IP 黑名单（ip_blacklist）"
	case stageZeroGeoIP:
		return "地域控制（geoip_mode/geoip_countries）"
	case stageZeroGeoIPCrawler:
		return "爬虫豁免（geoip_crawler_exempt）"
	case stageZeroTrustDetection:
		return "保留检测记录（trust_detection）"
	case stageZeroHuman:
		return "人机验证/CC 防护（human_verify_*/cc_*）"
	case stageZeroResponseHeaders:
		return "响应安全头（response_headers_*）"
	}
	return ""
}

// stageZeroFamilyOwnerStage 返回该字段族所属策略阶段（提示「请改用阶段 N 策略」）。
func stageZeroFamilyOwnerStage(f stageZeroFamily) string {
	switch f {
	case stageZeroIPACL, stageZeroIPBlacklist, stageZeroGeoIP, stageZeroGeoIPCrawler:
		return "1"
	case stageZeroIPWhitelist, stageZeroTrustDetection:
		return "0"
	case stageZeroHuman:
		return "2"
	case stageZeroResponseHeaders:
		return "response_headers"
	}
	return "3" // WAF 族（mode/CRS/WAF flags）归属阶段 3（内容防护）
}

// outOfStageConflictMessage 按「阶段外字段显式生效」矩阵生成 400 文案。
//
// 显式 policy_type 下阶段外字段被静默归一为零值（applyStageZerosTo*）：API/MCP
// 调用方无法从 200 区分「已生效」与「被忽略」，审计 delta 也不含该字段——
// 与缺省类型路径（校验门给出的 400）形成同一意图两种结果。显式生效即 400。
//
// 惰性默认值不算冲突：编辑器对不呈现的字段仍回传默认值（CC 阈值、爬虫引擎
// 清单、关闭开关下保留的名单），它们在该阶段不产生行为面。
// 拦截页/状态码两族不参与判定：阶段 0 的页面字段是纯展示残留，阶段 2 的挑战页
// 本就保留——归零不改变可观测行为。
func outOfStageConflictMessage(policyType string, active func(stageZeroFamily) bool) string {
	for _, family := range outOfStageZeroFamilies(policyType) {
		if !active(family) {
			continue
		}
		return fmt.Sprintf("阶段 %s 策略不支持%s，请改用阶段 %s 策略或清除该字段",
			strings.TrimPrefix(policyType, "stage"),
			stageZeroFamilyConflictHint(family),
			stageZeroFamilyOwnerStage(family))
	}
	return ""
}

// jsonListPayloadNonEmpty 报告 JSON 数组载荷是否有条目（""/"[]"/畸形视为空）。
func jsonListPayloadNonEmpty(raw string) bool {
	var entries []json.RawMessage
	if err := json.Unmarshal([]byte(raw), &entries); err != nil {
		return false
	}
	return len(entries) > 0
}

// jsonListPayloadIsEmptyArray 报告 JSON 数组载荷是否为合法的空数组（""、畸形、带条目都算否）。
func jsonListPayloadIsEmptyArray(raw string) bool {
	var entries []json.RawMessage
	return json.Unmarshal([]byte(raw), &entries) == nil && len(entries) == 0
}

// updateOutOfStageConflict 判定更新请求在显式类型下的阶段外「显式生效」字段
// （只看显式提供的指针，nil=不修改不算冲突）。
func updateOutOfStageConflict(req *models.UpdateSecurityPolicyRequest, policyType string) string {
	strNonEmpty := func(p *string) bool { return p != nil && jsonListPayloadNonEmpty(*p) }
	return outOfStageConflictMessage(policyType, func(family stageZeroFamily) bool {
		switch family {
		case stageZeroModeOff:
			return req.Mode != nil && *req.Mode != "" && *req.Mode != "off"
		case stageZeroCRSText:
			return strNonEmpty(req.CRSRuleGroups) || strNonEmpty(req.CRSExcludedRules) || strNonEmpty(req.CustomRules) ||
				(req.CRSDirection != nil && *req.CRSDirection != "" && *req.CRSDirection != models.CRSDirectionBoth)
		case stageZeroWAFFlags:
			return (req.WAFCheckResponse != nil && *req.WAFCheckResponse) || (req.LogRequestBody != nil && *req.LogRequestBody)
		case stageZeroIPACL:
			return req.IPACLEnabled != nil && *req.IPACLEnabled
		case stageZeroIPWhitelist:
			return req.IPWhitelistEnabled != nil && *req.IPWhitelistEnabled
		case stageZeroIPBlacklist:
			return strNonEmpty(req.IPBlacklist)
		case stageZeroGeoIP:
			return (req.GeoIPMode != nil && *req.GeoIPMode != "" && *req.GeoIPMode != "off") || strNonEmpty(req.GeoIPCountries)
		case stageZeroGeoIPCrawler:
			return req.GeoIPCrawlerExempt != nil && *req.GeoIPCrawlerExempt
		case stageZeroTrustDetection:
			return req.TrustDetection != nil && *req.TrustDetection
		case stageZeroResponseHeaders:
			activeStr := func(p *string, zero string) bool { return p != nil && *p != "" && *p != zero }
			activeBool := func(p *bool) bool { return p != nil && *p }
			return activeStr(req.ResponseHeadersXContentTypeOptions, models.SecurityHeadersOff) ||
				activeStr(req.ResponseHeadersReferrerPolicy, models.SecurityHeadersOff) || activeStr(req.ResponseHeadersXFrameOptions, models.SecurityHeadersOff) ||
				activeBool(req.ResponseHeadersHSTSEnabled) || (req.ResponseHeadersHSTSMaxAge != nil && *req.ResponseHeadersHSTSMaxAge != 0) ||
				activeBool(req.ResponseHeadersHSTSIncludeSubdomains) || activeStr(req.ResponseHeadersCSPMode, models.SecurityHeadersOff) ||
				(req.ResponseHeadersCSPValue != nil && *req.ResponseHeadersCSPValue != "") ||
				activeStr(req.ResponseHeadersCSPTemplate, models.ResponseHeadersCSPTemplateCustom) ||
				(req.ResponseHeadersCSPConfig != nil && strings.TrimSpace(*req.ResponseHeadersCSPConfig) != "" && strings.TrimSpace(*req.ResponseHeadersCSPConfig) != "{}")
		case stageZeroHuman:
			// 人机/CC 族「显式生效」= 任一字段偏离阶段零值（off/slider/[] 与
			// false/false/challenge/0；数值字段的零值锚=治理常量
			// db.DefaultHumanVerifyTTL/DefaultCCRPSLimit/DefaultCCRPSWindow/
			// DefaultCC4xxRatio/DefaultCCSessionUAThreshold，与
			// applyStageZerosToUpdate 的 stageZeroHuman 归零面逐字段对齐）。
			// 前端对非 stage2 策略不下发人机/CC 族字段；nil=未提供不修改，
			// 不参与判定。
			activeStr := func(p *string, zero string) bool { return p != nil && *p != zero }
			activeInt := func(p *int, zero int) bool { return p != nil && *p != zero }
			activeBool := func(p *bool) bool { return p != nil && *p }
			return activeStr(req.HumanVerifyMode, "off") ||
				activeStr(req.HumanVerifyType, "slider") ||
				activeInt(req.HumanVerifyTTL, db.DefaultHumanVerifyTTL) ||
				(req.HumanExemptPaths != nil && jsonListPayloadNonEmpty(*req.HumanExemptPaths)) ||
				activeBool(req.CCDetectEnabled) ||
				activeInt(req.CCRPSLimit, db.DefaultCCRPSLimit) ||
				activeInt(req.CCRPSWindow, db.DefaultCCRPSWindow) ||
				activeInt(req.CC4xxRatio, db.DefaultCC4xxRatio) ||
				activeInt(req.CCMinRequests, db.DefaultCCMinRequests) ||
				activeInt(req.CC4xxCount, db.DefaultCC4xxCount) ||
				activeBool(req.CCSessionAnomaly) ||
				activeInt(req.CCSessionUAThreshold, db.DefaultCCSessionUAThreshold) ||
				activeStr(req.CCTriggerAction, "challenge") ||
				activeInt(req.CCQueueWaitSec, 0) ||
				(req.CCPathRules != nil && jsonListPayloadNonEmpty(*req.CCPathRules)) ||
				(req.QueueConfig != nil && models.QueueConfigWaitingRoomOn(json.RawMessage(*req.QueueConfig)))
		}
		return false
	})
}

// effectiveScenePolicyType 场景列阶段门的生效类型：显式类型优先（切换目标阶段），
// 否则按存量行的类型判定。
func effectiveScenePolicyType(storedType string, reqType *string) string {
	if reqType != nil {
		return *reqType
	}
	return storedType
}

// sceneFieldsOutOfStageConflict 判定场景防护三列对生效阶段是否「阶段外显式生效」
// （与 updateOutOfStageConflict 同一矩阵与提示机制）。
func sceneFieldsOutOfStageConflict(req *models.UpdateSecurityPolicyRequest, effectiveType string) string {
	return outOfStageConflictMessage(effectiveType, func(family stageZeroFamily) bool {
		switch family {
		case stageZeroHuman:
			return (req.CCPathRules != nil && jsonListPayloadNonEmpty(*req.CCPathRules)) ||
				(req.QueueConfig != nil && models.QueueConfigWaitingRoomOn(json.RawMessage(*req.QueueConfig)))
		case stageZeroCRSText:
			return req.CRSDirection != nil && *req.CRSDirection != "" && *req.CRSDirection != models.CRSDirectionBoth
		}
		return false
	})
}

// 场景防护（批次 A）写侧校验常量：cc_path_rules / queue_config 的值域单源，
// 创建/更新/备份导入共用同一组 validateAndNormalize*（导入不宽于保存侧）。
const (
	ccPathRulesMaxEntries = 50
	ccPathRuleMaxPrefixes = 8
	ccPathRuleWindowMax   = 86400
	ccPathRuleRequestsMax = 100000
	ccQueueMaxActiveMax   = 1000000
	ccQueueCapacityMax    = 1000000
	ccQueueTTLMax         = 1440
)

// ccPathRulePayload cc_path_rules 数组元素（面板侧只校验值域，形状消费在引擎）。
type ccPathRulePayload struct {
	ID           string   `json:"id"`
	PathPrefixes []string `json:"path_prefixes"`
	Methods      []string `json:"methods"`
	WindowSec    int      `json:"window_sec"`
	MaxRequests  int      `json:"max_requests"`
	StatusCodes  []int    `json:"status_codes"`
	Action       string   `json:"action"`
	Hosts        []string `json:"hosts,omitempty"` // 作用域站点域名（场景按站开关写入，策略页保存时保留不洗）
}

// ccQueueConfigPayload queue_config 对象：max_active=0 不启用等待室。
type ccQueueConfigPayload struct {
	MaxActive  int      `json:"max_active"`
	Capacity   int      `json:"capacity"`
	TTLMinutes int      `json:"ttl_minutes"`
	Hosts      []string `json:"hosts,omitempty"`
}

// validHostScopeEntries 校验 hosts 域名作用域条目形态（空切片合法）。
func validHostScopeEntries(hosts []string) bool {
	if len(hosts) > 200 {
		return false
	}
	for _, h := range hosts {
		s := strings.TrimSpace(h)
		if s == "" || len(s) > 253 || strings.Contains(s, "%{") {
			return false
		}
		for _, r := range s {
			if r <= 0x20 || r == 0x7f || r == '"' || r == '\\' || unicode.IsSpace(r) {
				return false
			}
		}
	}
	return true
}

var (
	ccPathRuleIDPattern   = regexp.MustCompile(`^[a-z0-9_-]{1,32}$`)
	ccPathRuleValidAction = map[string]bool{"challenge": true, "queue": true, "reject": true}
)

// validateAndNormalizeCCPathRules 校验并归一 cc_path_rules：条数 ≤50、id 唯一且
// ^[a-z0-9_-]{1,32}$、path_prefixes 1–8 条且以 / 开头、methods 取既有方法枚举
// （services.CustomRuleConditionOptions 单源）、window_sec [1,86400]、
// max_requests [1,100000]、status_codes ∈ [400,499]、action ∈
// challenge/queue/reject；空串归 "[]"。
func validateAndNormalizeCCPathRules(val *string) error {
	if val == nil {
		return nil
	}
	trimmed := strings.TrimSpace(*val)
	if trimmed == "" {
		*val = "[]"
		return nil
	}
	var rules []ccPathRulePayload
	if err := json.Unmarshal([]byte(trimmed), &rules); err != nil {
		return &services.ValidationError{Key: "security.ccPathRuleInvalid"}
	}
	if len(rules) > ccPathRulesMaxEntries {
		return &services.ValidationError{Key: "security.ccPathRulesLimit", Args: []any{ccPathRulesMaxEntries}}
	}
	methodAllowed := map[string]bool{}
	for _, m := range services.CustomRuleConditionOptions().Methods {
		methodAllowed[m] = true
	}
	invalid := func() error { return &services.ValidationError{Key: "security.ccPathRuleInvalid"} }
	seen := map[string]bool{}
	for _, rule := range rules {
		if !ccPathRuleIDPattern.MatchString(rule.ID) || seen[rule.ID] {
			return invalid()
		}
		seen[rule.ID] = true
		if len(rule.PathPrefixes) < 1 || len(rule.PathPrefixes) > ccPathRuleMaxPrefixes {
			return invalid()
		}
		for _, prefix := range rule.PathPrefixes {
			if !strings.HasPrefix(prefix, "/") {
				return invalid()
			}
		}
		for _, method := range rule.Methods {
			if !methodAllowed[method] {
				return invalid()
			}
		}
		if rule.WindowSec < 1 || rule.WindowSec > ccPathRuleWindowMax {
			return invalid()
		}
		if rule.MaxRequests < 1 || rule.MaxRequests > ccPathRuleRequestsMax {
			return invalid()
		}
		for _, statusCode := range rule.StatusCodes {
			if statusCode < 400 || statusCode > 499 {
				return invalid()
			}
		}
		if !ccPathRuleValidAction[rule.Action] {
			return invalid()
		}
		if !validHostScopeEntries(rule.Hosts) {
			return invalid()
		}
	}
	normalized, err := json.Marshal(rules)
	if err != nil {
		return invalid()
	}
	*val = string(normalized)
	return nil
}

// validateAndNormalizeQueueConfig 校验并归一 queue_config：max_active/capacity
// ∈ [0,1000000]（启用时 capacity 必须 >0）、启用时 ttl_minutes ∈ [1,1440]；
// 未启用时 ttl 不消费但不得为负或越过上限；空串归 "{}"。
func validateAndNormalizeQueueConfig(val *string) error {
	if val == nil {
		return nil
	}
	trimmed := strings.TrimSpace(*val)
	// "{}" 与空串同为列默认终态（阶段归零矩阵写 "{}"）：不得 re-marshal 成
	// 零值对象（渲染发射把 "{}" 原样透传，零值对象会让引擎误读）。
	if trimmed == "" || trimmed == "{}" {
		*val = "{}"
		return nil
	}
	var cfg ccQueueConfigPayload
	if err := json.Unmarshal([]byte(trimmed), &cfg); err != nil {
		return &services.ValidationError{Key: "security.ccQueueConfigInvalid"}
	}
	if cfg.MaxActive < 0 || cfg.MaxActive > ccQueueMaxActiveMax || cfg.Capacity < 0 || cfg.Capacity > ccQueueCapacityMax {
		return &services.ValidationError{Key: "security.ccQueueConfigInvalid"}
	}
	if cfg.MaxActive > 0 {
		if cfg.Capacity < 1 || cfg.TTLMinutes < 1 || cfg.TTLMinutes > ccQueueTTLMax {
			return &services.ValidationError{Key: "security.ccQueueConfigInvalid"}
		}
	} else if cfg.TTLMinutes < 0 || cfg.TTLMinutes > ccQueueTTLMax {
		return &services.ValidationError{Key: "security.ccQueueConfigInvalid"}
	}
	if !validHostScopeEntries(cfg.Hosts) {
		return &services.ValidationError{Key: "security.ccQueueConfigInvalid"}
	}
	normalized, err := json.Marshal(cfg)
	if err != nil {
		return &services.ValidationError{Key: "security.ccQueueConfigInvalid"}
	}
	*val = string(normalized)
	return nil
}

// validateAndNormalizeCRSDirection 校验并归一 crs_direction：枚举 both/request/
// response（空串归 both）；request 与响应检查互斥（request 恒不加载响应方向
// 规则组，开着响应检查只会宣称一个不生效的开关）。
func validateAndNormalizeCRSDirection(val *string, wafCheckResponse bool) error {
	if val == nil {
		return nil
	}
	v := strings.TrimSpace(*val)
	if v == "" {
		*val = models.CRSDirectionBoth
		return nil
	}
	switch v {
	case models.CRSDirectionBoth, models.CRSDirectionRequest, models.CRSDirectionResponse:
	default:
		return &services.ValidationError{Key: "security.invalidCrsDirection"}
	}
	if v == models.CRSDirectionRequest && wafCheckResponse {
		return &services.ValidationError{Key: "security.crsDirectionResponseCheckConflict"}
	}
	*val = v
	return nil
}

// updateOutOfStageConflictAgainst 与 updateOutOfStageConflict 同判据，但「回带值 = 库内
// 现值、且库内这个值本就不产生效果」的字段先按未提供处理：省略类型创建策略的旧实现会把
// 阶段外字段原样落库（休眠值），面板与 GET → PUT 原样回写的客户端保存时会原样回带这些
// 值——它们不是这次要改的东西，随保存归零即可，不按矛盾载荷拒绝。
//
// 只放行休眠值。引擎按功能字段发射、不看策略类型，所以「在役」与「休眠」要按库内现值逐族
// 判定，判据是「这个值会不会让引擎拦截或改写请求」：
//   - 规则组 / 排除规则 / 自定义规则与 WAF 开关：只在 WAF 模式关闭时是休眠值；
//   - IP 访问控制：allow + 空名单恒拒、生效名单带条目会真的拦截，都是在役的；deny / 绕过
//     配空生效名单零强制，开关开着也只是休眠值；
//   - 信任名单开关：只在名单（内联与引用）为空时是休眠值；
//   - 地域：模式为 off 或名单为空时整族休眠；
//   - 人机与 CC：人机关且 CC 检测关时，触发动作、阈值这些没有消费者，整族休眠；
//   - 保留检测记录只被阶段 0 消费。
//
// 在役的值回带也不放行（随保存归零等于把在役的防护静默关掉）。真要改阶段外字段（与库内
// 现值不同）仍然拒绝。
func updateOutOfStageConflictAgainst(req *models.UpdateSecurityPolicyRequest, stored *models.SecurityPolicy, policyType string) string {
	changes := *req
	if stored.Mode == "" || stored.Mode == "off" {
		dropIfEchoedList(&changes.CRSRuleGroups, stored.CRSRuleGroups)
		dropIfEchoedList(&changes.CRSExcludedRules, stored.CRSExcludedRules)
		dropIfEchoedList(&changes.CustomRules, stored.CustomRules)
		dropIfEchoed(&changes.WAFCheckResponse, stored.WAFCheckResponse)
		dropIfEchoed(&changes.LogRequestBody, stored.LogRequestBody)
		dropIfEchoed(&changes.CRSDirection, stored.CRSDirection)
	}
	if !aclDeniesEverything(stored.IPACLEnabled, stored.IPACLMode, stored.IPACLList, stored.IPACLListRefs) &&
		!jsonListPayloadNonEmpty(stored.IPACLList) && !jsonListPayloadNonEmpty(stored.IPACLListRefs) {
		dropIfEchoed(&changes.IPACLEnabled, stored.IPACLEnabled)
	}
	if !jsonListPayloadNonEmpty(string(stored.IPWhitelist)) && !jsonListPayloadNonEmpty(stored.IPWhitelistRefs) {
		dropIfEchoed(&changes.IPWhitelistEnabled, stored.IPWhitelistEnabled)
	}
	if (stored.GeoIPMode != "deny" && stored.GeoIPMode != "allow") || !jsonListPayloadNonEmpty(string(stored.GeoIPCountries)) {
		dropIfEchoed(&changes.GeoIPMode, stored.GeoIPMode)
		dropIfEchoedList(&changes.GeoIPCountries, stored.GeoIPCountries)
		dropIfEchoedList(&changes.GeoIPCrawlerEngines, stored.GeoIPCrawlerEngines)
		dropIfEchoed(&changes.GeoIPCrawlerExempt, stored.GeoIPCrawlerExempt)
	}
	if (stored.HumanVerifyMode == "" || stored.HumanVerifyMode == "off") && !stored.CCDetectEnabled {
		dropIfEchoed(&changes.HumanVerifyMode, stored.HumanVerifyMode)
		dropIfEchoed(&changes.HumanVerifyType, stored.HumanVerifyType)
		dropIfEchoed(&changes.HumanVerifyTTL, stored.HumanVerifyTTL)
		dropIfEchoedList(&changes.HumanExemptPaths, stored.HumanExemptPaths)
		dropIfEchoed(&changes.CCDetectEnabled, stored.CCDetectEnabled)
		dropIfEchoed(&changes.CCRPSLimit, stored.CCRPSLimit)
		dropIfEchoed(&changes.CCRPSWindow, stored.CCRPSWindow)
		dropIfEchoed(&changes.CC4xxRatio, stored.CC4xxRatio)
		dropIfEchoed(&changes.CCMinRequests, stored.CCMinRequests)
		dropIfEchoed(&changes.CC4xxCount, stored.CC4xxCount)
		dropIfEchoed(&changes.CCSessionAnomaly, stored.CCSessionAnomaly)
		dropIfEchoed(&changes.CCSessionUAThreshold, stored.CCSessionUAThreshold)
		dropIfEchoed(&changes.CCTriggerAction, stored.CCTriggerAction)
		dropIfEchoed(&changes.CCQueueWaitSec, stored.CCQueueWaitSec)
		dropIfEchoedList(&changes.CCPathRules, stored.CCPathRules)
		dropIfEchoedList(&changes.QueueConfig, stored.QueueConfig)
	}
	dropIfEchoed(&changes.TrustDetection, stored.TrustDetection)
	return updateOutOfStageConflict(&changes, policyType)
}

// dropIfEchoed 请求字段回带的正是库内现值时按未提供处理。
func dropIfEchoed[T comparable](field **T, current T) {
	if *field != nil && **field == current {
		*field = nil
	}
}

// dropIfEchoedList 清单类字段的回带判定：按 JSON 数组逐项比较（库里与请求的文本格式可以不同）。
func dropIfEchoedList(field **string, current json.RawMessage) {
	if *field != nil && jsonListsEqual(**field, string(current)) {
		*field = nil
	}
}

// jsonListsEqual 两个 JSON 数组文本是否逐项相同：只忽略空白；对象键序、元素顺序、数字写法
// （1.0 / 1e2）、\u 转义不同都按不等处理（后果只是救援不生效、仍然 400，不会把不同内容判成
// 相同）。任一侧不是合法数组时按原文比较。
func jsonListsEqual(a, b string) bool {
	var left, right []json.RawMessage
	if json.Unmarshal([]byte(a), &left) != nil || json.Unmarshal([]byte(b), &right) != nil {
		return strings.TrimSpace(a) == strings.TrimSpace(b)
	}
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		var leftItem, rightItem bytes.Buffer
		if json.Compact(&leftItem, left[i]) != nil || json.Compact(&rightItem, right[i]) != nil || leftItem.String() != rightItem.String() {
			return false
		}
	}
	return true
}

// countStage2Policies 统计给定策略 id 集合中 stage2（CC 防护）策略的数量——CC 防护
// 策略唯一绑定（2026-09-20 约定：一条规则最多绑定一条 CC 防护策略，多条
// 叠加无意义且配置面误导；存量多条绑定保持可运行，写路径收敛到一条）。
func countStage2Policies(tx *sql.Tx, ctx context.Context, ids []int) (int, error) {
	if len(ids) == 0 {
		return 0, nil
	}
	placeholders := make([]string, len(ids))
	args := make([]interface{}, len(ids))
	for i, id := range ids {
		placeholders[i] = "?"
		args[i] = id
	}
	var count int
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM security_policies WHERE policy_type='stage2' AND id IN ("+strings.Join(placeholders, ",")+")", args...).Scan(&count); err != nil {
		return 0, err
	}
	return count, nil
}

func validateIPCIDRList(field, raw string) error {
	if raw == "" {
		return nil
	}
	var entries []string
	if err := json.Unmarshal([]byte(raw), &entries); err != nil {
		return fmt.Errorf("%s 必须是 JSON 数组", field)
	}
	// 条数封顶：内联名单原样随策略列表/详情回传，并在每次渲染时逐条展开
	// （全局请求体上限默认 128MB，拦不住十万级条目的写入）。阈值与 IP 名单
	// 条目上限（ipListMaxEntries）同源——同一份 IP 集合不应因写入口不同而
	// 出现两种上限。
	if len(entries) > ipListMaxEntries {
		return fmt.Errorf("%s 条目数量不能超过 %d 条", field, ipListMaxEntries)
	}
	for _, entry := range entries {
		if !validIPOrCIDR(entry) {
			return fmt.Errorf("%s 包含无效的 IP/CIDR 条目：%s", field, entry)
		}
	}
	return nil
}

// validIPOrCIDR 是 IP/CIDR 条目的值级判定：接受 netip.ParsePrefix（CIDR）或
// netip.ParseAddr（裸 IP）双形态。validateIPCIDRList 与 IP 地址列表条目校验
// （securityiplists.go）共用，保证两处口径一致。
// IPv6 裸网络地址（host 位全零，如 2001:db8::）拒绝：ACL 按单主机匹配只封
// 该网络地址本身，而 autobanEntryIdentity 把它归一为 /64 身份键——与自动
// 封禁候选同键，inList 命中后该 /64 整段自动封禁被永久抑制（手动条目
// remark≠自动封禁，merge 永不挤出）。整段封禁意图必须显式 CIDR（/64）。
func validIPOrCIDR(entry string) bool {
	if _, err := netip.ParsePrefix(entry); err == nil {
		return true
	}
	// netip.ParseAddr 接受 zone 形态(fe80::1%eth0),
	// 但 coraza @ipMatch 静默丢弃(引擎 ip_match.go 不识别 zone)——零留痕
	// 落库即失效。此处拒绝:带 zone 的地址不视为有效条目。
	addr, err := netip.ParseAddr(entry)
	if err != nil || addr.Zone() != "" {
		return false
	}
	if addr.Is6() && !addr.Is4In6() {
		b := addr.As16()
		for _, v := range b[8:] {
			if v != 0 {
				return true
			}
		}
		return false // /64 网络地址（host 位全零）
	}
	return true
}

// user-id 三 helper 已合一为 rule_features.go 的
// contextUserID(int64)——原 getContextUserIDInt(→int)/getContextUserID
// (→string) 删除,调用点按需 int()/strconv.FormatInt 型转换。

func (h *Handlers) ListCRSRules(c *gin.Context) {
	entries, err := os.ReadDir(crsRulesDirPath())
	if err != nil {
		// 降级空列表 200 与「确实无规则」不可区分——
		// 同域标准对齐,改 500。
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "security.crsRuleDirUnreadable", err))
		return
	}

	search := strings.ToLower(c.DefaultQuery("search", ""))
	category := c.DefaultQuery("category", "")
	// 分页参数与事件列表共用严格解析（非整数 400）：旧实现丢弃 fmt.Sscanf
	// 错误静默回落第 1 页/50 条，同面板两类列表对错误输入行为不一致。
	page, ok := parsePaginationParam(c, "page", 1, 100000)
	if !ok {
		return
	}
	// 上限收紧 100→50（与默认页大小/前端单页渲染边界一致）；低于 1 回默认。
	pageSize, ok := parsePaginationParam(c, "page_size", 50, 50)
	if !ok {
		return
	}

	type CRSRule struct {
		Filename  string `json:"filename"`
		Category  string `json:"category"`
		Size      int64  `json:"size"`
		UpdatedAt string `json:"updated_at"`
	}
	var allRules []CRSRule
	categorySet := make(map[string]bool)
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".conf") {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			// 静默跳过会把残缺列表以 200 返回（与同域「列表故障必须显式
			// 500」口径冲突）。
			services.Logf("error", "CRS 规则文件 stat 失败 %q: %v", entry.Name(), err)
			c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "security.crsRuleFileReadFailed", entry.Name()))
			return
		}
		// 分类只按稳定码下发（界面文案由前端词条渲染），后端不再持有展示文案，
		// 因此搜索面收敛为文件名——按「分类中文」搜索的旧行为随枚举键化取消
		// （前端 placeholder 同步改为「搜索规则文件名」）。
		cat := services.CategorizeCRSFile(entry.Name())
		categorySet[cat] = true
		if search != "" && !strings.Contains(strings.ToLower(entry.Name()), search) {
			continue
		}
		if category != "" && cat != category {
			continue
		}
		allRules = append(allRules, CRSRule{
			Filename:  entry.Name(),
			Category:  cat,
			Size:      info.Size(),
			UpdatedAt: info.ModTime().UTC().Format("2006-01-02 15:04:05"),
		})
	}
	sort.Slice(allRules, func(i, j int) bool { return allRules[i].Filename < allRules[j].Filename })

	total := len(allRules)
	start := (page - 1) * pageSize
	if start > total {
		start = total
	}
	end := start + pageSize
	if end > total {
		end = total
	}
	paged := allRules[start:end]
	if paged == nil {
		paged = []CRSRule{}
	}
	categories := make([]string, 0, len(categorySet))
	for code := range categorySet {
		categories = append(categories, code)
	}
	sort.Strings(categories)
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: gin.H{"rules": paged, "total": total, "page": page, "page_size": pageSize, "categories": categories}})
}

// GetCRSRuleIndex 返回结构化 CRS 规则索引（id/msg/file/category，按 id 升序）。
// 消费方：保存侧 6 位规则 ID/两位组号的存在性校验与前端规则选择器；缓存与
// BuildCorazaDirectives 的混合展开/陈旧过滤共享同一实例（services.GetCRSRuleIndex）。
func (h *Handlers) GetCRSRuleIndex(c *gin.Context) {
	index := services.GetCRSRuleIndex()
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: gin.H{"version": index.Version, "rules": index.Rules}})
}

// GetReconcileStale 规则库 / 地址库失效引用的结构化对账（规则集页「N 处引用需处理」入口）。
// 只读；与更新后写日志的对账同口径，日志行与界面指向同一批条目。
func (h *Handlers) GetReconcileStale(c *gin.Context) {
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: gin.H{
		"crs":   services.StaleCRSReferences(services.GetCRSRuleIndex()),
		"geo":   services.StaleGeoReferences(services.GetIP2RegionRegionTree()),
		"lists": services.StaleIPListReferences(),
	}})
}

func (h *Handlers) GetCRSRuleContent(c *gin.Context) {
	filename := c.Param("filename")
	if strings.Contains(filename, "..") || strings.Contains(filename, "/") {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.invalidFileName"))
		return
	}
	// 经 crsRulesDir 测试缝解析（与 ListCRSRules 同源），消除硬编码路径与
	// 局部变量对 filepath 包名的遮蔽；上方路径穿越门（../ 与 /）原样保留。
	path := filepath.Join(crsRulesDirPath(), filename)
	f, err := os.Open(path)
	if err != nil {
		c.JSON(http.StatusNotFound, apimsg.Envelope(404, "security.crsRuleFileNotFound"))
		return
	}
	defer f.Close()
	// 对齐 GetCRSSetupConfig 的 413 口径——超限显式
	// 拒绝而非静默截断，防消费方（UI 预览/MCP 抓取）把残缺内容当完整规则使用。
	// 只读查看端点：rules/*.conf 带外手改不受支持（约定，见 GetCRSSetupConfig
	// 注释），规则变更须经 CRS 更新流程。
	content, err := io.ReadAll(io.LimitReader(f, 1<<20+1))
	if err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	if len(content) > 1<<20 {
		c.JSON(http.StatusRequestEntityTooLarge, apimsg.Envelope(413, "security.crsRuleFileTooLarge"))
		return
	}
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: gin.H{"filename": filename, "content": string(content), "size": len(content)}})
}

func (h *Handlers) GetCRSSetupConfig(c *gin.Context) {
	// 对齐同域读端点的尺寸口径（GetCRSRuleContent 1MB、更新日志 128KB），
	// 超限时显式 413 拒绝而非静默截断——避免调用方把截断内容当作完整配置使用。
	// （2026-09 约定）：带外手改 crs-setup.conf / rules/*.conf 不受支持——
	// coraza 池指纹（crsPoolFingerprint，internal/services/security.go）只覆盖
	// 「CRS 版本行 + zz-user-overrides.conf 的 mtime+size」两类变化向量，不含
	// crs-setup.conf / rules/*.conf；带外手改后池键不变、新配置 Provision 复用
	// 旧 WAF，手改静默不生效（直到进程重启或下一次 CRS 版本变更）。CRS 配置
	// 变更必须经 CRS 更新流程；本端点仅为只读查看。
	f, err := os.Open(crsSetupConfPath())
	if err != nil {
		c.JSON(http.StatusNotFound, apimsg.Envelope(404, "security.crsConfigFileNotFound"))
		return
	}
	defer f.Close()
	content, err := io.ReadAll(io.LimitReader(f, 1<<20+1))
	if err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	if len(content) > 1<<20 {
		c.JSON(http.StatusRequestEntityTooLarge, apimsg.Envelope(413, "security.crsConfigFileTooLarge"))
		return
	}
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: gin.H{"content": string(content)}})
}

func parsePositiveNumericID(raw string) (int64, bool) {
	id, err := strconv.ParseInt(raw, 10, 64)
	return id, err == nil && id > 0
}

// rowsAffectedOrRespond 统一写后存在性判定：RowsAffected
// 返回错误时必须显式 500——此前 8 处 `if rows, _ := result.RowsAffected(); rows
// == 0` 把驱动层错误吞成「0 行」，真实故障被误报为 404（重试语义误导）。
// 返回 false 表示已写出响应，调用方直接 return。
func rowsAffectedOrRespond(c *gin.Context, result sql.Result, notFoundKey string) bool {
	rows, err := result.RowsAffected()
	if err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "security.writeResultReadFailed", err))
		return false
	}
	if rows == 0 {
		// 404 走键化信封：中文母本与原字面量同源，前端据 message_key 渲染。
		c.JSON(http.StatusNotFound, apimsg.Envelope(http.StatusNotFound, notFoundKey))
		return false
	}
	return true
}

func derefInt(p *int) int {
	if p == nil {
		return 0
	}
	return *p
}

func derefStr(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// crawlerEnginesJSON（v2.3.8 爬虫豁免）：请求 engines 原样或空串→默认勾选集；
// 逐项校验 geoipnames 注册表（非法 ID 400 由调用方 validatePolicyCrawlerExemption
// 前置完成，此处仅归一空值形态）。
func crawlerEnginesJSON(raw string) string {
	if strings.TrimSpace(raw) == "" {
		b, _ := json.Marshal(geoipnames.DefaultCrawlerEngines())
		return string(b)
	}
	return raw
}

// crawlerExemptBool：INSERT 侧豁免位归一——开关关闭或 geoip 非启用形态恒 0
// （防 orphan 配置：geoip off 时留下豁免位，重开时意外生效）。
func crawlerExemptBool(exempt bool, geoipActive bool) bool {
	return exempt && geoipActive
}

// geoIPActive 是「geoip_mode 是否启用形态」的单一判定（Create INSERT/拆分
// completeChild/导入通道共用）：空与 off 同为非启用——与
// validatePolicyCrawlerExemption 的豁免前置门（exempt 时 mode 空/off 拒绝）
// 同源，三写路径此前各写一份字面量（Create 还多一个 stage0 合取，与
// Update/Split 口径分叉）。
func geoIPActive(geoipMode string) bool {
	return geoipMode != "" && geoipMode != "off"
}

// validatePolicyCrawlerExemption（v2.3.8）：爬虫豁免字段校验——豁免开启时
// geoip 须为启用形态、engines 逐项 geoipnames 注册表白名单。
func validatePolicyCrawlerExemption(exempt bool, engines string, geoipMode string) error {
	if exempt && (geoipMode == "" || geoipMode == "off") {
		return fmt.Errorf("开启爬虫豁免要求地域拦截为启用形态（当前 geoip_mode=%q）", geoipMode)
	}
	raw := strings.TrimSpace(engines)
	if raw == "" {
		return nil // 空=全部引擎（生成侧同语义）
	}
	var list []string
	if err := json.Unmarshal([]byte(raw), &list); err != nil {
		return fmt.Errorf("geoip_crawler_engines 必须是引擎 ID 数组: %v", err)
	}
	for _, id := range list {
		if !geoipnames.ValidCrawlerEngineID(id) {
			return fmt.Errorf("未知爬虫引擎 ID: %q（须来自内置引擎注册表）", id)
		}
	}
	return nil
}

// 人机验证字段写侧归一（默认=关闭/slider；TTL 缺省=治理常量
// db.DefaultHumanVerifyTTL；空 JSON→"[]"）。
func humanModeOrDefault(v string) string {
	switch v {
	case "auto", "force":
		return v
	default:
		return "off"
	}
}

func humanTypeOrDefault(v string) string {
	if v == "js" {
		return "js"
	}
	return "slider"
}

func humanTTLOrDefault(v int) int {
	if v < 1 || v > 1440 {
		return db.DefaultHumanVerifyTTL
	}
	return v
}

func humanJSONOrDefault(v string) string {
	if v == "" {
		return "[]"
	}
	return v
}

// ccIntOrDefault CC 阈值默认值（0/负=schema 默认）。
func ccIntOrDefault(v, def int) int {
	if v <= 0 {
		return def
	}
	return v
}

// ccRPSLimitMax 是 cc_rps_limit 写侧上界——与前端编辑器 el-input-number
// max=100000 同口径（SecurityPolicies.vue 的 CC 突刺阈值控件）。API/MCP
// 直写超大值会让 CC 检测阈值失去意义，写侧统一钳制。
const ccRPSLimitMax = 100000

// ccRPSLimitOrDefault cc_rps_limit 专用归一（Create/Update 单源）：0/负回落
// 缺省 40（rps 无「0=关」语义），超上限钳到 ccRPSLimitMax。
func ccRPSLimitOrDefault(v int) int {
	if v <= 0 {
		return db.DefaultCCRPSLimit
	}
	if v > ccRPSLimitMax {
		return ccRPSLimitMax
	}
	return v
}

// cc4xxRatioOrDefault cc_4xx_ratio 专用归一（Create/Update 单源）：0=关（保留 0），
// 合法域 [0,100]，负值回落治理常量 db.DefaultCC4xxRatio，超上限钳到 100。与
// ccIntOrDefault 的「0/负=缺省」不同——0 在本字段是「关闭 4xx 触发」的合法语义，
// 不得吞成缺省。
func cc4xxRatioOrDefault(v int) int {
	if v < 0 {
		return db.DefaultCC4xxRatio
	}
	if v > 100 {
		return 100
	}
	return v
}

// ccMinRequestsFloor/ccMinRequestsMax 样本下限合法域 [5,500]：下限 5 防单次
// 404 即挑战的误伤面；上界 500 防阈值形同虚设。cc4xxCountMax 同上界。
const (
	ccMinRequestsFloor = 5
	ccMinRequestsMax   = 500
	cc4xxCountMax      = 500
)

// ccMinRequestsOrDefault cc_min_requests 专用归一（Create/Update 单源）：
// 0/负回落治理缺省 20（db.DefaultCCMinRequests）；[1,4] 抬到下限 5；超上限
// 钳 500。与 cc4xxRatioOrDefault 的「0=关」不同——0 在本字段是零值缺省。
func ccMinRequestsOrDefault(v int) int {
	if v <= 0 {
		return db.DefaultCCMinRequests
	}
	if v < ccMinRequestsFloor {
		return ccMinRequestsFloor
	}
	if v > ccMinRequestsMax {
		return ccMinRequestsMax
	}
	return v
}

// cc4xxCountOrDefault cc_4xx_count 专用归一（Create/Update 单源）：0=关
// （保留 0），负值归 0；[1,4] 抬到下限 5；超上限钳 500。
func cc4xxCountOrDefault(v int) int {
	if v <= 0 {
		return 0
	}
	if v < ccMinRequestsFloor {
		return ccMinRequestsFloor
	}
	if v > cc4xxCountMax {
		return cc4xxCountMax
	}
	return v
}

// ccWindowOrDefault cc_rps_window 专用归一（Create/Update 单源）：合法域 [1,3600]，
// 低于下限（含 0/负/缺省零值）回落缺省 10，超上限钳到 3600。
func ccWindowOrDefault(v int) int {
	if v < 1 {
		return db.DefaultCCRPSWindow
	}
	if v > 3600 {
		return 3600
	}
	return v
}

// ccTriggerActionOrDefault CC 触发动作归一：缺省（空串）→ challenge（存量
// 行为冻结）；三态之外的值原样返回由校验拒绝（与 humanModeOrDefault 同形）。
func ccTriggerActionOrDefault(v string) string {
	if v == "" {
		return "challenge"
	}
	return v
}

// validCCTriggerAction 三态枚举校验（写侧拒绝非法值）。
func validCCTriggerAction(v string) bool {
	return v == "challenge" || v == "queue" || v == "reject"
}

// ccQueueWaitOrDefault 排队等待秒数归一：0=自动（取 CC 窗口，合法保留）；
// 负值回落 0；超上限钳 300（防「等一小时」自伤面）。
func ccQueueWaitOrDefault(v int) int {
	if v < 0 {
		return 0
	}
	if v > 300 {
		return 300
	}
	return v
}

// derefIntPtr 解引用 int 指针，nil（请求省略该字段）回落缺省值。Create 的
// cc_4xx_ratio 经此区分「省略→治理常量缺省（db.DefaultCC4xxRatio）」与
// 「显式 0=关闭」——裸 int 无法表达该差异（0 既是零值又是合法关闭语义），
// 故 Create 请求该字段用 *int（与 Update 同口径）。
func derefIntPtr(p *int, def int) int {
	if p == nil {
		return def
	}
	return *p
}

// mapIntPtr 对显式提供的 int 指针套用值级归一 helper（nil=未提供，保持现值）。
// Update 的人机/CC 字段经此路由到与 Create 完全相同的归一 helper（单源），
// 避免「Create 归一、Update 直写」的两套口径。每字段独立分配，不共享地址。
func mapIntPtr(p *int, normalize func(int) int) *int {
	if p == nil {
		return nil
	}
	v := normalize(*p)
	return &v
}

// mapStrPtr 对显式提供的 string 指针套用值级归一 helper（nil=未提供，保持现值）。
// 与 mapIntPtr 同口径：Update 经此路由到与 Create 完全相同的归一 helper（单源）。
func mapStrPtr(p *string, normalize func(string) string) *string {
	if p == nil {
		return nil
	}
	v := normalize(*p)
	return &v
}

// displayNameOrID 删除类事件参数：优先可读名，空名回退 #id（审计面同口径）。
func displayNameOrID(name, id string) string {
	if strings.TrimSpace(name) != "" {
		return name
	}
	return "#" + id
}
