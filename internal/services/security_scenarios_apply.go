package services

// 场景防护应用与迁移（计划第 2/4/5 节）：把用户意图落成托管策略、托管名单、
// 绑定与全局自动封禁配置。
//
// 契约：
//   - 「已启用」不存意图——从绑定事实推导（视图与应用共用同一推导）；意图只存
//     用户想要什么，缺省开关由目录 DefaultOn 承接（零值意图=推荐组合）。
//   - 预览与实做共用同一份「期望 vs 现状」差分（dry_run 只算不写），预览即结果；
//     动作条目对新建行 policy_id=0（两形态一致），稳定身份=scenario+name。
//   - 旧默认策略（scenario_key 已回填、managed_hash 为空）首次应用原地升级为
//     新模板并保留绑定；被用户停用的行不改字段（policy_disabled 提示）。
//   - 托管治理门（handlers）禁止经普通接口解绑/删除托管策略，本层是唯一写侧：
//     绑定与策略行直写 SQL，事务提交后强制重载；重载失败按
//     security.savedButCaddyReloadFailed 口径（internal/i18n/catalog_manual.go:9）
//     返回 reload_failed 提示（Applied=true、Reloaded=false）。
//   - 重载经 SetSecurityScenarioReloader 注入的回调（生产装配
//     CaddyService.GenerateAndApplyConfigForce 自取锁变体；调用点不持 CaddyOpLock）。
//
// 稳定码（notices/conflicts 的 code 与 actions 的 op，一经发布不得改）：
//   slot_occupied_by_custom / site_domain_changed / legacy_policy_outdated /
//   unsupported_site / customized_overwritten / policy_disabled /
//   autoban_untouched / reload_failed；
//   create_policy / update_policy / retemplate_policy / bind / unbind /
//   upsert_ip_list / set_autoban / save_intent。

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/entitlement"
	"lazy-balancer-v2/internal/models"
)

// notices/conflicts 稳定码。
const (
	ScenarioNoticeSlotOccupied        = "slot_occupied_by_custom"
	ScenarioNoticeSiteDomainChanged   = "site_domain_changed"
	ScenarioNoticeLegacyOutdated      = "legacy_policy_outdated"
	ScenarioNoticeUnsupportedSite     = "unsupported_site"
	ScenarioNoticeSiteWithoutTLS      = "site_without_tls"
	ScenarioNoticeCustomizedOverwrite = "customized_overwritten"
	ScenarioNoticePolicyDisabled      = "policy_disabled"
	ScenarioNoticeAutobanUntouched    = "autoban_untouched"
	ScenarioNoticeReloadFailed        = "reload_failed"
	ScenarioNoticeBindLimitReached    = "bind_limit_reached"
	MaxSecurityBindingsPerRule        = 16
	ScenarioNoticeObserveNotEnforced  = "observe_mode_not_enforced"
)

// actions 的 op 稳定码。
const (
	ScenarioActionCreatePolicy     = "create_policy"
	ScenarioActionUpdatePolicy     = "update_policy"
	ScenarioActionRetemplatePolicy = "retemplate_policy"
	ScenarioActionBind             = "bind"
	ScenarioActionUnbind           = "unbind"
	ScenarioActionUpsertIPList     = "upsert_ip_list"
	ScenarioActionSetAutoban       = "set_autoban"
	ScenarioActionSetTrustedProxy  = "set_trusted_proxy"
	ScenarioActionSetServerTokens  = "set_server_tokens"
	ScenarioActionSetPanelGuard    = "set_panel_guard"
	ScenarioActionSaveIntent       = "save_intent"
)

// scale_source 稳定值。
const (
	ScenarioScaleSourceAuto   = "auto"
	ScenarioScaleSourceManual = "manual"
)

// SecurityScenarioNotice 提示/冲突条目（视图 conflicts 与结果 notices 同形；
// code 一经发布不得改）。site_id/policy_id=0 表示不适用；detail 携带策略名/
// 域名/错误原文等事实数据，不做键化翻译。
type SecurityScenarioNotice struct {
	Code     string `json:"code"`
	Scenario string `json:"scenario"`
	SiteID   int    `json:"site_id"`
	PolicyID int64  `json:"policy_id"`
	Detail   string `json:"detail"`
}

// SecurityScenarioAction 应用动作条目（op 稳定码见文件头；预览与实做同形）。
type SecurityScenarioAction struct {
	Op       string `json:"op"`
	Scenario string `json:"scenario"`
	PolicyID int64  `json:"policy_id"`
	SiteID   int    `json:"site_id"`
	Name     string `json:"name"`
	Direct   bool   `json:"direct"`
}

// SecurityScenarioApplyResult 应用结果：dry_run=true 时 Applied/Reloaded 恒
// false；实做零动作（幂等重放）时跳过重载、Reloaded=false 且无提示。
type SecurityScenarioApplyResult struct {
	DryRun      bool                     `json:"dry_run"`
	Applied     bool                     `json:"applied"`
	Reloaded    bool                     `json:"reloaded"`
	Actions     []SecurityScenarioAction `json:"actions"`
	Notices     []SecurityScenarioNotice `json:"notices"`
	AuditDetail AuditDetail              `json:"-"`
}

// securityScenarioReloader 场景应用后的强制重载回调（生产装配
// GenerateAndApplyConfigForce；nil=未装配，重载按失败提示上报）。
var securityScenarioReloader func() error

// SetSecurityScenarioReloader 注册场景应用重载回调（nil=清除）。
func SetSecurityScenarioReloader(fn func() error) { securityScenarioReloader = fn }

// ScenarioTxApplyNote 事务内 Caddy 下发成功句柄：Finalize 在 tx.Commit 成功后调用
// （补落 LKG、落挂起重载审计、清既往失败横幅）。
type ScenarioTxApplyNote struct {
	Reloaded bool
	Finalize func()
}

// ScenarioTxApplyHooks 事务内 Caddy 级合法性保障（由 handlers 注入其 caddyService 能力）：
//   - ApplyTx：在 tx 提交前执行 CLI 预检 + ApplyConfigFromTx；错误分类与普通写路径一致
//     （IsConfigRejected=配置被拒、ErrUnvalidatedApply=未经任何 Caddy 级校验的应用失败、
//     其余非 nil 传输错误且 CLI 已校验通过=允许退化提交）。
//   - RecoverCommitted：提交失败或未验证应用失败时回滚事务并恢复已提交运行配置/LKG/投影。
//   - CleanupRejected：配置被拒回滚后恢复已提交 IP 名单投影并丢弃挂起审计（不触碰运行配置）。
type ScenarioTxApplyHooks struct {
	ApplyTx          func(tx *sql.Tx) (*ScenarioTxApplyNote, error)
	RecoverCommitted func(tx *sql.Tx) error
	CleanupRejected  func(tx *sql.Tx)
}

var (
	securityScenarioTxHooksMu sync.Mutex
	securityScenarioTxHooks   *ScenarioTxApplyHooks
)

// SetSecurityScenarioTxHooks 注册场景事务内 Caddy 下发钩子（传 nil 清除）。
func SetSecurityScenarioTxHooks(hooks *ScenarioTxApplyHooks) {
	securityScenarioTxHooksMu.Lock()
	securityScenarioTxHooks = hooks
	securityScenarioTxHooksMu.Unlock()
}

func currentScenarioTxHooks() *ScenarioTxApplyHooks {
	securityScenarioTxHooksMu.Lock()
	defer securityScenarioTxHooksMu.Unlock()
	return securityScenarioTxHooks
}

// ScenarioApplyUnvalidatedError 标记「应用失败且未经 CLI 校验，事务已回滚」：
// RecoveryFailed=true 表示已提交运行配置恢复同时失败（调用方映射对应两态提示键）。
type ScenarioApplyUnvalidatedError struct {
	Err            error
	RecoveryFailed bool
}

func (e *ScenarioApplyUnvalidatedError) Error() string { return e.Err.Error() }
func (e *ScenarioApplyUnvalidatedError) Unwrap() error { return e.Err }

// securityScenarioAdminProtectListName 托管名单「管理后台允许地址」的名单名
// （场景应用链持有；scenario_key=adminProtect 是名单的托管身份）。
const securityScenarioAdminProtectListName = "管理后台允许地址"
const securityScenarioAutobanListCategory = "自动封禁"

// ---- 现状装载 ----

// scenarioPolicyRowColumns 托管策略整行列清单：securityPolicyRowColumns（services
// 读侧单源，已含 scenario_key）追加 managed_hash/rule_pack_refs。列序与 scanScenarioManagedRow
// 逐列对应；securityPolicyRowColumns 变更时本 Scan 必须同步（Scan 目标数不匹配
// 会在运行期响亮失败）。
var scenarioPolicyRowColumns = securityPolicyRowColumns + `, COALESCE(managed_hash,''), COALESCE(rule_pack_refs,'[]')`

// scanScenarioManagedRow 按 scenarioPolicyRowColumns 列序扫描一行托管策略。
func scanScenarioManagedRow(scanner securityPolicyRowScanner) (*models.SecurityPolicy, error) {
	var p models.SecurityPolicy
	var ipWhitelist, ipBlacklist, crsRuleGroups, crsExcludedRules, customRules, geoipCountries, crawlerEnginesRaw string
	var humanExemptPaths, ccPathRules, queueConfig, policyAuxConfig string
	if err := scanner.Scan(&p.ID, &p.Name, &p.Description, &p.Mode, &p.AnomalyThreshold,
		&p.IPACLMode, &p.IPACLList, &p.IPACLEnabled,
		&p.IPWhitelistEnabled, &ipWhitelist, &ipBlacklist,
		&crsRuleGroups, &crsExcludedRules, &customRules,
		&p.BlockPageID, &p.BlockStatusCode, &p.Enabled, &p.CreatedAt, &p.UpdatedAt,
		&geoipCountries, &p.GeoIPMode, &p.GeoIPCrawlerExempt, &crawlerEnginesRaw,
		&p.WAFCheckResponse, &p.LogRequestBody,
		&p.IPACLListRefs, &p.IPWhitelistRefs, &p.PolicyType, &p.TrustDetection,
		&p.HumanVerifyMode, &p.HumanVerifyType, &p.HumanVerifyTTL,
		&humanExemptPaths,
		&p.CCDetectEnabled, &p.CCRPSLimit, &p.CCRPSWindow, &p.CC4xxRatio, &p.CCMinRequests, &p.CC4xxCount, &p.CCSessionAnomaly, &p.CCSessionUAThreshold,
		&p.CCTriggerAction, &p.CCQueueWaitSec,
		&p.BlockResponseMode,
		&p.ResponseHeadersXContentTypeOptions, &p.ResponseHeadersReferrerPolicy, &p.ResponseHeadersXFrameOptions,
		&p.ResponseHeadersHSTSEnabled, &p.ResponseHeadersHSTSMaxAge, &p.ResponseHeadersHSTSIncludeSubdomains,
		&p.ResponseHeadersCSPMode, &p.ResponseHeadersCSPValue, &p.ResponseHeadersCSPTemplate, &p.ResponseHeadersCSPConfig,
		&ccPathRules, &queueConfig, &p.CRSDirection, &policyAuxConfig,
		&p.ScenarioKey, &p.ManagedHash, &p.RulePackRefs); err != nil {
		return nil, err
	}
	p.IPWhitelist = json.RawMessage(ipWhitelist)
	p.IPBlacklist = json.RawMessage(ipBlacklist)
	p.CRSRuleGroups = json.RawMessage(crsRuleGroups)
	p.CRSExcludedRules = json.RawMessage(crsExcludedRules)
	p.CustomRules = json.RawMessage(customRules)
	p.GeoIPCountries = json.RawMessage(geoipCountries)
	p.GeoIPCrawlerEngines = json.RawMessage(crawlerEnginesRaw)
	p.HumanExemptPaths = json.RawMessage(humanExemptPaths)
	p.CCPathRules = json.RawMessage(ccPathRules)
	p.QueueConfig = json.RawMessage(queueConfig)
	p.PolicyAuxConfig = json.RawMessage(policyAuxConfig)
	return &p, nil
}

// scenarioSite 站点行（应用与视图共用的现状事实）。
type scenarioSite struct {
	ID         int
	CaddyID    string
	Name       string
	Protocol   string
	Domain     string
	AltDomains []string
	EnableTLS  bool
	Enabled    bool
}

// scenarioBindingRow 绑定行（JOIN 策略行取托管身份与类型，供单选位判定）。
type scenarioBindingRow struct {
	RuleCaddyID     string
	PolicyID        int64
	ScenarioKey     string
	PolicyType      string
	Enabled         bool
	Name            string
	IsDefaultPolicy bool
}

// scenarioCurrentState 应用/视图共用的现状快照（一次装载，只读消费）。
type scenarioCurrentState struct {
	sites              []scenarioSite
	rows               []*models.SecurityPolicy // scenario_key 非空的托管策略行
	bindings           map[string][]scenarioBindingRow
	estimates          map[string]scenarioTrafficEstimate
	statsAvailable     bool
	autoban            AutobanConfig
	trustedProxy       TrustedProxyConfig
	intent             models.SecurityScenarioIntent
	neverWrittenIntent bool
}

// siteEstimate 返回某站点流量预估；统计通道可用但该站无记录时按零流量站点返回可用结果。
func (s *scenarioCurrentState) siteEstimate(caddyID string) scenarioTrafficEstimate {
	if est, ok := s.estimates[caddyID]; ok {
		return est
	}
	if s.statsAvailable {
		return scenarioTrafficEstimate{Requests7D: 0, RPS: 0, Scale: SecurityScenarioScaleForRPS(0), Available: true, Method: scenarioEstimateMethodDailyAvg}
	}
	return scenarioTrafficEstimate{Requests7D: 0, RPS: 0, Scale: "", Available: false, Method: ""}
}

// loadScenarioCurrentState 一次装载全部现状事实。
func loadScenarioCurrentState() (*scenarioCurrentState, error) {
	state := &scenarioCurrentState{
		bindings: map[string][]scenarioBindingRow{},
	}
	if db.DB == nil {
		return nil, fmt.Errorf("场景防护: 数据库未装配")
	}
	// lb_rules.id 是主键迁移前的历史列（新行恒 NULL，禁止新消费）：数值站点键取 rowid，
	// 站点身份仍是 caddy_id。
	siteRows, err := db.DB.Query(`SELECT rowid, caddy_id, name, COALESCE(protocol,''), COALESCE(domain,''), COALESCE(enable_tls,0), COALESCE(enabled,1) FROM lb_rules ORDER BY rowid ASC`)
	if err != nil {
		return nil, fmt.Errorf("读取站点清单: %w", err)
	}
	defer siteRows.Close()
	for siteRows.Next() {
		var site scenarioSite
		var domains string
		if err := siteRows.Scan(&site.ID, &site.CaddyID, &site.Name, &site.Protocol, &domains, &site.EnableTLS, &site.Enabled); err != nil {
			return nil, fmt.Errorf("扫描站点行: %w", err)
		}
		// domain 列为逗号分隔域名清单：首段=主域名，其余=别名。
		for _, part := range strings.Split(domains, ",") {
			trimmed := strings.TrimSpace(part)
			if trimmed == "" {
				continue
			}
			if site.Domain == "" {
				site.Domain = trimmed
				continue
			}
			site.AltDomains = append(site.AltDomains, trimmed)
		}
		state.sites = append(state.sites, site)
	}
	if err := siteRows.Err(); err != nil {
		return nil, fmt.Errorf("迭代站点清单: %w", err)
	}

	policyRows, err := db.DB.Query(`SELECT ` + scenarioPolicyRowColumns + ` FROM security_policies WHERE COALESCE(scenario_key,'')<>'' ORDER BY id ASC`)
	if err != nil {
		return nil, fmt.Errorf("读取托管策略行: %w", err)
	}
	defer policyRows.Close()
	for policyRows.Next() {
		row, err := scanScenarioManagedRow(policyRows)
		if err != nil {
			return nil, fmt.Errorf("扫描托管策略行: %w", err)
		}
		row.ScenarioKey = scenarioRowOwner(row.ScenarioKey, row.Name, row.PolicyType)
		state.rows = append(state.rows, row)
	}
	if err := policyRows.Err(); err != nil {
		return nil, fmt.Errorf("迭代托管策略行: %w", err)
	}

	bindingRows, err := db.DB.Query(`SELECT b.rule_caddy_id, b.policy_id, COALESCE(p.scenario_key,''),
		COALESCE(p.policy_type,''), COALESCE(p.enabled,1), COALESCE(p.name,''), COALESCE(p.is_default_policy,0)
		FROM security_policy_bindings b JOIN security_policies p ON p.id=b.policy_id`)
	if err != nil {
		return nil, fmt.Errorf("读取策略绑定: %w", err)
	}
	defer bindingRows.Close()
	for bindingRows.Next() {
		var row scenarioBindingRow
		if err := bindingRows.Scan(&row.RuleCaddyID, &row.PolicyID, &row.ScenarioKey, &row.PolicyType, &row.Enabled, &row.Name, &row.IsDefaultPolicy); err != nil {
			return nil, fmt.Errorf("扫描策略绑定: %w", err)
		}
		row.ScenarioKey = scenarioRowOwner(row.ScenarioKey, row.Name, row.PolicyType)
		state.bindings[row.RuleCaddyID] = append(state.bindings[row.RuleCaddyID], row)
	}
	if err := bindingRows.Err(); err != nil {
		return nil, fmt.Errorf("迭代策略绑定: %w", err)
	}

	cfg, err := GetAutobanConfig()
	if err != nil {
		return nil, fmt.Errorf("读取自动封禁配置: %w", err)
	}
	state.autoban = cfg
	tp, err := GetTrustedProxyConfig()
	if err != nil {
		return nil, fmt.Errorf("读取受信代理配置: %w", err)
	}
	state.trustedProxy = tp

	intent, neverWritten, err := loadSecurityScenarioIntent()
	if err != nil {
		return nil, err
	}
	state.neverWrittenIntent = neverWritten
	state.intent = state.resolveIntent(intent, neverWritten)
	siteRuleIDs := make([]string, 0, len(state.sites))
	for i := range state.sites {
		if state.sites[i].CaddyID != "" {
			siteRuleIDs = append(siteRuleIDs, state.sites[i].CaddyID)
		}
	}
	estimates, statsAvailable := securityScenarioTrafficEstimatesForSites(time.Now(), siteRuleIDs)
	state.estimates = estimates
	state.statsAvailable = statsAvailable
	applyTrafficAutotuneRuntimeEstimates(state)
	return state, nil
}

// resolveIntent 开关即事实：视图下发的意图就是应用采用的意图（同一入口，
// 一个口径）。
//
//   - 读侧恒补齐成完整开关集：视图下发的意图覆盖全部场景，前端不再自己算
//     默认。用户显式设置的键保持原值；缺的键取目录默认（与
//     scenarioEffectiveEnabled 同口径）。
//   - 例外——意图从未写过、且库里已有策略绑定的存量部署：缺的键取**现状**
//     而不是目录默认。否则进页面看到的是推荐组合而不是现状，未改动任何
//     开关的首次应用会把现状改写（解绑已有保护）。判据必须是「从未写过」
//     而不是「有绑定」——场景防护自己应用后也会产生绑定。
//   - 自动封禁没有策略行，绑定推导不到它：现状看全局配置的启用位。
func (s *scenarioCurrentState) resolveIntent(stored models.SecurityScenarioIntent, neverWritten bool) models.SecurityScenarioIntent {
	intent := stored
	if intent.Enabled == nil {
		intent.Enabled = map[string]bool{}
	}
	legacy := neverWritten && len(s.bindings) > 0
	for _, entry := range securityScenarioCatalog {
		if _, ok := intent.Enabled[entry.Key]; ok {
			continue
		}
		on := entry.DefaultOn
		if legacy && entry.Key == models.SecurityScenarioErrorRateLimit {
			// 存量绑定推导：先取旧状态码限次绑定事实（无绑定为 false），循环后再按旧 CC 开关并入异常判据。
			on = false
		}
		if legacy || entry.Key == models.SecurityScenarioAutoban {
			if current, has := s.scenarioCurrentSwitch(entry.Key); has {
				on = current
			}
		}
		intent.Enabled[entry.Key] = on
	}
	if legacy {
		// 从未写过意图但已有绑定的存量部署：状态码限次开关按库内绑定现状写入统一 CC 卡参数。
		statusBoundOn := false
		if v, has := s.scenarioCurrentSwitch(models.SecurityScenarioErrorRateLimit); has {
			statusBoundOn = v
		}
		anomParams := map[string]any{"status_rate_limit_enabled": statusBoundOn}
		if raw, err := json.Marshal(anomParams); err == nil {
			if intent.Params == nil {
				intent.Params = map[string]json.RawMessage{}
			}
			intent.Params[models.SecurityScenarioCC] = raw
		}
		intent = mergeCCAndErrorRateLimitIntent(intent)
	}
	return intent
}

// scenarioCurrentSwitch 场景在库里的现状开关。自动封禁看全局配置；其余看
// 是否有范围内站点绑定了该场景的启用托管行。has=false 表示无从判断（没有
// 站点也没有全局配置），由调用方回落目录默认。
func (s *scenarioCurrentState) scenarioCurrentSwitch(key string) (on bool, has bool) {
	switch key {
	case models.SecurityScenarioAutoban:
		if len(s.rowsByScenario(key)) == 0 {
			return s.autoban.Enabled, true
		}
		return hasEnabledBoundRow(s, key), true
	case models.SecurityScenarioAdminProtect:
		for _, row := range s.rowsByScenario(key) {
			if row == nil || !row.Enabled {
				continue
			}
			for i := range s.sites {
				for _, b := range s.bindings[s.sites[i].CaddyID] {
					if int64(b.PolicyID) == int64(row.ID) {
						return true, true
					}
				}
			}
		}
		return false, true
	case models.SecurityScenarioFalsePositive:
		return s.scenarioFalsePositiveActive(), true
	case models.SecurityScenarioTrustedProxy:
		return s.trustedProxy.Enabled, true
	}
	for i := range s.sites {
		if s.scenarioBoundOnSite(s.sites[i], key) {
			return true, true
		}
	}
	return false, len(s.sites) > 0
}

// rowsByScenario 按 scenario_key 分组（保持行序）。
func (s *scenarioCurrentState) rowsByScenario(key string) []*models.SecurityPolicy {
	var out []*models.SecurityPolicy
	for _, row := range s.rows {
		if row.ScenarioKey == key {
			out = append(out, row)
		}
	}
	return out
}

// scenarioRowOwner 托管策略行的归属场景。响应安全头曾是「信息防泄漏」名下的一条策略，
// 拆成独立场景后，存量部署里那行（dataLeak + 基础响应安全头 + response_headers 类型）
// 归 responseHeaders：装载时按此归属认领，事务内再由 moveLegacyResponseHeadersRow 落库。
func scenarioRowOwner(key, name, policyType string) string {
	if key == models.SecurityScenarioDataLeak && name == db.SecurityScenarioPolicyNameDataLeakHeaders && policyType == models.PolicyTypeResponseHeaders {
		return models.SecurityScenarioResponseHeaders
	}
	// 信任名单 stage0 行曾是「名单联动」名下的产出，拆出独立场景后存量行
	// 按（名单联动 + 信任名单 + stage0）认领给 trustSources；事务内由
	// moveLegacyTrustRow 落库（与响应安全头拆分同款）。
	if key == models.SecurityScenarioListLinkage && name == db.SecurityScenarioPolicyNameTrustList && policyType == models.PolicyTypeStage0 {
		return models.SecurityScenarioTrustSources
	}
	return key
}

// scopeExcludedSet 意图范围的排除集。语义（models.SecurityScenarioScope 注释 +
// 任务书裁定）：Excluded 恒为排除名单，All 不引入「仅这些站点」语义——
// 排除集外即在范围内。
func scopeExcludedSet(intent models.SecurityScenarioIntent) map[string]bool {
	excluded := map[string]bool{}
	if intent.Scope != nil {
		for _, id := range intent.Scope.Excluded {
			excluded[id] = true
		}
	}
	return excluded
}

// inScope 站点是否在意图范围内。
func (s *scenarioCurrentState) inScope(site scenarioSite, intent models.SecurityScenarioIntent) bool {
	return !scopeExcludedSet(intent)[site.CaddyID]
}

// scenarioSiteIsTCP 站点是否 TCP（L4）。
func scenarioSiteIsTCP(site *scenarioSite) bool { return site.Protocol == "tcp" }

func scenarioResponseHeadersEnablesHSTS(intent models.SecurityScenarioIntent) bool {
	eff, err := ScenarioResponseHeadersEffective(intent)
	if err != nil {
		return false
	}
	return eff.HSTSEnabled
}

// ---- 场景事实推导（视图与应用共用） ----

// scenarioObserveNotEnforcedKeys 观察模式下没有只记录形态、不下发拦截配置的
// 场景：CC 家族（人机验证/CC 检测/路径规则/等待室）与访问控制的拦截类
// （威胁情报/地域/黑名单/自动封禁联动；信任名单只放行不拦截，随名单联动一并提示）。
var scenarioObserveNotEnforcedKeys = []string{
	models.SecurityScenarioCC,
	models.SecurityScenarioPathRateLimit, models.SecurityScenarioLoginProtect,
	models.SecurityScenarioErrorRateLimit, models.SecurityScenarioWaitingRoom,
	models.SecurityScenarioThreatIntel, models.SecurityScenarioGeo,
	models.SecurityScenarioListLinkage,
}

// defaultTrustListCategory 内置信任名单的类别（与默认目录种子同值）。
const defaultTrustListCategory = "内网"

// defaultTrustedProxyListCategory 内置受信代理名单的类别（与信任名单同类：内网 / 可信来源）。
const defaultTrustedProxyListCategory = "内网"

// scenarioFamilyKeys CC 家族成员（与 cc 共用四条规模策略；cc 本身不在内）。
var scenarioFamilyKeys = []string{
	models.SecurityScenarioPathRateLimit, models.SecurityScenarioLoginProtect,
	models.SecurityScenarioWaitingRoom,
}

// scenarioRuleNameHotlink / CSRF 站点规则内嵌规则的稳定名（模板单源）。
const (
	scenarioRuleNameHotlink = "scenario.hotlink"
	scenarioRuleNameCSRF    = "scenario.csrf"
)

// scenarioOwnedRowKeys 场景键拥有的策略行 scenario_key 集合：CC 家族共用 "cc"；
// 防盗链/CSRF 各自使用独立的跨站共用全局策略行（scenario_key 即场景键）；其余即场景键本身。
func scenarioOwnedRowKeys(key string) []string {
	if key == models.SecurityScenarioCC {
		return []string{models.SecurityScenarioCC}
	}
	for _, member := range scenarioFamilyKeys {
		if key == member {
			return []string{models.SecurityScenarioCC}
		}
	}
	return []string{key}
}

// scenarioCustomRulesOf 解析策略行的内嵌规则（畸形按空处理——带外脏行不阻塞事实推导）。
func scenarioCustomRulesOf(p *models.SecurityPolicy) []models.CustomRule {
	var rules []models.CustomRule
	if len(p.CustomRules) == 0 {
		return nil
	}
	_ = json.Unmarshal(p.CustomRules, &rules)
	return rules
}

// scenarioSiteRuleHasRule 站点规则行是否含指定稳定名内嵌规则。
func scenarioSiteRuleHasRule(p *models.SecurityPolicy, ruleName string) bool {
	for _, rule := range scenarioCustomRulesOf(p) {
		if rule.Name == ruleName {
			return true
		}
	}
	// 场景规则已物化为 security_custom_rules 库表行时，策略 custom_rules 存的是库表 ID 数组。
	var ids []int64
	if len(p.CustomRules) > 0 && json.Unmarshal(p.CustomRules, &ids) == nil && len(ids) > 0 && db.DB != nil {
		placeholders := strings.TrimSuffix(strings.Repeat("?,", len(ids)), ",")
		expectedSK := ""
		switch ruleName {
		case scenarioRuleNameHotlink:
			expectedSK = models.SecurityScenarioHotlink
		case scenarioRuleNameCSRF:
			expectedSK = models.SecurityScenarioCSRF
		}
		args := make([]any, 0, len(ids)+2)
		args = append(args, ruleName, expectedSK)
		for _, id := range ids {
			args = append(args, id)
		}
		var cnt int
		q := `SELECT COUNT(*) FROM security_custom_rules WHERE name=? AND COALESCE(scenario_key,'')=? AND id IN (` + placeholders + `)`
		if err := db.DB.QueryRow(q, args...).Scan(&cnt); err == nil && cnt > 0 {
			return true
		}
	}
	return false
}

// scenarioPathRuleIDsOf 解析策略行的 CC 路径规则 id（畸形按空处理）。
func scenarioPathRuleIDsOf(p *models.SecurityPolicy) []string {
	var rules []scenarioPathRule
	if len(p.CCPathRules) == 0 {
		return nil
	}
	_ = json.Unmarshal(p.CCPathRules, &rules)
	ids := make([]string, 0, len(rules))
	for _, rule := range rules {
		ids = append(ids, rule.ID)
	}
	return ids
}

// scenarioBoundOnSite 单站点 × 单场景的绑定事实（「已启用」的站点级推导）：
//   - cc 家族成员：绑定的 CC 策略（启用）带该场景的规则贡献（路径规则 id
//     前缀 / 等待室名额）；cc 本身=绑定了任意启用 CC 行；
//   - 防盗链/CSRF：绑定的站点规则行（启用）内含对应稳定名规则；
//   - 其余：绑定了该场景任一启用托管行。
func (s *scenarioCurrentState) scenarioBoundOnSite(site scenarioSite, key string) bool {
	rows := s.bindings[site.CaddyID]
	ownedSet := map[string]bool{}
	for _, k := range scenarioOwnedRowKeys(key) {
		ownedSet[k] = true
	}
	hasBoundRow := func(match func(p *models.SecurityPolicy) bool) bool {
		for _, b := range rows {
			if !b.Enabled || !ownedSet[b.ScenarioKey] {
				continue
			}
			for _, p := range s.rows {
				if p.ID == int(b.PolicyID) && (match == nil || match(p)) {
					return true
				}
			}
		}
		return false
	}
	switch key {
	case models.SecurityScenarioAdminProtect, models.SecurityScenarioTrustedProxy:
		// 平台/服务器级全局场景不绑定业务网站路由，站点生效列表恒为空。
		return false
	case models.SecurityScenarioFalsePositive:
		// 误报优化：本站的启用 webAttack 策略行排除字段含覆盖本站的误报作用域条目。
		allTargets := scenarioAllFalsePositiveTargetSet()
		for _, b := range rows {
			if !b.Enabled || b.ScenarioKey != models.SecurityScenarioWebAttack {
				continue
			}
			for _, p := range s.rows {
				if p.ID != int(b.PolicyID) || !p.Enabled {
					continue
				}
				for _, e := range ParseCRSExcludedRules(string(p.CRSExcludedRules)) {
					if !allTargets[e.Target] {
						continue
					}
					if e.Scope == "all" || e.Scope == "" {
						return true
					}
					if e.Scope == "host" && hostScopeListCoversSite(splitHostScopeCSV(e.Hosts), &site) {
						return true
					}
				}
			}
		}
		return false
	case models.SecurityScenarioCC:
		// CC 主卡与子场景共享策略行：绑定共享行只代表家族成员需要下发，主卡 CC 是否在该站开启
		// 须看该行的 cc_hosts 显式作用域（无 cc_hosts 键的存量行维持绑定即生效）。
		return hasBoundRow(func(p *models.SecurityPolicy) bool {
			hosts, scoped := ccHostsScopeFromPolicyAux(p.PolicyAuxConfig)
			if !scoped {
				return true
			}
			if len(hosts) == 0 {
				return false
			}
			return hostScopeListCoversSite(hosts, &site)
		})
	case models.SecurityScenarioPathRateLimit, models.SecurityScenarioLoginProtect, models.SecurityScenarioErrorRateLimit:
		prefix := strings.ToLower(key) + "-"
		return hasBoundRow(func(p *models.SecurityPolicy) bool {
			var prs []scenarioPathRule
			if err := json.Unmarshal(p.CCPathRules, &prs); err != nil {
				return false
			}
			for _, r := range prs {
				if strings.HasPrefix(r.ID, prefix) && hostScopeListCoversSite(r.Hosts, &site) {
					return true
				}
			}
			return false
		})
	case models.SecurityScenarioWaitingRoom:
		return hasBoundRow(func(p *models.SecurityPolicy) bool {
			if !models.QueueConfigWaitingRoomOn(p.QueueConfig) {
				return false
			}
			var qc scenarioQueueConfig
			_ = json.Unmarshal(p.QueueConfig, &qc)
			return hostScopeListCoversSite(qc.Hosts, &site)
		})
	default:
		return hasBoundRow(nil)
	}
}

func scenarioAllFalsePositiveTargetSet() map[string]bool {
	out := map[string]bool{}
	for _, c := range scenarioFalsePositiveCategories {
		for _, id := range c.Targets {
			out[id] = true
		}
	}
	return out
}

func splitHostScopeCSV(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if t := strings.TrimSpace(part); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func scenarioSiteDomainList(site *scenarioSite) []string {
	if site == nil {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	add := func(d string) {
		d = strings.ToLower(strings.TrimSpace(d))
		d = strings.TrimSuffix(d, ".")
		if d != "" && !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	add(site.Domain)
	for _, d := range site.AltDomains {
		add(d)
	}
	return out
}

// hostScopeListCoversSite 判断策略行字段中的 hosts 作用域是否覆盖该站点（空 hosts = 存量全站兼容）。
func hostScopeListCoversSite(hosts []string, site *scenarioSite) bool {
	if len(hosts) == 0 {
		return true
	}
	siteDomains := scenarioSiteDomainList(site)
	for _, item := range hosts {
		h := strings.ToLower(strings.TrimSpace(item))
		if h == "" {
			continue
		}
		for _, sd := range siteDomains {
			if h == sd {
				return true
			}
			if strings.HasPrefix(h, "*.") {
				suffix := strings.TrimPrefix(h, "*.")
				if strings.HasSuffix(sd, "."+suffix) && sd != suffix {
					return true
				}
			}
		}
	}
	return false
}

func appendUniqueStrings(base []string, items ...string) []string {
	seen := map[string]bool{}
	for _, b := range base {
		seen[b] = true
	}
	for _, it := range items {
		if it != "" && !seen[it] {
			seen[it] = true
			base = append(base, it)
		}
	}
	return base
}

// scenarioApplyCCHostScopes 把各规模档下各 CC 子场景有效开启站点的域名集合写入对应 CC 合并行的
// cc_path_rules[].hosts 与 queue_config.hosts（策略行字段，引擎原生消费）；某档位无人开启的子场景
// 规则/等待室从该行剔除，避免共享行把已关子场景泄漏给其它站点。
func scenarioApplyCCHostScopes(family []models.SecurityPolicy, hostsByScale map[string]map[string][]string, hasSiteInScale map[string]bool) ([]models.SecurityPolicy, error) {
	scaleKeys := []string{
		models.SecurityScenarioScalePersonal, models.SecurityScenarioScaleBusiness,
		models.SecurityScenarioScaleHeavy, models.SecurityScenarioScaleAPI,
	}
	for i := range family {
		var scaleKey string
		if i < len(scaleKeys) {
			scaleKey = scaleKeys[i]
		}
		perMember := hostsByScale[scaleKey]
		scopeHasSites := hasSiteInScale[scaleKey]
		family[i].PolicyAuxConfig = marshalCCPolicyAuxConfig(perMember[models.SecurityScenarioCC])
		prHosts := append([]string{}, perMember[models.SecurityScenarioPathRateLimit]...)
		lpHosts := append([]string{}, perMember[models.SecurityScenarioLoginProtect]...)
		wrHosts := append([]string{}, perMember[models.SecurityScenarioWaitingRoom]...)

		var prs []scenarioPathRule
		if len(family[i].CCPathRules) > 0 {
			if err := json.Unmarshal(family[i].CCPathRules, &prs); err != nil {
				return nil, fmt.Errorf("解析 CC 合并路径规则失败: %w", err)
			}
		}
		kept := make([]scenarioPathRule, 0, len(prs))
		for _, r := range prs {
			switch {
			case strings.HasPrefix(r.ID, "pathratelimit-") && len(prHosts) > 0:
				r.Hosts = prHosts
			case strings.HasPrefix(r.ID, "pathratelimit-") && scopeHasSites:
				// 该档位有范围内站点但无人开启本成员：剔除防共享行泄漏
				continue
			case strings.HasPrefix(r.ID, "loginprotect-") && len(lpHosts) > 0:
				r.Hosts = lpHosts
			case strings.HasPrefix(r.ID, "loginprotect-") && scopeHasSites:
				continue
			}
			kept = append(kept, r)
		}
		b, errM := json.Marshal(kept)
		if errM != nil {
			return nil, errM
		}
		family[i].CCPathRules = b

		if string(family[i].QueueConfig) != "" && string(family[i].QueueConfig) != "{}" {
			if len(wrHosts) == 0 && scopeHasSites {
				family[i].QueueConfig = json.RawMessage("{}")
			} else if len(wrHosts) > 0 {
				var qc map[string]any
				if errQ := json.Unmarshal(family[i].QueueConfig, &qc); errQ == nil && qc != nil {
					qc["hosts"] = wrHosts
					if qb, errQB := json.Marshal(qc); errQB == nil {
						family[i].QueueConfig = qb
					}
				}
			}
		}
	}
	return family, nil
}

// scenarioFalsePositiveActive 误报优化事实：启用中的 webAttack 行规则排除含
// 两枚种子规则（920273/942431）之一。
func (s *scenarioCurrentState) scenarioFalsePositiveActive() bool {
	for _, row := range s.rowsByScenario(models.SecurityScenarioWebAttack) {
		if !row.Enabled {
			continue
		}
		for _, e := range ParseCRSExcludedRules(string(row.CRSExcludedRules)) {
			if e.Target == "920273" || e.Target == "942431" {
				return true
			}
		}
	}
	return false
}

// scenarioPolicyIDs 场景的托管策略行 id（含禁用行；家族成员/站点规则两键
// 返回其共用行的 id）。
func (s *scenarioCurrentState) scenarioPolicyIDs(key string) []int64 {
	if key == models.SecurityScenarioFalsePositive {
		// 误报优化的排除规则承载在 webAttack 策略行的规则排除字段中，关联到承载策略行。
		key = models.SecurityScenarioWebAttack
	}
	var out []int64
	for _, owned := range scenarioOwnedRowKeys(key) {
		for _, row := range s.rowsByScenario(owned) {
			out = append(out, int64(row.ID))
		}
	}
	return out
}

// scenarioEffectiveEnabled 生效开关：意图显式项优先，缺省按目录 DefaultOn
// 承接（零值意图=推荐组合）。
func scenarioEffectiveEnabled(intent models.SecurityScenarioIntent) map[string]bool {
	out := make(map[string]bool, len(securityScenarioCatalog))
	for _, entry := range securityScenarioCatalog {
		if v, ok := intent.Enabled[entry.Key]; ok {
			out[entry.Key] = v
		} else {
			out[entry.Key] = entry.DefaultOn
		}
	}
	return out
}

// scenarioEnabledSetFrom 生效开关集合 → 意图 Enabled 映射（完整开关集，目录序
// 无关——按 map 比较）。
func scenarioEnabledSetFrom(effective map[string]bool) map[string]bool {
	out := make(map[string]bool, len(securityScenarioCatalog))
	for _, entry := range securityScenarioCatalog {
		out[entry.Key] = effective[entry.Key]
	}
	return out
}

// scenarioSiteScale 站点规模：意图 sites 手动指定优先（scale_source=manual，社区与专业版均可用）。
// 未指定手动档时按 traffic_autotune 授权分流：专业版自动预估（auto），社区版默认手动档 business（manual）。
// 手动档的 rps 仍按实测流量计算（规模档不改变流量事实）。
func scenarioSiteScale(site scenarioSite, intent models.SecurityScenarioIntent, est scenarioTrafficEstimate) (scale, source string, rps float64, err error) {
	scale = est.Scale
	rps = est.RPS
	if scale == "" {
		scale = models.SecurityScenarioScalePersonal
	}
	switch scenarioCCScaleMode(intent) {
	case "off":
		// 关闭规模：只用强度档模板对应的标准基准，不受手动规模或自动预估影响。
		return models.SecurityScenarioScaleBusiness, ScenarioScaleSourceManual, rps, nil
	case "smart":
		// 智能流量预估：持 traffic_autotune 权益时忽略逐站手动档，跟随自动预估规模。
		if entitlement.FeatureEnabled(entitlement.FeatureTrafficAutotune) {
			return scale, ScenarioScaleSourceAuto, rps, nil
		}
	}
	if raw, ok := intent.Sites[site.CaddyID]; ok && len(raw) > 0 {
		var params struct {
			Scale string `json:"scale"`
		}
		if err := json.Unmarshal(raw, &params); err == nil && params.Scale != "" {
			if _, err := SecurityScenarioScaleProfileFor(params.Scale, 1); err != nil {
				return "", "", 0, err
			}
			return params.Scale, ScenarioScaleSourceManual, rps, nil
		}
	}
	if scenarioCCScaleMode(intent) == "manual" {
		// 手动指定规模：未单独覆盖的新站点同样走手动档默认 business，不退回自动预估。
		return models.SecurityScenarioScaleBusiness, ScenarioScaleSourceManual, rps, nil
	}
	if entitlement.FeatureEnabled(entitlement.FeatureTrafficAutotune) {
		return scale, ScenarioScaleSourceAuto, rps, nil
	}
	return models.SecurityScenarioScaleBusiness, ScenarioScaleSourceManual, rps, nil
}

// scenarioCCScaleMode 读取 CC 家族共享的规模方式参数（off / manual / smart），未设置或非法值返回空串走存量兼容逻辑。
func scenarioCCScaleMode(intent models.SecurityScenarioIntent) string {
	m, err := scenarioParamsObject(intent, models.SecurityScenarioCC)
	if err != nil {
		return ""
	}
	raw, ok := m["scale_mode"]
	if !ok || len(raw) == 0 {
		return ""
	}
	var mode string
	if err := json.Unmarshal(raw, &mode); err != nil {
		return ""
	}
	switch mode {
	case "off", "manual", "smart":
		return mode
	}
	return ""
}

// ---- 意图规范化 ----

// scenarioSiteParams 意图里一个站点的条目：规模手动覆盖 + 开关覆盖（只记与全局不同的项）。
// Scale / Enabled 为空时省略键，形状稳定。
type scenarioSiteParams struct {
	Scale   string          `json:"scale,omitempty"`
	Enabled map[string]bool `json:"enabled,omitempty"`
}

// scenarioUnknownKey 返回集合里第一个不在目录里的场景键；全部合法时 found=false。
func scenarioUnknownKey(keys map[string]bool) (key string, found bool) {
	for key = range keys {
		if _, known := SecurityScenarioCatalogByKey(key); !known {
			return key, true
		}
	}
	return "", false
}

// scenarioSiteEnabledFor 站点实际生效的开关集合 = 全局开关叠上该站点的覆盖。
func scenarioSiteEnabledFor(intent models.SecurityScenarioIntent, caddyID string, global map[string]bool) map[string]bool {
	out := global
	raw, ok := intent.Sites[caddyID]
	if !ok || len(raw) == 0 {
		return out
	}
	var params scenarioSiteParams
	if err := json.Unmarshal(raw, &params); err != nil || len(params.Enabled) == 0 {
		return out
	}
	out = make(map[string]bool, len(global))
	for k, v := range global {
		out[k] = v
	}
	for k, v := range params.Enabled {
		out[k] = v
	}
	return out
}

// normalizeScenarioIntent 应用入口的意图规范化与校验：目录键封闭（未知场景
// 键/参数键报错）、站点规模覆盖仅认四档、范围排除项去空白去重、模式与强度
// 经既有单源校验。
func normalizeScenarioIntent(input models.SecurityScenarioIntent) (models.SecurityScenarioIntent, error) {
	intent := mergeCCAndErrorRateLimitIntent(input.Normalized())
	catalogKeys := map[string]bool{}
	for _, key := range SecurityScenarioCatalogKeys() {
		catalogKeys[key] = true
	}
	validateKey := func(key string) error {
		if !catalogKeys[key] {
			return &ValidationError{Key: "security.scenarioKeyUnknown", Args: []any{key}}
		}
		return nil
	}
	for key := range intent.Enabled {
		if err := validateKey(key); err != nil {
			return intent, err
		}
	}
	for key := range intent.CustomizeAllowed {
		if err := validateKey(key); err != nil {
			return intent, err
		}
	}
	for key := range intent.Params {
		if err := validateKey(key); err != nil {
			return intent, err
		}
	}
	// geo 模式：规范化为 mode 主键并校验值域（存量 geo_mode 显式给且 mode 未给时迁入 mode）。
	if rawGeo, hasGeo := intent.Params[models.SecurityScenarioGeo]; hasGeo && len(rawGeo) > 0 {
		mode, err := resolveScenarioGeoMode(rawGeo)
		if err != nil {
			return intent, err
		}
		var gm map[string]json.RawMessage
		if err := json.Unmarshal(rawGeo, &gm); err == nil {
			gm["mode"], _ = json.Marshal(mode)
			delete(gm, "geo_mode")
			intent.Params[models.SecurityScenarioGeo], _ = json.Marshal(gm)
		}
	}
	// 站点级条目：形状 {"scale": 档位, "enabled": {场景键: 开关}}。
	//   scale = 规模手动覆盖（可缺省）；
	//   enabled = 开关覆盖，只记与全局不同的项（继承语义：不写 = 跟随全局）。
	// 空 caddy_id、既无 scale 又无有效覆盖的条目无语义，丢弃（规范化后统一重编码，形状稳定）。
	for caddyID, raw := range intent.Sites {
		if strings.TrimSpace(caddyID) == "" {
			delete(intent.Sites, caddyID)
			continue
		}
		var params struct {
			Scale   string          `json:"scale"`
			Enabled map[string]bool `json:"enabled"`
		}
		if err := json.Unmarshal(raw, &params); err != nil {
			return intent, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{caddyID}}
		}
		if params.Scale != "" {
			if _, err := SecurityScenarioScaleProfileFor(params.Scale, 1); err != nil {
				return intent, err
			}
		}
		if key, found := scenarioUnknownKey(params.Enabled); found {
			return intent, &ValidationError{Key: "security.scenarioKeyUnknown", Args: []any{key}}
		}
		if params.Scale == "" && len(params.Enabled) == 0 {
			delete(intent.Sites, caddyID)
			continue
		}
		intent.Sites[caddyID], _ = json.Marshal(scenarioSiteParams{Scale: params.Scale, Enabled: params.Enabled})
	}
	// 每场景强度档覆盖：键必须在目录内（未知键剔除——继承语义）；值只认
	// 五档稳定键，非法值显式报错。
	cleanedLevels := make(map[string]string, len(intent.LevelOverrides))
	for key, value := range intent.LevelOverrides {
		if !catalogKeys[key] {
			continue
		}
		if _, ok := scenarioStrengthLevels[value]; !ok {
			return intent, &ValidationError{Key: "security.scenarioStrengthUnknown", Args: []any{value}}
		}
		cleanedLevels[key] = value
	}
	intent.LevelOverrides = cleanedLevels
	// 每场景档位覆盖：键必须在目录内，值只认 blocking|detection（未知键剔除
	// ——继承语义；非法值显式报错）。
	cleanedOverrides := make(map[string]string, len(intent.ModeOverrides))
	for key, value := range intent.ModeOverrides {
		if !catalogKeys[key] {
			continue
		}
		if value != models.SecurityScenarioModeBlocking && value != scenarioModeDetection {
			return intent, &ValidationError{Key: "security.scenarioModeInvalid", Args: []any{value}}
		}
		cleanedOverrides[key] = value
	}
	intent.ModeOverrides = cleanedOverrides
	if intent.Scope != nil {
		cleaned := make([]string, 0, len(intent.Scope.Excluded))
		seen := map[string]bool{}
		for _, id := range intent.Scope.Excluded {
			id = strings.TrimSpace(id)
			if id == "" || seen[id] {
				continue
			}
			seen[id] = true
			cleaned = append(cleaned, id)
		}
		intent.Scope.Excluded = cleaned
	}
	if !scenarioStage3Modes[intent.Mode] {
		return intent, &ValidationError{Key: "security.scenarioModeInvalid", Args: []any{intent.Mode}}
	}
	if _, err := SecurityScenarioResolveStrength(intent); err != nil {
		return intent, err
	}
	if err := scenarioCCParamsValidate(intent); err != nil {
		return intent, err
	}
	// scale_mode=off/manual 时规模档位非智能档，保存门把残留的 traffic_autotune_mode 收敛为 off，
	// 避免关闭/手动规模下仍挂着 auto（巡检侧另有 scale_mode 门兜底）。
	if sm := scenarioCCScaleMode(intent); sm == "off" || sm == "manual" {
		if raw, ok := intent.Params[models.SecurityScenarioCC]; ok && scenarioTrafficAutotuneMode(intent) != TrafficAutotuneModeOff {
			var m map[string]json.RawMessage
			if json.Unmarshal(raw, &m) == nil {
				m["traffic_autotune_mode"], _ = json.Marshal(TrafficAutotuneModeOff)
				intent.Params[models.SecurityScenarioCC], _ = json.Marshal(m)
			}
		}
	}
	// 虚拟补丁需要专业版授权：无授权不得新打开（与规则包写路径同一判定
	// 单源）。不拦的后果=开关显示「已启用」而模板静默产零策略。只拦「本次
	// 提交把它从关变成开」：存量已开的意图原样提交不报错——否则社区版部署
	// 任何一次无关的场景变更都会被拒、场景页被锁死；关闭永远合法。
	if !RulePackFeatureEnabled() && scenarioEffectiveEnabled(intent)[models.SecurityScenarioVirtualPatch] {
		storedOn := false
		if stored, err := LoadSecurityScenarioIntent(); err == nil {
			storedOn = scenarioEffectiveEnabled(stored)[models.SecurityScenarioVirtualPatch]
		}
		if !storedOn {
			return intent, &ValidationError{Key: "security.rulePackProFeatureRequired"}
		}
	}
	stampScenarioIntentVersionCurrent(&intent)
	return intent, nil
}

// normalizeLegacyCSRFMethods 存量 CSRF 方法迁移：仅把从未自定义过的旧默认 ["GET","HEAD"]
// （顺序不限）升级为当前默认 POST/PUT/PATCH/DELETE；用户改过的其它方法组合原样保留。
// 仅供读侧旧版本 JSON 迁移调用（loadSecurityScenarioIntent），运行时归一化不得调用。
func normalizeLegacyCSRFMethods(intent *models.SecurityScenarioIntent) {
	raw, ok := intent.Params[models.SecurityScenarioCSRF]
	if !ok || len(raw) == 0 {
		return
	}
	var params map[string]any
	if err := json.Unmarshal(raw, &params); err != nil {
		return
	}
	methods, ok := params["methods"].([]any)
	if !ok || len(methods) != 2 {
		return
	}
	seen := map[string]bool{}
	for _, m := range methods {
		s, ok := m.(string)
		if !ok {
			return
		}
		seen[s] = true
	}
	if !seen["GET"] || !seen["HEAD"] {
		return
	}
	params["methods"] = []string{"POST", "PUT", "PATCH", "DELETE"}
	merged, err := json.Marshal(params)
	if err != nil {
		return
	}
	intent.Params[models.SecurityScenarioCSRF] = merged
}

// ---- 应用计划 ----

// scenarioPlanPolicyWrite 一条策略行的期望写入（id=0 新建）。
type scenarioPlanPolicyWrite struct {
	scenarioKey string                // 托管哈希载荷键（场景键或 siteRule 合并键）
	op          string                // create/update/retemplate
	id          int64                 // 既有行 id；0=新建
	policy      models.SecurityPolicy // 模板字段（含 Name；不含 id/enabled/审计列）
	managedHash string
	trustInject bool                   // trustSources：执行期前置内置信任名单 id 后重算哈希
	row         *models.SecurityPolicy // 匹配到的既有行（nil=新建）
}

// scenarioPlanBindingOp 一条绑定操作（write 非空时 policy_id 执行期回填）。
type scenarioPlanBindingOp struct {
	op       string // bind / unbind
	scenario string
	write    *scenarioPlanPolicyWrite // 新建行引用（nil=既有行）
	policyID int64
	siteID   int
	caddyID  string
	name     string
}

// scenarioPlanIPList 托管名单写入（管理后台允许地址）。
type scenarioPlanIPList struct {
	id      int64 // 0=新建
	name    string
	entries string
}

// scenarioPlan 应用计划（差分产物：预览与实做共同驱动）。
type scenarioPlan struct {
	policyWrites []*scenarioPlanPolicyWrite
	bindingOps   []*scenarioPlanBindingOp
	ipList       *scenarioPlanIPList
	// trustListNeeded trustSources 写入计划存在时为真：执行期保证内置名单存在
	//（新建行 refs 注入需要 id）。
	trustListNeeded bool
	autoban         *AutobanConfig
	autobanPrev     *AutobanConfig
	trustedProxy    *TrustedProxyConfig
	panelGuard      *scenarioPanelGuardValues
	// 名单类引用的计划期解析 id（0 = 库内尚无行，执行期补建后注入）。
	threatExtraListID int64
	manualListID      int64
	autobanListID     int64
	saveIntent        *models.SecurityScenarioIntent
	conflicts         []SecurityScenarioNotice
	actions           []SecurityScenarioAction
	// 计划期辅助：新建行引用表（name→write）与绑定去重键。
	writeByName map[string]*scenarioPlanPolicyWrite // scenarioKey+"\x00"+name
	bindKeys    map[string]bool
	intentNow   models.SecurityScenarioIntent
	intentPrev  models.SecurityScenarioIntent
	neverSaved  bool
}

// notice 追加提示（同 code+scenario+site+policy 去重）。
func (p *scenarioPlan) notice(code, scenario string, siteID int, policyID int64, detail string) {
	for _, existing := range p.conflicts {
		if existing.Code == code && existing.Scenario == scenario && existing.SiteID == siteID && existing.PolicyID == policyID {
			return
		}
	}
	p.conflicts = append(p.conflicts, SecurityScenarioNotice{Code: code, Scenario: scenario, SiteID: siteID, PolicyID: policyID, Detail: detail})
}

// queueBinding 追加绑定操作（同 op+站点+策略去重）。
func (p *scenarioPlan) queueBinding(op *scenarioPlanBindingOp) {
	key := op.dedupeKey()
	if p.bindKeys[key] {
		return
	}
	p.bindKeys[key] = true
	p.bindingOps = append(p.bindingOps, op)
}

// policyRefID 计划期可得的策略 id（新建行返回 0）。
func (op *scenarioPlanBindingOp) policyRefID() int64 {
	if op.write != nil {
		return 0
	}
	return op.policyID
}

// dedupeKey 绑定去重键：新建行按引用身份（场景+名称），既有行按策略 id。
func (op *scenarioPlanBindingOp) dedupeKey() string {
	if op.write != nil {
		return op.op + "\x00" + op.caddyID + "\x00w:" + op.write.scenarioKey + ":" + op.write.policy.Name
	}
	return op.op + "\x00" + op.caddyID + "\x00p:" + fmt.Sprint(op.policyID)
}

// finalizeActions 把计划构件折叠为动作清单（顺序：策略行 → 绑定 → 名单 →
// 自动封禁 → 意图；新建行 policy_id 恒 0——预览与实做逐项一致，稳定身份=
// scenario+name）。
func (p *scenarioPlan) finalizeActions() {
	changed := scenarioChangedScenarioKeys(p.intentNow, p.intentPrev)
	p.actions = make([]SecurityScenarioAction, 0,
		len(p.policyWrites)+len(p.bindingOps)+3)
	for _, w := range p.policyWrites {
		p.actions = append(p.actions, SecurityScenarioAction{Op: w.op, Scenario: w.scenarioKey, PolicyID: w.id, Name: w.policy.Name})
	}
	for _, b := range p.bindingOps {
		p.actions = append(p.actions, SecurityScenarioAction{Op: b.op, Scenario: b.scenario, PolicyID: b.policyRefID(), SiteID: b.siteID, Name: b.name})
	}
	if p.ipList != nil {
		p.actions = append(p.actions, SecurityScenarioAction{Op: ScenarioActionUpsertIPList, Scenario: models.SecurityScenarioAdminProtect, PolicyID: p.ipList.id, Name: p.ipList.name})
	}
	if p.autoban != nil {
		p.actions = append(p.actions, SecurityScenarioAction{Op: ScenarioActionSetAutoban, Scenario: models.SecurityScenarioAutoban})
	}
	if p.trustedProxy != nil {
		p.actions = append(p.actions, SecurityScenarioAction{Op: ScenarioActionSetTrustedProxy, Scenario: models.SecurityScenarioTrustedProxy})
	}
	if p.panelGuard != nil {
		p.actions = append(p.actions, SecurityScenarioAction{Op: ScenarioActionSetPanelGuard, Scenario: models.SecurityScenarioAdminProtect})
	}
	if p.saveIntent != nil {
		p.actions = append(p.actions, SecurityScenarioAction{Op: ScenarioActionSaveIntent, Direct: true})
	}
	for i := range p.actions {
		a := &p.actions[i]
		if p.neverSaved || a.Op == ScenarioActionSaveIntent || a.Scenario == "" {
			a.Direct = true
			continue
		}
		a.Direct = scenarioActionDirectFor(changed, a.Scenario)
	}
}

// applyNotices 结果 notices：应用真正消费/需要用户注意的子集（legacy_policy_outdated
// 与 site_domain_changed 属视图状态——应用以 retemplate 动作或重生成回应，
// 不在结果里复述）。
func (p *scenarioPlan) applyNotices() []SecurityScenarioNotice {
	reportable := map[string]bool{
		ScenarioNoticeSlotOccupied:        true,
		ScenarioNoticeUnsupportedSite:     true,
		ScenarioNoticeSiteWithoutTLS:      true,
		ScenarioNoticePolicyDisabled:      true,
		ScenarioNoticeCustomizedOverwrite: true,
		ScenarioNoticeAutobanUntouched:    true,
		ScenarioNoticeObserveNotEnforced:  true,
		ScenarioNoticeBindLimitReached:    true,
	}
	out := make([]SecurityScenarioNotice, 0, len(p.conflicts))
	for _, n := range p.conflicts {
		if reportable[n.Code] {
			out = append(out, n)
		}
	}
	return out
}

// scenarioPolicyChanged 模板 vs 现状的差异判定：空 managed_hash 的旧默认行恒
// 视为待升级；否则托管哈希不等即有变化。
func scenarioPolicyChanged(scenarioKey string, template, current *models.SecurityPolicy) bool {
	if current.ManagedHash == "" {
		return true
	}
	return SecurityScenarioManagedHash(scenarioKey, *template) != SecurityScenarioManagedHash(scenarioKey, *current)
}

// matchScenarioRows 为模板清单找目标行：先全量按名精确匹配（未占用且启用），
// 再对未匹配模板采用场景下首个空闲启用行（旧默认策略曾用名/迁移改名形态；
// 被停用的行不参与匹配——policy_disabled 行不改字段）。返回与模板等长的
// 行切片（nil=需新建）。
func matchScenarioRows(templates []models.SecurityPolicy, rows []*models.SecurityPolicy) []*models.SecurityPolicy {
	out := make([]*models.SecurityPolicy, len(templates))
	used := map[*models.SecurityPolicy]bool{}
	for i := range templates {
		for _, row := range rows {
			if used[row] || !row.Enabled {
				continue
			}
			if row.Name == templates[i].Name {
				out[i] = row
				used[row] = true
				break
			}
		}
	}
	for i := range templates {
		if out[i] != nil {
			continue
		}
		for _, row := range rows {
			if used[row] || !row.Enabled {
				continue
			}
			out[i] = row
			used[row] = true
			break
		}
	}
	return out
}

// planScenarioPolicyWrites 为一个场景的全局策略模板产出写入计划（幂等：字段
// 无变化不产生写入条目；停用行不参与匹配也不改字段，只提示）。
func (p *scenarioPlan) planScenarioPolicyWrites(scenarioKey string, templates []models.SecurityPolicy, rows []*models.SecurityPolicy) {
	// policy_disabled：场景启用但其托管行被用户停用（匹配与写入都跳过）。
	for _, row := range rows {
		if !row.Enabled {
			p.notice(ScenarioNoticePolicyDisabled, scenarioKey, 0, int64(row.ID), row.Name)
		}
	}
	matched := matchScenarioRows(templates, rows)
	for i, template := range templates {
		row := matched[i]
		write := &scenarioPlanPolicyWrite{scenarioKey: scenarioKey, policy: template, row: row}
		switch {
		case row == nil:
			write.op = ScenarioActionCreatePolicy
		case !row.Enabled:
			p.notice(ScenarioNoticePolicyDisabled, scenarioKey, 0, int64(row.ID), row.Name)
			continue
		case row.ManagedHash == "":
			write.op = ScenarioActionRetemplatePolicy
		default:
			write.op = ScenarioActionUpdatePolicy
		}
		if row != nil {
			write.id = int64(row.ID)
			if SecurityScenarioIsCustomized(scenarioKey, *row) {
				p.notice(ScenarioNoticeCustomizedOverwrite, scenarioKey, 0, int64(row.ID), row.Name)
			}
			if !scenarioPolicyChanged(scenarioKey, &template, row) {
				continue
			}
		}
		write.managedHash = SecurityScenarioManagedHash(scenarioKey, template)
		p.addWrite(write)
	}
}

// addWrite 登记写入计划并建名称索引（绑定计划引用新建行用）。
func (p *scenarioPlan) addWrite(write *scenarioPlanPolicyWrite) {
	if p.writeByName == nil {
		p.writeByName = map[string]*scenarioPlanPolicyWrite{}
	}
	p.writeByName[write.scenarioKey+"\x00"+write.policy.Name] = write
	p.policyWrites = append(p.policyWrites, write)
}

// resolvePolicyRef 解析场景下指定名称的策略引用：优先计划中的新建行，其次
// 现状行（两者互斥）。
func (p *scenarioPlan) resolvePolicyRef(scenarioKey, name string, state *scenarioCurrentState) (*scenarioPlanPolicyWrite, *models.SecurityPolicy) {
	if write, ok := p.writeByName[scenarioKey+"\x00"+name]; ok {
		return write, nil
	}
	for _, row := range state.rowsByScenario(scenarioKey) {
		if row.Name == name && row.Enabled {
			return nil, row
		}
	}
	return nil, nil
}

// scenarioCCFamilyMerged 组装 CC 家族合并模板：cc 基线（四条规模档）+ 启用
// 家族场景的路径规则贡献（拼接）与等待室配置（覆盖）。
// 判据分工：卡 1（cc）决定 RPS 速率阈值（关时 RPSLimit=0，引擎原生跳过突刺判据）与统一
// 托管动作/拦截页；卡 2（errorRateLimit 异常行为限制）决定 4xx 比例/次数、样本下限与多 UA
// 开关（关时全部置零/false 关闭判据）。任一卡开启则 CCDetectEnabled 总开关开启。
func scenarioCCFamilyMerged(intent models.SecurityScenarioIntent, strength SecurityScenarioStrength, effective map[string]bool) ([]models.SecurityPolicy, error) {
	intent = mergeCCAndErrorRateLimitIntent(intent.Normalized())
	family, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioCC, intent)
	if err != nil {
		return nil, err
	}
	for _, member := range []string{models.SecurityScenarioPathRateLimit, models.SecurityScenarioLoginProtect} {
		if !effective[member] {
			continue
		}
		contrib, err := SecurityScenarioPolicyTemplates(member, intent)
		if err != nil {
			return nil, err
		}
		if len(contrib) != len(family) {
			return nil, fmt.Errorf("场景防护: CC 家族模板契约破损 (%s)", member)
		}
		for i := range family {
			merged, err := scenarioMergePathRules(family[i].CCPathRules, contrib[i].CCPathRules)
			if err != nil {
				return nil, err
			}
			family[i].CCPathRules = merged
		}
	}
	if effective[models.SecurityScenarioWaitingRoom] {
		contrib, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioWaitingRoom, intent)
		if err != nil {
			return nil, err
		}
		if len(contrib) != len(family) {
			return nil, fmt.Errorf("场景防护: CC 家族模板契约破损 (waitingRoom)")
		}
		for i := range family {
			if len(contrib[i].QueueConfig) > 0 && string(contrib[i].QueueConfig) != "{}" {
				family[i].QueueConfig = contrib[i].QueueConfig
			}
		}
	}
	anom, errAnom := scenarioAnomalyCardParams(intent)
	if errAnom != nil {
		return nil, errAnom
	}
	observation := scenarioObservationModeFor(intent, models.SecurityScenarioCC)
	ccOn := effective[models.SecurityScenarioCC]
	for i := range family {
		projectScenarioCCRowChecks(&family[i], ccOn, observation, anom)
	}
	return family, nil
}

// projectScenarioCCRowChecks 对一条策略行的 CC 阈值判据列按「统一 CC 防护卡开关 / 观察模式」
// 与卡片参数覆盖原地投影：卡关闭清零全部判据；卡开启保留强度档基准并应用用户显式覆盖（含 0 值关闭单项）。
func projectScenarioCCRowChecks(p *models.SecurityPolicy, ccOn, observation bool, anom scenarioAnomalyOverrides) {
	p.CCDetectEnabled = ccOn && !observation
	if observation {
		return
	}
	if !ccOn {
		p.CCRPSLimit = 0
		p.CC4xxRatio = 0
		p.CC4xxCount = 0
		p.CCSessionAnomaly = false
		return
	}
	if anom.ratio != nil {
		p.CC4xxRatio = *anom.ratio
	}
	if anom.count != nil {
		p.CC4xxCount = *anom.count
	}
	if anom.minReq != nil {
		p.CCMinRequests = *anom.minReq
	}
	if anom.ua != nil {
		p.CCSessionUAThreshold = *anom.ua
	}
	if anom.session != nil {
		p.CCSessionAnomaly = *anom.session
	}
}

// scenarioMergePathRules 拼接两份路径规则 JSON（契约：规则 id 带场景前缀，不撞）。
func scenarioMergePathRules(base, extra json.RawMessage) (json.RawMessage, error) {
	if len(extra) == 0 || string(extra) == "[]" {
		if len(base) == 0 {
			return json.RawMessage("[]"), nil
		}
		return base, nil
	}
	var merged []scenarioPathRule
	if len(base) > 0 && string(base) != "[]" {
		if err := json.Unmarshal(base, &merged); err != nil {
			return nil, fmt.Errorf("场景防护: 解析基线路径规则失败: %w", err)
		}
	}
	var addition []scenarioPathRule
	if err := json.Unmarshal(extra, &addition); err != nil {
		return nil, fmt.Errorf("场景防护: 解析路径规则贡献失败: %w", err)
	}
	merged = append(merged, addition...)
	raw, err := json.Marshal(merged)
	if err != nil {
		return nil, err
	}
	return raw, nil
}

// scenarioTemplateForEnabled 一个场景的全局模板清单（autoban/falsePositive 无
// 独立策略行 → 空；adminProtect 地址为空 → 空=场景视为未启用）。
func scenarioTemplateForEnabled(key string, intent models.SecurityScenarioIntent, strength SecurityScenarioStrength, effective map[string]bool) ([]models.SecurityPolicy, error) {
	switch key {
	case models.SecurityScenarioTrustedProxy:
		return nil, ValidateTrustedProxyIntent(intent)
	case models.SecurityScenarioFalsePositive:
		return nil, nil
	case models.SecurityScenarioAutoban:
		tpl, errTpl := scenarioAutobanPolicyTemplate(intent)
		if errTpl != nil {
			return nil, errTpl
		}
		return []models.SecurityPolicy{tpl}, nil
	case models.SecurityScenarioCC, models.SecurityScenarioPathRateLimit,
		models.SecurityScenarioLoginProtect, models.SecurityScenarioErrorRateLimit,
		models.SecurityScenarioWaitingRoom:
		return scenarioCCFamilyMerged(intent, strength, effective)
	default:
		return SecurityScenarioPolicyTemplates(key, intent)
	}
}

// planTrustList 内置信任名单（「信任名单地址列表」）解析/创建计划：名单本体
// 用户可直接编辑（快捷弹框/名单页/场景卡片），apply 只保证存在、绝不改写条目。
// 返回既有 id；不存在返回 0（执行期创建）。
func (p *scenarioPlan) planTrustList() (int64, error) {
	var existingID int64
	err := db.DB.QueryRow(`SELECT id FROM security_ip_lists WHERE name=? ORDER BY id ASC LIMIT 1`, db.DefaultTrustListSeedName).Scan(&existingID)
	switch {
	case err == sql.ErrNoRows:
		return 0, nil
	case err != nil:
		return 0, fmt.Errorf("读取内置信任名单: %w", err)
	}
	return existingID, nil
}

// injectTrustListID 把内置信任名单 id 前置进信任行的白名单引用（用户引用
// 顺序保持其后、去重；数字 id 数组——字符串 refs 是已修缺陷），返回新 refs JSON。
func injectTrustListID(p *models.SecurityPolicy, listID int64) (json.RawMessage, error) {
	var refs []int64
	if strings.TrimSpace(p.IPWhitelistRefs) != "" {
		if err := json.Unmarshal([]byte(p.IPWhitelistRefs), &refs); err != nil {
			refs = []int64{}
		}
	}
	dedup := make([]int64, 0, len(refs)+1)
	for _, id := range refs {
		if id != listID {
			dedup = append(dedup, id)
		}
	}
	return json.Marshal(append([]int64{listID}, dedup...))
}

// planTrustSourcesWrite 信任地址行的写入计划（既有 id 注入时模板已含 refs）。
func (p *scenarioPlan) planTrustSourcesWrite(scenarioKey string, template models.SecurityPolicy, state *scenarioCurrentState, trustID int64) {
	matched := matchScenarioRows([]models.SecurityPolicy{template}, state.rowsByScenario(scenarioKey))
	row := matched[0]
	write := &scenarioPlanPolicyWrite{scenarioKey: scenarioKey, policy: template, row: row, trustInject: trustID == 0}
	switch {
	case row == nil:
		write.op = ScenarioActionCreatePolicy
	case !row.Enabled:
		p.notice(ScenarioNoticePolicyDisabled, scenarioKey, 0, int64(row.ID), row.Name)
		return
	case row.ManagedHash == "":
		write.op = ScenarioActionRetemplatePolicy
	default:
		write.op = ScenarioActionUpdatePolicy
	}
	if row != nil {
		write.id = int64(row.ID)
		if SecurityScenarioIsCustomized(scenarioKey, *row) {
			p.notice(ScenarioNoticeCustomizedOverwrite, scenarioKey, 0, int64(row.ID), row.Name)
		}
		if trustID != 0 && !scenarioPolicyChanged(scenarioKey, &template, row) {
			return // 幂等：行已与模板一致
		}
	}
	write.managedHash = SecurityScenarioManagedHash(scenarioKey, template)
	p.addWrite(write)
}

// moveLegacyTrustRow 存量归属迁移的执行侧兜底：scenario_row_owner 已在装载
// 期认领（listLinkage→trustSources），这里把数据库里仍标 listLinkage 的信任行
// 改归属并重算未自定义行的托管哈希（幂等）。
func moveLegacyTrustRow(tx *sql.Tx) error {
	result, err := tx.Exec(`UPDATE security_policies SET scenario_key=? WHERE scenario_key=? AND name=? AND policy_type=?`,
		models.SecurityScenarioTrustSources, models.SecurityScenarioListLinkage,
		db.SecurityScenarioPolicyNameTrustList, models.PolicyTypeStage0)
	if err != nil {
		return fmt.Errorf("move legacy trust row: %w", err)
	}
	moved, err := result.RowsAffected()
	if err != nil || moved == 0 {
		return err
	}
	rows, err := tx.Query(`SELECT `+scenarioPolicyRowColumns+` FROM security_policies WHERE scenario_key=? AND name=?`,
		models.SecurityScenarioTrustSources, db.SecurityScenarioPolicyNameTrustList)
	if err != nil {
		return fmt.Errorf("reload moved trust rows: %w", err)
	}
	defer rows.Close()
	type rehash struct {
		id   int64
		hash string
		refs string
	}
	var pending []rehash
	for rows.Next() {
		row, err := scanScenarioManagedRow(rows)
		if err != nil {
			return fmt.Errorf("scan moved trust row: %w", err)
		}
		if row.ManagedHash == "" || SecurityScenarioIsCustomized(models.SecurityScenarioTrustSources, *row) {
			continue
		}
		var refs []int64
		_ = json.Unmarshal([]byte(row.IPWhitelistRefs), &refs)
		encoded, _ := json.Marshal(refs)
		pending = append(pending, rehash{id: int64(row.ID), hash: SecurityScenarioManagedHash(models.SecurityScenarioTrustSources, *row), refs: string(encoded)})
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, item := range pending {
		if _, err := tx.Exec(`UPDATE security_policies SET managed_hash=?, ip_whitelist_refs=? WHERE id=?`,
			item.hash, item.refs, item.id); err != nil {
			return fmt.Errorf("rehash moved trust row #%d: %w", item.id, err)
		}
	}
	return nil
}

// planAdminProtectIPList 管理后台允许地址的托管名单计划：scenario_key 定位
// 既有行，条目取意图 allowed_addresses（IP 形态复用模板同款解析校验）。返回
// 最终名单 id（新建行执行期回填，返回 0）。
func (p *scenarioPlan) planAdminProtectIPList(intent models.SecurityScenarioIntent) (int64, error) {
	addresses, err := scenarioStringListParam(intent, models.SecurityScenarioAdminProtect, "allowed_addresses")
	if err != nil {
		return 0, err
	}
	inline, err := customRuleParseInlineIPs(strings.Join(addresses, ","))
	if err != nil {
		return 0, err
	}
	entries := make([]models.IPListEntry, 0, len(inline))
	for _, value := range inline {
		entries = append(entries, models.IPListEntry{Value: value, Remark: ""})
	}
	raw, err := json.Marshal(entries)
	if err != nil {
		return 0, err
	}
	var existingID int64
	var existingEntries string
	err = db.DB.QueryRow(`SELECT id, COALESCE(entries,'[]') FROM security_ip_lists WHERE scenario_key=? ORDER BY id ASC LIMIT 1`, models.SecurityScenarioAdminProtect).Scan(&existingID, &existingEntries)
	switch {
	case err == sql.ErrNoRows:
		p.ipList = &scenarioPlanIPList{name: securityScenarioAdminProtectListName, entries: string(raw)}
		return 0, nil
	case err != nil:
		return 0, fmt.Errorf("读取托管名单: %w", err)
	}
	if normalizeIPListEntriesJSONForHash(existingEntries) != normalizeIPListEntriesJSONForHash(string(raw)) {
		p.ipList = &scenarioPlanIPList{id: existingID, name: securityScenarioAdminProtectListName, entries: string(raw)}
		return existingID, nil
	}
	return existingID, nil
}

// normalizeIPListEntriesJSONForHash 名单条目 JSON 的紧凑规范化（空白不参与比对）。
func normalizeIPListEntriesJSONForHash(raw string) string {
	var buf bytes.Buffer
	if err := json.Compact(&buf, []byte(raw)); err != nil {
		return raw
	}
	return buf.String()
}

// scenarioSiteRuleName 站点规则行的期望名（模板契约：前缀 + 空格 + 主域名）。
func scenarioSiteRuleName(domain string) string {
	return fmt.Sprintf("%s %s", db.SecurityScenarioPolicyNameSiteRulePrefix, strings.TrimSpace(domain))
}

// scenarioRowBoundToSite 行是否绑定在站点上。
func scenarioRowBoundToSite(state *scenarioCurrentState, row *models.SecurityPolicy, caddyID string) bool {
	for _, b := range state.bindings[caddyID] {
		if b.PolicyID == int64(row.ID) {
			return true
		}
	}
	return false
}

// scenarioAutobanInputsChanged 自动封禁相关输入是否变化：启用开关、生效档的
// 处置模式、以及两份意图解析出的自动封禁配置本身（档位与阈值 / 时长覆盖
// 都体现在配置上，与 SecurityScenarioAutobanConfigForIntent 单源同口径）。
// 任一变化才允许应用计划重写自动封禁配置。
func scenarioAutobanInputsChanged(intent, stored models.SecurityScenarioIntent) bool {
	if scenarioEffectiveEnabled(intent)[models.SecurityScenarioAutoban] != scenarioEffectiveEnabled(stored)[models.SecurityScenarioAutoban] {
		return true
	}
	// 生效档的处置模式也是自动封禁相关输入：全局切观察（或 autoban 自己的
	// 覆盖切观察）把配置翻成演练态；别处场景的覆盖不影响这里。
	if scenarioObservationModeFor(intent, models.SecurityScenarioAutoban) != scenarioObservationModeFor(stored, models.SecurityScenarioAutoban) {
		return true
	}
	a, errA := SecurityScenarioAutobanConfigForIntent(intent)
	b, errB := SecurityScenarioAutobanConfigForIntent(stored)
	// 解析失败（越界参数等）交由后续校验路径报错；这里不把失败当作「未变化」
	// 以外的语义，仅在对称失败时视为无变化。
	if errA != nil || errB != nil {
		return errA == nil || errB == nil
	}
	return scenarioAutobanConfigChanged(a, b)
}

// scenarioAutobanConfigChanged 自动封禁十列是否有变化。
func scenarioAutobanConfigChanged(current, template AutobanConfig) bool {
	return current.Enabled != template.Enabled || current.Threshold != template.Threshold ||
		current.WindowMinutes != template.WindowMinutes || current.Duration != template.Duration ||
		current.Scope != template.Scope || current.DryRun != template.DryRun ||
		current.Escalation != template.Escalation || current.CountingMode != template.CountingMode ||
		current.SuspicionMultiplier != template.SuspicionMultiplier || current.ConfirmFloorRatio != template.ConfirmFloorRatio
}

// scenarioIntentJSON 意图的规范化 JSON（保存判定与落库共用）。
func scenarioIntentJSON(intent models.SecurityScenarioIntent) string {
	raw, err := json.Marshal(intent)
	if err != nil {
		return ""
	}
	return string(raw)
}

// planScenarioApply 计算应用差分（纯读：期望状态 vs 现状）。dry_run 与实做
// 共用本函数（预览即结果）。
func planScenarioApply(intent models.SecurityScenarioIntent, state *scenarioCurrentState) (*scenarioPlan, error) {
	normalizeScenarioLevelParamOverrides(&intent)
	strength, err := SecurityScenarioResolveStrength(intent)
	if err != nil {
		return nil, err
	}
	effective := scenarioEffectiveEnabled(intent)
	plan := &scenarioPlan{bindKeys: map[string]bool{}, intentNow: intent, intentPrev: state.intent, neverSaved: state.neverWrittenIntent}

	// 全局策略模板：构建即校验（mode/强度/参数在此报错）。需要建行的场景 =
	// 全局启用 ∪ 任一范围内站点强制启用（站点级覆盖，scenarioSiteEnabledFor）。
	inScopeSites := make([]*scenarioSite, 0, len(state.sites))
	for i := range state.sites {
		if state.inScope(state.sites[i], intent) {
			inScopeSites = append(inScopeSites, &state.sites[i])
		}
	}
	templatesByKey := map[string][]models.SecurityPolicy{}
	for _, entry := range securityScenarioCatalog {
		if !effective[entry.Key] {
			forced := false
			for _, site := range inScopeSites {
				if scenarioSiteEnabledFor(intent, site.CaddyID, effective)[entry.Key] {
					forced = true
					break
				}
			}
			if !forced {
				continue
			}
		}
		templates, err := scenarioTemplateForEnabled(entry.Key, intent, strength, effective)
		if err != nil {
			return nil, err
		}
		templatesByKey[entry.Key] = templates
	}

	// CC 家族子场景兜底：cc 主卡未开启但分路径限流/登录防爆破等子场景在全局或站点级开启时，
	// 仍需产出合并 CC 承载策略行模板（合并行写入按 scenario_key='cc' 落库）。
	if len(templatesByKey[models.SecurityScenarioCC]) == 0 {
		familyMembers := []string{models.SecurityScenarioPathRateLimit, models.SecurityScenarioLoginProtect, models.SecurityScenarioErrorRateLimit, models.SecurityScenarioWaitingRoom}
		familyWanted := false
		for _, mk := range familyMembers {
			if effective[mk] {
				familyWanted = true
				break
			}
			for _, site := range inScopeSites {
				if scenarioSiteEnabledFor(intent, site.CaddyID, effective)[mk] {
					familyWanted = true
					break
				}
			}
			if familyWanted {
				break
			}
		}
		if familyWanted {
			merged, errMerged := scenarioCCFamilyMerged(intent, strength, effective)
			if errMerged != nil {
				return nil, errMerged
			}
			templatesByKey[models.SecurityScenarioCC] = merged
		}
	}

	// CC 合并行：先按「全局开关 ∪ 各站点有效开关」生成含全部候选子场景规则的并集模板，
	// 再把各档位有效开启站点的域名集合写入子场景 hosts（无人开启的子场景规则从该行剔除）。
	{
		ccUnionEff := map[string]bool{}
		for k, v := range effective {
			ccUnionEff[k] = v
		}
		hostsByScale := map[string]map[string][]string{}
		hasSiteInScale := map[string]bool{}
		ccAnyMemberOn := effective[models.SecurityScenarioCC]
		for _, s := range inScopeSites {
			se := scenarioSiteEnabledFor(intent, s.CaddyID, effective)
			if scenarioSiteIsTCP(s) {
				continue
			}
			if se[models.SecurityScenarioCC] {
				ccAnyMemberOn = true
				ccUnionEff[models.SecurityScenarioCC] = true
			}
			scale, _, _, errScale := scenarioSiteScale(*s, intent, state.siteEstimate(s.CaddyID))
			if errScale != nil {
				return nil, errScale
			}
			if hostsByScale[scale] == nil {
				hostsByScale[scale] = map[string][]string{}
			}
			hasSiteInScale[scale] = true
			if se[models.SecurityScenarioCC] {
				hostsByScale[scale][models.SecurityScenarioCC] = appendUniqueStrings(hostsByScale[scale][models.SecurityScenarioCC], scenarioSiteDomainList(s)...)
			}
			for _, mk := range []string{models.SecurityScenarioPathRateLimit, models.SecurityScenarioLoginProtect, models.SecurityScenarioWaitingRoom} {
				if se[mk] {
					ccUnionEff[mk] = true
					ccAnyMemberOn = true
					hostsByScale[scale][mk] = appendUniqueStrings(hostsByScale[scale][mk], scenarioSiteDomainList(s)...)
				}
			}
		}
		if ccAnyMemberOn {
			unionTemplates, errU := scenarioCCFamilyMerged(intent, strength, ccUnionEff)
			if errU != nil {
				return nil, errU
			}
			scopedCC, errCC := scenarioApplyCCHostScopes(unionTemplates, hostsByScale, hasSiteInScale)
			if errCC != nil {
				return nil, errCC
			}
			templatesByKey[models.SecurityScenarioCC] = scopedCC
		}
	}

	// 误报优化：按对 falsePositive 有效开启的站点 Host 作用域写入 webAttack 行的 crs_excluded_rules，
	// 关闭站点不进入 hosts，保持对该站的正常 CRS 拦截；无开启站点则不写排除。
	// hosts 依据各站子场景开关而非 scope.excluded：被排除站点已解绑 webAttack 不会执行本行，
	// 从而保持「纯范围排除只改绑定关系、不改写策略行本体」的既有不变量。
	if webList, ok := templatesByKey[models.SecurityScenarioWebAttack]; ok && len(webList) > 0 {
		var fpHosts []string
		for i := range state.sites {
			s := &state.sites[i]
			if scenarioSiteIsTCP(s) {
				continue
			}
			if scenarioSiteEnabledFor(intent, s.CaddyID, effective)[models.SecurityScenarioFalsePositive] {
				fpHosts = appendUniqueStrings(fpHosts, scenarioSiteDomainList(s)...)
			}
		}
		targets := scenarioFalsePositiveTargets(intent)
		for i := range webList {
			kept := ParseCRSExcludedRules(string(webList[i].CRSExcludedRules))
			if len(fpHosts) > 0 && len(targets) > 0 {
				sort.Strings(fpHosts)
				joined := strings.Join(fpHosts, ",")
				for _, t := range targets {
					kept = append(kept, CRSExcludedEntry{Target: t, Scope: "host", Hosts: joined, ListRefs: []int64{}})
				}
			}
			b, errM := json.Marshal(kept)
			if errM != nil {
				return nil, errM
			}
			webList[i].CRSExcludedRules = b
		}
		templatesByKey[models.SecurityScenarioWebAttack] = webList
	}

	// 管理后台允许地址：保留托管名单同步供名单页查看；守卫判定直读意图 allowed_addresses。
	if effective[models.SecurityScenarioAdminProtect] {
		if _, errList := plan.planAdminProtectIPList(intent); errList != nil {
			return nil, errList
		}
	}

	// 拦截页设置项：引用的拦截页必须存在（模板层不读库，存在性在计划期校验）。
	for _, entry := range securityScenarioCatalog {
		if !effective[entry.Key] && !slices.Contains(entry.Settings, ScenarioSettingBlockPage) {
			continue
		}
		page, set, err := scenarioBlockPageParam(intent, entry.Key)
		if err != nil {
			return nil, err
		}
		if !set {
			continue
		}
		var known int
		if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_block_pages WHERE id=?`, page).Scan(&known); err != nil {
			return nil, fmt.Errorf("读取拦截页 #%d: %w", page, err)
		}
		if known == 0 {
			return nil, &ValidationError{Key: "security.scenarioBlockPageInvalid", Args: []any{page}}
		}
	}

	// 名单引用一律写数字名单 id（渲染层 parseIPListRefsChecked 只认 []int64）。
	// 在 planScenarioPolicyWrites 之前写进 templatesByKey，托管哈希按最终形态计算。
	threatOptions := ScenarioThreatIntelListOptions()
	lazyAllIDs := map[int64]bool{}
	lazySelectableIDs := map[int64]bool{}
	communityThreatIDs := make([]int64, 0, 4)
	for _, o := range threatOptions {
		if o.ListID <= 0 {
			continue
		}
		if o.Lazy {
			lazyAllIDs[o.ListID] = true
			if o.Selectable {
				lazySelectableIDs[o.ListID] = true
			}
		} else {
			communityThreatIDs = append(communityThreatIDs, o.ListID)
		}
	}
	knownListIDs := map[int64]bool{}
	if rows, qerr := db.DB.Query(`SELECT id FROM security_ip_lists`); qerr == nil {
		for rows.Next() {
			var id int64
			if rows.Scan(&id) == nil {
				knownListIDs[id] = true
			}
		}
		rows.Close()
	}
	plan.threatExtraListID = lookupIPListIDByName(db.DefaultThreatExtraListSeedName)
	if list, ok := templatesByKey[models.SecurityScenarioThreatIntel]; ok {
		selected, explicit, _, _, err := scenarioThreatIntelParams(intent)
		if err != nil {
			return nil, err
		}
		base := selected
		if !explicit {
			base = communityThreatIDs
		}
		filtered := make([]int64, 0, len(base)+1)
		seen := map[int64]bool{}
		for _, id := range base {
			// 未授权/不可用的 Lazy 名单与已不存在的名单不写入引用。
			if id <= 0 || seen[id] || !knownListIDs[id] || (lazyAllIDs[id] && !lazySelectableIDs[id]) {
				continue
			}
			seen[id] = true
			filtered = append(filtered, id)
		}
		manualBLID := lookupIPListIDByName(db.DefaultManualBlacklistListSeedName)
		if manualBLID > 0 && !seen[manualBLID] {
			filtered = append(filtered, manualBLID)
		}
		for i := range list {
			encoded, _ := json.Marshal(filtered)
			list[i].IPACLListRefs = string(encoded)
		}
		templatesByKey[models.SecurityScenarioThreatIntel] = list
	}
	plan.manualListID = lookupIPListIDByName(db.DefaultManualBlacklistListSeedName)
	plan.autobanListID = lookupSystemIPListIDByName(db.AutobanPresetListName)
	if list, ok := templatesByKey[models.SecurityScenarioListLinkage]; ok {
		for i := range list {
			if list[i].Name == db.SecurityScenarioPolicyNameManualBlacklist {
				list[i].IPACLListRefs = mergeSortedNumericListRefs(list[i].IPACLListRefs, plan.manualListID)
			}
		}
		templatesByKey[models.SecurityScenarioListLinkage] = list
	}
	if list, ok := templatesByKey[models.SecurityScenarioAutoban]; ok {
		for i := range list {
			refs, _ := mergeNumericListRefs(list[i].IPACLListRefs, plan.autobanListID)
			list[i].IPACLListRefs = refs
		}
		templatesByKey[models.SecurityScenarioAutoban] = list
	}

	// 信任地址：内置信任名单 id 先行（既有行直接注入模板；新建行执行期回填）。
	if list, ok := templatesByKey[models.SecurityScenarioTrustSources]; ok && len(list) > 0 {
		trustID, err := plan.planTrustList()
		if err != nil {
			return nil, err
		}
		if trustID != 0 {
			raw, err := injectTrustListID(&list[0], trustID)
			if err != nil {
				return nil, err
			}
			list[0].IPWhitelistRefs = string(raw)
		}
		plan.planTrustSourcesWrite(models.SecurityScenarioTrustSources, list[0], state, trustID)
		plan.trustListNeeded = trustID == 0
	}

	// 全局策略行写入计划（站点规则按站点另行处理；家族成员已并入 cc 模板）。
	for _, entry := range securityScenarioCatalog {
		key := entry.Key
		templates := templatesByKey[key]
		// trustSources（含名单 id 注入）与无网站策略行的场景单独处理。
		if len(templates) == 0 || key == models.SecurityScenarioTrustSources || key == models.SecurityScenarioAdminProtect {
			continue
		}
		if key == models.SecurityScenarioCC {
			plan.planScenarioPolicyWrites(key, templates, state.rowsByScenario(models.SecurityScenarioCC))
			continue
		}
		if scenarioOwnedRowKeys(key)[0] == models.SecurityScenarioCC {
			continue
		}
		var rows []*models.SecurityPolicy
		for _, owned := range scenarioOwnedRowKeys(key) {
			rows = append(rows, state.rowsByScenario(owned)...)
		}
		plan.planScenarioPolicyWrites(key, templates, rows)
	}

	// 范围内站点（Excluded 恒为排除名单）。
	inScope := make([]*scenarioSite, 0, len(state.sites))
	for i := range state.sites {
		if state.inScope(state.sites[i], intent) {
			inScope = append(inScope, &state.sites[i])
		}
	}

	// unsupported 提示：意图启用但站点不支持（TCP 无 HTTP 语义）。
	for _, site := range inScope {
		if !scenarioSiteIsTCP(site) {
			continue
		}
		siteEff := scenarioSiteEnabledFor(intent, site.CaddyID, effective)
		for _, entry := range securityScenarioCatalog {
			if entry.SupportsTCP || !effective[entry.Key] || !siteEff[entry.Key] {
				continue
			}
			plan.notice(ScenarioNoticeUnsupportedSite, entry.Key, site.ID, 0, site.Domain)
		}
	}

	// ④ 绑定：范围内站点绑定启用场景的托管行。每站点用「全局开关叠站点覆盖」
	// （scenarioSiteEnabledFor）：全局关、站点强制开的场景照常绑定。
	for _, site := range inScope {
		siteScale, _, _, err := scenarioSiteScale(*site, intent, state.siteEstimate(site.CaddyID))
		if err != nil {
			return nil, err
		}
		siteEffective := scenarioSiteEnabledFor(intent, site.CaddyID, effective)
		for _, entry := range securityScenarioCatalog {
			key := entry.Key
			if scenarioSiteIsTCP(site) && !entry.SupportsTCP {
				continue // unsupported 提示已产出
			}
			// CC 家族绑定统一由 CC 主卡分支按「家族任一成员在该站有效开启」处理一次，
			// 不再由各子场景各自绑/跳过导致假绑定与漏解绑。
			if key != models.SecurityScenarioCC && scenarioOwnedRowKeys(key)[0] == models.SecurityScenarioCC {
				continue
			}
			if key == models.SecurityScenarioCC {
				ccFamilyOn := siteEffective[models.SecurityScenarioCC] ||
					siteEffective[models.SecurityScenarioPathRateLimit] ||
					siteEffective[models.SecurityScenarioLoginProtect] ||
					siteEffective[models.SecurityScenarioErrorRateLimit] ||
					siteEffective[models.SecurityScenarioWaitingRoom]
				if !ccFamilyOn {
					continue
				}
				target := plan.resolveCCPolicyForScale(state, siteScale)
				if target == nil {
					continue
				}
				if scenarioSlotOccupied(state, site.CaddyID, models.PolicyTypeStage2, target.id) {
					plan.notice(ScenarioNoticeSlotOccupied, models.SecurityScenarioCC, site.ID,
						scenarioSlotOccupantID(state, site.CaddyID, models.PolicyTypeStage2),
						scenarioSlotOccupantName(state, site.CaddyID, models.PolicyTypeStage2))
					continue
				}
				plan.queueFamilyBinding(state, site, models.SecurityScenarioCC, target)
				continue
			}
			siteOn := siteEffective[key]
			if entry.GlobalOnly {
				siteOn = effective[key]
			}
			if key == models.SecurityScenarioTrustedProxy || key == models.SecurityScenarioAdminProtect || !siteOn {
				continue
			}
			if key == models.SecurityScenarioResponseHeaders && !site.EnableTLS && scenarioResponseHeadersEnablesHSTS(intent) {
				// HSTS 只能绑 TLS 规则（绑定不变量，整份配置渲染门）：未启用 TLS
				// 的站点不绑该场景并提示（存量绑定已在解绑循环收掉）。
				plan.notice(ScenarioNoticeSiteWithoutTLS, key, site.ID, 0, site.Domain)
				continue
			}
			switch {
			case key == models.SecurityScenarioListLinkage:
				// 名单合并行：只绑定合并后的手动黑名单行，解绑同站其它 listLinkage 旧托管行（含旧自动封禁联动行）。
				var targetRow *models.SecurityPolicy
				var targetWrite *scenarioPlanPolicyWrite
				for _, row := range state.rowsByScenario(models.SecurityScenarioListLinkage) {
					if row.Name == db.SecurityScenarioPolicyNameManualBlacklist && row.Enabled {
						targetRow = row
						break
					}
				}
				for _, write := range plan.policyWrites {
					if write.scenarioKey == models.SecurityScenarioListLinkage && write.policy.Name == db.SecurityScenarioPolicyNameManualBlacklist {
						targetWrite = write
						if write.row != nil {
							targetRow = write.row
						}
						break
					}
				}
				targetPID := int64(0)
				if targetRow != nil {
					targetPID = int64(targetRow.ID)
				}
				if targetWrite != nil && targetWrite.row == nil {
					targetPID = 0
				}
				boundTarget := false
				for _, b := range state.bindings[site.CaddyID] {
					if targetPID > 0 && b.PolicyID == targetPID {
						boundTarget = true
						continue
					}
					if b.ScenarioKey == models.SecurityScenarioListLinkage {
						plan.queueBinding(&scenarioPlanBindingOp{op: ScenarioActionUnbind, scenario: key, policyID: b.PolicyID, siteID: site.ID, caddyID: site.CaddyID, name: b.Name})
					}
				}
				if !boundTarget && (targetRow != nil || targetWrite != nil) {
					op := &scenarioPlanBindingOp{op: ScenarioActionBind, scenario: key, policyID: targetPID, siteID: site.ID, caddyID: site.CaddyID}
					if targetRow != nil {
						op.name = targetRow.Name
					} else {
						op.write = targetWrite
						op.name = targetWrite.policy.Name
					}
					plan.queueBinding(op)
				}
			default:
				// 绑定目标 = 既有启用行 ∪ 本次新建行（行不在现状里，经计划
				// 引用执行期回填 id）。
				type bindTarget struct {
					write *scenarioPlanPolicyWrite
					row   *models.SecurityPolicy
				}
				targets := make([]bindTarget, 0, 2)
				for _, row := range state.rowsByScenario(key) {
					if row.Enabled {
						targets = append(targets, bindTarget{row: row})
					}
				}
				// 本次新建行按写入计划序（动作清单顺序确定——预览与实做逐项一致）。
				for _, write := range plan.policyWrites {
					if write.scenarioKey == key && write.row == nil {
						targets = append(targets, bindTarget{write: write})
					}
				}
				for _, target := range targets {
					if target.row != nil {
						// 响应安全头是单选位（绑定模型唯一约束）：被自建策略
						// 占用时跳过（冲突不覆盖）。
						if target.row.PolicyType == models.PolicyTypeResponseHeaders &&
							scenarioSlotOccupied(state, site.CaddyID, models.PolicyTypeResponseHeaders, int64(target.row.ID)) {
							plan.notice(ScenarioNoticeSlotOccupied, models.SecurityScenarioDataLeak, site.ID,
								scenarioSlotOccupantID(state, site.CaddyID, models.PolicyTypeResponseHeaders),
								scenarioSlotOccupantName(state, site.CaddyID, models.PolicyTypeResponseHeaders))
							continue
						}
						if !state.scenarioBoundOnSite(*site, key) {
							plan.queueBinding(&scenarioPlanBindingOp{op: ScenarioActionBind, scenario: key, policyID: int64(target.row.ID), siteID: site.ID, caddyID: site.CaddyID, name: target.row.Name})
						}
						continue
					}
					plan.queueBinding(&scenarioPlanBindingOp{op: ScenarioActionBind, scenario: key, write: target.write, siteID: site.ID, caddyID: site.CaddyID, name: target.write.policy.Name})
				}
			}
		}
	}

	// 关闭场景 = 解绑该场景的托管绑定（范围内站点），逐站点按生效开关判断。
	// 后台保护 / 受信代理无业务网站绑定语义，始终清理解绑其托管行绑定。
	for _, entry := range securityScenarioCatalog {
		key := entry.Key
		if key != models.SecurityScenarioCC && scenarioOwnedRowKeys(key)[0] == models.SecurityScenarioCC {
			continue
		}
		ownedSet := map[string]bool{}
		for _, k := range scenarioOwnedRowKeys(key) {
			ownedSet[k] = true
		}
		for _, site := range inScope {
			siteEffective := scenarioSiteEnabledFor(intent, site.CaddyID, effective)
			siteOn := siteEffective[key]
			if entry.GlobalOnly {
				siteOn = effective[key]
			}
			neverSiteBound := key == models.SecurityScenarioAdminProtect || key == models.SecurityScenarioTrustedProxy
			if !neverSiteBound && siteOn && !(key == models.SecurityScenarioResponseHeaders && !site.EnableTLS && scenarioResponseHeadersEnablesHSTS(intent)) {
				continue
			}
			if key == models.SecurityScenarioCC {
				familyStillOn := false
				for _, mk := range []string{models.SecurityScenarioPathRateLimit, models.SecurityScenarioLoginProtect, models.SecurityScenarioErrorRateLimit, models.SecurityScenarioWaitingRoom} {
					if siteEffective[mk] {
						familyStillOn = true
						break
					}
				}
				if familyStillOn {
					continue
				}
			}
			for _, b := range state.bindings[site.CaddyID] {
				if !ownedSet[b.ScenarioKey] {
					continue
				}
				plan.queueBinding(&scenarioPlanBindingOp{op: ScenarioActionUnbind, scenario: key, policyID: b.PolicyID, siteID: site.ID, caddyID: site.CaddyID, name: b.Name})
			}
		}
	}

	// 受信代理（Caddy 原生安全配置）：开关与参数写入 global_config.trusted_proxy_* 五列；
	// 网段是场景拥有的固定名单条目，透传/内联网段由执行期并入名单并写 range_refs。
	{
		want := TrustedProxyConfigForIntent(intent, state.trustedProxy)
		if scenarioTrustedProxyChanged(state.trustedProxy, want) || len(state.rowsByScenario(models.SecurityScenarioTrustedProxy)) > 0 || scenarioOwnedListEntriesCorrupt(db.DefaultTrustedProxyListSeedName) {
			plan.trustedProxy = &want
		}
	}
	// 管理后台保护的面板开关（MFA 写验证、登录失败锁定、面板强制 HTTPS）：严格随场景开关。
	// 场景开启时按意图显式参数优先、缺省取当前全局值；场景关闭时三项强制回退关闭。
	{
		mw, ml, tls := false, false, false
		if pg, err := loadScenarioPanelGuard(); err == nil && pg != nil {
			mw, ml, tls = pg.MFAWriteGuard, pg.MFALockoutEnabled, pg.AdminTLSEnabled
		}
		curMW, curML, curTLS := mw, ml, tls
		wantMW, wantML, wantTLS := false, false, false
		if intent.Enabled[models.SecurityScenarioAdminProtect] {
			wantMW, wantML, wantTLS = curMW, curML, curTLS
			if raw, okP := intent.Params[models.SecurityScenarioAdminProtect]; okP && len(raw) > 0 {
				var p struct {
					MFAWriteGuard     *bool `json:"mfa_write_guard"`
					MFALockoutEnabled *bool `json:"mfa_lockout_enabled"`
					PanelTLSEnabled   *bool `json:"panel_tls_enabled"`
				}
				if json.Unmarshal(raw, &p) == nil {
					if p.MFAWriteGuard != nil {
						wantMW = *p.MFAWriteGuard
					}
					if p.MFALockoutEnabled != nil {
						wantML = *p.MFALockoutEnabled
					}
					if p.PanelTLSEnabled != nil {
						wantTLS = *p.PanelTLSEnabled
					}
				}
			}
		}
		if wantMW != curMW || wantML != curML || wantTLS != curTLS {
			plan.panelGuard = &scenarioPanelGuardValues{MFAWriteGuard: wantMW, MFALockoutEnabled: wantML, AdminTLSEnabled: wantTLS}
		}
	}

	// 范围外站点不保留任何场景托管绑定。
	inScopeSet := map[string]int{}
	for _, site := range inScope {
		inScopeSet[site.CaddyID] = site.ID
	}
	siteIDByCaddy := map[string]int{}
	for i := range state.sites {
		siteIDByCaddy[state.sites[i].CaddyID] = state.sites[i].ID
	}
	for caddyID, rows := range state.bindings {
		if _, ok := inScopeSet[caddyID]; ok {
			continue
		}
		for _, b := range rows {
			if b.ScenarioKey == "" {
				continue
			}
			plan.queueBinding(&scenarioPlanBindingOp{op: ScenarioActionUnbind, scenario: b.ScenarioKey, policyID: b.PolicyID, siteID: siteIDByCaddy[caddyID], caddyID: caddyID, name: b.Name})
		}
	}

	// ⑤ 自动封禁：只在「自动封禁相关输入」变化时重写模板——启用开关、
	// 自动封禁档位（覆盖 ?? 全局档）或 autoban_profile 参数。其余改动
	// （如别处场景的处置档）不拖着自动封禁进预览；现配置与模板的漂移
	// 保留（管理员手工调过的列不被静默回填）。关闭不动现有配置。
	if effective[models.SecurityScenarioAutoban] {
		if scenarioAutobanInputsChanged(intent, state.intent) {
			cfg, err := SecurityScenarioAutobanConfigForIntent(intent)
			if err != nil {
				return nil, err
			}
			cfg.DryRun = scenarioObservationModeFor(intent, models.SecurityScenarioAutoban)
			if scenarioAutobanConfigChanged(state.autoban, cfg) {
				prev := state.autoban
				plan.autobanPrev = &prev
				plan.autoban = &cfg
			}
		}
	} else if state.autoban.Enabled {
		// 关闭场景开关 = 禁用全局自动封禁（保留现有阈值等参数只改启用位），
		// 提交后由 ReconcileAutobanRuntimeAfterConfigReplace 停循环并收尾。
		prev := state.autoban
		cfg := prev
		cfg.Enabled = false
		plan.autobanPrev = &prev
		plan.autoban = &cfg
	}

	// 观察档：无只记录形态的场景不下发拦截配置（模板已按各自生效档产出），
	// 逐场景给出 observe_mode_not_enforced 提示（每场景档位覆盖后按生效档判）。
	for _, key := range scenarioObserveNotEnforcedKeys {
		if effective[key] && scenarioObservationModeFor(intent, key) {
			plan.notice(ScenarioNoticeObserveNotEnforced, key, 0, 0, "")
		}
	}

	// ⑥ 保存意图（内容无变化则跳过——幂等重放零动作）。
	// 两侧都按补齐后的口径比：现状意图经读侧补齐成完整开关集，请求意图也补成
	// 应用实际采用的集合（effective）。零值请求与已落库的推荐组合语义相同，
	// 不得因此多出一个保存动作。
	resolved := intent
	resolved.Enabled = scenarioEnabledSetFrom(effective)
	// 意图从未写过时首次应用总是落库：读侧靠「从未写过」区分存量部署与全新
	// 实例，应用后这个事实必须消失，否则下一次应用会被误判为存量部署。
	if state.neverWrittenIntent || scenarioIntentJSON(state.intent) != scenarioIntentJSON(resolved) {
		plan.saveIntent = &resolved
	}

	// 视图级状态冲突：旧默认行待升级（legacy_policy_outdated）。受信代理行无托管哈希恒不报。
	for _, row := range state.rows {
		if row.ScenarioKey == models.SecurityScenarioTrustedProxy || row.ManagedHash != "" || !row.Enabled {
			continue
		}
		plan.notice(ScenarioNoticeLegacyOutdated, row.ScenarioKey, 0, int64(row.ID), row.Name)
	}

	plan.enforceBindingBudget(state)
	plan.finalizeActions()
	return plan, nil
}

// resolveCCPolicyForScale 规模档对应的 CC 行引用：计划中的写入行优先（含新
// 建行），其次现状启用行。
func (p *scenarioPlan) resolveCCPolicyForScale(state *scenarioCurrentState, scale string) *scenarioPlanPolicyWrite {
	name := db.SecurityScenarioPolicyNameCC
	switch scale {
	case models.SecurityScenarioScalePersonal:
		name += db.SecurityScenarioPolicyNameCCScalePersonal
	case models.SecurityScenarioScaleBusiness:
		name += db.SecurityScenarioPolicyNameCCScaleBusiness
	case models.SecurityScenarioScaleHeavy:
		name += db.SecurityScenarioPolicyNameCCScaleHeavy
	case models.SecurityScenarioScaleAPI:
		name += db.SecurityScenarioPolicyNameCCScaleAPI
	default:
		return nil
	}
	if write, ok := p.writeByName[models.SecurityScenarioCC+"\x00"+name]; ok && write.row == nil {
		return write // 新建行
	}
	for _, row := range state.rowsByScenario(models.SecurityScenarioCC) {
		if row.Name == name && row.Enabled {
			return &scenarioPlanPolicyWrite{scenarioKey: models.SecurityScenarioCC, id: int64(row.ID), policy: models.SecurityPolicy{Name: name}, row: row}
		}
	}
	return nil
}

// queueFamilyBinding CC 家族绑定入队：目标行未绑定则补绑；绑定到其他启用
// 托管 CC 行（迁移期错档遗留）先解绑——单选位不变量。
func (p *scenarioPlan) queueFamilyBinding(state *scenarioCurrentState, site *scenarioSite, key string, target *scenarioPlanPolicyWrite) {
	targetID := target.id
	bindOp := &scenarioPlanBindingOp{op: ScenarioActionBind, scenario: key, siteID: site.ID, caddyID: site.CaddyID, name: target.policy.Name}
	if target.row != nil {
		bindOp.policyID = int64(target.row.ID)
		targetID = target.id
	} else {
		bindOp.write = target
	}
	boundToTarget := false
	for _, b := range state.bindings[site.CaddyID] {
		if int64(targetID) != 0 && b.PolicyID == int64(targetID) {
			boundToTarget = true
			continue
		}
		if b.ScenarioKey == models.SecurityScenarioCC && b.Enabled && b.PolicyID != int64(targetID) && b.PolicyID != bindOp.policyID {
			p.queueBinding(&scenarioPlanBindingOp{op: ScenarioActionUnbind, scenario: key, policyID: b.PolicyID, siteID: site.ID, caddyID: site.CaddyID, name: b.Name})
		}
	}
	if !boundToTarget {
		p.queueBinding(bindOp)
	}
}

// scenarioSlotOccupied 单选位是否被自建策略占用（scenario_key 为空的同类型
// 绑定行；目标行本身不算占用）。
func scenarioSlotOccupied(state *scenarioCurrentState, caddyID, policyType string, selfID int64) bool {
	for _, b := range state.bindings[caddyID] {
		if b.PolicyType != policyType || b.ScenarioKey != "" || b.PolicyID == selfID {
			continue
		}
		// 启用中的预置默认模板行（is_default_policy=1 且未归入场景）在场景绑定时会让位解绑，
		// 不算用户自建占用；用户自建行（is_default_policy=0）或禁用行维持原冲突语义。
		if isYieldablePresetDefaultRow(b, policyType) {
			continue
		}
		return true
	}
	return false
}

func scenarioSlotOccupantID(state *scenarioCurrentState, caddyID, policyType string) int64 {
	for _, b := range state.bindings[caddyID] {
		if b.PolicyType == policyType && b.ScenarioKey == "" {
			return b.PolicyID
		}
	}
	return 0
}

func scenarioSlotOccupantName(state *scenarioCurrentState, caddyID, policyType string) string {
	for _, b := range state.bindings[caddyID] {
		if b.PolicyType == policyType && b.ScenarioKey == "" {
			return b.Name
		}
	}
	return ""
}

// ---- 执行 ----

// scenarioRawOr RawMessage 落库文本（空按缺省形态兜底——模板恒非空，兜底只防带外）。
func scenarioRawOr(r json.RawMessage, fallback string) string {
	if len(r) == 0 {
		return fallback
	}
	return string(r)
}

// scenarioStringOr 字符串列的「空则默认」，与 scenarioRawOr 同一口径（长度为 0 即缺省）；
// 用于以字符串存储的列（如 rule_pack_refs）。
func scenarioStringOr(v, fallback string) string {
	if len(v) == 0 {
		return fallback
	}
	return v
}

// insertScenarioPolicy 写入新建托管策略行（含托管身份两列）。
func insertScenarioPolicy(tx *sql.Tx, w *scenarioPlanPolicyWrite, updatedBy int64) (int64, error) {
	p := &w.policy
	result, err := tx.Exec(`INSERT INTO security_policies (
		name, description, mode, anomaly_threshold, ip_acl_mode, ip_acl_list, ip_acl_enabled,
		ip_whitelist, ip_whitelist_enabled, ip_blacklist, crs_rule_groups, crs_excluded_rules,
		custom_rules, block_page_id, block_status_code, block_response_mode, enabled, updated_by,
		geoip_countries, geoip_mode, geoip_crawler_exempt, geoip_crawler_engines,
		waf_check_response, log_request_body, ip_acl_list_refs, ip_whitelist_refs,
		policy_type, trust_detection, human_verify_mode, human_verify_type, human_verify_ttl,
		human_exempt_paths, cc_detect_enabled, cc_rps_limit, cc_rps_window, cc_4xx_ratio,
		cc_min_requests, cc_4xx_count, cc_session_anomaly, cc_session_ua_threshold,
		cc_trigger_action, cc_queue_wait_sec, cc_path_rules, queue_config, crs_direction,
		scenario_key, managed_hash, rule_pack_refs,
		response_headers_x_content_type_options, response_headers_referrer_policy, response_headers_x_frame_options, response_headers_hsts_enabled, response_headers_hsts_max_age, response_headers_hsts_include_subdomains, response_headers_csp_mode, response_headers_csp_value, response_headers_csp_template, response_headers_csp_config)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,1,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		p.Name, "", p.Mode, p.AnomalyThreshold, p.IPACLMode, p.IPACLList, p.IPACLEnabled,
		scenarioRawOr(p.IPWhitelist, "[]"), p.IPWhitelistEnabled, scenarioRawOr(p.IPBlacklist, "[]"),
		scenarioRawOr(p.CRSRuleGroups, "[]"), scenarioRawOr(p.CRSExcludedRules, "[]"),
		scenarioRawOr(p.CustomRules, "[]"), p.BlockPageID, p.BlockStatusCode, p.BlockResponseMode,
		updatedBy,
		scenarioRawOr(p.GeoIPCountries, "[]"), p.GeoIPMode, p.GeoIPCrawlerExempt, scenarioRawOr(p.GeoIPCrawlerEngines, "[]"),
		p.WAFCheckResponse, p.LogRequestBody, p.IPACLListRefs, p.IPWhitelistRefs,
		p.PolicyType, p.TrustDetection, p.HumanVerifyMode, p.HumanVerifyType, p.HumanVerifyTTL,
		scenarioRawOr(p.HumanExemptPaths, "[]"), p.CCDetectEnabled, p.CCRPSLimit, p.CCRPSWindow,
		p.CC4xxRatio, p.CCMinRequests, p.CC4xxCount, p.CCSessionAnomaly, p.CCSessionUAThreshold,
		p.CCTriggerAction, p.CCQueueWaitSec, scenarioRawOr(p.CCPathRules, "[]"),
		scenarioRawOr(p.QueueConfig, "{}"), p.CRSDirection, w.scenarioKey, w.managedHash,
		scenarioStringOr(p.RulePackRefs, "[]"),
		p.ResponseHeadersXContentTypeOptions, p.ResponseHeadersReferrerPolicy, p.ResponseHeadersXFrameOptions, p.ResponseHeadersHSTSEnabled, p.ResponseHeadersHSTSMaxAge, p.ResponseHeadersHSTSIncludeSubdomains, p.ResponseHeadersCSPMode, p.ResponseHeadersCSPValue, p.ResponseHeadersCSPTemplate, scenarioStringOr(p.ResponseHeadersCSPConfig, "{}"))
	if err != nil {
		return 0, fmt.Errorf("写入托管策略行: %w", err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("读取托管策略行 id: %w", err)
	}
	return id, nil
}

// updateScenarioPolicy 原地更新既有托管策略行的模板字段（name/托管哈希参与
// 更新；enabled/description/审计列不动——停用行不进入本路径）。
func updateScenarioPolicy(tx *sql.Tx, w *scenarioPlanPolicyWrite, updatedBy int64) error {
	p := &w.policy
	if _, err := tx.Exec(`UPDATE security_policies SET
		name=?, mode=?, anomaly_threshold=?, ip_acl_mode=?, ip_acl_list=?, ip_acl_enabled=?,
		ip_whitelist=?, ip_whitelist_enabled=?, ip_blacklist=?, crs_rule_groups=?, crs_excluded_rules=?,
		custom_rules=?, block_page_id=?, block_status_code=?, block_response_mode=?, updated_by=?,
		geoip_countries=?, geoip_mode=?, geoip_crawler_exempt=?, geoip_crawler_engines=?,
		waf_check_response=?, log_request_body=?, ip_acl_list_refs=?, ip_whitelist_refs=?,
		policy_type=?, trust_detection=?, human_verify_mode=?, human_verify_type=?, human_verify_ttl=?,
		human_exempt_paths=?, cc_detect_enabled=?, cc_rps_limit=?, cc_rps_window=?, cc_4xx_ratio=?,
		cc_min_requests=?, cc_4xx_count=?, cc_session_anomaly=?, cc_session_ua_threshold=?,
		cc_trigger_action=?, cc_queue_wait_sec=?, cc_path_rules=?, queue_config=?, crs_direction=?,
		managed_hash=?, rule_pack_refs=?, updated_at=datetime('now'),
		response_headers_x_content_type_options=?, response_headers_referrer_policy=?, response_headers_x_frame_options=?, response_headers_hsts_enabled=?, response_headers_hsts_max_age=?, response_headers_hsts_include_subdomains=?, response_headers_csp_mode=?, response_headers_csp_value=?, response_headers_csp_template=?, response_headers_csp_config=?
		WHERE id=?`,
		p.Name, p.Mode, p.AnomalyThreshold, p.IPACLMode, p.IPACLList, p.IPACLEnabled,
		scenarioRawOr(p.IPWhitelist, "[]"), p.IPWhitelistEnabled, scenarioRawOr(p.IPBlacklist, "[]"),
		scenarioRawOr(p.CRSRuleGroups, "[]"), scenarioRawOr(p.CRSExcludedRules, "[]"),
		scenarioRawOr(p.CustomRules, "[]"), p.BlockPageID, p.BlockStatusCode, p.BlockResponseMode,
		updatedBy,
		scenarioRawOr(p.GeoIPCountries, "[]"), p.GeoIPMode, p.GeoIPCrawlerExempt, scenarioRawOr(p.GeoIPCrawlerEngines, "[]"),
		p.WAFCheckResponse, p.LogRequestBody, p.IPACLListRefs, p.IPWhitelistRefs,
		p.PolicyType, p.TrustDetection, p.HumanVerifyMode, p.HumanVerifyType, p.HumanVerifyTTL,
		scenarioRawOr(p.HumanExemptPaths, "[]"), p.CCDetectEnabled, p.CCRPSLimit, p.CCRPSWindow,
		p.CC4xxRatio, p.CCMinRequests, p.CC4xxCount, p.CCSessionAnomaly, p.CCSessionUAThreshold,
		p.CCTriggerAction, p.CCQueueWaitSec, scenarioRawOr(p.CCPathRules, "[]"),
		scenarioRawOr(p.QueueConfig, "{}"), p.CRSDirection, w.managedHash, scenarioStringOr(p.RulePackRefs, "[]"),
		p.ResponseHeadersXContentTypeOptions, p.ResponseHeadersReferrerPolicy, p.ResponseHeadersXFrameOptions, p.ResponseHeadersHSTSEnabled, p.ResponseHeadersHSTSMaxAge, p.ResponseHeadersHSTSIncludeSubdomains, p.ResponseHeadersCSPMode, p.ResponseHeadersCSPValue, p.ResponseHeadersCSPTemplate, scenarioStringOr(p.ResponseHeadersCSPConfig, "{}"), w.id); err != nil {
		return fmt.Errorf("更新托管策略行 #%d: %w", w.id, err)
	}
	return nil
}

// moveLegacyResponseHeadersRow 把存量「基础响应安全头」托管行的 scenario_key 从 dataLeak 改为
// responseHeaders（规则同 scenarioRowOwner）。幂等：改过之后不再命中；只改归属，不动字段与绑定。
func moveLegacyResponseHeadersRow(tx *sql.Tx) error {
	result, err := tx.Exec(`UPDATE security_policies SET scenario_key=? WHERE scenario_key=? AND name=? AND policy_type=?`,
		models.SecurityScenarioResponseHeaders, models.SecurityScenarioDataLeak,
		db.SecurityScenarioPolicyNameDataLeakHeaders, models.PolicyTypeResponseHeaders)
	if err != nil {
		return fmt.Errorf("move legacy response headers row: %w", err)
	}
	// 托管哈希把归属场景拌在里面：换了归属的行要按新归属重算，否则每次应用都会被判成「有变化」。
	// 只重算未自定义的行（字段仍等于模板）；用户改过的行靠哈希差异识别，不动。
	moved, err := result.RowsAffected()
	if err != nil || moved == 0 {
		return err
	}
	rows, err := tx.Query(`SELECT `+scenarioPolicyRowColumns+` FROM security_policies WHERE scenario_key=? AND name=?`,
		models.SecurityScenarioResponseHeaders, db.SecurityScenarioPolicyNameDataLeakHeaders)
	if err != nil {
		return fmt.Errorf("reload moved response headers rows: %w", err)
	}
	defer rows.Close()
	type rehash struct {
		id   int64
		hash string
	}
	var pending []rehash
	for rows.Next() {
		row, err := scanScenarioManagedRow(rows)
		if err != nil {
			return fmt.Errorf("scan moved response headers row: %w", err)
		}
		template := scenarioResponseHeadersBase()
		if scenarioResponseHeadersEqualsTemplate(*row, template) {
			pending = append(pending, rehash{id: int64(row.ID), hash: SecurityScenarioManagedHash(models.SecurityScenarioResponseHeaders, template)})
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, item := range pending {
		if _, err := tx.Exec(`UPDATE security_policies SET managed_hash=?, response_headers_x_content_type_options=?, response_headers_referrer_policy=?, response_headers_x_frame_options=? WHERE id=?`,
			item.hash, models.SecurityHeadersNosniff, "strict-origin-when-cross-origin", "SAMEORIGIN", item.id); err != nil {
			return fmt.Errorf("rehash moved response headers row #%d: %w", item.id, err)
		}
	}
	return nil
}

// scenarioResponseHeadersBase 响应安全头默认模板（与 scenarioResponseHeadersTemplate 的零参数形态一致）。
func scenarioResponseHeadersBase() models.SecurityPolicy {
	h := scenarioBasePolicy(db.SecurityScenarioPolicyNameDataLeakHeaders, models.PolicyTypeResponseHeaders)
	h.ResponseHeadersXContentTypeOptions = models.SecurityHeadersNosniff
	h.ResponseHeadersReferrerPolicy = "strict-origin-when-cross-origin"
	h.ResponseHeadersXFrameOptions = "SAMEORIGIN"
	h.ResponseHeadersCSPMode = models.SecurityHeadersOff
	h.ResponseHeadersCSPTemplate = models.ResponseHeadersCSPTemplateCustom
	return h
}

// scenarioResponseHeadersEqualsTemplate 存量行的响应头字段是否仍是模板默认（未自定义）。
func scenarioResponseHeadersEqualsTemplate(row, template models.SecurityPolicy) bool {
	for _, pair := range [][2]string{
		{row.ResponseHeadersXContentTypeOptions, template.ResponseHeadersXContentTypeOptions},
		{row.ResponseHeadersReferrerPolicy, template.ResponseHeadersReferrerPolicy},
		{row.ResponseHeadersXFrameOptions, template.ResponseHeadersXFrameOptions},
		{row.ResponseHeadersCSPMode, template.ResponseHeadersCSPMode},
		{row.ResponseHeadersCSPTemplate, template.ResponseHeadersCSPTemplate},
	} {
		if pair[0] != pair[1] {
			return false
		}
	}
	return row.ResponseHeadersHSTSEnabled == template.ResponseHeadersHSTSEnabled &&
		row.ResponseHeadersHSTSMaxAge == template.ResponseHeadersHSTSMaxAge &&
		row.ResponseHeadersHSTSIncludeSubdomains == template.ResponseHeadersHSTSIncludeSubdomains &&
		row.ResponseHeadersCSPValue == template.ResponseHeadersCSPValue &&
		row.ResponseHeadersCSPConfig == template.ResponseHeadersCSPConfig
}

// executeScenarioPlan 在事务内执行应用计划（调用方负责提交/回滚）。动作清单
// 与预览一致（计划期已定）；新建行的 id 只落库不回填动作（预览即结果）。
func executeScenarioPlan(tx *sql.Tx, plan *scenarioPlan, updatedBy int64) error {
	if err := moveLegacyResponseHeadersRow(tx); err != nil {
		return err
	}
	if err := moveLegacyTrustRow(tx); err != nil {
		return err
	}
	// 托管名单同步（名单页可查看；守卫判定直读意图）。
	if plan.ipList != nil {
		if plan.ipList.id == 0 {
			if _, err := tx.Exec(`INSERT INTO security_ip_lists (name, description, category, entries, created_by, created_at, updated_by, updated_at, scenario_key)
				VALUES (?, '', '', ?, ?, datetime('now'), ?, datetime('now'), ?)`,
				plan.ipList.name, plan.ipList.entries, updatedBy, updatedBy, models.SecurityScenarioAdminProtect); err != nil {
				return fmt.Errorf("创建托管名单: %w", err)
			}
		} else if _, err := tx.Exec(`UPDATE security_ip_lists SET entries=?, updated_by=?, updated_at=datetime('now') WHERE id=?`,
			plan.ipList.entries, updatedBy, plan.ipList.id); err != nil {
			return fmt.Errorf("更新托管名单: %w", err)
		}
	}
	// 内置信任名单（trustSources 新建行注入在写入前完成）。
	trustListID := int64(0)
	if plan.trustListNeeded {
		row := db.DB.QueryRow(`SELECT id FROM security_ip_lists WHERE name=? ORDER BY id ASC LIMIT 1`, db.DefaultTrustListSeedName)
		if err := row.Scan(&trustListID); err != nil {
			if !errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("读取内置信任名单: %w", err)
			}
			// 名单行归属场景（禁删门的依据）：新建即写，不依赖启动迁移回填。
			res, err := tx.Exec(`INSERT INTO security_ip_lists (name, description, category, entries, created_by, created_at, updated_by, updated_at, scenario_key)
				VALUES (?, '', ?, '[]', ?, datetime('now'), ?, datetime('now'), ?)`,
				db.DefaultTrustListSeedName, defaultTrustListCategory, updatedBy, updatedBy, models.SecurityScenarioTrustSources)
			if err != nil {
				return fmt.Errorf("创建内置信任名单: %w", err)
			}
			trustListID, err = res.LastInsertId()
			if err != nil {
				return fmt.Errorf("读取内置信任名单 id: %w", err)
			}
		}
	}
	// 名单联动 / 威胁情报的内置名单 id：计划期未解析到的行在事务内补建，注入后重算托管哈希。
	manualListID := plan.manualListID
	autobanListID := plan.autobanListID
	extraThreatListID := plan.threatExtraListID
	ensureListsForWritesTx(tx, plan.policyWrites, updatedBy, &manualListID, &autobanListID, &extraThreatListID)
	if err := mergeThreatExtraIntoManualTx(tx); err != nil {
		return err
	}
	for _, w := range plan.policyWrites {
		if mergeRefsIntoWrite(w, manualListID, autobanListID, extraThreatListID) && w.managedHash != "" {
			w.managedHash = SecurityScenarioManagedHash(w.scenarioKey, w.policy)
		}
	}
	// 策略行（trustSources 名单 id 在执行期注入后重算托管哈希）。
	for _, w := range plan.policyWrites {
		if w.trustInject {
			raw, err := injectTrustListID(&w.policy, trustListID)
			if err != nil {
				return err
			}
			w.policy.IPWhitelistRefs = string(raw)
			w.managedHash = SecurityScenarioManagedHash(w.scenarioKey, w.policy)
		}
		existingID := w.id
		if existingID == 0 && w.row != nil {
			existingID = int64(w.row.ID)
		}
		priorRaw := ""
		if existingID > 0 && w.op != ScenarioActionCreatePolicy {
			_ = tx.QueryRow(`SELECT COALESCE(custom_rules,'[]') FROM security_policies WHERE id=?`, existingID).Scan(&priorRaw)
		}
		switch w.op {
		case ScenarioActionCreatePolicy:
			newID, err := insertScenarioPolicy(tx, w, updatedBy)
			if err != nil {
				return err
			}
			w.id = newID // 绑定操作经 write 引用解析新行 id
		default:
			if err := updateScenarioPolicy(tx, w, updatedBy); err != nil {
				return err
			}
		}
		targetID := w.id
		if targetID == 0 && w.row != nil {
			targetID = int64(w.row.ID)
		}
		if targetID > 0 {
			idsJSON, errM := materializeScenarioCustomRulesTx(tx, w.scenarioKey, targetID, w.policy.CustomRules, priorRaw, updatedBy)
			if errM != nil {
				return errM
			}
			if string(idsJSON) != strings.TrimSpace(string(w.policy.CustomRules)) {
				if _, errU := tx.Exec(`UPDATE security_policies SET custom_rules=? WHERE id=?`, string(idsJSON), targetID); errU != nil {
					return fmt.Errorf("写入策略自定义规则库表引用 #%d: %w", targetID, errU)
				}
				w.policy.CustomRules = idsJSON
			}
		}
		if targetID > 0 && len(w.policy.PolicyAuxConfig) > 0 {
			if _, err := tx.Exec(`UPDATE security_policies SET policy_aux_config=? WHERE id=?`, string(w.policy.PolicyAuxConfig), targetID); err != nil {
				return fmt.Errorf("写入策略扩展配置 #%d: %w", targetID, err)
			}
		}
	}
	// 名单合并后退役旧「自动封禁联动」独立托管行（已解绑，禁用行防止出现在自定义策略列表）。
	if _, err := tx.Exec(`UPDATE security_policies SET enabled=0 WHERE scenario_key=? AND name=?`, models.SecurityScenarioListLinkage, db.SecurityScenarioPolicyNameAutobanLinkage); err != nil {
		return fmt.Errorf("退役旧自动封禁联动行: %w", err)
	}
	// 绑定（新建行引用回填 id），按安全阶段写稳定递增 rank。
	policyTypes := map[int64]string{}
	ptRows, errPT := tx.Query(`SELECT id, COALESCE(policy_type,'') FROM security_policies`)
	if errPT == nil {
		for ptRows.Next() {
			var pid int64
			var ptype string
			if ptRows.Scan(&pid, &ptype) == nil {
				policyTypes[pid] = ptype
			}
		}
		ptRows.Close()
	}
	stageRankSeq := map[string]int{}
	for _, b := range plan.bindingOps {
		policyID := b.policyID
		if b.write != nil {
			if b.write.id == 0 {
				return fmt.Errorf("场景防护: 绑定引用的新建行尚未落库 (%s)", b.write.policy.Name)
			}
			policyID = b.write.id
		}
		switch b.op {
		case ScenarioActionBind:
			pt := policyTypes[policyID]
			if b.write != nil && b.write.policy.PolicyType != "" {
				pt = b.write.policy.PolicyType
			}
			stageRankSeq[b.caddyID]++
			rank := scenarioStageRankBase(pt) + stageRankSeq[b.caddyID]
			if _, err := tx.Exec(`INSERT OR IGNORE INTO security_policy_bindings (rule_caddy_id, policy_id, rank) VALUES (?, ?, ?)`, b.caddyID, policyID, rank); err != nil {
				return fmt.Errorf("写入绑定 %s→#%d: %w", b.caddyID, policyID, err)
			}
			// 场景策略绑定落地后，解绑同阶段可让位的预置默认行绑定（只解绑定关系，绝不删行/锁行）。
			if _, relErr := releaseYieldablePresetBindingsTx(tx, b.caddyID, pt, policyID); relErr != nil {
				return relErr
			}
		case ScenarioActionUnbind:
			if _, err := tx.Exec(`DELETE FROM security_policy_bindings WHERE rule_caddy_id=? AND policy_id=?`, b.caddyID, policyID); err != nil {
				return fmt.Errorf("删除绑定 %s→#%d: %w", b.caddyID, policyID, err)
			}
		}
	}
	// 存量托管绑定 rank=0 对齐到阶段基准值（零预览噪音的排序收敛）。
	zeroRows, errZR := tx.Query(`SELECT b.rule_caddy_id, b.policy_id, COALESCE(p.policy_type,'') FROM security_policy_bindings b JOIN security_policies p ON p.id=b.policy_id WHERE COALESCE(p.scenario_key,'')<>'' AND b.rank=0`)
	if errZR == nil {
		type zRow struct {
			rc, pt string
			pid    int64
		}
		var zlist []zRow
		for zeroRows.Next() {
			var z zRow
			if zeroRows.Scan(&z.rc, &z.pid, &z.pt) == nil {
				zlist = append(zlist, z)
			}
		}
		zeroRows.Close()
		zseq := map[string]int{}
		for _, z := range zlist {
			zseq[z.rc]++
			_, _ = tx.Exec(`UPDATE security_policy_bindings SET rank=? WHERE rule_caddy_id=? AND policy_id=? AND rank=0`, scenarioStageRankBase(z.pt)+zseq[z.rc], z.rc, z.pid)
		}
	}
	// 自动封禁（全局配置十列，观察模式=演练态）。
	if plan.autoban != nil {
		cfg := *plan.autoban
		en, dry := 0, 0
		if cfg.Enabled {
			en = 1
		}
		if cfg.DryRun {
			dry = 1
		}
		if _, err := tx.Exec(`UPDATE global_config SET autoban_enabled=?, autoban_threshold=?, autoban_window_minutes=?, autoban_duration=?, autoban_scope=?, autoban_dry_run=?, autoban_escalation=?, autoban_counting_mode=?, autoban_suspicion_multiplier=?, autoban_confirm_floor_ratio=? WHERE id=1`,
			en, cfg.Threshold, cfg.WindowMinutes, cfg.Duration, cfg.Scope, dry, cfg.Escalation, cfg.CountingMode, cfg.SuspicionMultiplier, cfg.ConfirmFloorRatio); err != nil {
			return fmt.Errorf("写入自动封禁配置: %w", err)
		}
	}
	// 受信代理（Caddy 原生安全配置）：写入 global_config.trusted_proxy_* 五列，
	// 内联网段并入「受信代理地址列表」固定名单并合并其 id 进 trusted_proxy_range_refs（保留用户其它引用）。
	if plan.trustedProxy != nil {
		tp := *plan.trustedProxy
		en := 0
		if tp.Enabled {
			en = 1
		}
		strict := 0
		if tp.Strict {
			strict = 1
		}
		tpListID, err := ensureScenarioOwnedList(tx, db.DefaultTrustedProxyListSeedName, defaultTrustedProxyListCategory, updatedBy, models.SecurityScenarioTrustedProxy)
		if err != nil {
			return err
		}
		if err := migrateInlineRangesIntoList(tx, tpListID, tp.Ranges); err != nil {
			return err
		}
		var curRefsRaw string
		if err := tx.QueryRow(`SELECT COALESCE(trusted_proxy_range_refs,'[]') FROM global_config WHERE id=1`).Scan(&curRefsRaw); err != nil {
			return fmt.Errorf("读取受信代理名单引用: %w", err)
		}
		mergedRefs := mergeSortedNumericListRefs(curRefsRaw, tpListID)
		headersJSON := tp.HeadersJSON
		if strings.TrimSpace(headersJSON) == "" {
			headersJSON = "[]"
		}
		if _, errU := tx.Exec(`UPDATE global_config SET trusted_proxy_enabled=?, trusted_proxy_strict=?, trusted_proxy_headers=?, trusted_proxy_range_refs=?, trusted_proxy_ranges='[]', updated_at=datetime('now') WHERE id=1`, en, strict, headersJSON, mergedRefs); errU != nil {
			return fmt.Errorf("写入受信代理原生配置: %w", errU)
		}
	}
	if plan.panelGuard != nil {
		mw, ml, tls := 0, 0, 0
		if plan.panelGuard.MFAWriteGuard {
			mw = 1
		}
		if plan.panelGuard.MFALockoutEnabled {
			ml = 1
		}
		if plan.panelGuard.AdminTLSEnabled {
			tls = 1
		}
		if _, err := tx.Exec(`UPDATE global_config SET mfa_write_guard=?, mfa_lockout_enabled=?, admin_tls_enabled=?, updated_at=datetime('now') WHERE id=1`, mw, ml, tls); err != nil {
			return fmt.Errorf("写入管理后台面板开关: %w", err)
		}
	}
	// 意图（单行 upsert，与 SaveSecurityScenarioIntent 同语句）。
	if plan.saveIntent != nil {
		if _, err := tx.Exec(`INSERT INTO security_scenario_state (id,state,updated_by,updated_at) VALUES (1,?,?,datetime('now'))
			ON CONFLICT(id) DO UPDATE SET state=excluded.state, updated_by=excluded.updated_by, updated_at=excluded.updated_at`,
			scenarioIntentJSON(*plan.saveIntent), updatedBy); err != nil {
			return fmt.Errorf("写入场景防护意图: %w", err)
		}
	}
	if _, err := purgeNonPolicyScenarioPoliciesTx(tx); err != nil {
		return err
	}
	if curIntent, iErr := loadScenarioIntentTx(tx); iErr == nil && curIntent != nil {
		enabledMap, mErr := scenarioRulesRetainedEnabledMap(tx, *curIntent)
		if mErr != nil {
			return fmt.Errorf("计算场景规则保留开关集合失败: %w", mErr)
		}
		if err := releaseClosedScenarioCustomRulesTx(tx, enabledMap); err != nil {
			return err
		}
	}
	if _, err := purgeLegacySiteRulePoliciesTx(tx); err != nil {
		return err
	}
	if err := cleanupOrphanScenarioCustomRulesTx(tx); err != nil {
		return err
	}
	return nil
}

// lookupIPListIDByName 按名单名取首行 id（与名单身份单源同名；不存在/读取出错返回 0）。
func lookupIPListIDByName(name string) int64 {
	if db.DB == nil {
		return 0
	}
	var id int64
	if err := db.DB.QueryRow(`SELECT id FROM security_ip_lists WHERE name=? ORDER BY id ASC LIMIT 1`, name).Scan(&id); err != nil {
		return 0
	}
	return id
}

// lookupSystemIPListIDByName 按名单名取 system=1 预置行 id（避开同名用户自建列表；不存在返回 0）。
func lookupSystemIPListIDByName(name string) int64 {
	if db.DB == nil {
		return 0
	}
	var id int64
	if err := db.DB.QueryRow(`SELECT id FROM security_ip_lists WHERE name=? AND COALESCE(system,0)=1 ORDER BY id ASC LIMIT 1`, name).Scan(&id); err != nil {
		return 0
	}
	return id
}

// ensureAutobanSystemListTx 在事务内确保自动封禁 system=1 预置名单存在并返回其 id；
// 与同名用户自建行（system=0）隔离，不改写用户行内容与归属。
func ensureAutobanSystemListTx(tx *sql.Tx) (int64, error) {
	var id int64
	err := tx.QueryRow(`SELECT id FROM security_ip_lists WHERE name=? AND COALESCE(system,0)=1 ORDER BY id ASC LIMIT 1`, db.AutobanPresetListName).Scan(&id)
	if err == nil {
		return id, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return 0, fmt.Errorf("读取自动封禁预置名单: %w", err)
	}
	res, err := tx.Exec(`INSERT INTO security_ip_lists (name, description, category, entries, system, created_at, updated_at)
		SELECT ?, ?, ?, '[]', 1, datetime('now'), datetime('now')
		WHERE NOT EXISTS (SELECT 1 FROM security_ip_lists WHERE name=? AND system=1)`,
		db.AutobanPresetListName, autobanPresetListDescription, securityScenarioAutobanListCategory, db.AutobanPresetListName)
	if err != nil {
		return 0, fmt.Errorf("补建自动封禁预置名单: %w", err)
	}
	if n, _ := res.RowsAffected(); n > 0 {
		if id, err = res.LastInsertId(); err == nil && id > 0 {
			return id, nil
		}
	}
	if err := tx.QueryRow(`SELECT id FROM security_ip_lists WHERE name=? AND COALESCE(system,0)=1 ORDER BY id ASC LIMIT 1`, db.AutobanPresetListName).Scan(&id); err != nil {
		return 0, fmt.Errorf("读取补建后自动封禁预置名单: %w", err)
	}
	return id, nil
}

// mergeNumericListRefs 把 ids 并入数字 refs JSON（去重保序、忽略 <=0），返回新 JSON 与是否变化。
func mergeNumericListRefs(raw string, ids ...int64) (string, bool) {
	var refs []int64
	_ = json.Unmarshal([]byte(raw), &refs)
	out := make([]int64, 0, len(refs)+len(ids))
	seen := map[int64]bool{}
	for _, id := range refs {
		if id > 0 && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	for _, id := range ids {
		if id > 0 && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	enc, _ := json.Marshal(out)
	return string(enc), string(enc) != raw
}

// defaultThreatExtraListCategory 威胁/手动名单的类别（与默认目录种子同值）。
const defaultThreatExtraListCategory = "黑名单"

// ensureListsForWritesTx 对涉及名单联动/威胁情报的策略写入，保证其内置名单行存在并回填 id。
func ensureListsForWritesTx(tx *sql.Tx, writes []*scenarioPlanPolicyWrite, updatedBy int64, manualID, autobanID, extraID *int64) {
	needManual, needAutoban := false, false
	for _, w := range writes {
		switch w.scenarioKey {
		case models.SecurityScenarioThreatIntel:
			needManual = true
		case models.SecurityScenarioAutoban:
			needAutoban = true
		case models.SecurityScenarioListLinkage:
			if w.policy.Name == db.SecurityScenarioPolicyNameManualBlacklist {
				needManual = true
			}
			if w.policy.Name == db.SecurityScenarioPolicyNameAutobanLinkage {
				needAutoban = true
			}
		}
	}
	if *manualID <= 0 && needManual {
		if id, err := ensureScenarioOwnedList(tx, db.DefaultManualBlacklistListSeedName, defaultThreatExtraListCategory, updatedBy, models.SecurityScenarioThreatIntel); err == nil {
			*manualID = id
		}
	}
	if *autobanID <= 0 && needAutoban {
		if id, err := ensureAutobanSystemListTx(tx); err == nil {
			*autobanID = id
		}
	}
	_ = extraID // 已废弃额外地址名单不再补建；存量条目由 mergeThreatExtraIntoManualTx 按名合并
}

// mergeThreatExtraIntoManualTx 把原「威胁情报额外地址」固定名单的存量条目幂等合并进共享手动黑名单并清空额外名单。
func mergeThreatExtraIntoManualTx(tx *sql.Tx) error {
	manualName := db.DefaultManualBlacklistListSeedName
	extraName := db.DefaultThreatExtraListSeedName
	var manualRaw, extraRaw string
	errM := tx.QueryRow(`SELECT COALESCE(entries,'[]') FROM security_ip_lists WHERE name=? ORDER BY id ASC LIMIT 1`, manualName).Scan(&manualRaw)
	errE := tx.QueryRow(`SELECT COALESCE(entries,'[]') FROM security_ip_lists WHERE name=? ORDER BY id ASC LIMIT 1`, extraName).Scan(&extraRaw)
	if errM != nil || errE != nil || extraRaw == "[]" || extraRaw == "" {
		return nil
	}
	var manualArr, extraArr []map[string]any
	if json.Unmarshal([]byte(manualRaw), &manualArr) != nil || json.Unmarshal([]byte(extraRaw), &extraArr) != nil {
		return nil
	}
	seen := map[string]bool{}
	for _, e := range manualArr {
		if v, ok := e["value"].(string); ok {
			seen[v] = true
		}
	}
	added := false
	for _, e := range extraArr {
		v, ok := e["value"].(string)
		if !ok || v == "" || seen[v] {
			continue
		}
		seen[v] = true
		manualArr = append(manualArr, e)
		added = true
	}
	if !added {
		return nil
	}
	b, err := json.Marshal(manualArr)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE security_ip_lists SET entries=? WHERE name=?`, string(b), manualName); err != nil {
		return err
	}
	_, err = tx.Exec(`UPDATE security_ip_lists SET entries='[]' WHERE name=?`, extraName)
	return err
}

// mergeRefsIntoWrite 执行期把补建后的名单 id 并入对应写入行的数字 refs（已含则不重复）。
func mergeRefsIntoWrite(w *scenarioPlanPolicyWrite, manualID, autobanID, extraID int64) bool {
	switch w.scenarioKey {
	case models.SecurityScenarioAutoban:
		next, changed := mergeNumericListRefs(w.policy.IPACLListRefs, autobanID)
		w.policy.IPACLListRefs = next
		return changed
	case models.SecurityScenarioThreatIntel:
		// 共享黑名单（手动黑名单名单，与 IP 快捷弹框同源）必引用；额外地址存量已合并迁入手动名单。
		next, changed := mergeNumericListRefs(w.policy.IPACLListRefs, manualID)
		_ = extraID
		if changed {
			w.policy.IPACLListRefs = next
		}
		return changed
	case models.SecurityScenarioListLinkage:
		if w.policy.Name == db.SecurityScenarioPolicyNameManualBlacklist {
			next := mergeSortedNumericListRefs(w.policy.IPACLListRefs, manualID)
			changed := next != w.policy.IPACLListRefs
			w.policy.IPACLListRefs = next
			return changed
		}
		if w.policy.Name == db.SecurityScenarioPolicyNameAutobanLinkage {
			next, changed := mergeNumericListRefs(w.policy.IPACLListRefs, autobanID)
			if changed {
				w.policy.IPACLListRefs = next
			}
			return changed
		}
	}
	return false
}

// ensureScenarioOwnedList 保证场景拥有的内置名单存在并归属该场景（禁删门的依据），
// 返回名单 id。名单存在时不改条目与名称（仅当场景归属为空时回填归属以保禁删门）。在事务内调用。
func ensureScenarioOwnedList(tx *sql.Tx, name, category string, updatedBy int64, scenarioKey string) (int64, error) {
	var id int64
	var curKey string
	err := tx.QueryRow(`SELECT id, COALESCE(scenario_key,'') FROM security_ip_lists WHERE name=? ORDER BY id ASC LIMIT 1`, name).Scan(&id, &curKey)
	if err == nil {
		if curKey == "" && scenarioKey != "" {
			if _, uerr := tx.Exec(`UPDATE security_ip_lists SET scenario_key=? WHERE id=? AND COALESCE(scenario_key,'')=''`, scenarioKey, id); uerr != nil {
				return 0, fmt.Errorf("回填内置名单归属 %s: %w", name, uerr)
			}
		}
		return id, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return 0, fmt.Errorf("读取内置名单 %s: %w", name, err)
	}
	res, err := tx.Exec(`INSERT INTO security_ip_lists (name, description, category, entries, created_by, created_at, updated_by, updated_at, scenario_key)
		VALUES (?, '', ?, '[]', ?, datetime('now'), ?, datetime('now'), ?)`, name, category, updatedBy, updatedBy, scenarioKey)
	if err != nil {
		return 0, fmt.Errorf("创建内置名单 %s: %w", name, err)
	}
	id, err = res.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("读取内置名单 id %s: %w", name, err)
	}
	return id, nil
}

// scenarioOwnedListEntriesCorrupt 场景拥有的名单条目是否渲染层不可解析（存量损坏）。
// 与透传列健康度同口径：损坏也视为「有变化」，应用一次即自愈，而不是静默判无变化。
func scenarioOwnedListEntriesCorrupt(name string) bool {
	var raw string
	err := db.DB.QueryRow(`SELECT COALESCE(entries,'') FROM security_ip_lists WHERE name=? ORDER BY id ASC LIMIT 1`, name).Scan(&raw)
	if err != nil {
		return false
	}
	if strings.TrimSpace(raw) == "" {
		return false
	}
	var entries []models.IPListEntry
	return json.Unmarshal([]byte(raw), &entries) != nil
}

// migrateInlineRangesIntoList 把存量内联网段并入名单（去重、保持既有条目在前），
// 空清单时不写库。只增不删：用户已从名单移除的条目不会被旧内联残留复活——
// 调用方在迁移后把内联置空，故本函数对同一清单至多跑一次。
func migrateInlineRangesIntoList(tx *sql.Tx, listID int64, inline []string) error {
	var raw string
	if err := tx.QueryRow(`SELECT entries FROM security_ip_lists WHERE id=?`, listID).Scan(&raw); err != nil {
		return fmt.Errorf("读取内置名单条目: %w", err)
	}
	// entries 列是 models.IPListEntry 对象数组（渲染层按它严格解析；写成纯字符串数组会让
	// 整张名单解析失败、按「不存在」贡献零条目——实拍实录）。存量损坏时把能识别的
	// 字符串条目救回对象形态（合法 IP/CIDR 保留，其余丢弃），使 apply 一次即自愈。
	var existing []models.IPListEntry
	corrupt := false
	if raw != "" && json.Unmarshal([]byte(raw), &existing) != nil {
		var salvage []string
		corrupt = true
		existing = nil
		if json.Unmarshal([]byte(raw), &salvage) == nil {
			for _, s := range salvage {
				if isValidCIDROrIP(strings.TrimSpace(s)) {
					existing = append(existing, models.IPListEntry{Value: strings.TrimSpace(s)})
				}
			}
		}
	}
	if len(inline) == 0 && !corrupt {
		return nil
	}
	seen := make(map[string]struct{}, len(existing)+len(inline))
	for _, e := range existing {
		seen[strings.TrimSpace(e.Value)] = struct{}{}
	}
	merged := append([]models.IPListEntry(nil), existing...)
	for _, r := range inline {
		r = strings.TrimSpace(r)
		if r == "" {
			continue
		}
		if _, dup := seen[r]; dup {
			continue
		}
		seen[r] = struct{}{}
		merged = append(merged, models.IPListEntry{Value: r})
	}
	if len(merged) == len(existing) && !corrupt {
		return nil
	}
	out, _ := json.Marshal(merged)
	if _, err := tx.Exec(`UPDATE security_ip_lists SET entries=?, updated_by=0, updated_at=datetime('now') WHERE id=?`, string(out), listID); err != nil {
		return fmt.Errorf("写入内置名单条目: %w", err)
	}
	return nil
}

// finishScenarioApply 事务提交后的收尾：自动封禁运行期收敛 + 强制重载。
// reloadNeeded=false（零动作幂等重放）时跳过重载。
func finishScenarioApply(plan *scenarioPlan, result *SecurityScenarioApplyResult) {
	if plan.autoban != nil && plan.autobanPrev != nil {
		ReconcileAutobanRuntimeAfterConfigReplace(*plan.autobanPrev, *plan.autoban)
	}
	if len(result.Actions) == 0 {
		return
	}
	if securityScenarioReloader == nil {
		result.Notices = append(result.Notices, SecurityScenarioNotice{
			Code: ScenarioNoticeReloadFailed, Scenario: "", Detail: "scenario reloader hook is not configured",
		})
		return
	}
	if err := securityScenarioReloader(); err != nil {
		result.Notices = append(result.Notices, SecurityScenarioNotice{
			Code: ScenarioNoticeReloadFailed, Detail: err.Error(),
		})
		return
	}
	result.Reloaded = true
}

// applyScenarioPlanTxLocked 在已持 CaddyOpLock 下执行场景写库、事务内 Caddy 校验下发与提交；
// 返回前必释放 CaddyOpLock。未注入事务下发钩子（纯服务测试）时走提交后 securityScenarioReloader。
func applyScenarioPlanTxLocked(plan *scenarioPlan, updatedBy int64, result *SecurityScenarioApplyResult) error {
	tx, err := db.DB.Begin()
	if err != nil {
		CaddyOpLock.Unlock()
		return fmt.Errorf("开启场景防护应用事务: %w", err)
	}
	if err := executeScenarioPlan(tx, plan, updatedBy); err != nil {
		_ = tx.Rollback()
		CaddyOpLock.Unlock()
		return err
	}
	hooks := currentScenarioTxHooks()
	if hooks == nil {
		if err := tx.Commit(); err != nil {
			CaddyOpLock.Unlock()
			return fmt.Errorf("提交场景防护应用事务: %w", err)
		}
		CaddyOpLock.Unlock()
		result.Applied = true
		finishScenarioApply(plan, result)
		return nil
	}
	note, applyErr := hooks.ApplyTx(tx)
	if applyErr != nil {
		if IsConfigRejected(applyErr) {
			_ = tx.Rollback()
			if hooks.CleanupRejected != nil {
				hooks.CleanupRejected(tx)
			}
			CaddyOpLock.Unlock()
			return applyErr
		}
		if errors.Is(applyErr, ErrUnvalidatedApply) {
			var recErr error
			if hooks.RecoverCommitted != nil {
				recErr = hooks.RecoverCommitted(tx)
			} else {
				_ = tx.Rollback()
			}
			CaddyOpLock.Unlock()
			return &ScenarioApplyUnvalidatedError{Err: applyErr, RecoveryFailed: recErr != nil}
		}
		// CLI 已校验通过后的纯传输失败：退化提交（DB 落库、运行配置未生效，由响应层写横幅）。
		if err := tx.Commit(); err != nil {
			var recErr error
			if hooks.RecoverCommitted != nil {
				recErr = hooks.RecoverCommitted(tx)
			}
			CaddyOpLock.Unlock()
			return fmt.Errorf("提交场景防护应用事务: %w", errors.Join(err, recErr))
		}
		CaddyOpLock.Unlock()
		result.Applied = true
		result.Reloaded = false
		result.Notices = append(result.Notices, SecurityScenarioNotice{Code: ScenarioNoticeReloadFailed, Detail: applyErr.Error()})
		if plan.autoban != nil && plan.autobanPrev != nil {
			ReconcileAutobanRuntimeAfterConfigReplace(*plan.autobanPrev, *plan.autoban)
		}
		return nil
	}
	if err := tx.Commit(); err != nil {
		var recErr error
		if hooks.RecoverCommitted != nil {
			recErr = hooks.RecoverCommitted(tx)
		}
		CaddyOpLock.Unlock()
		return fmt.Errorf("提交场景防护应用事务: %w", errors.Join(err, recErr))
	}
	CaddyOpLock.Unlock()
	result.Applied = true
	if note != nil {
		result.Reloaded = note.Reloaded
		if note.Finalize != nil {
			note.Finalize()
		}
	} else {
		result.Reloaded = true
	}
	if plan.autoban != nil && plan.autobanPrev != nil {
		ReconcileAutobanRuntimeAfterConfigReplace(*plan.autobanPrev, *plan.autoban)
	}
	return nil
}

// ApplySecurityScenarios 应用场景意图（计划第 4 节 PUT /security/scenarios/apply
// 的服务层）：dry_run=true 只计算不写库、不重载；实做为单事务写库并在提交前完成
// Caddy 校验下发（注入事务下发钩子时），配置被拒/未验证失败回滚 DB 不落坏配置。
func ApplySecurityScenarios(input models.SecurityScenarioIntent, dryRun bool, updatedBy int64) (*SecurityScenarioApplyResult, error) {
	intent, err := normalizeScenarioIntent(input)
	if err != nil {
		return nil, err
	}
	state, err := loadScenarioCurrentState()
	if err != nil {
		return nil, err
	}
	plan, err := planScenarioApply(intent, state)
	if err != nil {
		return nil, err
	}
	result := &SecurityScenarioApplyResult{
		DryRun:  dryRun,
		Actions: plan.actions,
		Notices: plan.applyNotices(),
	}
	if dryRun {
		return result, nil
	}
	CaddyOpLock.Lock()
	if err := applyScenarioPlanTxLocked(plan, updatedBy, result); err != nil {
		return nil, err
	}
	result.AuditDetail = buildScenarioApplyAuditDetail(state.intent, intent, result)
	InvalidatePanelGuardCache()
	return result, nil
}

// ResetSecurityScenario 恢复标准（POST /security/scenarios/:key/reset 服务层）：
// 在内存中清除本场景 params / LevelOverrides / ModeOverrides 后复用 planScenarioApply
// 主链计算完整投影（跨场景误报排除、威胁名单 refs、CC 家族合并行、autoban 行与名单引用
// 等全部与正常 Apply 同源），只执行本场景既有启用行的策略写入与对应原生全局配置，
// 不新建策略行、不改站点绑定；意图写入 plan.saveIntent 与策略事务同生共死（失败整体回滚）。
func ResetSecurityScenario(key string, updatedBy int64) (*SecurityScenarioApplyResult, error) {
	if _, ok := SecurityScenarioCatalogByKey(key); !ok {
		return nil, &ValidationError{Key: "security.scenarioKeyUnknown", Args: []any{key}}
	}
	state, err := loadScenarioCurrentState()
	if err != nil {
		return nil, err
	}
	cleared := state.intent
	cleared.Params = copyIntentParamsMap(state.intent.Params)
	cleared.Enabled = make(map[string]bool, len(state.intent.Enabled)+1)
	for k, v := range state.intent.Enabled {
		cleared.Enabled[k] = v
	}
	cleared.LevelOverrides = make(map[string]string, len(state.intent.LevelOverrides))
	for k, v := range state.intent.LevelOverrides {
		cleared.LevelOverrides[k] = v
	}
	cleared.ModeOverrides = make(map[string]string, len(state.intent.ModeOverrides))
	for k, v := range state.intent.ModeOverrides {
		cleared.ModeOverrides[k] = v
	}
	delete(cleared.Params, key)
	delete(cleared.LevelOverrides, key)
	delete(cleared.ModeOverrides, key)
	// 管理后台保护恢复标准后默认 allowed_addresses 为空（守卫不生效）：同步关闭场景总开关，
	// 使保存的 enabled、卡片 enabled、mfa 子开关与守卫真实放行行为四点一致。
	if key == models.SecurityScenarioAdminProtect {
		cleared.Enabled[models.SecurityScenarioAdminProtect] = false
	}
	normalized, err := normalizeScenarioIntent(cleared)
	if err != nil {
		return nil, err
	}
	fullPlan, err := planScenarioApply(normalized, state)
	if err != nil {
		return nil, err
	}

	plan := &scenarioPlan{
		bindKeys:          map[string]bool{},
		intentNow:         fullPlan.intentNow,
		intentPrev:        state.intent,
		neverSaved:        state.neverWrittenIntent,
		trustListNeeded:   fullPlan.trustListNeeded,
		manualListID:      fullPlan.manualListID,
		autobanListID:     fullPlan.autobanListID,
		threatExtraListID: fullPlan.threatExtraListID,
		saveIntent:        fullPlan.saveIntent,
	}

	// 目标托管策略行归属键：误报优化落在 webAttack 行；CC 家族成员落在共享 cc 行。
	rowKey := key
	switch {
	case key == models.SecurityScenarioFalsePositive:
		rowKey = models.SecurityScenarioWebAttack
	case key == models.SecurityScenarioCC || key == models.SecurityScenarioErrorRateLimit || scenarioOwnedRowKeys(key)[0] == models.SecurityScenarioCC:
		rowKey = models.SecurityScenarioCC
	}
	if key != models.SecurityScenarioAdminProtect && key != models.SecurityScenarioTrustedProxy {
		for _, w := range fullPlan.policyWrites {
			if w.row == nil || w.scenarioKey != rowKey {
				continue // 只恢复既有启用行，不新建行、不改绑定
			}
			cp := *w
			plan.policyWrites = append(plan.policyWrites, &cp)
		}
	}

	switch key {
	case models.SecurityScenarioAutoban:
		// 自动封禁：global_config 十列回默认模板值，enabled 开关保留现值，观察档按生效档。
		cfg, err := SecurityScenarioAutobanConfigForIntent(normalized)
		if err != nil {
			return nil, err
		}
		cfg.DryRun = scenarioObservationModeFor(normalized, models.SecurityScenarioAutoban)
		cfg.Enabled = state.autoban.Enabled
		if scenarioAutobanConfigChanged(state.autoban, cfg) {
			prev := state.autoban
			plan.autobanPrev = &prev
			plan.autoban = &cfg
		}
	case models.SecurityScenarioTrustedProxy:
		// 受信代理：strict / tp_headers 恢复目录默认参数（而非继承 global_config 旧值），开关保留。
		base := state.trustedProxy
		if rawDef, okDef := SecurityScenarioDefaultParams(models.SecurityScenarioTrustedProxy); okDef {
			var defP struct {
				Strict    *bool     `json:"strict"`
				TPHeaders *[]string `json:"tp_headers"`
			}
			if json.Unmarshal(rawDef, &defP) == nil {
				if defP.Strict != nil {
					base.Strict = *defP.Strict
				}
				if defP.TPHeaders != nil {
					if b, errM := json.Marshal(*defP.TPHeaders); errM == nil {
						base.HeadersJSON = string(b)
					}
				}
			}
		}
		want := TrustedProxyConfigForIntent(normalized, base)
		plan.trustedProxy = &want
	case models.SecurityScenarioAdminProtect:
		// 托管名单同步为空地址清单（与意图和守卫一致），面板开关已随总开关关闭计算。
		if _, errList := plan.planAdminProtectIPList(normalized); errList != nil {
			return nil, errList
		}
		plan.panelGuard = fullPlan.panelGuard
	}

	plan.finalizeActions()
	result := &SecurityScenarioApplyResult{Actions: plan.actions, Notices: plan.applyNotices()}
	if len(plan.actions) == 0 {
		return result, nil
	}
	CaddyOpLock.Lock()
	if err := applyScenarioPlanTxLocked(plan, updatedBy, result); err != nil {
		return nil, err
	}
	InvalidatePanelGuardCache()
	return result, nil
}

// scenarioSiteForRuleRow 定位站点规则行所属站点：绑定优先，其次按名称内嵌
// 域名对号。定位不到返回 nil（站点已删除的孤儿行不动）。
func scenarioSiteForRuleRow(state *scenarioCurrentState, row *models.SecurityPolicy) *scenarioSite {
	for i := range state.sites {
		if scenarioRowBoundToSite(state, row, state.sites[i].CaddyID) {
			return &state.sites[i]
		}
	}
	suffix := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(row.Name), db.SecurityScenarioPolicyNameSiteRulePrefix))
	if suffix == "" {
		return nil
	}
	for i := range state.sites {
		if state.sites[i].Domain == suffix {
			return &state.sites[i]
		}
	}
	return nil
}

type scenarioPanelGuardValues struct {
	MFAWriteGuard     bool
	MFALockoutEnabled bool
	AdminTLSEnabled   bool
}

func scenarioChangedScenarioKeys(now, prev models.SecurityScenarioIntent) map[string]bool {
	out := map[string]bool{}
	for k, v := range now.Enabled {
		if prevV, has := prev.Enabled[k]; !has || prevV != v {
			out[k] = true
		}
	}
	for k, v := range now.ModeOverrides {
		if prev.ModeOverrides[k] != v {
			out[k] = true
		}
	}
	for k, v := range now.LevelOverrides {
		if prev.LevelOverrides[k] != v {
			out[k] = true
		}
	}
	keys := map[string]bool{}
	for k := range now.Params {
		keys[k] = true
	}
	for k := range prev.Params {
		keys[k] = true
	}
	for k := range keys {
		if canonicalRawJSON(now.Params[k]) != canonicalRawJSON(prev.Params[k]) {
			out[k] = true
		}
	}
	skeys := map[string]bool{}
	for k := range now.Sites {
		skeys[k] = true
	}
	for k := range prev.Sites {
		skeys[k] = true
	}
	for sk := range skeys {
		if string(now.Sites[sk]) != string(prev.Sites[sk]) {
			for _, c := range securityScenarioCatalog {
				out[c.Key] = true
			}
		}
	}
	return out
}

func scenarioActionDirectFor(changed map[string]bool, scenarioKey string) bool {
	if changed[scenarioKey] {
		return true
	}
	switch scenarioKey {
	case models.SecurityScenarioCC:
		return changed[models.SecurityScenarioCC] || changed[models.SecurityScenarioPathRateLimit] ||
			changed[models.SecurityScenarioLoginProtect] || changed[models.SecurityScenarioErrorRateLimit] ||
			changed[models.SecurityScenarioWaitingRoom]
	}
	return false
}

func scenarioStageRankBase(policyType string) int {
	switch policyType {
	case models.PolicyTypeStage0:
		return 1000
	case models.PolicyTypeStage1:
		return 2000
	case models.PolicyTypeStage2:
		return 3000
	case models.PolicyTypeStage3:
		return 4000
	case models.PolicyTypeResponseHeaders:
		return 5000
	default:
		return 6000
	}
}

// enforceBindingBudget 场景绑定与手动自建共享 maxBindingsPerRule 预算：按最终计划态模拟每站点绑定集，
// 超出上限的新增托管绑定从计划中剔除并发 bind_limit_reached 提示（保留既有绑定不擅自解绑）。
func (p *scenarioPlan) enforceBindingBudget(state *scenarioCurrentState) {
	type sitePlanState struct {
		existing map[int64]bool
		baseCnt  int
		dropped  bool
	}
	bySite := map[string]*sitePlanState{}
	siteIDByCaddy := map[string]int{}
	ensure := func(caddyID string) *sitePlanState {
		st, ok := bySite[caddyID]
		if !ok {
			st = &sitePlanState{existing: map[int64]bool{}}
			for _, b := range state.bindings[caddyID] {
				st.existing[b.PolicyID] = true
			}
			bySite[caddyID] = st
		}
		return st
	}
	for _, b := range p.bindingOps {
		if b.caddyID == "" {
			continue
		}
		st := ensure(b.caddyID)
		if b.op == ScenarioActionUnbind && b.policyID > 0 {
			delete(st.existing, b.policyID)
		}
		if siteIDByCaddy[b.caddyID] == 0 {
			siteIDByCaddy[b.caddyID] = b.siteID
		}
	}
	for _, st := range bySite {
		st.baseCnt = len(st.existing)
	}

	kept := make([]*scenarioPlanBindingOp, 0, len(p.bindingOps))
	addedNew := map[string]int{}
	seenBind := map[string]map[string]bool{}
	for _, b := range p.bindingOps {
		if b.op != ScenarioActionBind || b.caddyID == "" {
			kept = append(kept, b)
			continue
		}
		st := bySite[b.caddyID]
		keyID := ""
		if b.write != nil {
			keyID = fmt.Sprintf("w:%p", b.write)
		} else {
			keyID = fmt.Sprintf("p:%d", b.policyID)
		}
		if seenBind[b.caddyID] == nil {
			seenBind[b.caddyID] = map[string]bool{}
		}
		if seenBind[b.caddyID][keyID] {
			continue
		}
		seenBind[b.caddyID][keyID] = true
		// 计算该站点扣除本次 unbind 后已绑定且已保留的总数。
		curCnt := st.baseCnt + addedNew[b.caddyID]
		if curCnt >= MaxSecurityBindingsPerRule {
			st.dropped = true
			continue
		}
		addedNew[b.caddyID]++
		kept = append(kept, b)
	}
	p.bindingOps = kept
	for caddyID, st := range bySite {
		if st.dropped {
			p.notice(ScenarioNoticeBindLimitReached, models.SecurityScenarioListLinkage, siteIDByCaddy[caddyID], 0, fmt.Sprintf("%d/%d", MaxSecurityBindingsPerRule, MaxSecurityBindingsPerRule))
		}
	}
}

// mergeSortedNumericListRefs 合并数字名单 id 并按升序排序输出：名单集合语义与顺序无关，
// 排序保证计划模板与执行期注入产生完全一致的字符串与托管哈希（幂等）。
func mergeSortedNumericListRefs(raw string, ids ...int64) string {
	next, _ := mergeNumericListRefs(raw, ids...)
	var arr []int64
	_ = json.Unmarshal([]byte(next), &arr)
	sort.Slice(arr, func(i, j int) bool { return arr[i] < arr[j] })
	out, _ := json.Marshal(arr)
	return string(out)
}
