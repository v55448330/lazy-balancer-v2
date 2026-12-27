package services

// 场景防护视图（计划第 4 节 GET /security/scenarios 的数据组装）：目录、意图、
// 强度/规模对照表、场景状态（enabled 只从绑定事实推导）、站点适配表与冲突。
// 纯读：不写库、不触发重载。JSON 字段名一经发布不得改（前端页面按此开发）。
//
// 「已启用」推导口径（任务书）：
//   - 有策略行的场景：范围内任一站点绑定了该场景的启用托管行即为 true；
//   - CC 家族成员：绑定的 CC 策略带该场景的规则贡献（路径规则前缀/等待室）；
//   - 防盗链/CSRF：绑定的站点规则行内含对应稳定名规则；
//   - autoban：全局自动封禁配置 Enabled（事实口径——它没有策略行）；
//   - falsePositive：webAttack 行的规则排除含两枚种子规则（它没有独立行）。
//
// customized：托管哈希重算不一致的行数>0（SecurityScenarioIsCustomized）；
// 站点规则两键按各自内嵌规则所在行判定。

import (
	"bytes"
	"encoding/json"

	"lazy-balancer-v2/internal/models"
)

// SecurityScenarioCatalogItem 目录条目的视图形态（SecurityScenarioCatalogEntry
// 的 JSON 投影；目录结构体不带 JSON 标签，字段名在此定型）。
type SecurityScenarioCatalogItem struct {
	Key              string   `json:"key"`
	Tab              string   `json:"tab"`
	DefaultOn        bool     `json:"default_on"`
	HasCard          bool     `json:"has_card"`
	Produces         []string `json:"produces"`
	Settings         []string `json:"settings"`
	SharesPolicyWith string   `json:"shares_policy_with"`
	SupportsTCP      bool     `json:"supports_tcp"`
	// 能力标志（与目录同义）：前端据此决定设置弹框渲染哪几段——没有档位
	// 语义的场景不渲染档位选择器，没有处置语义的不渲染拦截/仅观察。
	HasStrength      bool `json:"has_strength"`
	HasMode          bool `json:"has_mode"`
	HasTriggerAction bool `json:"has_trigger_action"`
}

// SecurityScenarioStrengthItem 强度参数条目（strength 与 strength_levels 共用）。
type SecurityScenarioStrengthItem struct {
	Level                 string  `json:"level"`
	WAFAnomalyThreshold   int     `json:"waf_anomaly_threshold"`
	RequestGroups         string  `json:"request_groups"`
	AutobanEnabled        bool    `json:"autoban_enabled"`
	AutobanProfile        string  `json:"autoban_profile"`
	CCMultiplier          float64 `json:"cc_multiplier"`
	LoginFailures         int     `json:"login_failures"`
	WaitingRoomMultiplier float64 `json:"waiting_room_multiplier"`
	// 自动封禁档位的解析值（由 SecurityScenarioAutobanTemplate 同一函数产出，
	// 供前端只读展示「这一档改了什么」；不在前端硬编码）。
	AutobanThreshold  int    `json:"autoban_threshold"`
	AutobanDuration   string `json:"autoban_duration"`
	AutobanEscalation string `json:"autoban_escalation"`
	AutobanCounting   string `json:"autoban_counting"`
}

// SecurityScenarioScaleItem 规模档基准条目（单节点值；节点均摊由前端按需计算，
// 生效值经 sites[].scale 对应的档位展示）。
type SecurityScenarioScaleItem struct {
	Key             string `json:"key"`
	Window          int    `json:"window"`
	MinRequests     int    `json:"min_requests"`
	RPSLimit        int    `json:"rps_limit"`
	Ratio4xx        int    `json:"ratio_4xx"`
	Count4xx        int    `json:"count_4xx"`
	UAThreshold     int    `json:"ua_threshold"`
	SessionAnomaly  bool   `json:"session_anomaly"`
	MaxActive       int    `json:"max_active"`
	QueueCapacity   int    `json:"queue_capacity"`
	QueueTTLMinutes int    `json:"queue_ttl_minutes"`
}

// SecurityScenarioStatus 场景状态条目（scenarios[]）。
type SecurityScenarioStatus struct {
	Key string `json:"key"`
	// Enabled 绑定事实推导；ParamsCustomized 意图参数偏离目录默认（卡片
	// 「自定义」标记的第二来源，另一来源是绑定行的托管哈希漂移 Customized）。
	Enabled          bool    `json:"enabled"`
	Customized       bool    `json:"customized"`
	ParamsCustomized bool    `json:"params_customized"`
	PolicyIDs        []int64 `json:"policy_ids"`
	// SiteCount 已绑定该场景策略的站点数（=生效数）；SiteTotal 全部站点数；
	// SiteInScope 范围内站点数（全部 − 意图排除）。前端显示「生效 N / 范围内 M」。
	SiteCount   int `json:"site_count"`
	SiteTotal   int `json:"site_total"`
	SiteInScope int `json:"site_in_scope"`
}

// SecurityScenarioSiteView 站点适配条目（sites[]）。scale_source ∈ auto/manual；
// caddy_id 是范围 Excluded 与绑定表的站点标识（models.SecurityScenarioScope）。
type SecurityScenarioSiteView struct {
	SiteID            int             `json:"site_id"`
	CaddyID           string          `json:"caddy_id"`
	Name              string          `json:"name"`
	Protocol          string          `json:"protocol"`
	Domain            string          `json:"domain"`
	Scale             string          `json:"scale"`
	ScaleSource       string          `json:"scale_source"`
	RequestsPerSecond float64         `json:"requests_per_second"`
	ProtectedCount    int             `json:"protected_count"`
	Bound             map[string]bool `json:"bound"`
	Unsupported       []string        `json:"unsupported"`
}

// SecurityScenarioView 场景防护页视图（GET /security/scenarios 的 data）。
type SecurityScenarioView struct {
	Catalog        []SecurityScenarioCatalogItem  `json:"catalog"`
	Intent         models.SecurityScenarioIntent  `json:"intent"`
	Strength       SecurityScenarioStrengthItem   `json:"strength"`
	StrengthLevels []SecurityScenarioStrengthItem `json:"strength_levels"`
	Scales         []SecurityScenarioScaleItem    `json:"scales"`
	Scenarios      []SecurityScenarioStatus       `json:"scenarios"`
	Sites          []SecurityScenarioSiteView     `json:"sites"`
	Conflicts      []SecurityScenarioNotice       `json:"conflicts"`
}

// scenarioStrengthItem 强度参数 → 视图条目。自动封禁四值取档位模板（宽松档
// 无 profile 时回落保守档，与模板同口径）。
func scenarioStrengthItem(s SecurityScenarioStrength) SecurityScenarioStrengthItem {
	ab := SecurityScenarioAutobanTemplate(s)
	return SecurityScenarioStrengthItem{
		Level:                 s.Level,
		WAFAnomalyThreshold:   s.WAFAnomalyThreshold,
		RequestGroups:         s.RequestGroups,
		AutobanEnabled:        s.AutobanEnabled,
		AutobanProfile:        s.AutobanProfile,
		CCMultiplier:          s.CCMultiplier,
		LoginFailures:         s.LoginFailures,
		WaitingRoomMultiplier: s.WaitingRoomMultiplier,
		AutobanThreshold:      ab.Threshold,
		AutobanDuration:       ab.Duration,
		AutobanEscalation:     ab.Escalation,
		AutobanCounting:       ab.CountingMode,
	}
}

// securityScenarioStrengthLevels 五档基准表（strength.go 的档位表，档位序输出）。
func securityScenarioStrengthLevels() []SecurityScenarioStrengthItem {
	order := []string{
		models.SecurityScenarioStrengthRelaxed, models.SecurityScenarioStrengthLenient,
		models.SecurityScenarioStrengthStandard, models.SecurityScenarioStrengthStrict,
		models.SecurityScenarioStrengthTightest,
	}
	out := make([]SecurityScenarioStrengthItem, 0, len(order))
	for _, level := range order {
		out = append(out, scenarioStrengthItem(scenarioStrengthLevels[level]))
	}
	return out
}

// securityScenarioScaleItems 四档规模基准（档位序输出）。
func securityScenarioScaleItems() []SecurityScenarioScaleItem {
	out := make([]SecurityScenarioScaleItem, 0, len(scenarioScaleOrder))
	for _, profile := range SecurityScenarioScaleProfiles() {
		out = append(out, SecurityScenarioScaleItem{
			Key:             profile.Key,
			Window:          profile.Window,
			MinRequests:     profile.MinRequests,
			RPSLimit:        profile.RPSLimit,
			Ratio4xx:        profile.Ratio4xx,
			Count4xx:        profile.Count4xx,
			UAThreshold:     profile.UAThreshold,
			SessionAnomaly:  profile.SessionAnomaly,
			MaxActive:       profile.MaxActive,
			QueueCapacity:   profile.QueueCapacity,
			QueueTTLMinutes: profile.QueueTTLMinutes,
		})
	}
	return out
}

// scenarioEnabledFromFacts 场景的「已启用」绑定事实（范围内站点聚合）。
func scenarioEnabledFromFacts(state *scenarioCurrentState, inScope []*scenarioSite, key string) bool {
	if key == models.SecurityScenarioAutoban {
		return state.autoban.Enabled
	}
	if key == models.SecurityScenarioFalsePositive {
		return state.scenarioFalsePositiveActive()
	}
	for _, site := range inScope {
		if state.scenarioBoundOnSite(*site, key) {
			return true
		}
	}
	return false
}

// scenarioCustomizedFromFacts 场景的「已自定义」事实：拥有行中存在托管哈希
// 不一致的行。站点规则两键按含对应内嵌规则的行判定；其余键按全部拥有行。
func scenarioCustomizedFromFacts(state *scenarioCurrentState, key string) bool {
	if key == models.SecurityScenarioAutoban || key == models.SecurityScenarioFalsePositive {
		return false // 无独立策略行，无自定义判定
	}
	for _, owned := range scenarioOwnedRowKeys(key) {
		for _, row := range state.rowsByScenario(owned) {
			if row.ManagedHash == "" || !SecurityScenarioIsCustomized(owned, *row) {
				continue
			}
			if owned == models.SecurityScenarioSiteRule {
				ruleName := scenarioRuleNameHotlink
				if key == models.SecurityScenarioCSRF {
					ruleName = scenarioRuleNameCSRF
				}
				if !scenarioSiteRuleHasRule(row, ruleName) {
					continue
				}
			}
			return true
		}
	}
	return false
}

// buildScenarioConflicts 视图冲突清单（状态类，code 稳定）。零冲突返回空切片
// 非 null——前端按数组迭代，数组字段的 JSON 零值恒为 []。
func buildScenarioConflicts(state *scenarioCurrentState, inScope []*scenarioSite, intent models.SecurityScenarioIntent, effective map[string]bool) []SecurityScenarioNotice {
	out := make([]SecurityScenarioNotice, 0)
	add := func(code, scenario string, siteID int, policyID int64, detail string) {
		out = append(out, SecurityScenarioNotice{Code: code, Scenario: scenario, SiteID: siteID, PolicyID: policyID, Detail: detail})
	}
	// legacy_policy_outdated：旧默认行已回填身份、还没按新模板升级。
	for _, row := range state.rows {
		if row.ManagedHash == "" && row.Enabled {
			add(ScenarioNoticeLegacyOutdated, row.ScenarioKey, 0, int64(row.ID), row.Name)
		}
	}
	// observe_mode_not_enforced：观察模式下无只记录形态的场景不下发拦截配置。
	if intent.Mode == scenarioModeDetection {
		for _, key := range scenarioObserveNotEnforcedKeys {
			if effective[key] {
				add(ScenarioNoticeObserveNotEnforced, key, 0, 0, "")
			}
		}
	}
	// customized_overwritten / policy_disabled：意图启用场景的托管行状态。
	for _, entry := range securityScenarioCatalog {
		key := entry.Key
		if !effective[key] || key == models.SecurityScenarioAutoban || key == models.SecurityScenarioFalsePositive {
			continue
		}
		for _, owned := range scenarioOwnedRowKeys(key) {
			for _, row := range state.rowsByScenario(owned) {
				if owned == models.SecurityScenarioSiteRule {
					// 合并行的行级状态已按站点在下面产出。
					continue
				}
				if !row.Enabled {
					add(ScenarioNoticePolicyDisabled, key, 0, int64(row.ID), row.Name)
				} else if SecurityScenarioIsCustomized(owned, *row) {
					add(ScenarioNoticeCustomizedOverwrite, key, 0, int64(row.ID), row.Name)
				}
			}
		}
	}
	for _, site := range inScope {
		// unsupported_site：意图启用但站点不支持（TCP）。
		if scenarioSiteIsTCP(site) {
			for _, entry := range securityScenarioCatalog {
				if entry.SupportsTCP || !effective[entry.Key] {
					continue
				}
				add(ScenarioNoticeUnsupportedSite, entry.Key, site.ID, 0, site.Domain)
			}
		}
		// slot_occupied_by_custom：单选位被自建策略占用（意图启用对应场景时）。
		if (effective[models.SecurityScenarioCC] || scenarioFamilyEnabled(effective)) &&
			scenarioSlotOccupied(state, site.CaddyID, models.PolicyTypeStage2, 0) {
			add(ScenarioNoticeSlotOccupied, models.SecurityScenarioCC, site.ID,
				scenarioSlotOccupantID(state, site.CaddyID, models.PolicyTypeStage2),
				scenarioSlotOccupantName(state, site.CaddyID, models.PolicyTypeStage2))
		}
		if effective[models.SecurityScenarioDataLeak] &&
			scenarioSlotOccupied(state, site.CaddyID, models.PolicyTypeResponseHeaders, 0) {
			add(ScenarioNoticeSlotOccupied, models.SecurityScenarioDataLeak, site.ID,
				scenarioSlotOccupantID(state, site.CaddyID, models.PolicyTypeResponseHeaders),
				scenarioSlotOccupantName(state, site.CaddyID, models.PolicyTypeResponseHeaders))
		}
		// site_domain_changed：站点规则行内嵌域名与现域名不一致（需重新应用）。
		if effective[models.SecurityScenarioHotlink] || effective[models.SecurityScenarioCSRF] {
			for _, row := range state.rowsByScenario(models.SecurityScenarioSiteRule) {
				if !scenarioRowBoundToSite(state, row, site.CaddyID) || !row.Enabled {
					continue
				}
				expected := scenarioSiteRuleName(site.Domain)
				if row.Name == expected {
					continue
				}
				// 两个子场景各报一条（哪个子场景启用报哪个；都没启用不报）。
				reported := false
				for _, key := range []string{models.SecurityScenarioHotlink, models.SecurityScenarioCSRF} {
					if !effective[key] {
						continue
					}
					ruleName := scenarioRuleNameHotlink
					if key == models.SecurityScenarioCSRF {
						ruleName = scenarioRuleNameCSRF
					}
					if scenarioSiteRuleHasRule(row, ruleName) {
						add(ScenarioNoticeSiteDomainChanged, key, site.ID, int64(row.ID), row.Name)
						reported = true
					}
				}
				if !reported {
					add(ScenarioNoticeSiteDomainChanged, models.SecurityScenarioHotlink, site.ID, int64(row.ID), row.Name)
				}
			}
		}
	}
	return out
}

// scenarioFamilyEnabled CC 家族任一成员启用。
func scenarioFamilyEnabled(effective map[string]bool) bool {
	for _, member := range scenarioFamilyKeys {
		if effective[member] {
			return true
		}
	}
	return false
}

// scenarioParamsCustomized 意图参数是否偏离目录默认（紧凑 JSON 比较；缺键或
// 与默认一致=false）。卡片「自定义」标记的第二来源。
func scenarioParamsCustomized(intent models.SecurityScenarioIntent, key string) bool {
	raw, ok := intent.Params[key]
	if !ok || len(raw) == 0 {
		return false
	}
	def, ok := SecurityScenarioDefaultParams(key)
	if !ok {
		return true
	}
	var bufRaw, bufDef bytes.Buffer
	if json.Compact(&bufRaw, raw) != nil || json.Compact(&bufDef, def) != nil {
		return true
	}
	return bufRaw.String() != bufDef.String()
}

// GetSecurityScenarioView 组装场景防护页视图（纯读）。函数名带 Get 前缀
// （与既有读侧入口同款惯例）：SecurityScenarioView 是返回的视图
// 结构体名，Go 不允许同名。
func GetSecurityScenarioView() (*SecurityScenarioView, error) {
	state, err := loadScenarioCurrentState()
	if err != nil {
		return nil, err
	}
	intent := state.intent
	strength, err := SecurityScenarioResolveStrength(intent)
	if err != nil {
		return nil, err
	}
	effective := scenarioEffectiveEnabled(intent)

	catalog := make([]SecurityScenarioCatalogItem, 0, len(securityScenarioCatalog))
	for _, entry := range securityScenarioCatalog {
		produces := append([]string{}, entry.Produces...)
		settings := append([]string{}, entry.Settings...)
		catalog = append(catalog, SecurityScenarioCatalogItem{
			Key: entry.Key, Tab: entry.Tab, DefaultOn: entry.DefaultOn, HasCard: entry.HasCard,
			Produces: produces, Settings: settings, SharesPolicyWith: entry.SharesPolicyWith,
			SupportsTCP:      entry.SupportsTCP,
			HasStrength:      entry.HasStrength,
			HasMode:          entry.HasMode,
			HasTriggerAction: entry.HasTriggerAction,
		})
	}

	excluded := scopeExcludedSet(intent)
	inScope := make([]*scenarioSite, 0, len(state.sites))
	for i := range state.sites {
		if !excluded[state.sites[i].CaddyID] {
			inScope = append(inScope, &state.sites[i])
		}
	}

	scenarios := make([]SecurityScenarioStatus, 0, len(securityScenarioCatalog))
	for _, entry := range securityScenarioCatalog {
		key := entry.Key
		enabled := scenarioEnabledFromFacts(state, inScope, key)
		status := SecurityScenarioStatus{
			Key:       key,
			Enabled:   enabled,
			PolicyIDs: state.scenarioPolicyIDs(key),
		}
		if status.PolicyIDs == nil {
			status.PolicyIDs = []int64{}
		}
		status.Customized = scenarioCustomizedFromFacts(state, key)
		status.ParamsCustomized = scenarioParamsCustomized(intent, key)
		status.SiteTotal = len(state.sites)
		status.SiteInScope = len(inScope)
		for _, site := range inScope {
			if state.scenarioBoundOnSite(*site, key) {
				status.SiteCount++
			}
		}
		scenarios = append(scenarios, status)
	}

	sites := make([]SecurityScenarioSiteView, 0, len(state.sites))
	for i := range state.sites {
		site := state.sites[i]
		scale, source, rps, err := scenarioSiteScale(site, intent, state.requests, state.nodes)
		if err != nil {
			return nil, err
		}
		view := SecurityScenarioSiteView{
			SiteID: site.ID, CaddyID: site.CaddyID, Name: site.Name,
			Protocol: site.Protocol, Domain: site.Domain,
			Scale: scale, ScaleSource: source, RequestsPerSecond: rps,
			Bound: map[string]bool{}, Unsupported: []string{},
		}
		for _, entry := range securityScenarioCatalog {
			key := entry.Key
			bound := state.scenarioBoundOnSite(site, key)
			if bound {
				view.Bound[key] = true
				view.ProtectedCount++
			} else {
				view.Bound[key] = false
			}
			if scenarioSiteIsTCP(&site) && !entry.SupportsTCP {
				view.Unsupported = append(view.Unsupported, key)
			}
		}
		sites = append(sites, view)
	}

	return &SecurityScenarioView{
		Catalog:        catalog,
		Intent:         intent,
		Strength:       scenarioStrengthItem(strength),
		StrengthLevels: securityScenarioStrengthLevels(),
		Scales:         securityScenarioScaleItems(),
		Scenarios:      scenarios,
		Sites:          sites,
		Conflicts:      buildScenarioConflicts(state, inScope, intent, effective),
	}, nil
}
