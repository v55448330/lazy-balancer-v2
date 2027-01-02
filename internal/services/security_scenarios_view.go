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
//   - falsePositive：无独立行，卡片开关以当前已保存意图的生效开关为准（未落库意图看排除事实）。
//
// customized：托管哈希重算不一致的行数>0（SecurityScenarioIsCustomized）；
// 站点规则两键按各自内嵌规则所在行判定。

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/entitlement"
	"lazy-balancer-v2/internal/models"
)

// SecurityScenarioCatalogItem 目录条目的视图形态（SecurityScenarioCatalogEntry
// 的 JSON 投影；目录结构体不带 JSON 标签，字段名在此定型）。
type SecurityScenarioCatalogItem struct {
	Key              string   `json:"key"`
	Tab              string   `json:"tab"`
	DefaultOn        bool     `json:"default_on"`
	HasCard          bool     `json:"has_card"`
	GlobalOnly       bool     `json:"global_only"`
	Produces         []string `json:"produces"`
	Settings         []string `json:"settings"`
	SharesPolicyWith string   `json:"shares_policy_with"`
	SupportsTCP      bool     `json:"supports_tcp"`
	// 能力标志（与目录同义）：前端据此决定设置弹框渲染哪几段——没有档位
	// 语义的场景不渲染档位选择器，没有处置语义的不渲染拦截/仅观察。
	HasStrength      bool `json:"has_strength"`
	HasMode          bool `json:"has_mode"`
	HasTriggerAction bool `json:"has_trigger_action"`
	// DefaultParams 该场景的默认参数（= SecurityScenarioDefaultParams）：前端设置
	// 弹框的兜底值只能从这里取，不得自己写数字（单一事实源）。无默认登记为 {}。
	DefaultParams json.RawMessage `json:"default_params"`
	// FalsePositiveCategories 误报类别目录（仅 falsePositive 非空）：类别键 / 默认勾选 /
	// 对应规则 ID；前端按类别键取词条，不维护映射。
	FalsePositiveCategories []SecurityScenarioFalsePositiveCategory `json:"false_positive_categories"`
	// SensitiveFileCategories 敏感文件类别目录（仅 sensitiveFiles 非空）：类别键 + 命中样例。
	SensitiveFileCategories []SecurityScenarioSensitiveFileCategory `json:"sensitive_file_categories"`
	LevelParamKeys          []string                                `json:"level_param_keys"`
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
	// 4xx 异常限流：按档位监控的状态码集合与次数阈值（60 秒窗口）。
	ErrorRateCodes []int `json:"error_rate_codes"`
	ErrorRateCount int   `json:"error_rate_count"`
}

// SecurityScenarioScaleItem 规模档基准条目（单节点值；节点均摊由前端按需计算，
// 生效值见 scenarios[].scale_effective）。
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

// SecurityScenarioScaleEffective 规模档在某一强度档下的推荐值（与模板产物同口径：
// CC 只缩放速率阈值；等待室只缩放名额；其余取规模基准原值）。挂在按场景生效档
// 产出，前端只显示不重算。
type SecurityScenarioScaleEffective struct {
	Window          int  `json:"window"`
	MinRequests     int  `json:"min_requests"`
	RPSLimit        int  `json:"rps_limit"`
	BaseRPSLimit    int  `json:"base_rps_limit"`
	QueueWaitSec    int  `json:"queue_wait_sec"`
	Ratio4xx        int  `json:"ratio_4xx"`
	Count4xx        int  `json:"count_4xx"`
	UAThreshold     int  `json:"ua_threshold"`
	SessionAnomaly  bool `json:"session_anomaly"`
	MaxActive       int  `json:"max_active"`
	QueueCapacity   int  `json:"queue_capacity"`
	QueueTTLMinutes int  `json:"queue_ttl_minutes"`
}

// SecurityScenarioStatus 场景状态条目（scenarios[]）。
type SecurityScenarioStatus struct {
	Key string `json:"key"`
	// Enabled 绑定事实推导；ParamsCustomized 档位参数偏离当前档推荐值（卡片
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
	// ScaleEffective 该场景生效强度档下的四档规模推荐值（档位序；仅 CC 家族 /
	// 等待室非空），供设置弹框「生效参数」行显示；键序与视图 scales[] 一致。
	ScaleEffective []SecurityScenarioScaleEffective `json:"scale_effective"`
	// HeadersEffective 响应安全头在「站点类型 × 生效档位」下的推荐值（与模板同源；
	// 仅 responseHeaders 非零值），供设置弹框「生效参数」行显示。
	HeadersEffective SecurityScenarioHeadersEffectiveJSON `json:"headers_effective"`
	// BlockPage 该场景生效的拦截页与拦截方式（卡片摘要「拦截页 X · 自适应」）；
	// 没有拦截行为的场景为零值。
	BlockPage SecurityScenarioBlockPageEffective `json:"block_page"`
	// PanelGuard 管理后台保护卡并入显示的「安全与访问」三项事实（只读，开关仍在基础
	// 设置页）；仅 adminProtect 非零。
	PanelGuard        SecurityScenarioPanelGuardFacts `json:"panel_guard"`
	CurrentParams     json.RawMessage                 `json:"current_params"`
	ThreatLists       []ScenarioThreatListOption      `json:"threat_lists"`
	Available         bool                            `json:"available"`
	UnavailableReason string                          `json:"unavailable_reason"`
	TrustEntryCount   int                             `json:"trust_entry_count"`
	BlacklistListID   int64                           `json:"blacklist_list_id"`
}

// SecurityScenarioPanelGuardFacts 面板安全三项事实（并入显示用，不在此改）。
type SecurityScenarioPanelGuardFacts struct {
	MFAWriteGuard     bool `json:"mfa_write_guard"`
	MFALockoutEnabled bool `json:"mfa_lockout_enabled"`
	AdminTLSEnabled   bool `json:"admin_tls_enabled"`
}

// loadScenarioPanelGuard 读 global_config 的面板安全三列。
func loadScenarioPanelGuard() (*SecurityScenarioPanelGuardFacts, error) {
	var f SecurityScenarioPanelGuardFacts
	err := db.DB.QueryRow(`SELECT COALESCE(mfa_write_guard,0), COALESCE(mfa_lockout_enabled,0), COALESCE(admin_tls_enabled,0) FROM global_config WHERE id=1`).
		Scan(&f.MFAWriteGuard, &f.MFALockoutEnabled, &f.AdminTLSEnabled)
	if err != nil {
		return nil, err
	}
	return &f, nil
}

// SecurityScenarioBlockPageEffective 生效拦截页：显式 block_page 参数优先，否则该
// 场景托管行的 BlockPageID（路径规则/站点合并规则除外，它们从自身参数解析），再否则
// 内置默认页。ContentType 为拦截页内容类型短名（html / json）；ResponseMode 为策略
// 实际生效的 block_response_mode（auto / html / json），不取页面的 content_type。
type SecurityScenarioBlockPageEffective struct {
	ID           int    `json:"id"`
	Name         string `json:"name"`
	ContentType  string `json:"content_type"`
	ResponseMode string `json:"response_mode"`
	NameKey      string `json:"name_key"`
}

// scenarioBlockPageEffectiveJSON 解析某场景的生效拦截页与策略响应形态。pages 为拦截页
// 目录（id → 名 / 内容类型）；目录无 block_page 设置项的场景返回零值。
func scenarioBlockPageEffectiveJSON(key string, intent models.SecurityScenarioIntent, state *scenarioCurrentState, pages map[int]blockPageBrief) SecurityScenarioBlockPageEffective {
	entry, ok := SecurityScenarioCatalogByKey(key)
	if !ok || !slices.Contains(entry.Settings, ScenarioSettingBlockPage) {
		return SecurityScenarioBlockPageEffective{}
	}
	id := models.BlockPageDefaultID
	switch key {
	case models.SecurityScenarioPathRateLimit, models.SecurityScenarioLoginProtect, models.SecurityScenarioErrorRateLimit,
		models.SecurityScenarioHotlink, models.SecurityScenarioCSRF:
		// 家族成员共用 CC 行（BlockPageID 是 CC 挑战页）、防盗链/CSRF 共用 siteRule 行：
		// 卡片展示从场景自身 params.block_page 解析（默认内置默认页）。
		if raw, ok := intent.Params[key]; ok && len(raw) > 0 {
			var p struct {
				BlockPage int `json:"block_page"`
			}
			if json.Unmarshal(raw, &p) == nil && p.BlockPage > 0 {
				id = p.BlockPage
			}
		}
	default:
		for _, row := range state.rows {
			if row.ScenarioKey == key && row.BlockPageID > 0 {
				id = row.BlockPageID
				break
			}
		}
		if page, set, err := scenarioBlockPageParam(intent, key); err == nil && set {
			id = page
		}
	}
	respMode, errRM := scenarioBlockResponseModeFor(intent, key)
	if errRM != nil || respMode == "" {
		respMode = "auto"
	}
	brief, ok := pages[id]
	if !ok {
		return SecurityScenarioBlockPageEffective{ID: id, ResponseMode: respMode, NameKey: models.BuiltinBlockPageDisplayKey(id)}
	}
	return SecurityScenarioBlockPageEffective{ID: id, Name: brief.name, ContentType: brief.contentType, ResponseMode: respMode, NameKey: models.BuiltinBlockPageDisplayKey(id)}
}

type blockPageBrief struct {
	name        string
	contentType string
}

// loadScenarioBlockPages 拦截页目录（id → 名 / 内容类型短名）。
func loadScenarioBlockPages() (map[int]blockPageBrief, error) {
	rows, err := db.DB.Query(`SELECT id, COALESCE(name,''), COALESCE(content_type,'') FROM security_block_pages`)
	if err != nil {
		return nil, fmt.Errorf("读取拦截页目录: %w", err)
	}
	defer rows.Close()
	out := map[int]blockPageBrief{}
	for rows.Next() {
		var id int
		var b blockPageBrief
		if err := rows.Scan(&id, &b.name, &b.contentType); err != nil {
			return nil, fmt.Errorf("扫描拦截页行: %w", err)
		}
		switch {
		case strings.HasPrefix(b.contentType, "application/json"):
			b.contentType = "json"
		case strings.HasPrefix(b.contentType, "text/html"):
			b.contentType = "html"
		}
		out[id] = b
	}
	return out, rows.Err()
}

// SecurityScenarioHeadersEffectiveJSON 视图投影（显式 hsts / csp 参数存在时，
// 对应字段以参数为准——与模板产物一致）。
type SecurityScenarioHeadersEffectiveJSON struct {
	HSTSEnabled    bool   `json:"hsts_enabled"`
	HSTSMaxAge     int    `json:"hsts_max_age"`
	CSPMode        string `json:"csp_mode"`
	CSPTemplate    string `json:"csp_template"`
	FrameAncestors string `json:"frame_ancestors"`
	// HideServerTokens 隐藏服务器标识（并入的全局项）：显式参数优先，否则全局列现状。
	HideServerTokens bool `json:"hide_server_tokens"`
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
	EstimatedScale    string          `json:"estimated_scale"`
	RequestsPerSecond float64         `json:"requests_per_second"`
	Requests7D        int64           `json:"requests_7d"`
	StatsAvailable    bool            `json:"stats_available"`
	EstimateMethod    string          `json:"estimate_method"`
	Enabled           bool            `json:"enabled"`
	ProtectedCount    int             `json:"protected_count"`
	Bound             map[string]bool `json:"bound"`
	Unsupported       []string        `json:"unsupported"`
	EnableTLS         bool            `json:"enable_tls"`
}

// SecurityScenarioView 场景防护页视图（GET /security/scenarios 的 data）。
type SecurityScenarioView struct {
	Catalog           []SecurityScenarioCatalogItem        `json:"catalog"`
	Intent            models.SecurityScenarioIntent        `json:"intent"`
	Strength          SecurityScenarioStrengthItem         `json:"strength"`
	StrengthLevels    []SecurityScenarioStrengthItem       `json:"strength_levels"`
	Scales            []SecurityScenarioScaleItem          `json:"scales"`
	AutotuneAllowed   bool                                 `json:"autotune_allowed"`
	NodeCount         int                                  `json:"node_count"`
	Scenarios         []SecurityScenarioStatus             `json:"scenarios"`
	Sites             []SecurityScenarioSiteView           `json:"sites"`
	Conflicts         []SecurityScenarioNotice             `json:"conflicts"`
	LevelDefaults     map[string]map[string]map[string]any `json:"level_defaults_by_level"`
	HSTSMaxAgeOptions []SecurityScenarioHSTSMaxAgeOption   `json:"hsts_max_age_options"`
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
		ErrorRateCodes:        slices.Clone(s.ErrorRateCodes),
		ErrorRateCount:        s.ErrorRateCount,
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

// scenarioHeadersEffectiveJSON 响应安全头的推荐值投影；显式 hsts / csp 参数优先
// （与模板同判），解析失败给零值（视图是纯读，错误由模板/应用路径报）。
func scenarioHeadersEffectiveJSON(intent models.SecurityScenarioIntent) SecurityScenarioHeadersEffectiveJSON {
	eff, err := ScenarioResponseHeadersEffective(intent)
	if err != nil {
		return SecurityScenarioHeadersEffectiveJSON{}
	}
	out := SecurityScenarioHeadersEffectiveJSON{
		HSTSEnabled: eff.HSTSEnabled, HSTSMaxAge: eff.HSTSMaxAge, CSPMode: eff.CSPMode,
		CSPTemplate: eff.CSPTemplate, FrameAncestors: eff.FrameAncestors,
	}
	if db.DB != nil {
		var h int
		if db.DB.QueryRow(`SELECT COALESCE(server_tokens_hidden,0) FROM global_config WHERE id=1`).Scan(&h) == nil {
			out.HideServerTokens = h == 1
		}
	}
	if v, ok := scenarioServerTokensParam(intent); ok {
		out.HideServerTokens = v
	}
	return out
}

// scenarioScaleEffectiveItems 某场景在其生效强度档下的四档推荐值（档位序）。
// 仅 CC 主卡与异常行为限制卡产出（两者共享合并判据视图）：映射合并模板算出的
// 四条规模策略行最终生效值（含强度倍率与显式覆盖参数）；其它场景一律返回空切片。
func scenarioScaleEffectiveForCC(intent models.SecurityScenarioIntent) ([]SecurityScenarioScaleEffective, error) {
	strength, err := SecurityScenarioStrengthFor(intent, models.SecurityScenarioCC)
	if err != nil {
		return nil, err
	}
	intent = intent.Normalized()
	// scale_effective 承载「规模×强度」的建议基准水位：按两判据启用投影，不受当前开关关闭清零影响。
	if intent.Enabled == nil {
		intent.Enabled = map[string]bool{}
	}
	intent.Enabled[models.SecurityScenarioCC] = true
	effective := scenarioEnabledWithDefaults(intent.Enabled)
	rows, err := scenarioCCFamilyMerged(intent, strength, effective)
	if err != nil {
		return nil, err
	}
	if len(rows) != len(scenarioScaleOrder) {
		return []SecurityScenarioScaleEffective{}, nil
	}
	scaleNodes := scenarioClusterNodeCount()
	profiles := make([]SecurityScenarioScaleProfile, len(scenarioScaleOrder))
	for i, sk := range scenarioScaleOrder {
		if prof, err := SecurityScenarioScaleProfileFor(sk, scaleNodes); err == nil {
			profiles[i] = prof
		}
	}
	// 等待室队列值取真实渲染 QueueConfig（含强度倍率与显式 max_active/capacity/ttl_minutes 覆盖），
	// 非法参数显式上抛错误，绝不拿未缩放静态基准顶替。
	waitStrength, errWS := SecurityScenarioStrengthFor(intent, models.SecurityScenarioWaitingRoom)
	if errWS != nil {
		return nil, errWS
	}
	queueRows, errWQ := scenarioInjectWaitingRoom(append([]models.SecurityPolicy(nil), rows...), waitStrength, intent)
	if errWQ != nil {
		return nil, errWQ
	}
	out := make([]SecurityScenarioScaleEffective, 0, len(rows))
	for i, p := range rows {
		var qc scenarioQueueConfig
		if errQ := json.Unmarshal(queueRows[i].QueueConfig, &qc); errQ != nil || qc.MaxActive < 1 || qc.Capacity < 1 {
			return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{models.SecurityScenarioWaitingRoom}}
		}
		out = append(out, SecurityScenarioScaleEffective{
			Window: p.CCRPSWindow, MinRequests: p.CCMinRequests,
			RPSLimit:        p.CCRPSLimit,
			BaseRPSLimit:    profiles[i].RPSLimit,
			QueueWaitSec:    p.CCQueueWaitSec,
			Ratio4xx:        p.CC4xxRatio,
			Count4xx:        p.CC4xxCount,
			UAThreshold:     p.CCSessionUAThreshold,
			SessionAnomaly:  p.CCSessionAnomaly,
			MaxActive:       qc.MaxActive,
			QueueCapacity:   qc.Capacity,
			QueueTTLMinutes: qc.TTLMinutes,
		})
	}
	return out, nil
}

func scenarioScaleEffectiveItems(intent models.SecurityScenarioIntent, key string) []SecurityScenarioScaleEffective {
	if key != models.SecurityScenarioCC {
		return []SecurityScenarioScaleEffective{}
	}
	items, err := scenarioScaleEffectiveForCC(intent)
	if err != nil {
		return []SecurityScenarioScaleEffective{}
	}
	return items
}

// ScenarioScaleEffectivePreview 计算给定草稿意图参数下各规模档的实际生效阈值
// （只读纯内存计算，与模板同一函数同源；供设置弹框实时预览，未知场景键或越界参数报稳定错误）。
func ScenarioScaleEffectivePreview(key string, intent models.SecurityScenarioIntent) ([]SecurityScenarioScaleEffective, error) {
	if _, ok := SecurityScenarioCatalogByKey(key); !ok {
		return nil, &ValidationError{Key: "security.scenarioKeyUnknown", Args: []any{key}}
	}
	intent = intent.Normalized()
	if key != models.SecurityScenarioCC {
		return []SecurityScenarioScaleEffective{}, nil
	}
	// 弹框预览的是「本卡参数开启时」的效果：草稿视本卡为开启（不写库），保证未保存开关时预览非空真值。
	if intent.Enabled == nil {
		intent.Enabled = map[string]bool{}
	}
	intent.Enabled[models.SecurityScenarioCC] = true
	return scenarioScaleEffectiveForCC(intent)
}

// scenarioEnabledFromFacts 场景的「已启用」绑定事实（范围内站点聚合）。
func scenarioEnabledFromFacts(state *scenarioCurrentState, inScope []*scenarioSite, key string) bool {
	if key == models.SecurityScenarioAutoban {
		if len(state.rowsByScenario(key)) == 0 {
			return state.autoban.Enabled
		}
		return hasEnabledBoundRow(state, key)
	}
	// 受信代理与后台保护为原生全局/平台场景：分别看原生 global_config 开关与场景意图总开关，不看站点绑定。
	if key == models.SecurityScenarioTrustedProxy {
		return state != nil && state.trustedProxy.Enabled
	}
	if key == models.SecurityScenarioAdminProtect {
		return state != nil && !state.neverWrittenIntent && panelGuardEnabledForIntent(state.intent)
	}
	if key == models.SecurityScenarioFalsePositive {
		// 误报优化的排除写进 webAttack 行，规则 ID 随所选类别变化（categories:[] 时甚至 0 条排除），
		// 不能靠固定种子规则 ID 反推开关；已保存意图时按意图生效开关推导卡片状态。
		if state != nil && !state.neverWrittenIntent {
			return scenarioEffectiveEnabled(state.intent)[models.SecurityScenarioFalsePositive]
		}
		return state != nil && state.scenarioFalsePositiveActive()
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
	if key == models.SecurityScenarioAutoban || key == models.SecurityScenarioFalsePositive || key == models.SecurityScenarioTrustedProxy {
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
		// 受信代理策略行由专用 SQL 维护、不走模板哈希（managed_hash 恒空），不参与 legacy_policy_outdated。
		if row.ManagedHash == "" && row.Enabled && row.ScenarioKey != models.SecurityScenarioTrustedProxy {
			add(ScenarioNoticeLegacyOutdated, row.ScenarioKey, 0, int64(row.ID), row.Name)
		}
	}
	// observe_mode_not_enforced：观察模式下无只记录形态的场景不下发拦截配置（按单场景生效档判，与 Apply notices 一致）。
	for _, key := range scenarioObserveNotEnforcedKeys {
		if effective[key] && scenarioObservationModeFor(intent, key) {
			add(ScenarioNoticeObserveNotEnforced, key, 0, 0, "")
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

// scenarioParamsCustomized 自定义判定统一 levelParamsOnly 口径：只依据
// level_param_keys 偏离当前档推荐值判定（先经 normalizeScenarioLevelParamOverrides
// 删除等于当前档推荐值的键）；非档位业务参数不影响结果；无 level_param_keys 恒 false。
func scenarioParamsCustomized(intent models.SecurityScenarioIntent, key string) bool {
	ce, ok := SecurityScenarioCatalogByKey(key)
	if !ok || len(ce.LevelParamKeys) == 0 {
		return false
	}
	cp := intent
	cp.Params = copyIntentParamsMap(intent.Params)
	normalizeScenarioLevelParamOverrides(&cp)
	raw, ok := cp.Params[key]
	if !ok || len(raw) == 0 {
		return false
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil {
		return true
	}
	for _, lk := range ce.LevelParamKeys {
		if _, has := m[lk]; has {
			return true
		}
	}
	return false
}

func canonicalRawJSON(raw json.RawMessage) string {
	var v any
	if len(raw) == 0 {
		return "null"
	}
	if json.Unmarshal(raw, &v) != nil {
		return string(raw)
	}
	b, _ := json.Marshal(v)
	return string(b)
}

// scenarioLevelDefaultsByLevel 五档各自的档位参数推荐值（前端切档重置与初值只读这里）。
func scenarioLevelDefaultsByLevel(intent models.SecurityScenarioIntent) map[string]map[string]map[string]any {
	out := map[string]map[string]map[string]any{}
	levels := []string{
		models.SecurityScenarioStrengthRelaxed, models.SecurityScenarioStrengthLenient,
		models.SecurityScenarioStrengthStandard, models.SecurityScenarioStrengthStrict,
		models.SecurityScenarioStrengthTightest,
	}
	for _, entry := range securityScenarioCatalog {
		if len(entry.LevelParamKeys) == 0 {
			continue
		}
		out[entry.Key] = map[string]map[string]any{}
		lSet := map[string]bool{}
		for _, lk := range entry.LevelParamKeys {
			lSet[lk] = true
		}
		for _, lk := range scenarioLevelParamLegacyKeys(entry.Key) {
			lSet[lk] = true
		}
		baseParams := map[string]json.RawMessage{}
		if raw, ok := intent.Params[entry.Key]; ok && len(raw) > 0 {
			var m map[string]json.RawMessage
			if json.Unmarshal(raw, &m) == nil {
				for k, v := range m {
					if !lSet[k] {
						baseParams[k] = v
					}
				}
			}
		}
		for _, lv := range levels {
			bi := intent
			bi.LevelOverrides = map[string]string{}
			for k, v := range intent.LevelOverrides {
				bi.LevelOverrides[k] = v
			}
			bi.LevelOverrides[entry.Key] = lv
			bi.Params = copyIntentParamsMap(intent.Params)
			if len(baseParams) > 0 {
				b, _ := json.Marshal(baseParams)
				bi.Params[entry.Key] = b
			} else {
				delete(bi.Params, entry.Key)
			}
			eff, errEff := scenarioLevelParamsEffective(bi, entry.Key)
			if errEff == nil {
				out[entry.Key][lv] = eff
			}
		}
	}
	return out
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
	viewIntent := intent
	// IntentVersion 仅用于本地持久化格式版本识别，不进入对外 intent JSON 契约。
	viewIntent.IntentVersion = 0
	viewIntent.Enabled = map[string]bool{}
	for k, v := range intent.Enabled {
		viewIntent.Enabled[k] = v
	}
	viewIntent.Params = copyIntentParamsMap(intent.Params)
	normalizeScenarioLevelParamOverrides(&viewIntent)
	fillScenarioDisplayDefaultLists(&viewIntent)
	virtualPatchAvailable := RulePackFeatureEnabled()
	if !virtualPatchAvailable {
		viewIntent.Enabled[models.SecurityScenarioVirtualPatch] = false
	}
	strength, err := SecurityScenarioResolveStrength(intent)
	if err != nil {
		return nil, err
	}
	effective := scenarioEffectiveEnabled(intent)

	catalog := make([]SecurityScenarioCatalogItem, 0, len(securityScenarioCatalog))
	for _, entry := range securityScenarioCatalog {
		produces := append([]string{}, entry.Produces...)
		settings := append([]string{}, entry.Settings...)
		defParams, hasDef := SecurityScenarioDefaultParams(entry.Key)
		if !hasDef || len(defParams) == 0 {
			defParams = json.RawMessage("{}")
		}
		catalog = append(catalog, SecurityScenarioCatalogItem{
			Key: entry.Key, Tab: entry.Tab, DefaultOn: entry.DefaultOn, HasCard: entry.HasCard, GlobalOnly: entry.GlobalOnly,
			Produces: produces, Settings: settings, SharesPolicyWith: entry.SharesPolicyWith,
			SupportsTCP:      entry.SupportsTCP,
			HasStrength:      entry.HasStrength,
			HasMode:          entry.HasMode,
			HasTriggerAction: entry.HasTriggerAction,
			DefaultParams:    defParams,
			LevelParamKeys:   append([]string{}, entry.LevelParamKeys...),
		})
		if entry.Key == models.SecurityScenarioFalsePositive {
			catalog[len(catalog)-1].FalsePositiveCategories = SecurityScenarioFalsePositiveCategories()
		}
		if entry.Key == models.SecurityScenarioSensitiveFiles {
			catalog[len(catalog)-1].SensitiveFileCategories = SecurityScenarioSensitiveFileCategories()
		}
	}

	excluded := scopeExcludedSet(intent)
	inScope := make([]*scenarioSite, 0, len(state.sites))
	for i := range state.sites {
		if !excluded[state.sites[i].CaddyID] {
			inScope = append(inScope, &state.sites[i])
		}
	}

	blockPages, blockPagesErr := loadScenarioBlockPages()
	if blockPagesErr != nil {
		return nil, blockPagesErr
	}
	panelGuard, panelGuardErr := loadScenarioPanelGuard()
	if panelGuardErr != nil {
		panelGuard = nil
	}
	threatListOptions := ScenarioThreatIntelListOptions()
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
		status.Available = true
		if key == models.SecurityScenarioVirtualPatch && !virtualPatchAvailable {
			status.Available = false
			status.UnavailableReason = "pro_required"
		}
		status.ParamsCustomized = scenarioParamsCustomized(viewIntent, key)
		// Customized 保留托管行/参数综合标记供外部覆盖治理消费；前端卡片「自定义」标签读 ParamsCustomized（可逆、随参数恢复）。
		status.Customized = scenarioCustomizedFromFacts(state, key) || status.ParamsCustomized
		if key == models.SecurityScenarioThreatIntel {
			status.BlacklistListID = lookupIPListIDByName(db.DefaultManualBlacklistListSeedName)
		}
		if key == models.SecurityScenarioTrustSources {
			status.TrustEntryCount = loadListEntryCountByName(db.DefaultTrustListSeedName)
		} else if key == models.SecurityScenarioTrustedProxy {
			status.TrustEntryCount = loadListEntryCountByName(db.DefaultTrustedProxyListSeedName)
		}
		status.CurrentParams = json.RawMessage("{}")
		if key == models.SecurityScenarioDataLeak || key == models.SecurityScenarioTrustedProxy || key == models.SecurityScenarioAdminProtect {
			status.CurrentParams = scenarioCurrentDefaultsJSON(key, viewIntent, panelGuard)
		}
		status.ScaleEffective = scenarioScaleEffectiveItems(intent, key)
		if key == models.SecurityScenarioResponseHeaders {
			status.HeadersEffective = scenarioHeadersEffectiveJSON(viewIntent)
		}
		if blockPages != nil {
			status.BlockPage = scenarioBlockPageEffectiveJSON(key, intent, state, blockPages)
		}
		if key == models.SecurityScenarioAdminProtect && panelGuard != nil {
			status.PanelGuard = *panelGuard
		}
		if key == models.SecurityScenarioThreatIntel {
			status.ThreatLists = threatListOptions
		}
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
		est := state.siteEstimate(site.CaddyID)
		scale, source, rps, err := scenarioSiteScale(site, intent, est)
		if err != nil {
			return nil, err
		}
		estimatedScale := est.Scale
		view := SecurityScenarioSiteView{
			SiteID: site.ID, CaddyID: site.CaddyID, Name: site.Name,
			Protocol: site.Protocol, Domain: site.Domain,
			Scale: scale, ScaleSource: source, EstimatedScale: estimatedScale,
			RequestsPerSecond: rps, Requests7D: est.Requests7D,
			StatsAvailable: est.Available, EstimateMethod: est.Method, Enabled: site.Enabled,
			Bound: map[string]bool{}, Unsupported: []string{}, EnableTLS: site.EnableTLS,
		}
		headersHSTS := scenarioResponseHeadersEnablesHSTS(intent)
		for _, entry := range securityScenarioCatalog {
			key := entry.Key
			bound := state.scenarioBoundOnSite(site, key)
			if bound {
				view.Bound[key] = true
				view.ProtectedCount++
			} else {
				view.Bound[key] = false
			}
			if (scenarioSiteIsTCP(&site) && !entry.SupportsTCP) || (key == models.SecurityScenarioResponseHeaders && !site.EnableTLS && headersHSTS) {
				view.Unsupported = append(view.Unsupported, key)
			}
		}
		sites = append(sites, view)
	}

	return &SecurityScenarioView{
		AutotuneAllowed: entitlement.FeatureEnabled(entitlement.FeatureTrafficAutotune),
		NodeCount:       scenarioClusterNodeCount(),
		Catalog:         catalog,
		Intent:          viewIntent,
		LevelDefaults:   scenarioLevelDefaultsByLevel(viewIntent),
		HSTSMaxAgeOptions: []SecurityScenarioHSTSMaxAgeOption{
			{Days: 7, Seconds: 604800}, {Days: 30, Seconds: 2592000}, {Days: 90, Seconds: 7776000},
			{Days: 180, Seconds: 15552000}, {Days: 365, Seconds: 31536000}, {Days: 730, Seconds: 63072000},
		},
		Strength:       scenarioStrengthItem(strength),
		StrengthLevels: securityScenarioStrengthLevels(),
		Scales:         securityScenarioScaleItems(),
		Scenarios:      scenarios,
		Sites:          sites,
		Conflicts:      buildScenarioConflicts(state, inScope, intent, effective),
	}, nil
}

// fillScenarioDisplayDefaultLists 视图展示投影：csrf/hotlink/loginProtect 三处列表键在模板中
// 空集或未设都回落默认全集（8A 语义），因此下发给弹框初值与卡片摘要的 view.Intent.Params 同步补齐
// 默认列表，保证 UI 显示的清单与引擎实际保护清单一致；非空显式值原样保留，不影响 LevelParamKeys 自定义判定。
func fillScenarioDisplayDefaultLists(viewIntent *models.SecurityScenarioIntent) {
	if viewIntent == nil || viewIntent.Params == nil {
		return
	}
	for _, spec := range []struct{ key, field string }{
		{models.SecurityScenarioCSRF, "methods"},
		{models.SecurityScenarioHotlink, "protected_extensions"},
		{models.SecurityScenarioLoginProtect, "login_paths"},
	} {
		rawDef, ok := SecurityScenarioDefaultParams(spec.key)
		if !ok {
			continue
		}
		var defMap map[string]json.RawMessage
		if json.Unmarshal(rawDef, &defMap) != nil || len(defMap[spec.field]) == 0 {
			continue
		}
		m := map[string]json.RawMessage{}
		if raw, okP := viewIntent.Params[spec.key]; okP && len(raw) > 0 {
			_ = json.Unmarshal(raw, &m)
		}
		needDefault := true
		if rawF, hasF := m[spec.field]; hasF && len(rawF) > 0 && string(rawF) != "null" {
			var arr []string
			if json.Unmarshal(rawF, &arr) == nil && len(arr) > 0 {
				needDefault = false
			}
		}
		if needDefault {
			m[spec.field] = append(json.RawMessage(nil), defMap[spec.field]...)
			if b, errM := json.Marshal(m); errM == nil {
				viewIntent.Params[spec.key] = b
			}
		}
	}
}

// scenarioCurrentDefaultsJSON 依赖全局现状的当前值（与 default_params 分开：default_params 是静态目录源）。
func scenarioCurrentDefaultsJSON(key string, intent models.SecurityScenarioIntent, panelGuard *SecurityScenarioPanelGuardFacts) json.RawMessage {
	m := map[string]any{}
	if db.DB != nil {
		if key == models.SecurityScenarioDataLeak {
			var hideTokens int
			_ = db.DB.QueryRow(`SELECT COALESCE(server_tokens_hidden,0) FROM global_config WHERE id=1`).Scan(&hideTokens)
			hideVal := hideTokens == 1
			if v, okV := scenarioServerTokensParam(intent); okV {
				hideVal = v
			}
			m["hide_server_tokens"] = hideVal
		}
		if key == models.SecurityScenarioTrustedProxy {
			var tpStrict int
			var tpHeaders string
			_ = db.DB.QueryRow(`SELECT COALESCE(trusted_proxy_strict,1), COALESCE(trusted_proxy_headers,'[]') FROM global_config WHERE id=1`).Scan(&tpStrict, &tpHeaders)
			m["strict"] = tpStrict == 1
			var hs []string
			if json.Unmarshal([]byte(tpHeaders), &hs) == nil {
				m["tp_headers"] = hs
			}
		}
	}
	if key == models.SecurityScenarioAdminProtect {
		mw, ml := false, false
		if panelGuard != nil {
			mw, ml = panelGuard.MFAWriteGuard, panelGuard.MFALockoutEnabled
		}
		if raw, ok := intent.Params[models.SecurityScenarioAdminProtect]; ok && len(raw) > 0 {
			var p struct {
				MFAWriteGuard     *bool `json:"mfa_write_guard"`
				MFALockoutEnabled *bool `json:"mfa_lockout_enabled"`
			}
			if json.Unmarshal(raw, &p) == nil {
				if p.MFAWriteGuard != nil {
					mw = *p.MFAWriteGuard
				}
				if p.MFALockoutEnabled != nil {
					ml = *p.MFALockoutEnabled
				}
			}
		}
		m["mfa_write_guard"] = mw
		m["mfa_lockout_enabled"] = ml
	}
	b, _ := json.Marshal(m)
	return b
}

func loadListEntryCountByName(listName string) int {
	if db.DB == nil {
		return 0
	}
	var entries string
	if err := db.DB.QueryRow(`SELECT COALESCE(entries,'[]') FROM security_ip_lists WHERE name=? ORDER BY id ASC LIMIT 1`, listName).Scan(&entries); err != nil {
		return 0
	}
	var list []json.RawMessage
	if json.Unmarshal([]byte(entries), &list) != nil {
		return 0
	}
	return len(list)
}

// SecurityScenarioHSTSMaxAgeOption HSTS 有效期候选（秒值后端算好，前端零换算）。
type SecurityScenarioHSTSMaxAgeOption struct {
	Days    int `json:"days"`
	Seconds int `json:"seconds"`
}
