package services

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"sync"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
)

// 人机验证配置装配（阶段 3，2026-11-12）：
//   - 策略级：模式/方式/有效期/豁免（human_verify_* 列）
//   - CC 检测阈值：global_config（自动封禁同族），渲染期一次读取
//   - cookie 签名密钥：global_config.human_secret 启动期播种（db.Initialize，
//     32 字节 hex，仅空值写）；渲染事务内只读。空值惰性兼容仅为带外清库兜底。

// CCConfig 自动封禁 CC 检测配置（global_config 同族）。CC「封禁」响应退役
// （2026-11-13）：CC 统一走挑战页，封禁由自动封禁管线承载。
type CCConfig struct {
	Enabled         bool `json:"enabled"`
	RPSLimit        int  `json:"rps_limit"`
	WindowSec       int  `json:"window_sec"`
	Ratio4xx        int  `json:"ratio_4xx"`
	SessionAnomaly  bool `json:"session_anomaly"`
	SessionUAThresh int  `json:"session_ua_threshold"`
	// 样本下限（4xx 比例与会话异常共用的窗口最小请求数）与 4xx 次数阈值
	// （0=关；次数触发独立于比例、不受下限与稀释约束）。
	MinRequests int `json:"min_requests"`
	Count4xx    int `json:"4xx_count"`
	// 触发动作三态（challenge 默认/queue 等待页/reject 429）+ 排队等待秒数。
	TriggerAction string `json:"trigger_action"`
	QueueWaitSec  int    `json:"queue_wait_sec"`
	// 场景防护（批次 A）：CC 路径规则数组与等待室配置，原样透传 lb_human
	//（形状由引擎模块校验）；合并口径与阈值一致——取首个启用 CC 检测的策略。
	PathRules   json.RawMessage `json:"-"`
	QueueConfig json.RawMessage `json:"-"`
}

// loadCCConfig CC 检测配置=策略合并（2026-11-12 约定：阈值在策略配置，
// 自动封禁引用策略——全局不再持有阈值，消除双份配置）。取首个启用 CC 检测的
// 策略的阈值（多条启用策略时按绑定序首条；与 humanPolicyMerged 同优先级）。
//
// 路径规则（cc_path_rules）与等待室（queue_config）是各自独立的场景：各取
// 绑定序上第一条带非空配置的策略，不随 CC 检测开关取舍——引擎对二者的判定
// 不依赖 cc_enabled，只开登录防爆破或等待室、没开 CC 流量防护的站点必须生效。
//
// 无启用策略时的回退值必须绑定 db.Default* 治理常量（db 包单源）：
// 私抄字面量会在 DDL/启动回填默认值调整后静默分叉（本文件此前写死
// 40/10/70/5）。策略列读侧 COALESCE 默认值见 securityPolicyRowColumns，
// 同批绑定同一组常量。
func loadCCConfig(policies []*models.SecurityPolicy) CCConfig {
	cfg := CCConfig{
		RPSLimit:        db.DefaultCCRPSLimit,
		WindowSec:       db.DefaultCCRPSWindow,
		Ratio4xx:        db.DefaultCC4xxRatio,
		MinRequests:     db.DefaultCCMinRequests,
		Count4xx:        db.DefaultCC4xxCount,
		SessionUAThresh: db.DefaultCCSessionUAThreshold,
		PathRules:       json.RawMessage("[]"),
		QueueConfig:     json.RawMessage("{}"),
	}
	for _, p := range policies {
		if p == nil || !scenePayloadPresent(p.CCPathRules, "[]") {
			continue
		}
		cfg.PathRules = p.CCPathRules
		break
	}
	for _, p := range policies {
		if p == nil || !scenePayloadPresent(p.QueueConfig, "{}") {
			continue
		}
		cfg.QueueConfig = p.QueueConfig
		break
	}
	for _, p := range policies {
		if p == nil || !p.CCDetectEnabled {
			continue
		}
		cfg.Enabled = true
		cfg.RPSLimit = p.CCRPSLimit
		cfg.MinRequests = p.CCMinRequests
		cfg.Count4xx = p.CC4xxCount
		cfg.WindowSec = p.CCRPSWindow
		cfg.Ratio4xx = p.CC4xxRatio
		cfg.SessionAnomaly = p.CCSessionAnomaly
		cfg.SessionUAThresh = p.CCSessionUAThreshold
		cfg.TriggerAction = p.CCTriggerAction
		cfg.QueueWaitSec = p.CCQueueWaitSec
		return cfg
	}
	return cfg
}

// scenePayloadPresent 场景配置列是否带实际内容：nil / 空串 / 空数组 / 空对象
// （写侧归一后的列默认值）都算没带，发射面保留列默认、不出现 null。
func scenePayloadPresent(raw json.RawMessage, empty string) bool {
	if len(raw) == 0 {
		return false
	}
	var compact bytes.Buffer
	if json.Compact(&compact, raw) != nil {
		return true
	}
	return compact.String() != empty
}

// humanSecret cookie 签名密钥（惰性生成+缓存；global_config.human_secret）。
var (
	humanSecretMu    sync.Mutex
	humanSecretCache string
)

// resetHumanSecretCache 强制下次渲染重新读取密钥（集群 apply / 备份导入
// 写入新密钥后调用），使运行配置与库值收敛、从节点与主端共用同一密钥。
func resetHumanSecretCache() {
	humanSecretMu.Lock()
	humanSecretCache = ""
	humanSecretMu.Unlock()
}

// ResetHumanSecretCache 是 resetHumanSecretCache 的导出入口，供导入面
// （handlers/config_backup.go 导入提交后收敛处）消费：备份导入改写
// human_secret 后必须失效缓存，否则运行 Caddy 的 lb_human.secret 与库分叉
// 至重启。集群 apply 链在包内直接调用 resetHumanSecretCache。
func ResetHumanSecretCache() { resetHumanSecretCache() }

// getHumanSecret 读取 cookie 签名密钥（启动期已由 db.Initialize 播种，
// 正常路径只读）。空值惰性生成仅为带外清库兼容：写失败必须 warn 留痕——
// 密钥仅存进程内存意味着重启后 cookie 全失效，不得静默。
func getHumanSecret() string {
	humanSecretMu.Lock()
	defer humanSecretMu.Unlock()
	if humanSecretCache != "" {
		return humanSecretCache
	}
	if db.DB == nil {
		return ""
	}
	var secret string
	if err := db.DB.QueryRow(`SELECT COALESCE(human_secret,'') FROM global_config WHERE id=1`).Scan(&secret); err != nil {
		return ""
	}
	if secret == "" {
		raw := make([]byte, 32)
		if _, err := rand.Read(raw); err != nil {
			return ""
		}
		secret = hex.EncodeToString(raw)
		if _, err := db.DB.Exec(`UPDATE global_config SET human_secret=? WHERE id=1`, secret); err != nil {
			Logf("warn", "人机验证：cookie 签名密钥落库失败（密钥仅存进程内存，重启后已签发 cookie 将全部失效）：%v", err)
		}
	}
	humanSecretCache = secret
	return secret
}

// humanTopPolicy 选取最高优先级的人机验证策略：force > auto（首个 force
// 优先；无 force 时首个 auto）。merged 配置与挑战页选取共用本判定——
// 绑定序在前的 auto 策略不得遮蔽 force 策略（页与 mode 分叉）。
// 无任何 force/auto 策略时返回 nil。
func humanTopPolicy(policies []*models.SecurityPolicy) *models.SecurityPolicy {
	var top *models.SecurityPolicy
	for _, p := range policies {
		if p == nil {
			continue
		}
		if p.HumanVerifyMode == "force" {
			if top == nil || top.HumanVerifyMode != "force" {
				top = p
			}
		} else if p.HumanVerifyMode == "auto" && top == nil {
			top = p
		}
	}
	return top
}

// humanPolicyMerged 合并策略人机验证配置：force > auto 优先级（任一 force 策略
// 即 force）；方式/有效期/豁免取最高优先级策略的值，豁免路径/IP 取并集。
func humanPolicyMerged(policies []*models.SecurityPolicy) (mode, typ string, ttl int, exemptPaths []string) {
	mode = "off"
	top := humanTopPolicy(policies)
	if top != nil {
		mode = top.HumanVerifyMode
	}
	if top == nil {
		return
	}
	typ = top.HumanVerifyType
	if typ == "" {
		// 类型②省略型（空=未配置）：DB DEFAULT 单源，回退绑定治理常量，
		// 私抄字面量会在默认值调整后与创建侧静默分叉（与 loadCCConfig 同族）。
		typ = db.DefaultHumanVerifyType
	}
	ttl = top.HumanVerifyTTL
	if ttl <= 0 {
		ttl = db.DefaultHumanVerifyTTL
	}
	// 豁免面只保留路径前缀：IP 级放行唯一入口=阶段 0 信任名单（命中跳过整条
	// 安全链），单列一种"只跳挑战"的 IP 豁免面会与信任名单形成两套口径
	// （2026-11-12 约定退役 human_exempt_ips）。
	pathSet := map[string]struct{}{}
	for _, p := range policies {
		if p == nil {
			continue
		}
		var paths []string
		_ = json.Unmarshal(p.HumanExemptPaths, &paths)
		for _, v := range paths {
			if v != "" {
				pathSet[v] = struct{}{}
			}
		}
	}
	for v := range pathSet {
		exemptPaths = append(exemptPaths, v)
	}
	// map 迭代序不确定 → 渲染字节漂移会让 errSameConfig 同字节短路失效，
	// autoban 投影热路径回退全量重载；排序后同配置渲染恒同字节。
	sort.Strings(exemptPaths)
	return
}

// 内置人机验证页 id（2026-11-13 约定：滑块/JS 各一页，命名统一）：
// 策略未显式配挑战页时，按验证方式选对应内置页——JS 用 JS 页，否则用滑块页。
const (
	builtinHumanVerifyPageID   = 9005 // 滑块人机验证页面
	builtinHumanJSVerifyPageID = 9006 // JS 人机验证页面
	builtinQueueWaitPageID     = 9007 // 限流排队等待页（CC 动作 queue 默认）
	builtinRateLimitPageID     = 9001 // 限流拦截页面（CC 动作 reject 默认）
)

// humanChallengeEnabled 判断策略链是否启用人机挑战（force/auto 任一，CC 检测
// 开关不是门：始终验证同样需要拦截页）。
func humanChallengeEnabled(policies []*models.SecurityPolicy) bool {
	mode, _, _, _ := humanPolicyMerged(policies)
	return mode != "off"
}

// humanChallengeFallbackPage 返回人机挑战的默认内置页内容（按合并模式、
// CC 触发动作与验证方式选页）：force 恒按验证方式选 9005/9006（CC 动作不
// 参与——强制验证的请求必须拿到可完成验证的挑战页，排队/拒绝页没有验证
// 组件会让 force 验证死路）；auto 按 CC 动作 queue→9007 等待页、reject→
// 9001 拒绝页、challenge→按验证方式 9005/9006；非挑战或页面缺失时返回空
// （调用方回退 lbhuman 内置生成页）。
func humanChallengeFallbackPage(ctx *securityPolicyContext, policies []*models.SecurityPolicy) (string, string) {
	if ctx == nil || !humanChallengeEnabled(policies) {
		return "", ""
	}
	mode, typ, _, _ := humanPolicyMerged(policies)
	pageID := builtinHumanVerifyPageID
	if typ == "js" {
		pageID = builtinHumanJSVerifyPageID
	}
	if mode != "force" {
		switch cc := loadCCConfig(policies); cc.TriggerAction {
		case "queue":
			pageID = builtinQueueWaitPageID
		case "reject":
			pageID = builtinRateLimitPageID
		}
	}
	return ctx.blockPageByID[pageID], ctx.blockPageTypeByID[pageID]
}

// projectManagedCCPoliciesForSite 托管 CC 家族策略行在渲染到具体站点时按「全局开关叠站点覆盖」
// 投影阈值判据：共享策略行上的列是全局合并值，若站点只关卡 1 或只关卡 2，直接沿用行上列会让
// 被关闭那张卡的判据在该站点复活。仅投影托管行（ManagedHash 非空且 ScenarioKey=cc），
// 用户自建策略原样保留；返回新切片与新行副本，不改共享缓存策略对象。
func projectManagedCCPoliciesForSite(ruleCaddyID string, policies []*models.SecurityPolicy) []*models.SecurityPolicy {
	if len(policies) == 0 || db.DB == nil {
		return policies
	}
	// securityPolicyRowColumns 不含 scenario_key/managed_hash 列，托管 CC 行按库中 scenario_key 的 ID 集合识别。
	managedIDs := map[int]bool{}
	idRows, qErr := db.DB.Query(`SELECT id FROM security_policies WHERE COALESCE(scenario_key,'') = ?`, models.SecurityScenarioCC)
	if qErr != nil {
		return policies
	}
	for idRows.Next() {
		var id int
		if idRows.Scan(&id) == nil {
			managedIDs[id] = true
		}
	}
	idRows.Close()
	hasManagedCC := false
	for _, p := range policies {
		if p != nil && managedIDs[p.ID] {
			hasManagedCC = true
			break
		}
	}
	if !hasManagedCC {
		return policies
	}
	intent, err := LoadSecurityScenarioIntent()
	if err != nil {
		return policies
	}
	anom, errAnom := scenarioAnomalyCardParams(intent)
	if errAnom != nil {
		return policies
	}
	observation := scenarioObservationModeFor(intent, models.SecurityScenarioCC)
	out := make([]*models.SecurityPolicy, len(policies))
	for i, p := range policies {
		out[i] = p
		if p == nil || !managedIDs[p.ID] {
			continue
		}
		global := scenarioEffectiveEnabled(intent)
		if intent.Enabled != nil {
			if _, ok := intent.Enabled[models.SecurityScenarioCC]; !ok {
				global[models.SecurityScenarioCC] = p.CCRPSLimit > 0
			}
			if _, ok := intent.Enabled[models.SecurityScenarioErrorRateLimit]; !ok {
				global[models.SecurityScenarioErrorRateLimit] = p.CC4xxRatio > 0 || p.CC4xxCount > 0 || p.CCSessionAnomaly
			}
		}
		siteEff := scenarioSiteEnabledFor(intent, ruleCaddyID, global)
		cp := *p
		projectScenarioCCRowChecks(&cp, siteEff[models.SecurityScenarioCC], siteEff[models.SecurityScenarioErrorRateLimit], observation, anom)
		out[i] = &cp
	}
	return out
}

// buildHumanHandler 阶段 3 人机验证 handler 渲染：有任一策略启用人机验证
// （mode != off）即注入；CC 检测阈值随配置下发（auto 模式插件内判定）。
// CC「封禁」响应退役（2026-11-13）：不再下发 cc_response/ban_*。challengePage
// 变参只消费首元素（挑战页 HTML）；后续元素（历史调用方携带的页内容类型）
// 有意忽略——挑战页响应恒 text/html 契约，内容类型不参与渲染。
func buildHumanHandler(ruleCaddyID string, policies []*models.SecurityPolicy, challengePage ...string) map[string]interface{} {
	policies = projectManagedCCPoliciesForSite(ruleCaddyID, policies)
	mode, typ, ttl, exemptPaths := humanPolicyMerged(policies)
	if mode == "off" {
		// cc_detect_enabled=true 而 human_verify_mode=off（仅 API/MCP/导入可造；
		// 界面归一恒成对）时 CC 检测运行在 lb_human 内、无载体即静默失效，而
		// 模拟面板与处理流程仍按 cc_detect_enabled 显示 CC 阶段——渲染侧 warn
		// 留痕（点名规则与策略；60s 限流与同族渲染守卫一致），不无声吞掉
		// 「面板宣称与引擎产物分叉」的形态。lb_human 仍不发射（human off 语义
		// 不变；面板口径由模拟/流程展示侧同门收敛）。
		for _, p := range policies {
			if p == nil || !p.CCDetectEnabled {
				continue
			}
			if msg := fmt.Sprintf("人机验证：规则 %s 的策略 %q（#%d）cc_detect_enabled=true 而 human_verify_mode=off——CC 检测无 lb_human 载体，CC 防护静默失效", ruleCaddyID, p.Name, p.ID); auditFailureShouldLog(msg) {
				Logf("warn", "%s", msg)
			}
		}
		return nil
	}
	secret := getHumanSecret()
	if secret == "" {
		Logf("warn", "人机验证：cookie 签名密钥不可用，规则 %s 跳过 lb_human 渲染（检查 global_config.human_secret）", ruleCaddyID)
		return nil
	}
	cc := loadCCConfig(policies)
	challengeHTML := ""
	if len(challengePage) > 0 {
		challengeHTML = challengePage[0]
	}
	cfg := map[string]interface{}{
		"handler":             "lb_human",
		"mode":                mode,
		"type":                typ,
		"ttl":                 ttl,
		"secret":              secret,
		"cc_enabled":          cc.Enabled,
		"cc_rps_limit":        cc.RPSLimit,
		"cc_window_sec":       cc.WindowSec,
		"cc_4xx_ratio":        cc.Ratio4xx,
		"cc_min_requests":     cc.MinRequests,
		"cc_4xx_count":        cc.Count4xx,
		"cc_session":          cc.SessionAnomaly,
		"cc_session_ua":       cc.SessionUAThresh,
		"cc_trigger_action":   cc.TriggerAction,
		"cc_queue_wait_sec":   cc.QueueWaitSec,
		"cc_path_rules":       cc.PathRules,
		"queue_config":        cc.QueueConfig,
		"challenge_page_html": challengeHTML,
		"exempt_paths":        exemptPaths,
		"rule_id":             ruleCaddyID,
	}
	return cfg
}
