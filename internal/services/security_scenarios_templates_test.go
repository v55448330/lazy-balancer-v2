package services

// 模板层测试：每场景落地形态（与现有默认策略种子的差异只在要求范围内）、
// 强度/规模联动、托管哈希与已自定义判定、敏感文件/防盗链/CSRF 的命中形态。
import (
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
)

func defaultIntent() models.SecurityScenarioIntent {
	return models.DefaultSecurityScenarioIntent()
}

// TestSecurityScenarioTemplatesWebAttackMatchesSeedShape：WAF 请求防护种子形态，
// 差异只在要求范围（规则组留空=方向全集、crs_direction=request、阈值随强度）。
func TestSecurityScenarioTemplatesWebAttackMatchesSeedShape(t *testing.T) {
	policies, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioWebAttack, defaultIntent())
	if err != nil {
		t.Fatalf("webAttack 模板构建失败: %v", err)
	}
	if len(policies) != 1 {
		t.Fatalf("webAttack 应产出 1 条策略, got %d", len(policies))
	}
	p := policies[0]
	if p.Name != db.SecurityScenarioPolicyNameWebAttack {
		t.Fatalf("名称=%q, want %q", p.Name, db.SecurityScenarioPolicyNameWebAttack)
	}
	if p.PolicyType != models.PolicyTypeStage3 {
		t.Fatalf("类型=%q, want stage3", p.PolicyType)
	}
	if p.Mode != models.SecurityScenarioModeBlocking {
		t.Fatalf("模式=%q, want blocking", p.Mode)
	}
	if p.AnomalyThreshold != 5 {
		t.Fatalf("阈值=%d, want 5（标准档）", p.AnomalyThreshold)
	}
	if string(p.CRSRuleGroups) != "[]" {
		t.Fatalf("规则组应留空（方向全集）: %s", p.CRSRuleGroups)
	}
	if p.CRSDirection != models.CRSDirectionRequest {
		t.Fatalf("方向=%q, want request", p.CRSDirection)
	}
	if p.WAFCheckResponse || p.LogRequestBody {
		t.Fatalf("响应检查与请求体记录应关闭")
	}
	if p.BlockPageID != models.BlockPageDefaultID {
		t.Fatalf("拦截页=%d, want 默认页", p.BlockPageID)
	}
	// 缺键场景按目录 DefaultOn 承接：误报优化缺省开 → 恰好两条 FP 排除。
	fpOnly := map[string]bool{}
	for _, e := range ParseCRSExcludedRules(string(p.CRSExcludedRules)) {
		fpOnly[e.Target] = true
	}
	if len(fpOnly) != 2 || !fpOnly["920273"] || !fpOnly["942431"] {
		t.Fatalf("标准档缺键应只含误报优化两条排除: %v", fpOnly)
	}
	if !p.Enabled {
		t.Fatalf("模板默认启用")
	}
}

// TestSecurityScenarioTemplatesWebAttackStrengthExclusions：宽松/偏宽档的组排除，
// 分组依据=面板规则组分类（services.CategorizeCRSFile 稳定码）。
func TestSecurityScenarioTemplatesWebAttackStrengthExclusions(t *testing.T) {
	intent := defaultIntent()
	intent.Strength = models.SecurityScenarioStrengthRelaxed
	policies, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioWebAttack, intent)
	if err != nil {
		t.Fatalf("构建失败: %v", err)
	}
	entries := ParseCRSExcludedRules(string(policies[0].CRSExcludedRules))
	excluded := map[string]bool{}
	for _, e := range entries {
		excluded[e.Target] = true
		if e.Scope != "all" {
			t.Fatalf("组排除应为全量作用域: %+v", e)
		}
	}
	// 注入与命令执行类（rce 932 / sqli 942 / xss 941 / genericAttacks 934）保留。
	for _, keep := range []string{"32", "42", "41", "34"} {
		if excluded[keep] {
			t.Fatalf("宽松档不应排除组 %s", keep)
		}
	}
	// 其余请求方向组（种子 15 组全集）全部排除。
	for _, drop := range []string{"05", "11", "13", "20", "21", "22", "30", "31", "33", "43", "44"} {
		if !excluded[drop] {
			t.Fatalf("宽松档应排除组 %s", drop)
		}
	}

	intent.Strength = models.SecurityScenarioStrengthLenient
	policies, _ = SecurityScenarioPolicyTemplates(models.SecurityScenarioWebAttack, intent)
	entries = ParseCRSExcludedRules(string(policies[0].CRSExcludedRules))
	excluded = map[string]bool{}
	for _, e := range entries {
		excluded[e.Target] = true
	}
	for _, keep := range []string{"32", "42", "41", "34", "20", "21", "11", "13"} {
		if excluded[keep] {
			t.Fatalf("偏宽档不应排除协议与注入类组 %s", keep)
		}
	}
	for _, drop := range []string{"05", "22", "30", "31", "33", "43", "44"} {
		if !excluded[drop] {
			t.Fatalf("偏宽档应排除组 %s", drop)
		}
	}

	// 阈值随档位。
	intent.Strength = models.SecurityScenarioStrengthTightest
	policies, _ = SecurityScenarioPolicyTemplates(models.SecurityScenarioWebAttack, intent)
	if policies[0].AnomalyThreshold != 1 {
		t.Fatalf("严格档阈值=%d, want 1", policies[0].AnomalyThreshold)
	}
}

// TestSecurityScenarioTemplatesFalsePositiveExclusions：误报优化写进 webAttack 的
// 规则排除（920273 / 942431），与强度组排除共存。
func TestSecurityScenarioTemplatesFalsePositiveExclusions(t *testing.T) {
	intent := defaultIntent()
	intent.Strength = models.SecurityScenarioStrengthRelaxed
	intent.Enabled[models.SecurityScenarioFalsePositive] = true
	policies, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioWebAttack, intent)
	if err != nil {
		t.Fatalf("构建失败: %v", err)
	}
	entries := ParseCRSExcludedRules(string(policies[0].CRSExcludedRules))
	ruleTargets := map[string]bool{}
	for _, e := range entries {
		if IsCRSRuleIDTarget(e.Target) {
			ruleTargets[e.Target] = true
		}
	}
	if !ruleTargets["920273"] || !ruleTargets["942431"] {
		t.Fatalf("误报排除缺失: %+v", entries)
	}
	// 关闭时不出现。
	intent.Enabled[models.SecurityScenarioFalsePositive] = false
	policies, _ = SecurityScenarioPolicyTemplates(models.SecurityScenarioWebAttack, intent)
	for _, e := range ParseCRSExcludedRules(string(policies[0].CRSExcludedRules)) {
		if e.Target == "920273" || e.Target == "942431" {
			t.Fatalf("误报优化关闭时不应携带规则排除")
		}
	}
}

// TestSecurityScenarioTemplatesDataLeak：只出响应方向 WAF 一条——响应安全头已是独立场景，
// 不再寄生在这里。
func TestSecurityScenarioTemplatesDataLeak(t *testing.T) {
	policies, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioDataLeak, defaultIntent())
	if err != nil {
		t.Fatalf("dataLeak 模板构建失败: %v", err)
	}
	if len(policies) != 1 {
		t.Fatalf("dataLeak 应只产出 1 条策略（响应 WAF），got %d", len(policies))
	}
	waf := policies[0]
	if waf.Name != db.SecurityScenarioPolicyNameDataLeakWAFResponse {
		t.Fatalf("名称不符: %q", waf.Name)
	}
	if waf.CRSDirection != models.CRSDirectionResponse || string(waf.CRSRuleGroups) != "[]" {
		t.Fatalf("响应 WAF 应为响应方向全集: dir=%s groups=%s", waf.CRSDirection, waf.CRSRuleGroups)
	}
	if !waf.WAFCheckResponse || waf.Mode != models.SecurityScenarioModeBlocking {
		t.Fatalf("响应 WAF 应开启响应检查且为阻断: %+v", waf)
	}
}

// TestSecurityScenarioTemplatesSensitiveFiles：一条 custom_only 策略内嵌一条拦截规则。
func TestSecurityScenarioTemplatesSensitiveFiles(t *testing.T) {
	policies, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioSensitiveFiles, defaultIntent())
	if err != nil {
		t.Fatalf("sensitiveFiles 模板构建失败: %v", err)
	}
	if len(policies) != 1 {
		t.Fatalf("应产出 1 条策略")
	}
	p := policies[0]
	if p.Mode != "custom_only" || p.PolicyType != models.PolicyTypeStage3 {
		t.Fatalf("自定义规则策略应为 custom_only/stage3: mode=%s type=%s", p.Mode, p.PolicyType)
	}
	rules := parseEmbeddedRules(t, p.CustomRules)
	if len(rules) != 1 || rules[0].Action != "block" {
		t.Fatalf("敏感文件规则形态不符: %+v", rules)
	}
	if len(rules[0].Conditions) != 1 || rules[0].Conditions[0].Target != "uri" || rules[0].Conditions[0].Operator != "regex" {
		t.Fatalf("敏感文件条件形态不符: %+v", rules[0].Conditions)
	}
	if msg := conditionsEmissionIssue(rules[0].Conditions); msg != "" {
		t.Fatalf("敏感文件规则未过发射校验: %s", msg)
	}
}

// TestSecurityScenarioSensitiveFilePatternHits：清单每类至少一个命中与一个不命中。
func TestSecurityScenarioSensitiveFilePatternHits(t *testing.T) {
	pattern, err := scenarioSensitiveFilePattern(defaultIntent())
	if err != nil {
		t.Fatalf("pattern: %v", err)
	}
	re := regexp.MustCompile(pattern)
	cases := []struct {
		hit bool
		uri string
	}{
		// 版本控制目录
		{true, "/.git/config"},
		{true, "/site/.svn/entries"},
		{false, "/.gitignore"},
		{false, "/blog/page.html"},
		// 环境与密钥
		{true, "/.env"},
		{true, "/.env.local"},
		{true, "/.htpasswd"},
		{true, "/.ssh/authorized_keys"},
		{true, "/.aws/credentials"},
		{false, "/.envelope"},
		{false, "/.htaccess"},
		// 编辑器与系统文件
		{true, "/.idea/workspace.xml"},
		{true, "/.vscode/settings.json"},
		{true, "/.DS_Store"},
		{true, "/notes.swp"},
		{false, "/.ideavimrc"},
		{false, "/swapfile"},
		// 数据库与配置转储
		{true, "/dump.sql"},
		{true, "/app.conf.bak"},
		{true, "/page.old"},
		{true, "/x.orig"},
		{true, "/x.save"},
		{false, "/mysql"},
		{false, "/x.savepoint"},
		// 暴露的敏感入口
		{true, "/wp-config.php"},
		{true, "/phpinfo.php"},
		{true, "/server-status"},
		{true, "/actuator/health"},
		{true, "/WEB-INF/web.xml"},
		{true, "/META-INF/MANIFEST.MF"},
		{false, "/myactuator"},
		{false, "/server-statusx"},
		{false, "/index.php"},
	}
	for _, tc := range cases {
		if got := re.MatchString(tc.uri); got != tc.hit {
			t.Fatalf("敏感文件匹配 %q = %v, want %v", tc.uri, got, tc.hit)
		}
	}
	// 带查询串的形态（REQUEST_URI 含 query）。
	for _, uri := range []string{"/.env?x=1", "/dump.sql?id=1", "/.git/config?y=2"} {
		if !re.MatchString(uri) {
			t.Fatalf("带查询串应命中: %s", uri)
		}
	}
}

// TestSecurityScenarioTemplatesCCFamily：cc 出四条；家族其余场景只写规则不出独立策略。
func TestSecurityScenarioTemplatesCCFamily(t *testing.T) {
	policies, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioCC, defaultIntent())
	if err != nil {
		t.Fatalf("cc 模板构建失败: %v", err)
	}
	if len(policies) != 4 {
		t.Fatalf("cc 应产出 4 条（按规模）, got %d", len(policies))
	}
	for i, want := range []string{
		db.SecurityScenarioPolicyNameCC + db.SecurityScenarioPolicyNameCCScalePersonal,
		db.SecurityScenarioPolicyNameCC + db.SecurityScenarioPolicyNameCCScaleBusiness,
		db.SecurityScenarioPolicyNameCC + db.SecurityScenarioPolicyNameCCScaleHeavy,
		db.SecurityScenarioPolicyNameCC + db.SecurityScenarioPolicyNameCCScaleAPI,
	} {
		if policies[i].Name != want {
			t.Fatalf("第 %d 条名称=%q, want %q", i, policies[i].Name, want)
		}
	}
	// 基础 CC 防护种子形态：auto+滑块+检测开；速率按规模 RPS 基准，窗口/比例取强度档基准，UA/次数按规模加成系数缩放。
	wantRPS := []int{20, 40, 120, 100}
	wantUA := []int{4, 8, 16, 12}
	want4xxRatio := []int{80, 80, 80, 80}
	want4xxCount := []int{15, 30, 60, 45}
	for i, p := range policies {
		if p.PolicyType != models.PolicyTypeStage2 || p.Mode != "off" {
			t.Fatalf("CC 策略类型/模式不符: %+v", p)
		}
		if p.HumanVerifyMode != "auto" || p.HumanVerifyType != "slider" {
			t.Fatalf("CC 策略人机验证形态不符: %+v", p)
		}
		if !p.CCDetectEnabled || !p.CCSessionAnomaly {
			t.Fatalf("CC 检测与会话异常应启用: %+v", p)
		}
		if p.CCRPSLimit != wantRPS[i] || p.CCRPSWindow != 10 || p.CCSessionUAThreshold != wantUA[i] ||
			p.CC4xxRatio != want4xxRatio[i] || p.CC4xxCount != want4xxCount[i] {
			t.Fatalf("CC 阈值（规模基准）不符 [%d]: %+v", i, p)
		}
		if p.BlockPageID != models.BlockPageHumanSliderID {
			t.Fatalf("CC 拦截页应为人机验证滑块页: %d", p.BlockPageID)
		}
		if string(p.CCPathRules) != "[]" || string(p.QueueConfig) != "{}" {
			t.Fatalf("cc 基础模板不应携带路径规则/等待室: %s %s", p.CCPathRules, p.QueueConfig)
		}
	}

	// 强度乘子乘在 CC 阈值上：偏严 0.75 → business 40×0.75=30。
	intent := defaultIntent()
	intent.Strength = models.SecurityScenarioStrengthStrict
	strict, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioCC, intent)
	if err != nil {
		t.Fatalf("构建失败: %v", err)
	}
	if strict[1].CCRPSLimit != 30 {
		t.Fatalf("偏严档 business CC 阈值=%d, want 30", strict[1].CCRPSLimit)
	}
	// 触发动作设置项。
	intent = defaultIntent()
	intent.Params[models.SecurityScenarioCC] = json.RawMessage(`{"trigger_action":"reject"}`)
	withAction, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioCC, intent)
	if err != nil {
		t.Fatalf("构建失败: %v", err)
	}
	if withAction[0].CCTriggerAction != "reject" {
		t.Fatalf("触发动作设置未生效: %s", withAction[0].CCTriggerAction)
	}
	intent.Params[models.SecurityScenarioCC] = json.RawMessage(`{"trigger_action":"bogus"}`)
	if _, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioCC, intent); err == nil {
		t.Fatalf("非法触发动作应报错")
	}
}

// TestSecurityScenarioTemplatesCCFamilyRuleContributions：家族四场景的规则贡献形态
// （id 场景键前缀、值域符合写侧唯一口径、登录次数随强度）。
func TestSecurityScenarioTemplatesCCFamilyRuleContributions(t *testing.T) {
	intent := defaultIntent()

	pathRules, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioPathRateLimit, intent)
	if err != nil || len(pathRules) != 4 {
		t.Fatalf("pathRateLimit 应产出四条 CC 形态策略: %v", err)
	}
	entries := decodePathRules(t, pathRules[0].CCPathRules)
	if len(entries) != 0 {
		t.Fatalf("无条目参数时不出路径规则: %+v", entries)
	}
	intent.Params[models.SecurityScenarioPathRateLimit] = json.RawMessage(
		`{"entries":[{"path_prefixes":["/api"],"methods":["GET"],"window_sec":60,"max_requests":100,"action":"reject"}]}`)
	pathRules, err = SecurityScenarioPolicyTemplates(models.SecurityScenarioPathRateLimit, intent)
	if err != nil {
		t.Fatalf("构建失败: %v", err)
	}
	entries = decodePathRules(t, pathRules[2].CCPathRules)
	if len(entries) != 1 || entries[0].ID != "pathratelimit-1" {
		t.Fatalf("分路径规则 id 应带场景键前缀: %+v", entries)
	}
	if len(entries[0].StatusCodes) != 0 {
		t.Fatalf("未给 status_codes 时应统计全部状态码（len=0）: %+v", entries[0])
	}

	// 登录防爆破：路径 + POST + 401/403 + 次数随强度（偏严 8）。
	intent = defaultIntent()
	intent.Strength = models.SecurityScenarioStrengthStrict
	loginRules, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioLoginProtect, intent)
	if err != nil {
		t.Fatalf("构建失败: %v", err)
	}
	login := decodePathRules(t, loginRules[1].CCPathRules)
	if len(login) != 1 || login[0].ID != "loginprotect-login" {
		t.Fatalf("登录规则形态不符: %+v", login)
	}
	if !equalStrings(login[0].PathPrefixes, []string{"/login"}) || !equalStrings(login[0].Methods, []string{"POST"}) {
		t.Fatalf("登录规则路径/方法不符: %+v", login[0])
	}
	if login[0].MaxRequests != 8 || login[0].WindowSec != 600 {
		t.Fatalf("登录规则次数/窗口不符: %+v", login[0])
	}
	if !equalInts(login[0].StatusCodes, []int{401, 403}) {
		t.Fatalf("登录规则状态码不符: %+v", login[0])
	}
	intent.Params[models.SecurityScenarioLoginProtect] = json.RawMessage(`{"login_paths":["/signin","/api/login"]}`)
	loginRules, err = SecurityScenarioPolicyTemplates(models.SecurityScenarioLoginProtect, intent)
	if err != nil {
		t.Fatalf("构建失败: %v", err)
	}
	login = decodePathRules(t, loginRules[1].CCPathRules)
	if !equalStrings(login[0].PathPrefixes, []string{"/signin", "/api/login"}) {
		t.Fatalf("登录路径设置未生效: %+v", login[0])
	}
	if _, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioLoginProtect, func() models.SecurityScenarioIntent {
		i := defaultIntent()
		i.Params[models.SecurityScenarioLoginProtect] = json.RawMessage(`{"login_paths":["signin"]}`)
		return i
	}()); err == nil {
		t.Fatalf("不以 / 开头的登录路径应报错")
	}

	// 4xx 异常限流：全站路径 + 状态码，参数可覆盖。
	intent = defaultIntent()
	errRules, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioErrorRateLimit, intent)
	if err != nil {
		t.Fatalf("构建失败: %v", err)
	}
	errEntry := decodePathRules(t, errRules[0].CCPathRules)
	if len(errEntry) != 1 || !equalStrings(errEntry[0].PathPrefixes, []string{"/"}) || !equalInts(errEntry[0].StatusCodes, []int{401, 403, 404, 429}) {
		t.Fatalf("4xx 规则形态不符: %+v", errEntry)
	}
	if errEntry[0].WindowSec != 60 || errEntry[0].MaxRequests != 60 {
		t.Fatalf("4xx 规则默认窗口/次数不符: %+v", errEntry[0])
	}
	intent.Params[models.SecurityScenarioCC] = json.RawMessage(`{"status_codes":[429],"window_sec":30,"max_requests":10}`)
	errRules, err = SecurityScenarioPolicyTemplates(models.SecurityScenarioErrorRateLimit, intent)
	if err != nil {
		t.Fatalf("构建失败: %v", err)
	}
	errEntry = decodePathRules(t, errRules[0].CCPathRules)
	if !equalInts(errEntry[0].StatusCodes, []int{429}) || errEntry[0].WindowSec != 30 || errEntry[0].MaxRequests != 10 {
		t.Fatalf("4xx 规则参数覆盖未生效: %+v", errEntry[0])
	}
	if _, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioErrorRateLimit, func() models.SecurityScenarioIntent {
		i := defaultIntent()
		i.Params[models.SecurityScenarioCC] = json.RawMessage(`{"status_codes":[200]}`)
		return i
	}()); err == nil {
		t.Fatalf("状态码越出 4xx 域应报错")
	}

	// 等待室：queue_config 名额=规模基准×强度，容量取基准。
	intent = defaultIntent()
	waitRules, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioWaitingRoom, intent)
	if err != nil {
		t.Fatalf("构建失败: %v", err)
	}
	var queue struct {
		MaxActive  int `json:"max_active"`
		Capacity   int `json:"capacity"`
		TTLMinutes int `json:"ttl_minutes"`
	}
	if err := json.Unmarshal(waitRules[0].QueueConfig, &queue); err != nil {
		t.Fatalf("queue_config 解析失败: %v", err)
	}
	if queue.MaxActive != 100 || queue.Capacity != 1000 || queue.TTLMinutes != 10 {
		t.Fatalf("小型等待室不符: %+v", queue)
	}
	if err := json.Unmarshal(waitRules[2].QueueConfig, &queue); err != nil || queue.MaxActive != 2000 || queue.Capacity != 20000 {
		t.Fatalf("大型等待室不符: %+v (%s)", queue, waitRules[2].QueueConfig)
	}
	// 基础字段应与 cc 模板同形（应用层在其上合并规则贡献）。
	base, _ := SecurityScenarioPolicyTemplates(models.SecurityScenarioCC, defaultIntent())
	if waitRules[1].CCRPSLimit != base[1].CCRPSLimit || waitRules[1].HumanVerifyMode != base[1].HumanVerifyMode {
		t.Fatalf("等待室模板基础字段应与 cc 模板一致")
	}
}

// TestSecurityScenarioTemplatesAccess：威胁情报/地域/管理后台与名单联动三件的种子形态。
func TestSecurityScenarioTemplatesAccess(t *testing.T) {
	// 威胁情报拦截 = 种子形态（ACL deny + 内置威胁名单引用 + 默认拦截页）。
	ti, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioThreatIntel, defaultIntent())
	if err != nil || len(ti) != 1 {
		t.Fatalf("threatIntel 模板失败: %v", err)
	}
	if ti[0].PolicyType != models.PolicyTypeStage1 || !ti[0].IPACLEnabled || ti[0].IPACLMode != "deny" {
		t.Fatalf("威胁情报策略形态不符: %+v", ti[0])
	}
	if ti[0].IPACLListRefs != marshalInts([]int64{}) {
		t.Fatalf("模板 refs 应为数字空数组（内置名单数字 id 由应用层解析注入）: %s", ti[0].IPACLListRefs)
	}
	if ti[0].BlockPageID != models.BlockPageDefaultID {
		t.Fatalf("威胁情报拦截页=%d", ti[0].BlockPageID)
	}

	// 地域拦截 = 种子形态 + regions 设置。
	geo, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioGeo, defaultIntent())
	if err != nil || len(geo) != 1 {
		t.Fatalf("geo 模板失败: %v", err)
	}
	if geo[0].GeoIPMode != "deny" || string(geo[0].GeoIPCountries) != `["海外"]` {
		t.Fatalf("地域种子形态不符: mode=%s countries=%s", geo[0].GeoIPMode, geo[0].GeoIPCountries)
	}
	intent := defaultIntent()
	intent.Params[models.SecurityScenarioGeo] = json.RawMessage(`{"regions":["US","JP"]}`)
	geo, err = SecurityScenarioPolicyTemplates(models.SecurityScenarioGeo, intent)
	if err != nil {
		t.Fatalf("geo 模板失败: %v", err)
	}
	if string(geo[0].GeoIPCountries) != `["US","JP"]` {
		t.Fatalf("地区设置未生效: %s", geo[0].GeoIPCountries)
	}

	// 名单联动合并为一条 stage1 名单行（引用手动黑名单与自动封禁名单两库）；
	// 信任名单 stage0 行归 trustSources 场景独立产出。
	links, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioListLinkage, defaultIntent())
	if err != nil || len(links) != 1 {
		t.Fatalf("listLinkage 应产出 1 条合并行: %v", err)
	}
	if links[0].Name != db.SecurityScenarioPolicyNameManualBlacklist || links[0].IPACLListRefs != marshalInts([]int64{}) {
		t.Fatalf("合并名单策略形态不符: %+v", links[0])
	}

	// 信任地址 = 一条 stage0 信任行；引用=用户引用（内置名单 id 应用层前置注入）。
	trust, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioTrustSources, defaultIntent())
	if err != nil || len(trust) != 1 {
		t.Fatalf("trustSources 应产出 1 条: %v", err)
	}
	if trust[0].Name != db.SecurityScenarioPolicyNameTrustList || trust[0].PolicyType != models.PolicyTypeStage0 ||
		trust[0].IPWhitelistRefs != marshalInts([]int64{}) {
		t.Fatalf("信任名单策略形态不符: %+v", trust[0])
	}
}

// TestSecurityScenarioTemplatesAdminProtect：路径前缀 + 来源 IP 不在允许名单 → 拒绝。
func TestSecurityScenarioTemplatesAdminProtect(t *testing.T) {
	// 允许地址为空 = 场景视为未启用（零策略、非错误）。
	empty, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioAdminProtect, defaultIntent())
	if err != nil {
		t.Fatalf("adminProtect 空地址不应报错: %v", err)
	}
	if len(empty) != 0 {
		t.Fatalf("空允许地址应产出零策略")
	}
	intent := defaultIntent()
	intent.Params[models.SecurityScenarioAdminProtect] = json.RawMessage(`{"admin_paths":["/admin","/manage"],"allowed_addresses":["10.0.0.1","192.168.1.0/24"]}`)
	policies, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioAdminProtect, intent)
	if err != nil {
		t.Fatalf("adminProtect 模板失败: %v", err)
	}
	// 后台保护归一为标准策略行：有允许地址时产 1 条策略行，自定义规则含路径与地址条件。
	if len(policies) != 1 {
		t.Fatalf("adminProtect 应产 1 条策略行，得到 %d", len(policies))
	}
	if policies[0].PolicyType != models.PolicyTypeStage3 || !strings.Contains(string(policies[0].CustomRules), "10.0.0.1") || !strings.Contains(string(policies[0].CustomRules), "/manage") {
		t.Fatalf("adminProtect 策略行内容不符合模板: %+v", policies[0])
	}
	// admin_paths 参与策略行生成：路径缺 / 前缀必须按非法参数拒绝。
	bad := defaultIntent()
	bad.Params[models.SecurityScenarioAdminProtect] = json.RawMessage(`{"admin_paths":["admin"],"allowed_addresses":["10.0.0.1"]}`)
	if _, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioAdminProtect, bad); err == nil {
		t.Fatalf("admin_paths 缺 / 前缀应报错")
	}
	// 非法地址仍报错。
	bad2 := defaultIntent()
	bad2.Params[models.SecurityScenarioAdminProtect] = json.RawMessage(`{"allowed_addresses":["not-an-ip"]}`)
	if _, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioAdminProtect, bad2); err == nil {
		t.Fatalf("非法地址应报错")
	}
	bad.Params[models.SecurityScenarioAdminProtect] = json.RawMessage(`{"admin_paths":["/admin"],"allowed_addresses":["not-an-ip"]}`)
	if _, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioAdminProtect, bad); err == nil {
		t.Fatalf("非法允许地址应报错")
	}
}

// TestSecurityScenarioTemplatesInvalid：未知场景键、非法模式。
func TestSecurityScenarioTemplatesInvalid(t *testing.T) {
	if _, err := SecurityScenarioPolicyTemplates("nope", defaultIntent()); err == nil {
		t.Fatalf("未知场景键应报错")
	}
	intent := defaultIntent()
	intent.Mode = "bogus"
	if _, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioWebAttack, intent); err == nil {
		t.Fatalf("非法处置模式应报错")
	}
	// autoban 产 1 条标准黑名单策略行；falsePositive 排除规则承载在 webAttack 行不另产策略。
	abPolicies, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioAutoban, defaultIntent())
	if err != nil || len(abPolicies) != 1 || !abPolicies[0].IPACLEnabled {
		t.Fatalf("autoban 应产 1 条黑名单策略行: len=%d err=%v", len(abPolicies), err)
	}
	fpPolicies, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioFalsePositive, defaultIntent())
	if err != nil {
		t.Fatalf("falsePositive 模板不应报错: %v", err)
	}
	if len(fpPolicies) != 0 {
		t.Fatalf("falsePositive 不产独立策略")
	}
}

// TestSecurityScenarioSiteRuleTemplateHotlink：命中 / 不命中 / 不带 Referer 三形态，
// 允许来源含正则元字符时不得改变匹配范围。
func TestSecurityScenarioSiteRuleTemplateHotlink(t *testing.T) {
	site := SecurityScenarioSiteFacts{SiteID: 7, Domain: "example.com", AltDomains: []string{"alt.example.com"}}
	intent := defaultIntent()
	intent.Enabled[models.SecurityScenarioHotlink] = true
	policy, err := SecurityScenarioSiteRuleTemplate(site, intent)
	if err != nil {
		t.Fatalf("站点规则模板失败: %v", err)
	}
	if policy.Name != db.SecurityScenarioPolicyNameSiteRulePrefix+" example.com" {
		t.Fatalf("站点规则名称=%q", policy.Name)
	}
	rules := parseEmbeddedRules(t, policy.CustomRules)
	if len(rules) != 1 {
		t.Fatalf("仅开防盗链应只有一条规则: %d", len(rules))
	}
	uri := rules[0].Conditions[1].Pattern
	uriRe := regexp.MustCompile(uri)
	referer := rules[0].Conditions[3].Pattern
	refererRe := regexp.MustCompile(referer)
	// 条件序列：方法 in GET,HEAD → uri 扩展名 → Referer 存在 → Referer 不在允许来源。
	if rules[0].Conditions[0].Pattern != "GET,HEAD" {
		t.Fatalf("防盗链方法条件不符: %+v", rules[0].Conditions[0])
	}
	eval := func(method, path, ref string) bool {
		if method != "GET" && method != "HEAD" {
			return false
		}
		if !uriRe.MatchString(path) {
			return false
		}
		if ref == "" {
			return false
		}
		return !refererRe.MatchString(ref)
	}
	forms := []struct {
		hit               bool
		method, path, ref string
	}{
		{true, "GET", "/img/logo.png", "https://evil.com/steal"},
		{true, "HEAD", "/img/logo.png?v=2", "https://evil.com/steal"},
		{false, "GET", "/img/logo.png", "https://example.com/page"},  // 允许来源（站点主域名）
		{false, "GET", "/img/logo.png", "https://alt.example.com/p"}, // 允许来源（其它域名）
		{false, "GET", "/img/logo.png", ""},                          // 不带 Referer 放行
		{false, "GET", "/page.html", "https://evil.com/steal"},       // 非保护扩展名
		{false, "POST", "/img/logo.png", "https://evil.com/steal"},   // 非 GET/HEAD
		{false, "GET", "/img/logo.pngx", "https://evil.com/steal"},   // 扩展名边界
	}
	for _, tc := range forms {
		if got := eval(tc.method, tc.path, tc.ref); got != tc.hit {
			t.Fatalf("防盗链形态 (%s %s ref=%q) = %v, want %v", tc.method, tc.path, tc.ref, got, tc.hit)
		}
	}
	// 子域不在允许来源内（example.com 不匹配 evilexample.com / sub.example.com）。
	if refererRe.MatchString("https://evilexample.com/x") {
		t.Fatalf("evilexample.com 不应被 example.com 的允许来源匹配")
	}
	if refererRe.MatchString("https://sub.example.com/x") {
		t.Fatalf("未登记的子域不应被匹配")
	}

	// 元字符来源：不得改变匹配范围（逐字转义）。
	intent.Params[models.SecurityScenarioHotlink] = json.RawMessage(`{"allowed_origins":["meta.example(a).com"],"protected_extensions":["png"]}`)
	policy, err = SecurityScenarioSiteRuleTemplate(site, intent)
	if err != nil {
		t.Fatalf("元字符来源模板失败: %v", err)
	}
	rules = parseEmbeddedRules(t, policy.CustomRules)
	refererRe = regexp.MustCompile(rules[0].Conditions[3].Pattern)
	if !refererRe.MatchString("https://meta.example(a).com/x") {
		t.Fatalf("元字符来源应按字面匹配")
	}
	if refererRe.MatchString("https://meta-examplea.com/x") {
		t.Fatalf("元字符来源被正则展开=改变了匹配范围")
	}
	// 允许来源出现宏形态：QuoteMeta 转义后宏失活，按字面匹配（不得动态化）。
	intent.Params[models.SecurityScenarioHotlink] = json.RawMessage(`{"allowed_origins":["%{HTTP_HOST}"],"protected_extensions":["png"]}`)
	policy, err = SecurityScenarioSiteRuleTemplate(site, intent)
	if err != nil {
		t.Fatalf("宏来源经转义后应可用: %v", err)
	}
	rules = parseEmbeddedRules(t, policy.CustomRules)
	refererRe = regexp.MustCompile(rules[0].Conditions[3].Pattern)
	if refererRe.MatchString("https://evil.com/x") || refererRe.MatchString("https://other.net/x") {
		t.Fatalf("宏来源不得匹配其它主机")
	}
	if !refererRe.MatchString("https://%{HTTP_HOST}/x") {
		t.Fatalf("宏来源应按字面匹配: %s", rules[0].Conditions[3].Pattern)
	}
}

// TestSecurityScenarioSiteRuleTemplateCSRF：方法集可配，三形态同钉。
func TestSecurityScenarioSiteRuleTemplateCSRF(t *testing.T) {
	site := SecurityScenarioSiteFacts{SiteID: 8, Domain: "shop.example.com"}
	intent := defaultIntent()
	intent.Enabled[models.SecurityScenarioCSRF] = true
	policy, err := SecurityScenarioSiteRuleTemplate(site, intent)
	if err != nil {
		t.Fatalf("站点规则模板失败: %v", err)
	}
	rules := parseEmbeddedRules(t, policy.CustomRules)
	if len(rules) != 1 || rules[0].Conditions[0].Pattern != "POST,PUT,PATCH,DELETE" {
		t.Fatalf("CSRF 默认方法集不符: %+v", rules)
	}
	// Negate 表达「不在允许来源内」。
	foundNegate := false
	for _, cond := range rules[0].Conditions {
		if cond.Target == "headers" && strings.EqualFold(cond.HeaderName, "Referer") && cond.Negate {
			foundNegate = true
		}
	}
	if !foundNegate {
		t.Fatalf("CSRF 应以 Negate 表达不在允许来源内: %+v", rules[0].Conditions)
	}
	methodSet, err := customRuleParseMethods(rules[0].Conditions[0].Pattern)
	if err != nil {
		t.Fatalf("方法集解析失败: %v", err)
	}
	refererRe := regexp.MustCompile(rules[0].Conditions[2].Pattern)
	eval := func(method, ref string) bool {
		in := false
		for _, m := range methodSet {
			if m == method {
				in = true
			}
		}
		if !in || ref == "" {
			return false
		}
		return !refererRe.MatchString(ref)
	}
	forms := []struct {
		hit         bool
		method, ref string
	}{
		{true, "POST", "https://evil.com/"},
		{true, "DELETE", "https://evil.com/"},
		{false, "POST", "https://shop.example.com/form"},
		{false, "POST", ""},
		{false, "GET", "https://evil.com/"},
	}
	for _, tc := range forms {
		if got := eval(tc.method, tc.ref); got != tc.hit {
			t.Fatalf("CSRF 形态 (%s ref=%q) = %v, want %v", tc.method, tc.ref, got, tc.hit)
		}
	}
	// 自定义方法集 + 自定义来源。
	intent.Params[models.SecurityScenarioCSRF] = json.RawMessage(`{"methods":["POST"],"allowed_origins":["partner.example.org"]}`)
	policy, err = SecurityScenarioSiteRuleTemplate(site, intent)
	if err != nil {
		t.Fatalf("构建失败: %v", err)
	}
	rules = parseEmbeddedRules(t, policy.CustomRules)
	refererRe = regexp.MustCompile(rules[0].Conditions[2].Pattern)
	if !refererRe.MatchString("https://partner.example.org/x") {
		t.Fatalf("自定义来源未生效")
	}
	// 两个子场景都不启用 → 报错。
	if _, err := SecurityScenarioSiteRuleTemplate(site, defaultIntent()); err == nil {
		t.Fatalf("防盗链与 CSRF 都未启用应报错")
	}
	// 空站点 → 报错。
	intent.Enabled[models.SecurityScenarioHotlink] = true
	if _, err := SecurityScenarioSiteRuleTemplate(SecurityScenarioSiteFacts{SiteID: 1}, intent); err == nil {
		t.Fatalf("空站点应报错")
	}
	// 全部条件过发射校验。
	policy, _ = SecurityScenarioSiteRuleTemplate(site, func() models.SecurityScenarioIntent {
		i := defaultIntent()
		i.Enabled[models.SecurityScenarioHotlink] = true
		i.Enabled[models.SecurityScenarioCSRF] = true
		return i
	}())
	rules = parseEmbeddedRules(t, policy.CustomRules)
	if len(rules) != 2 {
		t.Fatalf("双开应产出两条规则: %d", len(rules))
	}
	for i, rule := range rules {
		if msg := conditionsEmissionIssue(rule.Conditions); msg != "" {
			t.Fatalf("规则 %d 未过发射校验: %s", i, msg)
		}
	}
}

// TestSecurityScenarioSiteRuleTemplateAllowedOrigins 站点其它域名参与允许来源。
func TestSecurityScenarioSiteRuleTemplateAllowedOrigins(t *testing.T) {
	site := SecurityScenarioSiteFacts{SiteID: 9, Domain: "a.com", AltDomains: []string{"b.com", "c.com"}}
	intent := defaultIntent()
	intent.Enabled[models.SecurityScenarioCSRF] = true
	policy, err := SecurityScenarioSiteRuleTemplate(site, intent)
	if err != nil {
		t.Fatalf("构建失败: %v", err)
	}
	refererRe := regexp.MustCompile(parseEmbeddedRules(t, policy.CustomRules)[0].Conditions[2].Pattern)
	for _, origin := range []string{"https://a.com/", "https://b.com/x", "https://c.com"} {
		if !refererRe.MatchString(origin) {
			t.Fatalf("站点域名 %s 应在允许来源内", origin)
		}
	}
}

// TestSecurityScenarioManagedHash：同模板同值、改模板字段后不同、改非模板字段后不变。
func TestSecurityScenarioManagedHash(t *testing.T) {
	policies, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioCC, defaultIntent())
	if err != nil {
		t.Fatalf("构建失败: %v", err)
	}
	p := policies[0]
	h1 := SecurityScenarioManagedHash(models.SecurityScenarioCC, p)
	if h1 == "" || len(h1) != 64 {
		t.Fatalf("哈希应为 SHA-256 hex: %q", h1)
	}
	if again := SecurityScenarioManagedHash(models.SecurityScenarioCC, p); again != h1 {
		t.Fatalf("同模板同值应得同哈希")
	}
	// 改模板字段 → 不同。
	changed := p
	changed.CCRPSLimit = p.CCRPSLimit + 1
	if SecurityScenarioManagedHash(models.SecurityScenarioCC, changed) == h1 {
		t.Fatalf("改模板字段（CC 阈值）哈希应变化")
	}
	changed = p
	changed.CCPathRules = json.RawMessage(`[{"id":"x","path_prefixes":["/"],"window_sec":1,"max_requests":1,"action":"reject"}]`)
	if SecurityScenarioManagedHash(models.SecurityScenarioCC, changed) == h1 {
		t.Fatalf("改模板字段（路径规则）哈希应变化")
	}
	// 改非模板字段 → 不变。
	untouched := p
	untouched.Enabled = false
	untouched.Description = "用户备注"
	untouched.UpdatedBy = 42
	untouched.ScenarioKey = models.SecurityScenarioCC
	untouched.ManagedHash = "stale"
	if SecurityScenarioManagedHash(models.SecurityScenarioCC, untouched) != h1 {
		t.Fatalf("非模板字段不应参与哈希")
	}
	// 场景键隔离：同值不同场景键哈希不同。
	if SecurityScenarioManagedHash(models.SecurityScenarioWebAttack, p) == h1 {
		t.Fatalf("不同场景键的哈希应隔离")
	}
}

// TestSecurityScenarioIsCustomized：”=尚未被场景应用写过（未自定义）；
// 与写入哈希一致=未自定义；模板字段被改动=已自定义。
func TestSecurityScenarioIsCustomized(t *testing.T) {
	policies, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioCC, defaultIntent())
	if err != nil {
		t.Fatalf("构建失败: %v", err)
	}
	current := policies[0]
	// 未写过哈希 = 未自定义。
	current.ManagedHash = ""
	if SecurityScenarioIsCustomized(models.SecurityScenarioCC, current) {
		t.Fatalf("尚未被场景应用写过的行不应判已自定义")
	}
	// 场景应用写入时的哈希 = 未自定义。
	current.ManagedHash = SecurityScenarioManagedHash(models.SecurityScenarioCC, current)
	if SecurityScenarioIsCustomized(models.SecurityScenarioCC, current) {
		t.Fatalf("与写入哈希一致不应判已自定义")
	}
	// 模板字段被改动 = 已自定义。
	current.CCTriggerAction = "reject"
	if !SecurityScenarioIsCustomized(models.SecurityScenarioCC, current) {
		t.Fatalf("模板字段被改动应判已自定义")
	}
}

// TestSecurityScenarioTemplatesWebAttackAttackTypes：attack_types 设置项被模板
// 消费（计划 1a：按攻击类型关闭=按组规则排除，crs_rule_groups 恒留空）——
// 缺省/空数组=全部启用；关闭的类型按组写进排除并与强度排除取并集；未知
// 稳定码报错（稳定码=CategorizeCRSFile）。
func TestSecurityScenarioTemplatesWebAttackAttackTypes(t *testing.T) {
	excludedGroups := func(t *testing.T, intent models.SecurityScenarioIntent) map[string]bool {
		t.Helper()
		policies, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioWebAttack, intent)
		if err != nil {
			t.Fatalf("模板构建失败: %v", err)
		}
		out := map[string]bool{}
		for _, e := range ParseCRSExcludedRules(string(policies[0].CRSExcludedRules)) {
			// 误报优化两条规则 ID 不在本断言口径内（缺键=DefaultOn 开）。
			if e.Target == "920273" || e.Target == "942431" {
				continue
			}
			out[e.Target] = true
		}
		return out
	}
	allGroups := map[string]bool{}
	for _, group := range scenarioRequestGroupsAllCodes {
		allGroups[group] = true
	}

	// 缺省（标准档）：无排除。
	intent := defaultIntent()
	if got := excludedGroups(t, intent); len(got) != 0 {
		t.Fatalf("缺省参数不应有排除: %v", got)
	}

	// 空数组=全部启用。
	intent.Params[models.SecurityScenarioWebAttack] = json.RawMessage(`{"attack_types":[]}`)
	if got := excludedGroups(t, intent); len(got) != 0 {
		t.Fatalf("空数组=全部启用，不应有排除: %v", got)
	}

	// 只保留协议异常与 RCE：其余 13 组进排除。
	intent.Params[models.SecurityScenarioWebAttack] = json.RawMessage(
		`{"attack_types":["ruleset.protocolAnomalies","ruleset.rce"]}`)
	got := excludedGroups(t, intent)
	if got["20"] || got["32"] {
		t.Fatalf("启用的类型对应组不应被排除: %v", got)
	}
	for _, group := range []string{"05", "11", "13", "21", "22", "30", "31", "33", "34", "41", "42", "43", "44"} {
		if !got[group] {
			t.Fatalf("关闭的类型应按组排除 %s: %v", group, got)
		}
	}
	if string(mustTemplate(t, models.SecurityScenarioWebAttack, intent).CRSRuleGroups) != "[]" {
		t.Fatalf("crs_rule_groups 应恒留空")
	}

	// 与强度排除取并集：宽松档（保留注入与命令执行类）再关闭 sqli（组 42）。
	intent.Strength = models.SecurityScenarioStrengthRelaxed
	intent.Params[models.SecurityScenarioWebAttack] = json.RawMessage(`{"attack_types":["ruleset.rce"]}`)
	got = excludedGroups(t, intent)
	if got["32"] {
		t.Fatalf("宽松档保留组不应被排除: %v", got)
	}
	for _, group := range []string{"05", "11", "13", "20", "21", "22", "30", "31", "33", "34", "41", "42", "43", "44"} {
		if !got[group] {
			t.Fatalf("宽松档+关闭攻击类型的并集应排除 %s: %v", group, got)
		}
	}

	// 未知稳定码报错（键化 ValidationError）。
	intent = defaultIntent()
	intent.Params[models.SecurityScenarioWebAttack] = json.RawMessage(`{"attack_types":["ruleset.nonsense"]}`)
	_, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioWebAttack, intent)
	var keyed *ValidationError
	if !errors.As(err, &keyed) || keyed.Key != "security.scenarioAttackTypeInvalid" {
		t.Fatalf("未知攻击类型应报 security.scenarioAttackTypeInvalid, got %v", err)
	}

	// 组号→分类稳定码映射与 CategorizeCRSFile 单源对账（全部 15 组各自成码）。
	seen := map[string]bool{}
	for _, group := range scenarioRequestGroupsAllCodes {
		code := scenarioRequestGroupCategory(group)
		if code == CRSCategoryOther || seen[code] {
			t.Fatalf("组 %s 的分类码异常: %q", group, code)
		}
		seen[code] = true
	}
	if len(seen) != len(scenarioRequestGroupsAllCodes) {
		t.Fatalf("15 组应映射到 15 个不同分类码, got %d", len(seen))
	}
}

func mustTemplate(t *testing.T, scenarioKey string, intent models.SecurityScenarioIntent) models.SecurityPolicy {
	t.Helper()
	policies, err := SecurityScenarioPolicyTemplates(scenarioKey, intent)
	if err != nil || len(policies) != 1 {
		t.Fatalf("模板构建失败: %v (%d 条)", err, len(policies))
	}
	return policies[0]
}

// ---- 测试辅助 ----

func parseEmbeddedRules(t *testing.T, raw json.RawMessage) []models.CustomRule {
	t.Helper()
	var rules []models.CustomRule
	if err := json.Unmarshal(raw, &rules); err != nil {
		t.Fatalf("内嵌规则解析失败: %v (%s)", err, raw)
	}
	return rules
}

func decodePathRules(t *testing.T, raw json.RawMessage) []scenarioPathRule {
	t.Helper()
	var rules []scenarioPathRule
	if err := json.Unmarshal(raw, &rules); err != nil {
		t.Fatalf("路径规则解析失败: %v (%s)", err, raw)
	}
	return rules
}

func marshalInts(items []int64) string {
	raw, _ := json.Marshal(items)
	return string(raw)
}

func marshalStrings(items []string) string {
	out, _ := json.Marshal(items)
	return string(out)
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func equalInts(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// TestSecurityScenarioTemplatesWebAttackExcludedRuleIds：excluded_rule_ids 设置项
// 被模板消费（场景关联规则：允许排除单条规则 ID）——
// 被排除的规则 ID 以全量作用域条目写进排除清单，与按组排除、强度排除、误报优化
// 排除并存；缺省无排除；初始化规则（901xxx，后端硬拒）与不存在的规则 ID 报参数无效。
func TestSecurityScenarioTemplatesWebAttackExcludedRuleIds(t *testing.T) {
	// 规则索引来自规则库文件：种一份带 942100 等真实 ID 的夹具并清缓存（写侧校验同款）。
	seedCRSRuleIndexFixture(t)
	resetCRSRuleIndexCacheForHardeningTest(t)
	excludedTargets := func(t *testing.T, intent models.SecurityScenarioIntent) map[string]bool {
		t.Helper()
		out := map[string]bool{}
		for _, e := range ParseCRSExcludedRules(string(mustTemplate(t, models.SecurityScenarioWebAttack, intent).CRSExcludedRules)) {
			out[e.Target] = true
		}
		return out
	}
	knownID := "942100" // REQUEST-942 组里真实存在的规则 ID
	for _, e := range ParseCRSExcludedRules(`[]`) {
		_ = e
	}

	// 目标：单条排除进清单。
	intent := defaultIntent()
	intent.Params[models.SecurityScenarioWebAttack] = json.RawMessage(`{"excluded_rule_ids":["` + knownID + `"]}`)
	got := excludedTargets(t, intent)
	if !got[knownID] {
		t.Fatalf("被排除的规则 %s 应写进排除清单: %v", knownID, got)
	}

	// 回归：与按组排除并存——组号条目与规则 ID 条目都在，组条目在前（顺序稳定，参与托管哈希）。
	intent.Params[models.SecurityScenarioWebAttack] = json.RawMessage(
		`{"attack_types":["ruleset.protocolAnomalies"],"excluded_rule_ids":["` + knownID + `"]}`)
	policies, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioWebAttack, intent)
	if err != nil {
		t.Fatalf("模板构建失败: %v", err)
	}
	entries := ParseCRSExcludedRules(string(policies[0].CRSExcludedRules))
	var groupIdx, ruleIdx = -1, -1
	for i, e := range entries {
		if e.Target == "42" && groupIdx < 0 {
			groupIdx = i
		}
		if e.Target == knownID {
			ruleIdx = i
		}
	}
	if groupIdx < 0 || ruleIdx < 0 || ruleIdx < groupIdx {
		t.Fatalf("组排除与单条排除应并存且组条目在前: %v", entries)
	}

	// 回归：缺省无单条排除；空数组等同缺省。
	if got := excludedTargets(t, defaultIntent()); got[knownID] {
		t.Fatalf("缺省不应有单条排除: %v", got)
	}

	// 畸形：初始化规则后端硬拒，模板必须报参数无效而不是静默放行。
	intent.Params[models.SecurityScenarioWebAttack] = json.RawMessage(`{"excluded_rule_ids":["9011600"]}`)
	if _, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioWebAttack, intent); err == nil {
		t.Fatalf("排除初始化规则应报错")
	}
	// 畸形：不存在的规则 ID。
	intent.Params[models.SecurityScenarioWebAttack] = json.RawMessage(`{"excluded_rule_ids":["999999"]}`)
	if _, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioWebAttack, intent); err == nil {
		t.Fatalf("排除不存在的规则 ID 应报错")
	}
	// 畸形：非字符串项。
	intent.Params[models.SecurityScenarioWebAttack] = json.RawMessage(`{"excluded_rule_ids":[942100]}`)
	if _, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioWebAttack, intent); err == nil {
		t.Fatalf("非字符串的规则 ID 应报错")
	}
}

// TestSecurityScenarioTemplatesResponseHeadersDefaults：响应安全头是独立场景，默认只开零风险
// 三项；HSTS 与 CSP 默认关闭（HSTS 下发后浏览器在有效期内拒绝 HTTP 且用户无法自行撤回，
// CSP 定错即整站功能坏掉——两者只能由用户显式打开）。
func TestSecurityScenarioTemplatesResponseHeadersDefaults(t *testing.T) {
	policies, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioResponseHeaders, defaultIntent())
	if err != nil {
		t.Fatalf("responseHeaders 模板构建失败: %v", err)
	}
	if len(policies) != 1 {
		t.Fatalf("responseHeaders 应只产出 1 条策略, got %d", len(policies))
	}
	h := policies[0]
	if h.PolicyType != models.PolicyTypeResponseHeaders {
		t.Fatalf("策略类型=%q, want response_headers", h.PolicyType)
	}
	if h.ResponseHeadersXContentTypeOptions != models.SecurityHeadersNosniff ||
		h.ResponseHeadersReferrerPolicy != "strict-origin-when-cross-origin" ||
		h.ResponseHeadersXFrameOptions != "SAMEORIGIN" {
		t.Fatalf("默认三项应为 nosniff / strict-origin-when-cross-origin / SAMEORIGIN: %+v", h)
	}
	// 全局默认档 = 标准：HSTS 180 天 + CSP 仅报告（general 模板）；三项零风险头不变。
	if !h.ResponseHeadersHSTSEnabled || h.ResponseHeadersHSTSMaxAge != 15552000 {
		t.Fatalf("标准档默认应开 HSTS 180 天: enabled=%v max_age=%d", h.ResponseHeadersHSTSEnabled, h.ResponseHeadersHSTSMaxAge)
	}
	if h.ResponseHeadersCSPMode != models.SecurityHeadersCSPReportOnly || h.ResponseHeadersCSPTemplate != models.ResponseHeadersCSPTemplateGeneral {
		t.Fatalf("标准档默认 CSP 应为仅报告 + general 模板: mode=%q template=%q", h.ResponseHeadersCSPMode, h.ResponseHeadersCSPTemplate)
	}
}

// 目标形状：三项可逐项关闭或改值；HSTS 与 CSP 由用户显式打开后按参数生效。
func TestSecurityScenarioTemplatesResponseHeadersParams(t *testing.T) {
	intent := defaultIntent()
	intent.Params[models.SecurityScenarioResponseHeaders] = json.RawMessage(`{
		"x_content_type_options":"off",
		"referrer_policy":"no-referrer",
		"x_frame_options":"DENY",
		"hsts":{"enabled":true,"max_age":31536000,"include_subdomains":true},
		"csp":{"mode":"enforce","template":"static","value":"default-src 'self'; frame-ancestors 'self'"}
	}`)
	policies, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioResponseHeaders, intent)
	if err != nil {
		t.Fatalf("带参数构建失败: %v", err)
	}
	h := policies[0]
	if h.ResponseHeadersXContentTypeOptions != models.SecurityHeadersOff ||
		h.ResponseHeadersReferrerPolicy != "no-referrer" ||
		h.ResponseHeadersXFrameOptions != "DENY" {
		t.Fatalf("三项取值应随参数: %+v", h)
	}
	if !h.ResponseHeadersHSTSEnabled || h.ResponseHeadersHSTSMaxAge != 31536000 || !h.ResponseHeadersHSTSIncludeSubdomains {
		t.Fatalf("HSTS 应按参数开启: %+v", h)
	}
	if h.ResponseHeadersCSPMode != models.SecurityHeadersCSPEnforce || h.ResponseHeadersCSPTemplate != models.ResponseHeadersCSPTemplateStatic ||
		h.ResponseHeadersCSPValue != "default-src 'self'; frame-ancestors 'self'" {
		t.Fatalf("CSP 应按参数开启（enforce + static 模板 + 展开后的 value）: mode=%q template=%q value=%q", h.ResponseHeadersCSPMode, h.ResponseHeadersCSPTemplate, h.ResponseHeadersCSPValue)
	}
}

// 五档推荐参数逐级不同（HSTS / 有效期 / CSP / X-Frame-Options 跟档推进）；
// 显式参数优先于档位推荐。宽松档不自动开 HSTS 与 CSP。
func TestSecurityScenarioTemplatesResponseHeadersLooseLevelsStayBaseline(t *testing.T) {
	type exp struct {
		on  bool
		age int
		csp string
		xfo string
	}
	want := map[string]exp{
		models.SecurityScenarioStrengthRelaxed:  {false, 0, models.SecurityHeadersOff, "SAMEORIGIN"},
		models.SecurityScenarioStrengthLenient:  {true, 604800, models.SecurityHeadersOff, "SAMEORIGIN"},
		models.SecurityScenarioStrengthStandard: {true, 15552000, models.SecurityHeadersCSPReportOnly, "SAMEORIGIN"},
		models.SecurityScenarioStrengthStrict:   {true, 31536000, models.SecurityHeadersCSPReportOnly, "DENY"},
		models.SecurityScenarioStrengthTightest: {true, 63072000, models.SecurityHeadersCSPEnforce, "DENY"},
	}
	for lv, w := range want {
		intent := defaultIntent()
		intent.LevelOverrides = map[string]string{models.SecurityScenarioResponseHeaders: lv}
		policies, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioResponseHeaders, intent)
		if err != nil {
			t.Fatalf("档位 %s 构建失败: %v", lv, err)
		}
		got := policies[0].ResponseHeaderPolicyValues().Headers
		if (got.HSTSEnabled != 0) != w.on || int(got.HSTSMaxAge) != w.age || got.CSPMode != w.csp || got.XFrameOptions != w.xfo {
			t.Fatalf("档位 %s 推荐响应头不符: got=%+v want=%+v", lv, got, w)
		}
	}
}

// 畸形：非法取值、未知模板、非法有效期、非对象参数都必须被拒，不得静默回落默认。
func TestSecurityScenarioTemplatesResponseHeadersRejectsMalformed(t *testing.T) {
	for name, params := range map[string]string{
		"unknown x_content_type_options": `{"x_content_type_options":"bogus"}`,
		"unknown referrer_policy":        `{"referrer_policy":"bogus"}`,
		"unknown x_frame_options":        `{"x_frame_options":"bogus"}`,
		"negative hsts max_age":          `{"hsts":{"enabled":true,"max_age":-1}}`,
		"unknown csp template":           `{"csp":{"mode":"enforce","template":"bogus"}}`,
		"unknown csp mode":               `{"csp":{"mode":"bogus"}}`,
		"csp enabled without value":      `{"csp":{"mode":"enforce"}}`,
		"over-limit hsts max_age":        `{"hsts":{"enabled":true,"max_age":999999999}}`,
		"non-object params":              `[]`,
	} {
		intent := defaultIntent()
		intent.Params[models.SecurityScenarioResponseHeaders] = json.RawMessage(params)
		_, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioResponseHeaders, intent)
		if err == nil {
			t.Fatalf("%s: 必须被拒", name)
		}
		var verr *ValidationError
		if !errors.As(err, &verr) {
			t.Fatalf("%s: 应返回 ValidationError, got %T %v", name, err, err)
		}
	}
}

// 响应安全头消费「站点类型 × 强度」：站点类型决定内容安全策略模板（general /
// static / api），强度决定 HSTS 与 CSP 模式。用户显式写了 hsts / csp 参数时
// 以参数为准（回归形状：入口收窄不得覆盖已存配置）；非法站点类型被拒。
func TestSecurityScenarioTemplatesResponseHeadersSiteTypeAndLevel(t *testing.T) {
	cases := []struct {
		name     string
		level    string
		siteType string
		hstsOn   bool
		hstsAge  int
		cspMode  string
		cspTmpl  string
	}{
		{"宽松 → 基础：无 HSTS 无 CSP", models.SecurityScenarioStrengthRelaxed, "general", false, 0, models.SecurityHeadersOff, models.ResponseHeadersCSPTemplateCustom},
		{"偏宽 → HSTS 7 天、CSP 关", models.SecurityScenarioStrengthLenient, "general", true, 604800, models.SecurityHeadersOff, models.ResponseHeadersCSPTemplateCustom},
		{"标准 general：HSTS 180 天 + CSP 仅报告", models.SecurityScenarioStrengthStandard, "general", true, 15552000, models.SecurityHeadersCSPReportOnly, models.ResponseHeadersCSPTemplateGeneral},
		{"标准 static：HSTS 180 天 + CSP 仅报告 static 模板", models.SecurityScenarioStrengthStandard, "static", true, 15552000, models.SecurityHeadersCSPReportOnly, models.ResponseHeadersCSPTemplateStatic},
		{"标准 api：CSP 仅报告 api 模板", models.SecurityScenarioStrengthStandard, "api", true, 15552000, models.SecurityHeadersCSPReportOnly, models.ResponseHeadersCSPTemplateAPI},
		{"偏严 → HSTS 1 年 + CSP 报告", models.SecurityScenarioStrengthStrict, "general", true, 31536000, models.SecurityHeadersCSPReportOnly, models.ResponseHeadersCSPTemplateGeneral},
		{"严格 → 严格：HSTS 2 年 + CSP 强制", models.SecurityScenarioStrengthTightest, "general", true, 63072000, models.SecurityHeadersCSPEnforce, models.ResponseHeadersCSPTemplateGeneral},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			intent := defaultIntent()
			intent.Params[models.SecurityScenarioResponseHeaders] = json.RawMessage(`{"site_type":"` + tc.siteType + `"}`)
			intent.LevelOverrides = map[string]string{models.SecurityScenarioResponseHeaders: tc.level}
			policies, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioResponseHeaders, intent)
			if err != nil {
				t.Fatalf("构建失败: %v", err)
			}
			h := policies[0]
			if bool(h.ResponseHeadersHSTSEnabled) != tc.hstsOn || int(h.ResponseHeadersHSTSMaxAge) != tc.hstsAge {
				t.Fatalf("HSTS: enabled=%v max_age=%d, want %v/%d", h.ResponseHeadersHSTSEnabled, h.ResponseHeadersHSTSMaxAge, tc.hstsOn, tc.hstsAge)
			}
			if h.ResponseHeadersCSPMode != tc.cspMode || h.ResponseHeadersCSPTemplate != tc.cspTmpl {
				t.Fatalf("CSP: mode=%q template=%q, want %q/%q", h.ResponseHeadersCSPMode, h.ResponseHeadersCSPTemplate, tc.cspMode, tc.cspTmpl)
			}
			if tc.cspMode != models.SecurityHeadersOff && strings.TrimSpace(h.ResponseHeadersCSPValue) == "" {
				t.Fatalf("CSP 开启时必须带策略串，得到空串")
			}
		})
	}
}

// 回归：用户显式配置的 hsts / csp 参数优先于站点类型 × 强度的推荐值。
func TestSecurityScenarioTemplatesResponseHeadersExplicitParamsWin(t *testing.T) {
	intent := defaultIntent()
	intent.Params[models.SecurityScenarioResponseHeaders] = json.RawMessage(`{"site_type":"general","hsts":{"enabled":false,"max_age":0},"csp":{"mode":"enforce","template":"custom","value":"default-src 'none'","config":"{}"}}`)
	intent.LevelOverrides = map[string]string{models.SecurityScenarioResponseHeaders: models.SecurityScenarioStrengthTightest}
	policies, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioResponseHeaders, intent)
	if err != nil {
		t.Fatalf("构建失败: %v", err)
	}
	h := policies[0]
	if bool(h.ResponseHeadersHSTSEnabled) || h.ResponseHeadersCSPMode != models.SecurityHeadersCSPEnforce || h.ResponseHeadersCSPValue != "default-src 'none'" {
		t.Fatalf("显式参数必须优先: hsts=%v csp_mode=%q csp_value=%q", h.ResponseHeadersHSTSEnabled, h.ResponseHeadersCSPMode, h.ResponseHeadersCSPValue)
	}
}

// 畸形：非法站点类型必须被拒，不得静默回落。
func TestSecurityScenarioTemplatesResponseHeadersRejectsBadSiteType(t *testing.T) {
	intent := defaultIntent()
	intent.Params[models.SecurityScenarioResponseHeaders] = json.RawMessage(`{"site_type":"intranet"}`)
	if _, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioResponseHeaders, intent); err == nil {
		t.Fatalf("非法 site_type 必须被拒")
	}
}

// CSRF 目录必须声明 allowed_origins：模板经 scenarioSiteAllowedOrigins 消费该参数
// （额外允许的来源），目录漏声明会让用户在场景里配不了、只能靠改策略页。
func TestSecurityScenarioCatalogCSRFDeclaresAllowedOrigins(t *testing.T) {
	entry, ok := SecurityScenarioCatalogByKey(models.SecurityScenarioCSRF)
	if !ok {
		t.Fatal("csrf missing from catalog")
	}
	if !slices.Contains(entry.Settings, ScenarioSettingAllowedOrigins) {
		t.Fatalf("csrf settings=%v, must contain allowed_origins", entry.Settings)
	}
	// 默认登记带空清单（与防盗链同形），前端兜底有源。
	def, ok := SecurityScenarioDefaultParams(models.SecurityScenarioCSRF)
	if !ok || !strings.Contains(string(def), `"allowed_origins":[]`) {
		t.Fatalf("csrf default params must carry empty allowed_origins: %s", def)
	}
	// 模板确实消费：显式给一个来源，站点规则的允许来源含它。
	intent := defaultIntent()
	intent.Params[models.SecurityScenarioCSRF] = json.RawMessage(`{"methods":["POST"],"allowed_origins":["https://partner.test"]}`)
	origins, err := scenarioSiteAllowedOrigins(SecurityScenarioSiteFacts{SiteID: 1, Domain: "a.test"}, intent, models.SecurityScenarioCSRF)
	if err != nil {
		t.Fatalf("allowed origins: %v", err)
	}
	if !slices.Contains(origins, "https://partner.test") {
		t.Fatalf("allowed_origins param must reach the template, got %v", origins)
	}
}

// 误报优化按「类别」排除：每类对应一组 CRS 规则，默认两类（= 旧写死的 920273/942431），
// 用户可增减；非法类别被拒；关闭场景不产任何排除。
func TestSecurityScenarioTemplatesFalsePositiveCategories(t *testing.T) {
	intent := defaultIntent()
	intent.Enabled[models.SecurityScenarioWebAttack] = true
	intent.Enabled[models.SecurityScenarioFalsePositive] = true
	// 默认（无参数）：两类 = 旧种子两枚。
	policies, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioWebAttack, intent)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	defaultIDs := falsePositiveExcludedTargets(policies[0].CRSExcludedRules)
	slices.Sort(defaultIDs)
	if !slices.Equal(defaultIDs, []string{"920273", "942431"}) {
		t.Fatalf("默认误报排除应为 920273/942431, got %v", defaultIDs)
	}
	// 选更多类别：并集且去重。
	intent.Params[models.SecurityScenarioFalsePositive] = json.RawMessage(`{"categories":["non_ascii_body","session_fixation"]}`)
	policies, err = SecurityScenarioPolicyTemplates(models.SecurityScenarioWebAttack, intent)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	got := falsePositiveExcludedTargets(policies[0].CRSExcludedRules)
	slices.Sort(got)
	if !slices.Equal(got, []string{"920273", "943110", "943120"}) {
		t.Fatalf("类别排除并集: got %v", got)
	}
	// 畸形：非法类别被拒。
	intent.Params[models.SecurityScenarioFalsePositive] = json.RawMessage(`{"categories":["nope"]}`)
	if _, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioWebAttack, intent); err == nil {
		t.Fatalf("非法误报类别必须被拒")
	}
	// 回归：场景关闭不产误报排除（即使有参数）。
	intent.Enabled[models.SecurityScenarioFalsePositive] = false
	intent.Params[models.SecurityScenarioFalsePositive] = json.RawMessage(`{"categories":["session_fixation"]}`)
	policies, err = SecurityScenarioPolicyTemplates(models.SecurityScenarioWebAttack, intent)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if ids := falsePositiveExcludedTargets(policies[0].CRSExcludedRules); slices.Contains(ids, "943110") {
		t.Fatalf("关闭场景不得产误报排除: %v", ids)
	}
}

func falsePositiveExcludedTargets(raw json.RawMessage) []string {
	var entries []CRSExcludedEntry
	if err := json.Unmarshal(raw, &entries); err != nil {
		return nil
	}
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		out = append(out, e.Target)
	}
	return out
}

// 4xx 异常限流消费强度档（2026-12-28 用户裁定）：宽松 / 偏宽只看 404（探测扫描），
// 标准 = 401/403/404/429，偏严 / 严格扩展到更多 4xx；阈值按档位倍率缩放。用户显式
// 给了 status_codes / window_sec / max_requests 时以参数为准（回归形状）。
func TestSecurityScenarioTemplatesErrorRateLimitFollowsLevel(t *testing.T) {
	codesOf := func(level string, params string) []int {
		intent := defaultIntent()
		intent.LevelOverrides = map[string]string{models.SecurityScenarioCC: level}
		if params != "" {
			intent.Params[models.SecurityScenarioCC] = json.RawMessage(params)
		}
		rules, err := scenarioErrorRateLimitRules(intent)
		if err != nil {
			t.Fatalf("level %s: %v", level, err)
		}
		return rules[0].StatusCodes
	}
	if got := codesOf(models.SecurityScenarioStrengthRelaxed, ""); !slices.Equal(got, []int{404}) {
		t.Fatalf("宽松档只看 404, got %v", got)
	}
	if got := codesOf(models.SecurityScenarioStrengthStandard, ""); !slices.Equal(got, []int{401, 403, 404, 429}) {
		t.Fatalf("标准档 = 401/403/404/429, got %v", got)
	}
	strict := codesOf(models.SecurityScenarioStrengthTightest, "")
	if !slices.Contains(strict, 404) || !slices.Contains(strict, 400) || len(strict) <= 4 {
		t.Fatalf("严格档应扩展到更多 4xx, got %v", strict)
	}
	// 回归：显式状态码优先于档位。
	if got := codesOf(models.SecurityScenarioStrengthRelaxed, `{"status_codes":[418,420]}`); !slices.Equal(got, []int{418, 420}) {
		t.Fatalf("显式 status_codes 必须优先, got %v", got)
	}
	// 阈值随档位：宽松比标准宽（次数更多），严格比标准紧。
	countOf := func(level string) int {
		intent := defaultIntent()
		intent.LevelOverrides = map[string]string{models.SecurityScenarioCC: level}
		rules, _ := scenarioErrorRateLimitRules(intent)
		return rules[0].MaxRequests
	}
	if !(countOf(models.SecurityScenarioStrengthRelaxed) > countOf(models.SecurityScenarioStrengthStandard) && countOf(models.SecurityScenarioStrengthStandard) > countOf(models.SecurityScenarioStrengthTightest)) {
		t.Fatalf("次数应随档位收紧: relaxed=%d standard=%d tightest=%d", countOf(models.SecurityScenarioStrengthRelaxed), countOf(models.SecurityScenarioStrengthStandard), countOf(models.SecurityScenarioStrengthTightest))
	}
}

// 敏感文件防护按类别拦截（2026-12-28 用户裁定）：默认全部 7 类（= 旧行为）；选子集时只
// 拦所选类（未选类的样例路径不再命中）；非法类别被拒。
func TestSecurityScenarioTemplatesSensitiveFilesCategories(t *testing.T) {
	patternOf := func(params string) *regexp.Regexp {
		intent := defaultIntent()
		if params != "" {
			intent.Params[models.SecurityScenarioSensitiveFiles] = json.RawMessage(params)
		}
		policies, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioSensitiveFiles, intent)
		if err != nil {
			t.Fatalf("build: %v", err)
		}
		var rules []models.CustomRule
		if err := json.Unmarshal(policies[0].CustomRules, &rules); err != nil || len(rules) == 0 {
			t.Fatalf("custom rules: %v (n=%d)", err, len(rules))
		}
		pat := rules[0].Pattern
		if pat == "" && len(rules[0].Conditions) > 0 {
			pat = rules[0].Conditions[0].Pattern
		}
		re, err := regexp.Compile(pat)
		if err != nil {
			t.Fatalf("compile %q: %v", pat, err)
		}
		return re
	}
	// 默认：全类别——.git（版本控制）、.env（环境）、wp-config.php（暴露入口）都命中。
	all := patternOf("")
	for _, uri := range []string{"/.git/config", "/.env", "/wp-config.php", "/backup/db.sql"} {
		if !all.MatchString(uri) {
			t.Fatalf("默认应拦 %s", uri)
		}
	}
	// 子集：只选 version_control + env——.git/.env 命中，dump / 暴露入口不再命中。
	sub := patternOf(`{"categories":["version_control","env"]}`)
	for _, uri := range []string{"/.git/config", "/.env"} {
		if !sub.MatchString(uri) {
			t.Fatalf("所选类应拦 %s", uri)
		}
	}
	for _, uri := range []string{"/backup/db.sql", "/wp-config.php", "/.htpasswd"} {
		if sub.MatchString(uri) {
			t.Fatalf("未选类不得拦 %s", uri)
		}
	}
	// 畸形：非法类别被拒；空清单（一类都不拦）也被拒——那等于关掉场景，应直接关开关。
	for _, bad := range []string{`{"categories":["nope"]}`, `{"categories":[]}`} {
		intent := defaultIntent()
		intent.Params[models.SecurityScenarioSensitiveFiles] = json.RawMessage(bad)
		if _, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioSensitiveFiles, intent); err == nil {
			t.Fatalf("非法类别清单必须被拒: %s", bad)
		}
	}
}
