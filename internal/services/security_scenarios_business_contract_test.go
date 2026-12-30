package services

import (
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
)

// 本文件钉住场景目录/模板/计划/视图的业务参数与档位契约。
// 注释只写契约事实，不写流程编号。

func scenBizIsInvalidParam(err error) bool {
	var ve *ValidationError
	if !errors.As(err, &ve) {
		return false
	}
	return ve.Key == "security.scenarioParamInvalid"
}

func scenBizDefaultSettingsEntry(t *testing.T, key string) SecurityScenarioCatalogEntry {
	t.Helper()
	e, ok := SecurityScenarioCatalogByKey(key)
	if !ok {
		t.Fatalf("场景 %s 不在目录", key)
	}
	return e
}

func scenBizHasString(list []string, want string) bool {
	return slices.Contains(list, want)
}

// 1. geo 模式键（mode 主键、geo_mode 存量兼容）与 trustedProxy strict 指针化。
func TestScenarioBusinessGeoModeAndTrustedProxyStrict(t *testing.T) {
	defGeo, _ := SecurityScenarioDefaultParams(models.SecurityScenarioGeo)
	var gDef map[string]any
	_ = json.Unmarshal(defGeo, &gDef)
	if gDef["mode"] != "deny" {
		t.Fatalf("default_params.geo.mode 应保持 deny: %s", defGeo)
	}

	runGeo := func(params string) (string, error) {
		intent := models.DefaultSecurityScenarioIntent()
		intent.Params[models.SecurityScenarioGeo] = json.RawMessage(params)
		rows, err := scenarioGeoTemplate(intent)
		if err != nil {
			return "", err
		}
		return rows[0].GeoIPMode, nil
	}
	if got, err := runGeo(`{"geo_mode":"allow","regions":["中国"]}`); err != nil || got != "allow" {
		t.Fatalf("存量 geo_mode=allow 兼容失败: mode=%s err=%v", got, err)
	}
	if got, err := runGeo(`{"mode":"allow","geo_mode":"deny","regions":["中国"]}`); err != nil || got != "allow" {
		t.Fatalf("mode 显式存在时应优先于 geo_mode: mode=%s err=%v", got, err)
	}
	if _, err := runGeo(`{"mode":"invalid-mode","regions":["中国"]}`); err == nil {
		t.Fatal("非法 mode 必须报错")
	} else {
		var ve *ValidationError
		if !errors.As(err, &ve) || ve.Key != "security.scenarioParamInvalid" || len(ve.Args) == 0 || ve.Args[0] != "mode" {
			t.Fatalf("非法 mode 应返回 scenarioParamInvalid(mode): %+v", err)
		}
	}
	if _, err := runGeo(`{"geo_mode":"invalid-mode","regions":["中国"]}`); !scenBizIsInvalidParam(err) {
		t.Fatalf("非法存量 geo_mode 必须报 ValidationError，got %v", err)
	}

	// 计划层 normalize 同样处理 mode / geo_mode。
	intentNorm := models.DefaultSecurityScenarioIntent()
	intentNorm.Params[models.SecurityScenarioGeo] = json.RawMessage(`{"geo_mode":"allow","regions":["中国"]}`)
	gotNorm, err := normalizeScenarioIntent(intentNorm)
	if err != nil {
		t.Fatalf("normalize geo_mode 不应报错: %v", err)
	}
	rowsNorm, err := scenarioGeoTemplate(gotNorm)
	if err != nil || rowsNorm[0].GeoIPMode != "allow" {
		t.Fatalf("计划 normalize 后 geo_mode 未生效: %+v err=%v", rowsNorm, err)
	}
	badNorm := models.DefaultSecurityScenarioIntent()
	badNorm.Params[models.SecurityScenarioGeo] = json.RawMessage(`{"mode":"bad"}`)
	if _, err := normalizeScenarioIntent(badNorm); !scenBizIsInvalidParam(err) {
		t.Fatalf("normalize 必须拒非法 mode: %v", err)
	}

	// trustedProxy：未给 strict 键保持现状，显式 false 才关闭。
	cur := TrustedProxyConfig{Enabled: true, Strict: true, RangeRefsJSON: "[]", HeadersJSON: `["X-Forwarded-For"]`}
	for _, p := range []string{`{}`, `{"tp_headers":["CF-Connecting-IP"]}`} {
		in := models.DefaultSecurityScenarioIntent()
		in.Params[models.SecurityScenarioTrustedProxy] = json.RawMessage(p)
		cfg := TrustedProxyConfigForIntent(in, cur)
		if !cfg.Strict {
			t.Fatalf("未给 strict 键时不得把 current.Strict=true 关掉 (params=%s)", p)
		}
	}
	inOff := models.DefaultSecurityScenarioIntent()
	inOff.Params[models.SecurityScenarioTrustedProxy] = json.RawMessage(`{"strict":false}`)
	if cfg := TrustedProxyConfigForIntent(inOff, cur); cfg.Strict {
		t.Fatal("显式 strict:false 必须关闭严格模式")
	}
	inOn := models.DefaultSecurityScenarioIntent()
	inOn.Params[models.SecurityScenarioTrustedProxy] = json.RawMessage(`{"strict":true}`)
	if cfg := TrustedProxyConfigForIntent(inOn, TrustedProxyConfig{Strict: false}); !cfg.Strict {
		t.Fatal("显式 strict:true 必须开启严格模式")
	}
}

// 2+3. errorRateLimit 窗口与参数同源、非法参数不静默回退、全场景档位默认值契约。
func TestScenarioBusinessErrorRateLimitAndLevelDefaults(t *testing.T) {
	windowOf := func(level, params string) (scenarioPathRule, error) {
		in := models.DefaultSecurityScenarioIntent()
		in.LevelOverrides[models.SecurityScenarioCC] = level
		if params != "" {
			in.Params[models.SecurityScenarioCC] = json.RawMessage(params)
		}
		rules, err := scenarioErrorRateLimitRules(in)
		if err != nil {
			return scenarioPathRule{}, err
		}
		return rules[0], nil
	}
	for level, pair := range map[string][2]int{
		models.SecurityScenarioStrengthRelaxed:  {120, 120},
		models.SecurityScenarioStrengthLenient:  {90, 90},
		models.SecurityScenarioStrengthStandard: {60, 60},
		models.SecurityScenarioStrengthStrict:   {45, 45},
		models.SecurityScenarioStrengthTightest: {30, 30},
	} {
		wantWin, wantMax := pair[0], pair[1]
		r, err := windowOf(level, "")
		if err != nil {
			t.Fatalf("level %s: %v", level, err)
		}
		if r.WindowSec != wantWin || r.MaxRequests != wantMax {
			t.Fatalf("level %s 窗口/次数应取档位推荐 (%d/%d)，got (%d/%d)", level, wantWin, wantMax, r.WindowSec, r.MaxRequests)
		}
	}
	if r, err := windowOf(models.SecurityScenarioStrengthRelaxed, `{"window_sec":15,"max_requests":222,"status_codes":[401,404]}`); err != nil || r.WindowSec != 15 || r.MaxRequests != 222 || !slices.Equal(r.StatusCodes, []int{401, 404}) {
		t.Fatalf("显式覆盖未生效: %+v err=%v", r, err)
	}
	for _, bad := range []string{
		`{"window_sec":0}`, `{"window_sec":-3}`, `{"window_sec":86401}`, `{"window_sec":"60"}`,
		`{"max_requests":0}`, `{"max_requests":100001}`, `{"max_requests":1.5}`,
		`{"status_codes":[]}`, `{"status_codes":[200]}`, `{"status_codes":[500]}`, `{"status_codes":["404"]}`,
	} {
		if _, err := windowOf(models.SecurityScenarioStrengthStandard, bad); !scenBizIsInvalidParam(err) {
			t.Fatalf("非法参数 %s 必须报 ValidationError，got %v", bad, err)
		}
	}

	// 全场景：只给 level 不写覆盖键时，模板/专属配置产物 == level_defaults_by_level。
	levels := []string{
		models.SecurityScenarioStrengthRelaxed, models.SecurityScenarioStrengthLenient,
		models.SecurityScenarioStrengthStandard, models.SecurityScenarioStrengthStrict,
		models.SecurityScenarioStrengthTightest,
	}
	for _, level := range levels {
		base := models.DefaultSecurityScenarioIntent()
		base.LevelOverrides = map[string]string{
			models.SecurityScenarioLoginProtect:    level,
			models.SecurityScenarioCC:              level,
			models.SecurityScenarioAutoban:         level,
			models.SecurityScenarioResponseHeaders: level,
			models.SecurityScenarioWebAttack:       level,
			models.SecurityScenarioDataLeak:        level,
		}
		defs := scenarioLevelDefaultsByLevel(base)

		// 状态码限次（已并入统一 CC 卡档位参数）
		erRules, err := scenarioErrorRateLimitRules(base)
		if err != nil {
			t.Fatalf("status rate limit %s: %v", level, err)
		}
		erDef := defs[models.SecurityScenarioCC][level]
		wantCodes, _ := erDef["status_codes"].([]int)
		if erRules[0].WindowSec != erDef["window_sec"].(int) || erRules[0].MaxRequests != erDef["max_requests"].(int) || !slices.Equal(erRules[0].StatusCodes, wantCodes) {
			t.Fatalf("errorRateLimit 模板与 level_defaults 不符 (%s): rule=%+v def=%+v", level, erRules[0], erDef)
		}
		// loginProtect
		lpRules, err := scenarioLoginProtectRules(mustBizStrength(t, base, models.SecurityScenarioLoginProtect), base)
		if err != nil {
			t.Fatalf("loginProtect %s: %v", level, err)
		}
		if lpRules[0].MaxRequests != defs[models.SecurityScenarioLoginProtect][level]["login_failures"].(int) {
			t.Fatalf("loginProtect.login_failures 与 level_defaults 不符 (%s)", level)
		}
		// cc.cc_multiplier（通过规模基准倍率落列校验）
		ccPols, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioCC, base)
		if err != nil {
			t.Fatalf("cc %s: %v", level, err)
		}
		mult := defs[models.SecurityScenarioCC][level]["cc_multiplier"].(float64)
		for i, scaleKey := range []string{models.SecurityScenarioScalePersonal, models.SecurityScenarioScaleBusiness, models.SecurityScenarioScaleHeavy, models.SecurityScenarioScaleAPI} {
			bp, _ := SecurityScenarioScaleProfileFor(scaleKey, 1)
			if ccPols[i].CCRPSLimit != scenarioScaledThreshold(bp.RPSLimit, mult) {
				t.Fatalf("cc.cc_multiplier 未按 level_defaults 生效 (%s row %d)", level, i)
			}
		}
		// autoban 4 键
		abCfg, err := SecurityScenarioAutobanConfigForIntent(base)
		if err != nil {
			t.Fatalf("autoban %s: %v", level, err)
		}
		abDef := defs[models.SecurityScenarioAutoban][level]
		if abCfg.Threshold != abDef["autoban_threshold"].(int) ||
			abCfg.WindowMinutes != abDef["autoban_window_minutes"].(int) ||
			abCfg.Duration != abDef["autoban_duration"].(string) ||
			abCfg.Escalation != abDef["autoban_escalation"].(string) {
			t.Fatalf("autoban 4 键与 level_defaults 不符 (%s): cfg=%+v def=%+v", level, abCfg, abDef)
		}
		// responseHeaders 五键
		hPols, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioResponseHeaders, base)
		if err != nil {
			t.Fatalf("responseHeaders %s: %v", level, err)
		}
		hDef := defs[models.SecurityScenarioResponseHeaders][level]
		h := hPols[0]
		if h.ResponseHeadersHSTSEnabled != hDef["hsts_enabled"].(bool) ||
			h.ResponseHeadersCSPMode != hDef["csp_mode"].(string) ||
			h.ResponseHeadersXFrameOptions != hDef["x_frame_options"].(string) ||
			h.ResponseHeadersXContentTypeOptions != hDef["x_content_type_options"].(string) {
			t.Fatalf("responseHeaders 与 level_defaults 不符 (%s): %+v vs %+v", level, h, hDef)
		}
		if h.ResponseHeadersHSTSEnabled && h.ResponseHeadersHSTSMaxAge != hDef["hsts_max_age"].(int) {
			t.Fatalf("responseHeaders HSTSMaxAge 不符 (%s): %d vs %d", level, h.ResponseHeadersHSTSMaxAge, hDef["hsts_max_age"])
		}
		// webAttack.anomaly_threshold
		wPols, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioWebAttack, base)
		if err != nil {
			t.Fatalf("webAttack %s: %v", level, err)
		}
		if wPols[0].AnomalyThreshold != defs[models.SecurityScenarioWebAttack][level]["anomaly_threshold"].(int) {
			t.Fatalf("webAttack.anomaly_threshold 与 level_defaults 不符 (%s)", level)
		}
	}
}

func mustBizStrength(t *testing.T, intent models.SecurityScenarioIntent, key string) SecurityScenarioStrength {
	t.Helper()
	st, err := SecurityScenarioStrengthFor(intent, key)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func scenBizSeedBlockPage(t *testing.T, name, content string) int {
	t.Helper()
	id := 780001
	if err := db.DB.QueryRow(`SELECT COALESCE(MAX(id), 780000) + 1 FROM security_block_pages WHERE id >= 780000`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`INSERT INTO security_block_pages (id, name, content, content_type, is_default, is_builtin) VALUES (?, ?, ?, 'text/html; charset=utf-8', 0, 0)`, id, name, content); err != nil {
		t.Fatalf("插入拦截页 %s: %v", name, err)
	}
	return id
}

func scenBizParsePathRules(t *testing.T, raw json.RawMessage) []map[string]any {
	t.Helper()
	var out []map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("解析 CCPathRules: %v (%s)", err, raw)
	}
	return out
}

func scenBizRuleByID(t *testing.T, rules []map[string]any, id string) map[string]any {
	t.Helper()
	for _, r := range rules {
		if r["id"] == id {
			return r
		}
	}
	t.Fatalf("路径规则 %s 不存在: %+v", id, rules)
	return nil
}

// 4+5. pathRateLimit status_codes、五场景拦截页消费与 CC 共享行解耦。
func TestScenarioBusinessPathRulesAndBlockPages(t *testing.T) {
	scenarioTestEnv(t)
	customHTML := `<html>custom-biz-page-marker</html>`
	customPageID := scenBizSeedBlockPage(t, "业务契约自定义拦截页", customHTML)
	plain2ID := scenBizSeedBlockPage(t, "业务契约防盗链专用页", `<html>hotlink-specific-page</html>`)
	csrfPageID := scenBizSeedBlockPage(t, "业务契约CSRF专用页", `<html>csrf-specific-page</html>`)
	defaultHTML := ""
	if err := db.DB.QueryRow(`SELECT COALESCE(content,'') FROM security_block_pages WHERE id=?`, models.BlockPageDefaultID).Scan(&defaultHTML); err != nil || defaultHTML == "" {
		t.Fatalf("默认拦截页应存在且非空: %q %v", defaultHTML, err)
	}

	// pathRateLimit status_codes 透传与值域。
	prBase := func(entryExtra string) models.SecurityScenarioIntent {
		in := models.DefaultSecurityScenarioIntent()
		in.Params[models.SecurityScenarioPathRateLimit] = json.RawMessage(`{"entries":[{"path_prefixes":["/api"],"window_sec":60,"max_requests":10,"action":"reject"` + entryExtra + `}]}`)
		return in
	}
	prPols, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioPathRateLimit, prBase(`, "status_codes":[401,429]`))
	if err != nil {
		t.Fatalf("pathRateLimit 合法 status_codes 被拒: %v", err)
	}
	prRules := scenBizParsePathRules(t, prPols[0].CCPathRules)
	gotCodes := prRules[0]["status_codes"]
	codesJSON, _ := json.Marshal(gotCodes)
	if string(codesJSON) != "[401,429]" {
		t.Fatalf("pathRateLimit status_codes 未透传: %s", codesJSON)
	}
	for _, okExtra := range []string{``, `, "status_codes":[]`} {
		pols, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioPathRateLimit, prBase(okExtra))
		if err != nil {
			t.Fatalf("空 status_codes 应允许（统计全部状态码）: %v", err)
		}
		var typed []scenarioPathRule
		_ = json.Unmarshal(pols[0].CCPathRules, &typed)
		if len(typed[0].StatusCodes) != 0 {
			t.Fatalf("空 status_codes 应解析为长度 0: %v", typed[0].StatusCodes)
		}
	}
	for _, badExtra := range []string{`, "status_codes":[200]`, `, "status_codes":[399]`, `, "status_codes":[500]`, `, "status_codes":["401"]`, `, "status_codes":[1.5]`} {
		if _, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioPathRateLimit, prBase(badExtra)); !scenBizIsInvalidParam(err) {
			t.Fatalf("非法 pathRateLimit status_codes %s 必须报 ValidationError: %v", badExtra, err)
		}
	}

	// 三条路径规则场景：BlockPageHTML / BlockResponseMode 写入各自路径规则。
	for _, tc := range []struct {
		key      string
		params   string
		wantID   string
		wantHTML string
	}{
		{models.SecurityScenarioLoginProtect, `{"block_page":` + itoa(customPageID) + `,"block_response_mode":"json"}`, "loginprotect-login", customHTML},
	} {
		in := models.DefaultSecurityScenarioIntent()
		in.Params[tc.key] = json.RawMessage(tc.params)
		pols, err := SecurityScenarioPolicyTemplates(tc.key, in)
		if err != nil {
			t.Fatalf("%s 模板失败: %v", tc.key, err)
		}
		r := scenBizRuleByID(t, scenBizParsePathRules(t, pols[0].CCPathRules), tc.wantID)
		if r["block_page_html"] != tc.wantHTML || r["block_response_mode"] != "json" {
			t.Fatalf("%s 路径规则拦截页字段不符: %+v", tc.key, r)
		}
		// 缺省：默认拦截页 HTML + auto。
		inDef := models.DefaultSecurityScenarioIntent()
		polsDef, err := SecurityScenarioPolicyTemplates(tc.key, inDef)
		if err != nil {
			t.Fatalf("%s 默认模板失败: %v", tc.key, err)
		}
		rDef := scenBizRuleByID(t, scenBizParsePathRules(t, polsDef[0].CCPathRules), tc.wantID)
		if rDef["block_page_html"] != defaultHTML || rDef["block_response_mode"] != "auto" {
			t.Fatalf("%s 默认路径规则拦截页字段不符: %+v", tc.key, rDef)
		}
		// 选人机挑战页：含 {{human_ 占位符不得用于 reject 路径规则。
		if _, err := db.DB.Exec(`INSERT INTO security_block_pages (id, name, content, content_type) VALUES (?, '测试滑块页', '<html>{{human_verify_widget}}</html>', 'text/html; charset=utf-8') ON CONFLICT(id) DO UPDATE SET content=excluded.content`, models.BlockPageHumanSliderID); err != nil {
			t.Fatal(err)
		}
		inHuman := models.DefaultSecurityScenarioIntent()
		inHuman.Params[tc.key] = json.RawMessage(`{"block_page":` + itoa(models.BlockPageHumanSliderID) + `}`)
		polsH, err := SecurityScenarioPolicyTemplates(tc.key, inHuman)
		if err != nil {
			t.Fatalf("%s 选人机关联页模板: %v", tc.key, err)
		}
		rH := scenBizRuleByID(t, scenBizParsePathRules(t, polsH[0].CCPathRules), tc.wantID)
		htmlH, _ := rH["block_page_html"].(string)
		if strings.Contains(htmlH, "{{human_") || htmlH != defaultHTML {
			t.Fatalf("%s 不得把含 human 占位符的页用于路径规则 reject: %q", tc.key, htmlH)
		}
	}

	// 异常行为限制与 CC 共享同一托管策略，不携带独立路径拦截页/响应覆盖（引擎回退共享策略拦截页）。
	erBpIn := models.DefaultSecurityScenarioIntent()
	erBpIn.Params[models.SecurityScenarioErrorRateLimit] = json.RawMessage(`{"block_page":` + itoa(customPageID) + `,"block_response_mode":"json"}`)
	erBpPols, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioErrorRateLimit, erBpIn)
	if err != nil {
		t.Fatalf("errorRateLimit 模板失败: %v", err)
	}
	erRule := scenBizRuleByID(t, scenBizParsePathRules(t, erBpPols[0].CCPathRules), "errorratelimit-site")
	if htmlVal, _ := erRule["block_page_html"].(string); htmlVal != "" {
		t.Fatalf("errorRateLimit 路径规则不得写入独立 block_page_html: %q", htmlVal)
	}

	// pathRateLimit 路径规则同样带 block_page_html / block_response_mode。
	prPageIn := prBase(`, "status_codes":[]`)
	prPageIn.Params[models.SecurityScenarioPathRateLimit] = json.RawMessage(`{"block_page":` + itoa(customPageID) + `,"block_response_mode":"html","entries":[{"path_prefixes":["/api"],"window_sec":60,"max_requests":10,"action":"reject"}]}`)
	prPagePols, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioPathRateLimit, prPageIn)
	if err != nil {
		t.Fatal(err)
	}
	prR := scenBizParsePathRules(t, prPagePols[0].CCPathRules)[0]
	if prR["block_page_html"] != customHTML || prR["block_response_mode"] != "html" {
		t.Fatalf("pathRateLimit 路径规则拦截页字段不符: %+v", prR)
	}

	// CC 共享行 BlockPageID 只由 cc 自身决定；pathRateLimit 不改 CC 共享行。
	ccMix := models.DefaultSecurityScenarioIntent()
	ccMix.Params[models.SecurityScenarioPathRateLimit] = json.RawMessage(`{"block_page":` + itoa(plain2ID) + `,"block_response_mode":"json","entries":[{"path_prefixes":["/api"],"window_sec":60,"max_requests":10,"action":"reject"}]}`)
	ccOnlyPols, err := scenarioCCFamilyMerged(ccMix, mustScenarioStrength(t, ccMix), map[string]bool{models.SecurityScenarioCC: true, models.SecurityScenarioPathRateLimit: true})
	if err != nil {
		t.Fatalf("合并 CC 家族: %v", err)
	}
	for i, row := range ccOnlyPols {
		if row.BlockPageID != models.BlockPageHumanSliderID {
			t.Fatalf("CC 共享行 BlockPageID 被 pathRateLimit 污染: row=%d got=%d want=%d", i, row.BlockPageID, models.BlockPageHumanSliderID)
		}
		if row.BlockResponseMode != "auto" {
			t.Fatalf("CC 共享行 BlockResponseMode 被 pathRateLimit 污染: %s", row.BlockResponseMode)
		}
	}

	// hotlink / csrf BlockPageID。
	siteFacts := SecurityScenarioSiteFacts{SiteID: 1, Domain: "shop.test"}
	mkSite := func(hOn, cOn bool, hp, cp any) models.SecurityScenarioIntent {
		in := models.DefaultSecurityScenarioIntent()
		in.Enabled[models.SecurityScenarioHotlink] = hOn
		in.Enabled[models.SecurityScenarioCSRF] = cOn
		if hp != nil {
			b, _ := json.Marshal(map[string]any{"block_page": hp})
			in.Params[models.SecurityScenarioHotlink] = b
		}
		if cp != nil {
			b, _ := json.Marshal(map[string]any{"block_page": cp})
			in.Params[models.SecurityScenarioCSRF] = b
		}
		return in
	}
	if p, err := SecurityScenarioSiteRuleTemplate(siteFacts, mkSite(true, false, plain2ID, nil)); err != nil || p.BlockPageID != plain2ID {
		t.Fatalf("hotlink 自定义拦截页未生效: %+v %v", p, err)
	}
	if p, err := SecurityScenarioSiteRuleTemplate(siteFacts, mkSite(false, true, nil, csrfPageID)); err != nil || p.BlockPageID != csrfPageID {
		t.Fatalf("csrf 自定义拦截页未生效: %+v %v", p, err)
	}
	if p, err := SecurityScenarioSiteRuleTemplate(siteFacts, mkSite(true, true, plain2ID, csrfPageID)); err != nil || p.BlockPageID != plain2ID {
		t.Fatalf("合并行两者显式不同非零页应取 hotlink 优先: %+v %v", p, err)
	}
	if p, err := SecurityScenarioSiteRuleTemplate(siteFacts, mkSite(true, true, 0, nil)); err != nil || p.BlockPageID != models.BlockPageDefaultID {
		t.Fatalf("缺省/0 应用默认拦截页: %+v %v", p, err)
	}
	if _, err := SecurityScenarioSiteRuleTemplate(siteFacts, mkSite(true, false, 987654321, nil)); !errors.As(err, new(*ValidationError)) {
		t.Fatalf("hotlink 显式不存在的拦截页 ID 应报校验错误: %v", err)
	}
}

// 7+8+9. 等待室上界与 ttl_minutes、敏感文件/误报类别与启用事实、只开子场景不开 CC 检测。
func TestScenarioBusinessWaitingRoomFalsePositiveAndCCDetect(t *testing.T) {
	// max_active / capacity 1..100000 两路校验。
	for _, bad := range []string{`{"max_active":100001}`, `{"capacity":100001}`, `{"max_active":0}`} {
		in := models.DefaultSecurityScenarioIntent()
		in.Params[models.SecurityScenarioWaitingRoom] = json.RawMessage(bad)
		if _, err := scenarioLevelParamsEffective(in, models.SecurityScenarioWaitingRoom); !scenBizIsInvalidParam(err) {
			t.Fatalf("scenarioLevelParamsEffective 应拒越界 %s: %v", bad, err)
		}
		base := []models.SecurityPolicy{scenarioBasePolicy("cc", models.PolicyTypeStage2)}
		if _, err := scenarioInjectWaitingRoom(base, scenarioStrengthLevels[models.SecurityScenarioStrengthStandard], in); !scenBizIsInvalidParam(err) {
			t.Fatalf("scenarioInjectWaitingRoom 应拒越界 %s: %v", bad, err)
		}
	}
	okIn := models.DefaultSecurityScenarioIntent()
	okIn.Params[models.SecurityScenarioWaitingRoom] = json.RawMessage(`{"max_active":100000,"capacity":100000}`)
	if _, err := scenarioLevelParamsEffective(okIn, models.SecurityScenarioWaitingRoom); err != nil {
		t.Fatalf("上界 100000 应合法: %v", err)
	}

	// ttl_minutes：Settings 有、level_param_keys 无、default=0、0 跟随基准、1..1440 覆盖。
	wEntry := scenBizDefaultSettingsEntry(t, models.SecurityScenarioWaitingRoom)
	if !scenBizHasString(wEntry.Settings, "ttl_minutes") {
		t.Fatalf("waitingRoom Settings 缺 ttl_minutes: %v", wEntry.Settings)
	}
	if scenBizHasString(wEntry.LevelParamKeys, "ttl_minutes") {
		t.Fatalf("ttl_minutes 不得进 level_param_keys: %v", wEntry.LevelParamKeys)
	}
	wDef, _ := SecurityScenarioDefaultParams(models.SecurityScenarioWaitingRoom)
	var wDefM map[string]any
	_ = json.Unmarshal(wDef, &wDefM)
	if v, has := wDefM["ttl_minutes"]; !has || v.(float64) != 0 {
		t.Fatalf("default_params.waitingRoom.ttl_minutes 应为 0: %s", wDef)
	}
	wFamily := make([]models.SecurityPolicy, 4)
	for i := range wFamily {
		wFamily[i] = scenarioBasePolicy("cc", models.PolicyTypeStage2)
	}
	for _, tc := range []struct {
		params  string
		wantTTL int
		wantErr bool
	}{
		{`{"ttl_minutes":30}`, 30, false},
		{`{"ttl_minutes":1}`, 1, false},
		{`{"ttl_minutes":1440}`, 1440, false},
		{`{"ttl_minutes":0}`, 0, false}, // 0 后面与规模基准比对
		{`{}`, 0, false},
		{`{"ttl_minutes":1441}`, 0, true},
		{`{"ttl_minutes":-1}`, 0, true},
	} {
		in := models.DefaultSecurityScenarioIntent()
		in.Params[models.SecurityScenarioWaitingRoom] = json.RawMessage(tc.params)
		if _, err := scenarioLevelParamsEffective(in, models.SecurityScenarioWaitingRoom); tc.wantErr {
			if !scenBizIsInvalidParam(err) {
				t.Fatalf("ttl_minutes 越界应在 Effective 报 ValidationError: %s (%v)", tc.params, err)
			}
		} else if err != nil {
			t.Fatalf("合法 ttl_minutes 在 Effective 被拒: %s (%v)", tc.params, err)
		}
		out, err := scenarioInjectWaitingRoom(append([]models.SecurityPolicy(nil), wFamily...), scenarioStrengthLevels[models.SecurityScenarioStrengthStandard], in)
		if tc.wantErr {
			if !scenBizIsInvalidParam(err) {
				t.Fatalf("scenarioInjectWaitingRoom 应拒 %s: %v", tc.params, err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("scenarioInjectWaitingRoom 拒合法参数 %s: %v", tc.params, err)
		}
		var qc scenarioQueueConfig
		_ = json.Unmarshal(out[0].QueueConfig, &qc)
		baseProf, _ := SecurityScenarioScaleProfileFor(models.SecurityScenarioScalePersonal, 1)
		want := tc.wantTTL
		if want == 0 {
			want = baseProf.QueueTTLMinutes
		}
		if qc.TTLMinutes != want {
			t.Fatalf("ttl_minutes=%s 生效 TTL 应 %d，got %d", tc.params, want, qc.TTLMinutes)
		}
	}

	// sensitiveFiles 显式 categories:[] 拒绝；falsePositive categories:[] 允许。
	sfIn := models.DefaultSecurityScenarioIntent()
	sfIn.Params[models.SecurityScenarioSensitiveFiles] = json.RawMessage(`{"categories":[]}`)
	if _, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioSensitiveFiles, sfIn); !scenBizIsInvalidParam(err) {
		t.Fatalf("sensitiveFiles categories:[] 必须拒: %v", err)
	}
	fpIn := models.DefaultSecurityScenarioIntent()
	fpIn.Params[models.SecurityScenarioFalsePositive] = json.RawMessage(`{"categories":[]}`)
	if err := scenarioFalsePositiveValidate(fpIn); err != nil {
		t.Fatalf("falsePositive categories:[] 应允许: %v", err)
	}

	// falsePositive 卡片 enabled 事实：非默认 4 类、空 0 类豁免均不误判；关闭为 false。
	scenarioTestEnv(t)
	seedScenarioSite(t, 1, "fp_site", "http", "fp.test")
	applyFP := func(on bool, cats string) bool {
		in := models.DefaultSecurityScenarioIntent()
		in.Enabled = map[string]bool{models.SecurityScenarioFalsePositive: on, models.SecurityScenarioWebAttack: true}
		in.Params[models.SecurityScenarioFalsePositive] = json.RawMessage(`{"categories":` + cats + `}`)
		if _, err := ApplySecurityScenarios(in, false, 1); err != nil {
			t.Fatalf("应用误报优化 (on=%v cats=%s): %v", on, cats, err)
		}
		v, err := GetSecurityScenarioView()
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range v.Scenarios {
			if s.Key == models.SecurityScenarioFalsePositive {
				return s.Enabled
			}
		}
		t.Fatal("视图缺 falsePositive")
		return false
	}
	if !applyFP(true, `["strict_charset_headers","char_anomaly_args_strict","char_anomaly_cookies","session_fixation"]`) {
		t.Fatal("只勾非默认 4 类误报类别后 state.enabled 应为 true")
	}
	if !applyFP(true, `[]`) {
		t.Fatal("意图开启 + categories:[]（豁免 0 类）不应误判为未启用")
	}
	if applyFP(false, `[]`) {
		t.Fatal("意图关闭后 state.enabled 应为 false")
	}

	// 只开 loginProtect 不开 cc：共享 CC 行 CCDetectEnabled=false 且带登录路径规则。
	ccIntent := models.DefaultSecurityScenarioIntent()
	ccIntent.Enabled = map[string]bool{
		models.SecurityScenarioCC:             false,
		models.SecurityScenarioErrorRateLimit: false,
		models.SecurityScenarioLoginProtect:   true,
	}
	ccEff := scenarioEffectiveEnabled(ccIntent)
	merged, err := scenarioCCFamilyMerged(ccIntent, mustScenarioStrength(t, ccIntent), ccEff)
	if err != nil {
		t.Fatalf("scenarioCCFamilyMerged: %v", err)
	}
	for i, row := range merged {
		if row.CCDetectEnabled {
			t.Fatalf("只开 loginProtect 时共享 CC 行 CCDetectEnabled 必须为 false (row %d)", i)
		}
		ids := scenarioPathRuleIDsOf(&row)
		if !slices.Contains(ids, "loginprotect-login") {
			t.Fatalf("CCPathRules 应保留 loginProtect 规则: %v", ids)
		}
	}
}

// 10+11. webAttack 额外分类五档推荐与自定义判定 levelParamsOnly。
func TestScenarioBusinessExtraCategoriesAndCustomized(t *testing.T) {
	wEntry := scenBizDefaultSettingsEntry(t, models.SecurityScenarioWebAttack)
	if !scenBizHasString(wEntry.LevelParamKeys, "excluded_categories") {
		t.Fatalf("webAttack level_param_keys 应含 excluded_categories: %v", wEntry.LevelParamKeys)
	}
	defs := scenarioLevelDefaultsByLevel(models.DefaultSecurityScenarioIntent())[models.SecurityScenarioWebAttack]
	exclOf := func(lv string) []string {
		t.Helper()
		v, ok := defs[lv]["excluded_categories"].([]string)
		if !ok {
			t.Fatalf("档位 %s excluded_categories 应为 []string，got %T", lv, defs[lv]["excluded_categories"])
		}
		return v
	}
	for _, lv := range []string{models.SecurityScenarioStrengthStandard, models.SecurityScenarioStrengthStrict, models.SecurityScenarioStrengthTightest} {
		if len(exclOf(lv)) != 0 {
			t.Fatalf("标准/偏严/最严档 excluded_categories 应为空: %s -> %v", lv, exclOf(lv))
		}
	}
	relaxedEx := exclOf(models.SecurityScenarioStrengthRelaxed)
	lenientEx := exclOf(models.SecurityScenarioStrengthLenient)
	if len(lenientEx) < 1 || len(lenientEx) > 3 {
		t.Fatalf("偏宽档应排除 1–3 个额外分类: %v", lenientEx)
	}
	if len(relaxedEx) <= len(lenientEx) {
		t.Fatalf("宽松档排除集应比偏宽档更宽: relaxed=%v lenient=%v", relaxedEx, lenientEx)
	}
	for _, code := range lenientEx {
		if !slices.Contains(relaxedEx, code) {
			t.Fatalf("宽松档 excluded_categories 必须是偏宽档超集，缺 %s", code)
		}
	}
	for _, code := range append(slices.Clone(relaxedEx), lenientEx...) {
		if _, fixed := scenarioAttackTypeGroups[code]; fixed {
			t.Fatalf("推荐排除集不得含固定 15 组分类: %s", code)
		}
		switch code {
		case CRSCategoryWebshell, CRSCategoryResponseSQLDisclosure, "ruleset.init", "ruleset.scoringThreshold", "ruleset.responseBlockingEvaluation":
			t.Fatalf("推荐排除集不得排除保留项/计分出口: %s", code)
		}
	}

	// 模板消费：未给键用档推荐；显式 [] 全启用不排除；显式值优先。
	crsRuleIndexMu.Lock()
	savedCache, savedKey := crsRuleIndexCache, crsRuleIndexKey
	idx := &CRSRuleIndex{Version: "biz-test"}
	allCodes := map[string]bool{}
	for _, lv := range []string{models.SecurityScenarioStrengthRelaxed, models.SecurityScenarioStrengthLenient} {
		for _, c := range exclOf(lv) {
			allCodes[c] = true
		}
	}
	n := 0
	for c := range allCodes {
		n++
		idx.Rules = append(idx.Rules, CRSRuleIndexEntry{ID: strconv.Itoa(951000 + n), Category: c})
	}
	idx.Rules = append(idx.Rules, CRSRuleIndexEntry{ID: "955001", Category: CRSCategoryWebshell})
	crsRuleIndexCache = idx
	crsRuleIndexKey = crsRuleIndexCacheKey(crsRuleIndexVersion())
	crsRuleIndexMu.Unlock()
	t.Cleanup(func() {
		crsRuleIndexMu.Lock()
		crsRuleIndexCache, crsRuleIndexKey = savedCache, savedKey
		crsRuleIndexMu.Unlock()
	})

	polExclCount := func(lv, params string) int {
		in := models.DefaultSecurityScenarioIntent()
		in.LevelOverrides[models.SecurityScenarioWebAttack] = lv
		if params != "" {
			in.Params[models.SecurityScenarioWebAttack] = json.RawMessage(params)
		}
		pols, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioWebAttack, in)
		if err != nil {
			t.Fatalf("webAttack 模板: %v", err)
		}
		cnt := 0
		for _, e := range ParseCRSExcludedRules(string(pols[0].CRSExcludedRules)) {
			if strings.HasPrefix(e.Target, "951") || strings.HasPrefix(e.Target, "955") {
				cnt++
			}
		}
		return cnt
	}
	if polExclCount(models.SecurityScenarioStrengthLenient, "") != len(lenientEx) {
		t.Fatalf("未显式给 excluded_categories 时应按偏宽档推荐排除 (%d 个分类规则)，got %d", len(lenientEx), polExclCount(models.SecurityScenarioStrengthLenient, ""))
	}
	if got := polExclCount(models.SecurityScenarioStrengthLenient, `{"excluded_categories":[]}`); got != 0 {
		t.Fatalf("显式 excluded_categories:[] 应全启用不排除，got %d 条", got)
	}
	relaxedDefault := polExclCount(models.SecurityScenarioStrengthRelaxed, "")
	if relaxedDefault != len(relaxedEx) || relaxedDefault <= len(lenientEx) {
		t.Fatalf("宽松档默认排除应多于偏宽档: relaxed=%d (%d) lenient=%d", relaxedDefault, len(relaxedEx), len(lenientEx))
	}
	// 自定义判定：显式 [] 在宽松档偏离推荐 → true；在标准档等于推荐 → false。
	inCust := models.DefaultSecurityScenarioIntent()
	inCust.LevelOverrides[models.SecurityScenarioWebAttack] = models.SecurityScenarioStrengthRelaxed
	inCust.Params[models.SecurityScenarioWebAttack] = json.RawMessage(`{"excluded_categories":[]}`)
	if !scenarioParamsCustomized(inCust, models.SecurityScenarioWebAttack) {
		t.Fatal("宽松档显式清空 excluded_categories 偏离推荐应判自定义")
	}

	// levelParamsOnly 自定义判定：非档位业务键不再影响。
	hotOnly := models.DefaultSecurityScenarioIntent()
	hotOnly.Params[models.SecurityScenarioHotlink] = json.RawMessage(`{"protected_extensions":["jpg"]}`)
	if scenarioParamsCustomized(hotOnly, models.SecurityScenarioHotlink) {
		t.Fatal("hotlink 无档位参数，任何参数偏离都不应判 params_customized")
	}
	tpOnly := models.DefaultSecurityScenarioIntent()
	tpOnly.Params[models.SecurityScenarioTrustedProxy] = json.RawMessage(`{"strict":true}`)
	if scenarioParamsCustomized(tpOnly, models.SecurityScenarioTrustedProxy) {
		t.Fatal("trustedProxy 无档位参数，strict 偏离不应判 params_customized")
	}
	geoOnly := models.DefaultSecurityScenarioIntent()
	geoOnly.Params[models.SecurityScenarioGeo] = json.RawMessage(`{"mode":"allow"}`)
	if scenarioParamsCustomized(geoOnly, models.SecurityScenarioGeo) {
		t.Fatal("geo mode 是非档位业务键，不应判 params_customized")
	}
	// autoban 旧字符串键不污染规范化比对。
	abLegacy := models.DefaultSecurityScenarioIntent()
	abLegacy.Params[models.SecurityScenarioAutoban] = json.RawMessage(`{"autoban_duration":"1h"}`)
	if scenarioParamsCustomized(abLegacy, models.SecurityScenarioAutoban) {
		t.Fatal("autoban 旧字符串 autoban_duration=1h 等于标准档推荐，不应判自定义")
	}
	abNew := models.DefaultSecurityScenarioIntent()
	abNew.Params[models.SecurityScenarioAutoban] = json.RawMessage(`{"autoban_duration_minutes":30}`)
	if !scenarioParamsCustomized(abNew, models.SecurityScenarioAutoban) {
		t.Fatal("autoban_duration_minutes 偏离标准档推荐应判自定义")
	}
	// 两键同时存在时 SecurityScenarioAutobanConfigForIntent 优先读新 autoban_duration_minutes。
	bothDur := models.DefaultSecurityScenarioIntent()
	bothDur.Params[models.SecurityScenarioAutoban] = json.RawMessage(`{"autoban_duration":"6h","autoban_duration_minutes":30}`)
	abBothCfg, err := SecurityScenarioAutobanConfigForIntent(bothDur)
	if err != nil || abBothCfg.Duration != "30m" {
		t.Fatalf("autoban_duration_minutes 应优先于旧 autoban_duration: cfg=%+v err=%v", abBothCfg, err)
	}
}

// 12+13. 目录元数据 / default_params 清理、卡片 block_page 事实、非 TLS 站点响应安全头绑定。
func TestScenarioBusinessCatalogAndBlockPageFacts(t *testing.T) {
	for _, key := range []string{models.SecurityScenarioHotlink, models.SecurityScenarioCSRF, models.SecurityScenarioLoginProtect, models.SecurityScenarioPathRateLimit} {
		e := scenBizDefaultSettingsEntry(t, key)
		if !scenBizHasString(e.Settings, ScenarioSettingBlockPage) {
			t.Fatalf("%s Settings 应含 block_page: %v", key, e.Settings)
		}
		if e.HasTriggerAction && key != models.SecurityScenarioCC {
			t.Fatalf("%s HasTriggerAction 应为 false", key)
		}
	}
	ccEntryUnified := scenBizDefaultSettingsEntry(t, models.SecurityScenarioCC)
	for _, removed := range []string{ScenarioSettingStatusRateLimitEnabled, ScenarioSettingStatusCodes, ScenarioSettingWindowSec, ScenarioSettingMaxRequests} {
		if scenBizHasString(ccEntryUnified.Settings, removed) {
			t.Fatalf("4xx 合并去重后 CC 卡 Settings 不得再含第二套状态码限次参数 %q: %v", removed, ccEntryUnified.Settings)
		}
	}
	if !scenBizDefaultSettingsEntry(t, models.SecurityScenarioCC).HasTriggerAction {
		t.Fatal("cc HasTriggerAction 应保持 true")
	}
	if scenBizDefaultSettingsEntry(t, models.SecurityScenarioWaitingRoom).HasTriggerAction {
		t.Fatal("waitingRoom HasTriggerAction 应为 false")
	}

	tiDef, _ := SecurityScenarioDefaultParams(models.SecurityScenarioThreatIntel)
	var tiM map[string]any
	_ = json.Unmarshal(tiDef, &tiM)
	if _, has := tiM["acl_mode"]; has {
		t.Fatalf("threatIntel default_params 不得残留 acl_mode: %s", tiDef)
	}
	rhDef, _ := SecurityScenarioDefaultParams(models.SecurityScenarioResponseHeaders)
	var rhM map[string]any
	_ = json.Unmarshal(rhDef, &rhM)
	cspM, _ := rhM["csp"].(map[string]any)
	if cspM["mode"] != models.SecurityHeadersCSPReportOnly {
		t.Fatalf("responseHeaders default_params.csp.mode 应与标准档 report-only 一致: %s", rhDef)
	}
	// 模板强制 deny（即便残留 acl_mode=allow）。
	inAllow := models.DefaultSecurityScenarioIntent()
	inAllow.Params[models.SecurityScenarioThreatIntel] = json.RawMessage(`{"acl_mode":"allow"}`)
	p, err := scenarioThreatIntelTemplate(inAllow)
	if err != nil || p.IPACLMode != "deny" {
		t.Fatalf("threatIntel 应恒为 deny: %+v %v", p, err)
	}
	_ = scenarioThreatIntelParamsForTest(t, inAllow)

	// 卡片 block_page：家族成员取各自 params.block_page 而非共享 CC 行 BlockPageID；response_mode 取策略参数而非页 content_type。
	scenarioTestEnv(t)
	jsonPageRes, err := db.DB.Exec(`INSERT INTO security_block_pages (name, content, content_type, is_default, is_builtin) VALUES ('业务JSON页', '{"e":1}', 'application/json; charset=utf-8', 0, 0)`)
	if err != nil {
		t.Fatal(err)
	}
	jsonPageID64, _ := jsonPageRes.LastInsertId()
	jsonPageID := int(jsonPageID64)

	state := &scenarioCurrentState{
		rows: []*models.SecurityPolicy{
			{ID: 11, ScenarioKey: models.SecurityScenarioCC, BlockPageID: models.BlockPageHumanSliderID},
		},
	}
	pages := map[int]blockPageBrief{
		jsonPageID:                    {name: "业务JSON页", contentType: "json"},
		models.BlockPageDefaultID:     {name: "默认页", contentType: "html"},
		models.BlockPageHumanSliderID: {name: "滑块页", contentType: "html"},
	}
	intent := models.DefaultSecurityScenarioIntent()
	intent.Params[models.SecurityScenarioPathRateLimit] = json.RawMessage(`{"block_page":` + itoa(jsonPageID) + `,"block_response_mode":"json"}`)
	bpPR := scenarioBlockPageEffectiveJSON(models.SecurityScenarioPathRateLimit, intent, state, pages)
	if bpPR.ID != jsonPageID || bpPR.ResponseMode != "json" {
		t.Fatalf("pathRateLimit 卡片拦截页应取自身 params 与 block_response_mode: %+v", bpPR)
	}
	bpLP := scenarioBlockPageEffectiveJSON(models.SecurityScenarioLoginProtect, intent, state, pages)
	if bpLP.ID != models.BlockPageDefaultID || bpLP.ResponseMode != "auto" {
		t.Fatalf("loginProtect 未显式选页时卡片拦截页应为默认页+auto，不取共享 CC 行: %+v", bpLP)
	}
	// 页 content_type 是 json，但策略 block_response_mode=html → 报 html。
	intentTI := models.DefaultSecurityScenarioIntent()
	intentTI.Params[models.SecurityScenarioThreatIntel] = json.RawMessage(`{"block_page":` + itoa(jsonPageID) + `,"block_response_mode":"html"}`)
	bpTI := scenarioBlockPageEffectiveJSON(models.SecurityScenarioThreatIntel, intentTI, state, pages)
	if bpTI.ID != jsonPageID || bpTI.ResponseMode != "html" {
		t.Fatalf("block_response_mode 不得被页 content_type 覆盖: %+v", bpTI)
	}

	// 非 TLS 站点受绑定不变量约束不绑定开 HSTS 的策略并产 site_without_tls 提示。
	seedScenarioSite(t, 1, "plain_http_site", "http", "plain.test")
	rhIn := models.DefaultSecurityScenarioIntent()
	rhIn.Enabled = map[string]bool{models.SecurityScenarioResponseHeaders: true}
	rhRes, err := ApplySecurityScenarios(rhIn, false, 1)
	if err != nil {
		t.Fatalf("非 TLS 站点应用响应安全头失败: %v", err)
	}
	boundRH := false
	for pid := range scenarioBoundPolicyIDs(t, "plain_http_site") {
		if scenarioPolicyRowByID(t, pid).ScenarioKey == models.SecurityScenarioResponseHeaders {
			boundRH = true
		}
	}
	if boundRH {
		t.Fatal("HSTS 开启时非 TLS 站点不得绑定含 HSTS 策略")
	}
	if !scenarioHasNotice(rhRes, ScenarioNoticeSiteWithoutTLS) {
		t.Fatal("非 TLS 站点跳过绑定应产 site_without_tls 提示")
	}
}

func scenarioThreatIntelParamsForTest(t *testing.T, intent models.SecurityScenarioIntent) string {
	t.Helper()
	_, _, aclMode, _, err := scenarioThreatIntelParams(intent)
	if err != nil {
		t.Fatalf("scenarioThreatIntelParams: %v", err)
	}
	if aclMode != "deny" {
		t.Fatalf("scenarioThreatIntelParams aclMode 恒为 deny，got %s", aclMode)
	}
	return aclMode
}
