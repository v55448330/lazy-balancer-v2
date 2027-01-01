package services

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/corazawaf/coraza/v3"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
)

func frontendModuleFileURL(t *testing.T, rel string) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		candidate := filepath.Join(dir, rel)
		if st, statErr := os.Stat(candidate); statErr == nil && !st.IsDir() {
			return "file://" + filepath.ToSlash(candidate)
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatalf("找不到前端模块 %s", rel)
		}
		dir = parent
	}
}

func runNodeJSONModule(t *testing.T, script string, envKey, moduleRel string, payload any) []byte {
	t.Helper()
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.TODO(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", "--input-type=module", "-e", script)
	cmd.Stdin = bytes.NewReader(body)
	cmd.Env = append(os.Environ(), envKey+"="+frontendModuleFileURL(t, moduleRel))
	out, err := cmd.Output()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			t.Fatalf("node 执行失败: %v stderr=%s", err, ee.Stderr)
		}
		t.Fatalf("node 执行失败: %v", err)
	}
	return out
}

func TestScenarioScaleEstimate_ExcludesBlockedTraffic(t *testing.T) {
	// Given：近 36 小时干净业务恒为 10 RPS，约 1/4 小时叠加全部拦截的攻击洪峰。
	t.Run("hourly_history", func(t *testing.T) {
		m := autotuneTestMetricsDB(t)
		stubAutotuneLicense(t, true)
		now := time.Now()
		if _, err := m.Exec(`INSERT INTO metrics_daily_agg (rule_id, local_date, requests_delta, blocked_delta) VALUES ('lb_scale_attack', ?, 864000, 50000)`,
			now.In(CurrentLocation()).Format("2006-01-02")); err != nil {
			t.Fatal(err)
		}
		start := now.Add(-36 * time.Hour).Truncate(time.Minute)
		var total, blocked int64
		for step := 0; step <= 36*12; step++ {
			ts := start.Add(time.Duration(step*5) * time.Minute)
			if step > 0 {
				total += 3000
				if (step/12)%4 == 1 {
					total += 60000
					blocked += 60000
				}
			}
			if _, err := m.Exec(`INSERT INTO metrics_history (rule_id, timestamp, requests_total, requests_blocked) VALUES ('lb_scale_attack', ?, ?, ?)`,
				ts.UTC().Format("2006-01-02 15:04:05"), total, blocked); err != nil {
				t.Fatal(err)
			}
		}

		// When：分别计算净流量建议与规模预估/智能档位。
		clean := computeSiteCleanTrafficEstimate("lb_scale_attack", now)
		if !clean.Available || clean.SuggestedScale != models.SecurityScenarioScalePersonal {
			t.Fatalf("夹具自检失败：净流量建议应为可用的 personal，实际 %+v", clean)
		}
		estimates, ok := securityScenarioTrafficEstimates(now)
		est := estimates["lb_scale_attack"]
		if !ok || !est.Available {
			t.Fatalf("规模预估统计不可用: ok=%v est=%+v", ok, est)
		}

		// Then：规模估计的速率与档位来自剔除拦截后的正常业务流量（personal），而非攻击洪峰。
		if est.RPS >= 20 || est.Scale != models.SecurityScenarioScalePersonal {
			t.Errorf("攻击流量计入规模基线：est.RPS=%.2f est.Scale=%s，期望净速率约 10 RPS 且档位 personal（净建议 %+v）", est.RPS, est.Scale, clean)
		}
		intent := models.DefaultSecurityScenarioIntent()
		intent.Params[models.SecurityScenarioCC] = json.RawMessage(`{"scale_mode":"smart"}`)
		site := scenarioSite{CaddyID: "lb_scale_attack", Domain: "scale-attack.test"}
		gotScale, gotSource, _, err := scenarioSiteScale(site, intent, est)
		if err != nil {
			t.Fatalf("scenarioSiteScale: %v", err)
		}
		if gotScale != models.SecurityScenarioScalePersonal || gotSource != ScenarioScaleSourceAuto {
			t.Errorf("smart 档位未跟随净流量：got scale=%s source=%s，期望 personal/auto", gotScale, gotSource)
		}
	})

	t.Run("daily_aggregate_fallback", func(t *testing.T) {
		m := autotuneTestMetricsDB(t)
		now := time.Now()
		loc := CurrentLocation()
		// Given：metrics_history 为空，近 6 天每天净请求 8 RPS（691200/天），另有约 92 RPS 被拦请求。
		for d := 6; d >= 1; d-- {
			day := now.In(loc).AddDate(0, 0, -d).Format("2006-01-02")
			if _, err := m.Exec(`INSERT INTO metrics_daily_agg (rule_id, local_date, requests_delta, blocked_delta) VALUES ('lb_daily_attack', ?, 8691200, 8000000)`, day); err != nil {
				t.Fatal(err)
			}
		}
		// When：
		est := mustSingleTrafficEstimate(t, now, "lb_daily_attack")
		// Then：
		if est.RPS >= 20 || est.Scale != models.SecurityScenarioScalePersonal {
			t.Errorf("日均回退未扣除被拦流量：est.RPS=%.2f est.Scale=%s，期望净速率约 8 RPS 且 personal", est.RPS, est.Scale)
		}
	})

	t.Run("clean_traffic_control", func(t *testing.T) {
		m := autotuneTestMetricsDB(t)
		now := time.Now()
		if _, err := m.Exec(`INSERT INTO metrics_daily_agg (rule_id, local_date, requests_delta, blocked_delta) VALUES ('lb_clean_only', ?, 86400, 0)`,
			now.In(CurrentLocation()).Format("2006-01-02")); err != nil {
			t.Fatal(err)
		}
		start := now.Add(-12 * time.Hour).Truncate(time.Minute)
		var total int64
		for step := 0; step <= 12*12; step++ {
			ts := start.Add(time.Duration(step*5) * time.Minute)
			if step > 0 {
				total += 3000
			}
			if _, err := m.Exec(`INSERT INTO metrics_history (rule_id, timestamp, requests_total, requests_blocked) VALUES ('lb_clean_only', ?, ?, 0)`,
				ts.UTC().Format("2006-01-02 15:04:05"), total); err != nil {
				t.Fatal(err)
			}
		}
		est := mustSingleTrafficEstimate(t, now, "lb_clean_only")
		if est.Scale != models.SecurityScenarioScalePersonal || est.RPS < 5 || est.RPS >= 15 {
			t.Fatalf("干净流量对照期望 personal 且约 10 RPS，实际 %+v", est)
		}
	})
}

func mustSingleTrafficEstimate(t *testing.T, now time.Time, ruleID string) scenarioTrafficEstimate {
	t.Helper()
	estimates, ok := securityScenarioTrafficEstimates(now)
	est, found := estimates[ruleID]
	if !ok || !est.Available || !found {
		t.Fatalf("站点 %s 规模预估不可用: ok=%v found=%v est=%+v", ruleID, ok, found, est)
	}
	return est
}

func TestScenarioSiteCCMainSwitch_NotForcedBySubscenario(t *testing.T) {
	// Given：全局 CC 开启；站点 A 开启主 CC，站点 B 显式关闭主 CC、仅开启登录防爆破（不同规模档共享 CC 家族）。
	stubSecurityLibsAvailable(t)
	useTemporaryCertDir(t)
	scenarioTestEnv(t)
	seedScenarioSite(t, 61, "lb_cc_main_a", "http", "cc-main-a.test")
	seedScenarioSite(t, 62, "lb_cc_main_b", "http", "cc-main-b.test")
	for _, id := range []string{"lb_cc_main_a", "lb_cc_main_b"} {
		if _, err := db.DB.Exec(`INSERT INTO upstreams (rule_id,host,port,enabled,protocol,weight) VALUES (?,'127.0.0.1',9000,1,'http',1)`, id); err != nil {
			t.Fatal(err)
		}
	}
	intent := ccForceAllOffIntent()
	intent.Enabled[models.SecurityScenarioCC] = true
	intent.Params[models.SecurityScenarioCC] = json.RawMessage(`{"scale_mode":"manual"}`)
	intent.Sites["lb_cc_main_a"] = json.RawMessage(`{"scale":"personal","enabled":{"cc":true}}`)
	intent.Sites["lb_cc_main_b"] = json.RawMessage(`{"scale":"heavy","enabled":{"cc":false,"loginProtect":true}}`)

	// When：应用场景并渲染 Caddy / lb_human 配置与视图。
	if _, err := ApplySecurityScenarios(intent, false, 1); err != nil {
		t.Fatalf("ApplySecurityScenarios: %v", err)
	}
	view, err := GetSecurityScenarioView()
	if err != nil {
		t.Fatal(err)
	}
	var boundA, boundB map[string]bool
	for _, s := range view.Sites {
		switch s.CaddyID {
		case "lb_cc_main_a":
			boundA = s.Bound
		case "lb_cc_main_b":
			boundB = s.Bound
		}
	}
	if boundA == nil || boundB == nil {
		t.Fatalf("视图缺少测试站点: A=%v B=%v", boundA != nil, boundB != nil)
	}

	t.Run("main_cc_on_for_site_a_control", func(t *testing.T) {
		hA := buildHumanHandler("lb_cc_main_a", GetSecurityPoliciesForRule("lb_cc_main_a"))
		if !ccForceHandlerDetectsForHost(hA, "cc-main-a.test") || !boundA[models.SecurityScenarioCC] {
			t.Errorf("站点 A 主 CC 开启对照失败：detect=%v viewBound=%v", ccForceHandlerDetectsForHost(hA, "cc-main-a.test"), boundA[models.SecurityScenarioCC])
		}
	})

	t.Run("login_protect_kept_for_site_b_control", func(t *testing.T) {
		hB := buildHumanHandler("lb_cc_main_b", GetSecurityPoliciesForRule("lb_cc_main_b"))
		rawRules, _ := json.Marshal(hB["cc_path_rules"])
		if !boundB[models.SecurityScenarioLoginProtect] || !strings.Contains(string(rawRules), "loginprotect-") {
			t.Errorf("站点 B 登录防爆破应保留：viewBound=%v rules=%s", boundB[models.SecurityScenarioLoginProtect], rawRules)
		}
	})

	t.Run("basic_cc_off_for_site_b_engine", func(t *testing.T) {
		hB := buildHumanHandler("lb_cc_main_b", GetSecurityPoliciesForRule("lb_cc_main_b"))
		if ccForceHandlerDetectsForHost(hB, "cc-main-b.test") {
			t.Errorf("站点 B 已单独关闭主 CC，但 lb_human 仍对其下发基础 CC 限速挑战: handler=%v", hB)
		}
		rendered := generateCaddyConfigFromStore(db.DB)
		for _, h := range ccForceServerHumanHandlers(t, rendered, 8062) {
			if ccForceHandlerDetectsForHost(h, "cc-main-b.test") {
				t.Errorf("站点 B 全量 Caddy 渲染中仍被基础 CC 覆盖: %v", h)
			}
		}
	})

	t.Run("view_bound_cc_false_for_site_b", func(t *testing.T) {
		if boundB[models.SecurityScenarioCC] {
			t.Errorf("站点 B 主 CC 三态为关且引擎不应生效，但视图 site.Bound[cc]=true（因子场景共享行被连带判为已开启）")
		}
	})
}

func TestRuleCertInfoError_KeyedEnglishRendering(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	invalidDER := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{0x01, 0x02, 0x03}}))
	futurePEM := notYetValidSelfSignedPEM(t, now.Add(2*time.Hour), now.Add(48*time.Hour))
	expiredPEM := notYetValidSelfSignedPEM(t, now.Add(-48*time.Hour), now.Add(-24*time.Hour))

	cases := []struct {
		name string
		get  func() *models.RuleCertInfo
	}{
		{"acme_not_issued_batch_branch", func() *models.RuleCertInfo {
			return FormatRuleCertInfo("", "acme_dns", "example.com", "c1", 30, now)
		}},
		{"manual_cert_missing", func() *models.RuleCertInfo {
			return FormatRuleCertInfo("", "manual", "example.com", "c1", 30, now)
		}},
		{"manual_invalid_pem_format", func() *models.RuleCertInfo {
			return FormatRuleCertInfo("not a pem block", "manual", "example.com", "c1", 30, now)
		}},
		{"manual_parse_failure", func() *models.RuleCertInfo {
			return FormatRuleCertInfo(invalidDER, "manual", "example.com", "c1", 30, now)
		}},
		{"manual_not_yet_valid", func() *models.RuleCertInfo {
			return FormatRuleCertInfo(futurePEM, "manual", "example.com", "c1", 30, now)
		}},
		{"acme_fallback_expired", func() *models.RuleCertInfo {
			return ExpiredACMECertInfoFallback([]CertificateCandidate{{Domain: "example.com", Status: "issued", CertPEM: expiredPEM}}, "c1", "example.com", 30, now)
		}},
		{"acme_fallback_not_yet_valid", func() *models.RuleCertInfo {
			return ExpiredACMECertInfoFallback([]CertificateCandidate{{Domain: "example.com", Status: "issued", CertPEM: futurePEM}}, "c1", "example.com", 30, now)
		}},
	}

	script := `
import fs from 'node:fs';
const { apiMessageText } = await import(process.env.MSG_UTIL_URL);
const items = JSON.parse(fs.readFileSync(0, 'utf8'));
const out = items.map((it) => {
  const text = apiMessageText(it, 'en');
  return text === null ? (it.message || '') : text;
});
process.stdout.write(JSON.stringify(out));
`
	han := regexp.MustCompile(`\p{Han}`)

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Given：构造对应证书错误分支的真实 RuleCertInfo JSON（与接口下发字段一致）。
			info := tc.get()
			if info == nil || info.Error == "" {
				t.Fatalf("夹具未产生预期证书提示: %+v", info)
			}
			rawInfo, err := json.Marshal(info)
			if err != nil {
				t.Fatal(err)
			}
			var wire map[string]any
			if err := json.Unmarshal(rawInfo, &wire); err != nil {
				t.Fatal(err)
			}
			key, _ := wire["error_key"].(string)
			payload := map[string]any{"message": info.Error}
			if key != "" {
				payload["message_key"] = key
			}
			for _, pk := range []string{"error_params", "message_params"} {
				if arr, ok := wire[pk].([]any); ok && len(arr) > 0 {
					params := make([]string, 0, len(arr))
					for _, v := range arr {
						params = append(params, fmt.Sprint(v))
					}
					payload["message_params"] = params
					break
				}
			}

			// When：前端用英文词条按 error_key 渲染（与 storedMessageText 同一 apiMessageText 回落规则）。
			out := runNodeJSONModule(t, script, "MSG_UTIL_URL", filepath.Join("web", "src", "utils", "apiMessage.ts"), []map[string]any{payload})
			var rendered []string
			if err := json.Unmarshal(out, &rendered); err != nil || len(rendered) != 1 {
				t.Fatalf("解析英文渲染结果失败: %v out=%s", err, out)
			}

			// Then：接口给出稳定 error_key，且英文界面渲染结果无中文汉字（不缺词条、不带中文参数/回落）。
			if key == "" {
				t.Errorf("证书提示缺少稳定 error_key（前端无法按英文词条渲染，只能回落中文 Error）：wire=%s", rawInfo)
			}
			if rendered[0] == "" || han.MatchString(rendered[0]) || strings.Contains(rendered[0], "、") {
				t.Errorf("英文界面证书提示仍含中文：rendered=%q key=%q wire=%s", rendered[0], key, rawInfo)
			}
		})
	}

	t.Run("already_keyed_missing_acme_control", func(t *testing.T) {
		// 正常对照：已登记 error_key 的未签发回退在英文词条下完整渲染英文。
		info := missingACMECertInfo("c1", "example.com")
		if info.ErrorKey == "" {
			t.Fatalf("对照分支本身应有 ErrorKey")
		}
		out := runNodeJSONModule(t, script, "MSG_UTIL_URL", filepath.Join("web", "src", "utils", "apiMessage.ts"),
			[]map[string]any{{"message": info.Error, "message_key": info.ErrorKey}})
		var rendered []string
		if err := json.Unmarshal(out, &rendered); err != nil || len(rendered) != 1 || rendered[0] == "" || han.MatchString(rendered[0]) {
			t.Fatalf("已键化对照分支英文渲染失败: err=%v rendered=%v", err, rendered)
		}
	})
}

func TestRegexPreviewMatch_MatchesCorazaEngine(t *testing.T) {
	cases := []struct {
		Pattern string `json:"pattern"`
		Input   string `json:"input"`
	}{
		{`\Aadmin`, "admin"},
		{`\Aadmin`, "Aadmin"},
		{`foo\z`, "foo"},
		{`\Qa+b\E`, "a+b"},
		{`\Qa+b\E`, "QaaabE"},
		{`\p{Han}+`, "中文"},
		{`(?m)^bar$`, "foo\nbar"},
		{`^admin$`, "admin"},
		{`^admin$`, "xadmin"},
		{`(?i)admin`, "ADMIN"},
	}

	// Given：前端预览对同一批 pattern/input 的实时 test 结果。
	type previewResult struct {
		Valid   bool  `json:"valid"`
		Matched *bool `json:"matched"`
	}
	script := `
import fs from 'node:fs';
const { compileJSRegex } = await import(process.env.PREVIEW_UTIL_URL);
const cases = JSON.parse(fs.readFileSync(0, 'utf8'));
const out = cases.map((c) => {
  const r = compileJSRegex(c.pattern);
  return { valid: r.valid, matched: r.re ? r.re.test(c.input) : null };
});
process.stdout.write(JSON.stringify(out));
`
	out := runNodeJSONModule(t, script, "PREVIEW_UTIL_URL", filepath.Join("web", "src", "utils", "regexPreview.ts"), cases)
	var previews []previewResult
	if err := json.Unmarshal(out, &previews); err != nil || len(previews) != len(cases) {
		t.Fatalf("解析前端正则预览结果失败: err=%v out=%s", err, out)
	}

	for i, tc := range cases {
		// When：用真实 coraza.NewWAF 的 @rx 运算符对同一输入求值（与自定义规则 regex 运算符一致）。
		directives := "SecRuleEngine On\n" + fmt.Sprintf(`SecRule REQUEST_HEADERS:X-Probe "@rx %s" "id:990101,phase:1,deny,status:403"`, tc.Pattern)
		waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(directives))
		if err != nil {
			t.Fatalf("case %d Coraza 拒绝规则 pattern=%q: %v", i, tc.Pattern, err)
		}
		tx := waf.NewTransaction()
		tx.ProcessConnection("127.0.0.1", 1234, "127.0.0.1", 80)
		tx.ProcessURI("/", "GET", "HTTP/1.1")
		tx.AddRequestHeader("X-Probe", tc.Input)
		_ = tx.ProcessRequestHeaders()
		corazaMatch := tx.IsInterrupted()
		_ = tx.Close()

		t.Run(fmt.Sprintf("case_%d", i), func(t *testing.T) {
			// Then：预览的语法有效性与匹配结论都与真实引擎一致。
			p := previews[i]
			if !p.Valid {
				t.Errorf("Coraza 接受的正则被判为语法无效: pattern=%q", tc.Pattern)
			}
			if p.Matched == nil || *p.Matched != corazaMatch {
				got := "<nil>"
				if p.Matched != nil {
					got = fmt.Sprint(*p.Matched)
				}
				t.Errorf("预览匹配结论与 Coraza @rx 相反：pattern=%q input=%q coraza=%v preview=%s", tc.Pattern, tc.Input, corazaMatch, got)
			}
		})
	}
}
