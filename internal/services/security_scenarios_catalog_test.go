package services

// 场景目录测试：16 键完整性、页签/产出/设置项/共用策略关系、默认参数形状。
import (
	"encoding/json"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/models"
)

func TestSecurityScenarioCatalogKeys(t *testing.T) {
	entries := SecurityScenarioCatalog()
	keys := []string{
		models.SecurityScenarioWebAttack, models.SecurityScenarioDataLeak,
		models.SecurityScenarioSensitiveFiles, models.SecurityScenarioHotlink,
		models.SecurityScenarioCSRF, models.SecurityScenarioFalsePositive,
		models.SecurityScenarioCC, models.SecurityScenarioPathRateLimit,
		models.SecurityScenarioLoginProtect, models.SecurityScenarioErrorRateLimit,
		models.SecurityScenarioWaitingRoom, models.SecurityScenarioAutoban,
		models.SecurityScenarioThreatIntel, models.SecurityScenarioGeo,
		models.SecurityScenarioAdminProtect, models.SecurityScenarioListLinkage,
		models.SecurityScenarioVirtualPatch, models.SecurityScenarioResponseHeaders,
		models.SecurityScenarioTrustSources, models.SecurityScenarioTrustedProxy,
	}
	// 条数从键清单派生，不写死数字：再加场景时只改这一份清单。
	if len(entries) != len(keys) {
		t.Fatalf("目录条目数=%d, want %d（键清单）", len(entries), len(keys))
	}
	seen := map[string]bool{}
	for _, e := range entries {
		if seen[e.Key] {
			t.Fatalf("场景键重复: %s", e.Key)
		}
		seen[e.Key] = true
	}
	for _, key := range keys {
		if !seen[key] {
			t.Fatalf("目录缺少场景键 %s", key)
		}
	}
}

// TestSecurityScenarioCatalogEntryFacts 钉住任务书目录表的页签/默认开/产出/设置项。
func TestSecurityScenarioCatalogEntryFacts(t *testing.T) {
	knownProduces := map[string]bool{
		SecurityScenarioProduceWAF: true, SecurityScenarioProduceWAFResponse: true,
		SecurityScenarioProduceResponseHeaders: true, SecurityScenarioProduceCustomRules: true,
		SecurityScenarioProduceSiteRules: true, SecurityScenarioProduceCC: true,
		SecurityScenarioProduceAutoban: true, SecurityScenarioProduceAccessControl: true,
		SecurityScenarioProduceCRSExclusions: true, SecurityScenarioProduceRulePacks: true,
		SecurityScenarioProducePanelGuard: true, SecurityScenarioProduceTrustedProxy: true,
	}
	for _, e := range SecurityScenarioCatalog() {
		for _, p := range e.Produces {
			if !knownProduces[p] {
				t.Fatalf("场景 %s 产出标识 %s 不在稳定码集合", e.Key, p)
			}
		}
		switch e.Tab {
		case models.SecurityScenarioTabProtect, models.SecurityScenarioTabTraffic, models.SecurityScenarioTabAccess, "":
		default:
			t.Fatalf("场景 %s 页签非法: %q", e.Key, e.Tab)
		}
		if e.Tab == "" && e.HasCard {
			t.Fatalf("场景 %s 无页签却声明卡片", e.Key)
		}
		if e.SharesPolicyWith != "" && e.SharesPolicyWith != models.SecurityScenarioCC {
			t.Fatalf("场景 %s 共用策略指向 %q, 只允许 cc", e.Key, e.SharesPolicyWith)
		}
	}

	// 逐场景关键事实（任务书目录表）。
	cases := []struct {
		key      string
		tab      string
		defOn    bool
		hasCard  bool
		produces []string
		settings []string
		shares   string
		tcp      bool
	}{
		{models.SecurityScenarioWebAttack, models.SecurityScenarioTabProtect, true, true, []string{SecurityScenarioProduceWAF}, []string{"block_response_mode", "block_page", "waf_check_response", "block_status_code"}, "", false},
		{models.SecurityScenarioDataLeak, models.SecurityScenarioTabProtect, false, true, []string{SecurityScenarioProduceWAFResponse}, []string{"block_response_mode", "block_page", "hide_server_tokens", "block_status_code"}, "", false},
		{models.SecurityScenarioResponseHeaders, models.SecurityScenarioTabProtect, true, true, []string{SecurityScenarioProduceResponseHeaders}, []string{"site_type"}, "", false},
		{models.SecurityScenarioSensitiveFiles, models.SecurityScenarioTabProtect, true, true, []string{SecurityScenarioProduceCustomRules}, []string{"block_response_mode", "block_page", "sf_categories", "block_status_code"}, "", false},
		{models.SecurityScenarioHotlink, models.SecurityScenarioTabProtect, false, true, []string{SecurityScenarioProduceSiteRules}, []string{"block_response_mode", "protected_extensions", "allowed_origins", "block_page", "block_status_code"}, "", false},
		{models.SecurityScenarioCSRF, models.SecurityScenarioTabProtect, false, true, []string{SecurityScenarioProduceSiteRules}, []string{"block_response_mode", "methods", "allowed_origins", "block_page", "block_status_code"}, "", false},
		{models.SecurityScenarioFalsePositive, models.SecurityScenarioTabProtect, true, true, []string{SecurityScenarioProduceCRSExclusions}, []string{"fp_categories"}, "", false},
		{models.SecurityScenarioCC, models.SecurityScenarioTabTraffic, true, true, []string{SecurityScenarioProduceCC}, []string{"trigger_action", "human_verify_type", "exempt_paths", "block_page", "cc_window_sec", "cc_queue_wait_sec"}, "", false},
		{models.SecurityScenarioPathRateLimit, models.SecurityScenarioTabTraffic, false, true, []string{SecurityScenarioProduceCC}, []string{"entries", "block_response_mode", "block_page"}, models.SecurityScenarioCC, false},
		{models.SecurityScenarioLoginProtect, models.SecurityScenarioTabTraffic, false, true, []string{SecurityScenarioProduceCC}, []string{"login_paths", "block_response_mode", "block_page"}, models.SecurityScenarioCC, false},
		{models.SecurityScenarioErrorRateLimit, models.SecurityScenarioTabTraffic, true, true, []string{SecurityScenarioProduceCC}, []string{"cc_4xx_ratio", "cc_4xx_count", "cc_min_requests", "cc_session_anomaly", "cc_ua_threshold", "status_rate_limit_enabled", "status_codes", "window_sec", "max_requests", "block_response_mode", "block_page"}, models.SecurityScenarioCC, false},
		{models.SecurityScenarioWaitingRoom, models.SecurityScenarioTabTraffic, false, true, []string{SecurityScenarioProduceCC}, []string{"max_active", "capacity", "ttl_minutes"}, models.SecurityScenarioCC, false},
		{models.SecurityScenarioAutoban, models.SecurityScenarioTabTraffic, false, true, []string{SecurityScenarioProduceAutoban}, []string{ScenarioSettingAutobanThreshold, ScenarioSettingAutobanDuration, ScenarioSettingBlockResponseMode, ScenarioSettingBlockPage, ScenarioSettingBlockStatusCode}, "", true},
		{models.SecurityScenarioThreatIntel, models.SecurityScenarioTabAccess, true, true, []string{SecurityScenarioProduceAccessControl}, []string{"list_refs", "block_response_mode", "block_page", "block_status_code"}, "", true},
		{models.SecurityScenarioGeo, models.SecurityScenarioTabAccess, false, true, []string{SecurityScenarioProduceAccessControl}, []string{"block_response_mode", "regions", "mode", "crawler_exempt", "crawler_engines", "block_page", "block_status_code"}, "", true},
		{models.SecurityScenarioAdminProtect, models.SecurityScenarioTabAccess, false, true, []string{SecurityScenarioProducePanelGuard}, []string{"allowed_addresses", "mfa_write_guard", "mfa_lockout_enabled"}, "", false},
		{models.SecurityScenarioTrustSources, models.SecurityScenarioTabAccess, true, true, []string{SecurityScenarioProduceAccessControl}, []string{"trust_entries", "trust_detection"}, "", true},
		{models.SecurityScenarioTrustedProxy, models.SecurityScenarioTabAccess, false, true, []string{SecurityScenarioProduceTrustedProxy}, []string{"tp_ranges", "tp_strict", "tp_headers"}, "", true},
		{models.SecurityScenarioListLinkage, "", true, false, []string{SecurityScenarioProduceAccessControl}, nil, "", true},
		// 默认关：需要专业版授权，无授权时应用层拒绝新打开。
		{models.SecurityScenarioVirtualPatch, models.SecurityScenarioTabProtect, false, true, []string{SecurityScenarioProduceRulePacks}, []string{"block_response_mode", "block_page", "detection_only", "block_status_code"}, "", false},
	}
	for _, tc := range cases {
		e, ok := SecurityScenarioCatalogByKey(tc.key)
		if !ok {
			t.Fatalf("目录缺场景 %s", tc.key)
		}
		if e.Tab != tc.tab || e.DefaultOn != tc.defOn || e.HasCard != tc.hasCard || e.SupportsTCP != tc.tcp || e.SharesPolicyWith != tc.shares {
			t.Fatalf("场景 %s 目录事实不符: got {tab:%s defOn:%v card:%v tcp:%v shares:%s}, want {tab:%s defOn:%v card:%v tcp:%v shares:%s}",
				tc.key, e.Tab, e.DefaultOn, e.HasCard, e.SupportsTCP, e.SharesPolicyWith, tc.tab, tc.defOn, tc.hasCard, tc.tcp, tc.shares)
		}
		if len(e.Produces) != len(tc.produces) {
			t.Fatalf("场景 %s 产出数=%d, want %d", tc.key, len(e.Produces), len(tc.produces))
		}
		for i, p := range tc.produces {
			if e.Produces[i] != p {
				t.Fatalf("场景 %s 产出[%d]=%s, want %s", tc.key, i, e.Produces[i], p)
			}
		}
		if len(e.Settings) != len(tc.settings) {
			t.Fatalf("场景 %s 设置项=%v, want %v", tc.key, e.Settings, tc.settings)
		}
		for i, s := range tc.settings {
			if e.Settings[i] != s {
				t.Fatalf("场景 %s 设置项[%d]=%s, want %s", tc.key, i, e.Settings[i], s)
			}
		}
	}
	if _, ok := SecurityScenarioCatalogByKey("nope"); ok {
		t.Fatalf("未知场景键不应命中目录")
	}
	keys := SecurityScenarioCatalogKeys()
	if len(keys) != len(cases) {
		t.Fatalf("键清单数=%d, want %d（事实表行数）", len(keys), len(cases))
	}
}

func TestSecurityScenarioDefaultParams(t *testing.T) {
	// hotlink：保护扩展名默认清单 + 空允许来源。
	raw, ok := SecurityScenarioDefaultParams(models.SecurityScenarioHotlink)
	if !ok {
		t.Fatalf("hotlink 应有参数默认值")
	}
	var hotlink struct {
		ProtectedExtensions []string `json:"protected_extensions"`
		AllowedOrigins      []string `json:"allowed_origins"`
	}
	if err := json.Unmarshal(raw, &hotlink); err != nil {
		t.Fatalf("hotlink 默认参数解析失败: %v", err)
	}
	if len(hotlink.ProtectedExtensions) < 10 || len(hotlink.AllowedOrigins) != 0 {
		t.Fatalf("hotlink 默认参数不符: %s", raw)
	}
	for _, ext := range []string{"jpg", "png", "woff2", "mp4", "pdf", "zip"} {
		found := false
		for _, e := range hotlink.ProtectedExtensions {
			if e == ext {
				found = true
			}
		}
		if !found {
			t.Fatalf("hotlink 保护扩展名缺 %s", ext)
		}
	}
	// csrf：默认方法集。
	raw, _ = SecurityScenarioDefaultParams(models.SecurityScenarioCSRF)
	var csrf struct {
		Methods        []string `json:"methods"`
		AllowedOrigins []string `json:"allowed_origins"`
	}
	if err := json.Unmarshal(raw, &csrf); err != nil {
		t.Fatalf("csrf 默认参数解析失败: %v", err)
	}
	if got := strings.Join(csrf.Methods, ","); got != "POST,PUT,PATCH,DELETE" {
		t.Fatalf("csrf 默认方法=%s, want POST,PUT,PATCH,DELETE", got)
	}
	if csrf.AllowedOrigins == nil || len(csrf.AllowedOrigins) != 0 {
		t.Fatalf("csrf 默认 allowed_origins 应为空清单（非 null）: %v", csrf.AllowedOrigins)
	}
	// loginProtect / adminProtect 默认路径。
	for _, key := range []string{models.SecurityScenarioLoginProtect, models.SecurityScenarioAdminProtect} {
		raw, ok := SecurityScenarioDefaultParams(key)
		if !ok {
			t.Fatalf("%s 应有参数默认值", key)
		}
		if len(raw) == 0 || string(raw) == "{}" {
			t.Fatalf("%s 默认参数为空", key)
		}
	}
	// errorRateLimit 默认窗口与状态码。
	raw, _ = SecurityScenarioDefaultParams(models.SecurityScenarioErrorRateLimit)
	var errLimit struct {
		StatusCodes []int `json:"status_codes"`
		WindowSec   int   `json:"window_sec"`
		MaxRequests int   `json:"max_requests"`
	}
	if err := json.Unmarshal(raw, &errLimit); err != nil {
		t.Fatalf("errorRateLimit 默认参数解析失败: %v", err)
	}
	if errLimit.WindowSec != 60 || errLimit.MaxRequests != 60 || len(errLimit.StatusCodes) == 0 {
		t.Fatalf("errorRateLimit 默认参数不符: %s", raw)
	}
	if _, ok := SecurityScenarioDefaultParams("nope"); ok {
		t.Fatalf("未知场景不应有参数默认值")
	}
}
