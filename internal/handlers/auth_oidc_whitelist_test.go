package handlers

// OIDC 访问白名单（可选 email 域/组名单）钉测：缺省空=不限制（历史行为）；
// 配置后每次回调判定（IdP 侧变更即时生效），不在名单内拒登且不发生 JIT
// 开户；IdP 未返回对应声明 = fail-visible 拒登。写侧规范化与校验同钉。

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/db"
)

// runOIDCLoginFlow 走完 login→callback 全链，返回 callback 的 302 Location。
func runOIDCLoginFlow(t *testing.T, router http.Handler) string {
	t.Helper()
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/login", nil))
	if rec.Code != http.StatusFound {
		t.Fatalf("login should redirect, got %d %s", rec.Code, rec.Body.String())
	}
	authURL := rec.Header().Get("Location")
	u, _ := url.Parse(authURL)
	state := u.Query().Get("state")
	if state == "" {
		t.Fatal("authorize url missing state")
	}
	code := simulateIdPIssuesCode(t, authURL)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/callback?code="+code+"&state="+state, nil))
	if rec.Code != http.StatusFound {
		t.Fatalf("callback should redirect, got %d body=%s", rec.Code, rec.Body.String())
	}
	return rec.Header().Get("Location")
}

// enableOIDCUsersForTest 模拟管理员在用户管理里启用 OIDC 账号（新登录的 OIDC 用户
// 首登一律建为待启用，管理员启用后才能登录——需要会话的用例在首登之后调用）。
func enableOIDCUsersForTest(t *testing.T) {
	t.Helper()
	if _, err := db.DB.Exec("UPDATE users SET is_enabled=1 WHERE auth_provider='oidc'"); err != nil {
		t.Fatalf("enable oidc users: %v", err)
	}
}

// seedEnabledOIDCUserForTest 直接种一个「管理员已启用」的 OIDC 账号（等价于首登建号
// 后管理员启用）：只关心会话 / 令牌 / 状态绑定等行为的用例用它绕开待启用前提，
// 断言一个字都不用改。last_login 置为当前时间 = 已成功登录过（提示语按「已禁用」
// 而非「待启用」）。
func seedEnabledOIDCUserForTest(t *testing.T, issuer, subject, username string) {
	t.Helper()
	if _, err := db.DB.Exec(`INSERT INTO users (username, password_hash, role, display_name, is_enabled, auth_provider, oidc_subject, oidc_issuer, last_login)
		VALUES (?, '', 'user', ?, 1, 'oidc', ?, ?, datetime('now'))`, username, username, subject, issuer); err != nil {
		t.Fatalf("seed enabled oidc user: %v", err)
	}
}

// assertOIDCAllowedAsPending 断言「命中名单」在新规则下的可观测结果：建号成功并回
// 待启用（新登录的 OIDC 用户首登不发会话，管理员启用后才能登录）。
func assertOIDCAllowedAsPending(t *testing.T, front string) {
	t.Helper()
	if strings.Contains(front, "token=") || !strings.Contains(front, url.QueryEscape("auth.oidcAccountPending")) {
		t.Fatalf("命中名单应建号并回待启用（首登不发会话），got redirect: %s", front)
	}
}

// 域名单命中 → 建号成功（待启用）。
func TestOIDCCallback_whitelistDomainAllowed(t *testing.T) {
	idp := newMockIdP(t)
	router, _ := setupOIDCTest(t, idp)
	putOIDCConfig(t, router, `{"issuer":"`+idp.issuer+`","client_id":"test-client","client_secret":"s","enabled":true,"allowed_email_domains":["example.com"]}`)

	front := runOIDCLoginFlow(t, router)
	assertOIDCAllowedAsPending(t, front)
	var cnt int
	if err := db.DB.QueryRow("SELECT COUNT(*) FROM users WHERE auth_provider='oidc'").Scan(&cnt); err != nil {
		t.Fatal(err)
	}
	if cnt != 1 {
		t.Fatalf("oidc users=%d, want 1（白名单命中应 JIT 开户）", cnt)
	}
}

// 域名单未命中 → 拒登（302 错误页）、无 JIT 开户、审计留痕。
func TestOIDCCallback_whitelistDomainRejected(t *testing.T) {
	idp := newMockIdP(t)
	router, _ := setupOIDCTest(t, idp)
	putOIDCConfig(t, router, `{"issuer":"`+idp.issuer+`","client_id":"test-client","client_secret":"s","enabled":true,"allowed_email_domains":["corp.example.org"]}`)

	front := runOIDCLoginFlow(t, router)
	if !strings.Contains(front, "error=") {
		t.Fatalf("non-whitelisted domain must be rejected, got redirect: %s", front)
	}
	if !strings.Contains(front, url.QueryEscape("auth.oidcAccountNotAllowed")) {
		t.Fatalf("rejection message mismatch: %s", front)
	}
	var cnt int
	if err := db.DB.QueryRow("SELECT COUNT(*) FROM users WHERE auth_provider='oidc'").Scan(&cnt); err != nil {
		t.Fatal(err)
	}
	if cnt != 0 {
		t.Fatalf("oidc users=%d, want 0（白名单拒绝不得 JIT 开户）", cnt)
	}
	var audits int
	if err := db.AuditDB.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action='认证拒绝' AND detail LIKE '%OIDC 白名单拒绝%'`).Scan(&audits); err != nil {
		t.Fatalf("query audit: %v", err)
	}
	if audits == 0 {
		t.Fatal("白名单拒绝未留审计")
	}
}

// 配置了组名单但 IdP 未返回 groups 声明 → fail-visible 拒登（不静默放行）。
func TestOIDCCallback_whitelistGroupsMissingClaimRejected(t *testing.T) {
	idp := newMockIdP(t)
	router, _ := setupOIDCTest(t, idp)
	putOIDCConfig(t, router, `{"issuer":"`+idp.issuer+`","client_id":"test-client","client_secret":"s","enabled":true,"allowed_groups":["ops"]}`)

	front := runOIDCLoginFlow(t, router)
	if !strings.Contains(front, url.QueryEscape("auth.oidcAccountNotAllowed")) {
		t.Fatalf("missing groups claim must be rejected (fail-visible), got: %s", front)
	}
}

// 白名单缺省（不配置）→ 不限制，历史行为不变。
// 升级前的存量配置（没有 allow_all_users 键、两项名单都空）= 历史上的「不限制」。
// 新规则要求显式选择允许全体或配置限制，但存量配置按允许全体迁移——已部署用户
// 不被锁在外面。保存侧不再接受这种配置，所以这里直接落库旧形态。
func TestOIDCCallback_legacyNoRestrictionConfigStillAdmits(t *testing.T) {
	idp := newMockIdP(t)
	router, _ := setupOIDCTest(t, idp)
	putOIDCConfig(t, router, `{"issuer":"`+idp.issuer+`","client_id":"test-client","client_secret":"s","enabled":true,"denied_groups":["nobody"]}`)
	var raw string
	if err := db.DB.QueryRow(`SELECT COALESCE(oidc_config,'') FROM global_config WHERE id=1`).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	cfg := OIDCConfig{}
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		t.Fatal(err)
	}
	cfg.DeniedGroups = nil
	cfg.AllowAllUsers = nil // 旧形态：没有这个键
	rawBytes, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`UPDATE global_config SET oidc_config=? WHERE id=1`, string(rawBytes)); err != nil {
		t.Fatal(err)
	}

	assertOIDCAllowedAsPending(t, runOIDCLoginFlow(t, router))
}

// 写侧：无效域条目 400；规范化（trim/小写/去重）生效；GET 回显白名单；
// 审计字段级 delta 含白名单变更。
func TestOIDCSettings_whitelistValidationAndEcho(t *testing.T) {
	idp := newMockIdP(t)
	router, _ := setupOIDCTest(t, idp)
	putOIDCConfig(t, router, `{"issuer":"`+idp.issuer+`","client_id":"test-client","client_secret":"s","enabled":true,"allow_all_users":false,"allowed_groups":["seed"]}`)

	// 无效域条目 → 400
	req := httptest.NewRequest(http.MethodPut, "/api/v1/settings/oidc", strings.NewReader(`{"allowed_email_domains":["bad domain!"]}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid domain entry: status=%d body=%s, want 400", rec.Code, rec.Body.String())
	}

	// 规范化：大写/空白/重复 → 小写去重（域）；组名 trim 去重但大小写敏感
	// （"Ops" 与 "ops" 是不同组，均保留）。
	putOIDCConfig(t, router, `{"allowed_email_domains":[" Example.COM ","example.com","corp.org"],"allowed_groups":[" Ops ","Ops","ops"]}`)

	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/settings/oidc", nil))
	body := rec.Body.String()
	if !strings.Contains(body, `"allowed_email_domains":["example.com","corp.org"]`) {
		t.Fatalf("domains not normalized: %s", body)
	}
	if !strings.Contains(body, `"allowed_groups":["Ops","ops"]`) {
		t.Fatalf("groups not normalized (case-sensitive dedupe): %s", body)
	}

	// 审计 delta 含白名单变更（值非敏感，落值便于追溯）
	var detail string
	if err := db.AuditDB.QueryRow(`SELECT detail FROM audit_log WHERE action='更新' AND resource='OIDC 配置' ORDER BY id DESC LIMIT 1`).Scan(&detail); err != nil {
		t.Fatalf("read audit: %v", err)
	}
	if !strings.Contains(detail, "允许的 email 域") || !strings.Contains(detail, "允许的组") {
		t.Fatalf("audit detail missing whitelist delta: %q", detail)
	}

	// 空数组=清除（恢复不限制）
	// 清空白名单 = 不再有任何限制：必须同时切回允许全体（否则是「不允许全体且无限制」）。
	putOIDCConfig(t, router, `{"allowed_email_domains":[],"allowed_groups":[],"allow_all_users":true}`)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/settings/oidc", nil))
	if strings.Contains(rec.Body.String(), "example.com") {
		t.Fatalf("empty array must clear whitelist: %s", rec.Body.String())
	}
}

// 域名单读侧再规范化：带外写入/旧值（未小写、带空格）不得让白名单恒不匹配
// （fail-visible 方向安全但全员拒登属可用性自伤）。
func TestOIDCAccessAllowed_normalizesDomainListAtRead(t *testing.T) {
	cfg := OIDCConfig{AllowedEmailDomains: []string{" Example.COM ", "corp.example.org"}}
	ok, reason := oidcAccessAllowed(cfg, oidcAccessClaims{
		Email: "user@example.com", EmailVerified: true, EmailVerifiedSeen: true,
	})
	if !ok {
		t.Fatalf("allowed=%v reason=%q, want 命中（读侧 trim+小写）", ok, reason)
	}
	if ok, _ := oidcAccessAllowed(cfg, oidcAccessClaims{
		Email: "user@evil.example", EmailVerified: true, EmailVerifiedSeen: true,
	}); ok {
		t.Fatal("未命中域不得放行")
	}
}

// 配置了域名单时 email_verified 是硬门：false 与缺失（IdP 不返回该声明）
// 都必须 fail-visible 拒登——域白名单信任的是「IdP 已验证邮箱归属」，否则
// 任何能改 profile 邮箱的人把地址指向允许域即通过。
func TestOIDCAccessAllowed_requiresVerifiedEmail(t *testing.T) {
	cfg := OIDCConfig{AllowedEmailDomains: []string{"example.com"}}
	cases := []struct {
		name    string
		claims  oidcAccessClaims
		wantOK  bool
		wantSub string
	}{
		{"verified", oidcAccessClaims{Email: "user@example.com", EmailVerified: true, EmailVerifiedSeen: true}, true, ""},
		{"unverified", oidcAccessClaims{Email: "user@example.com", EmailVerified: false, EmailVerifiedSeen: true}, false, "email_verified=false"},
		{"missing claim", oidcAccessClaims{Email: "user@example.com"}, false, "未返回 email_verified"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ok, reason := oidcAccessAllowed(cfg, tc.claims)
			if ok != tc.wantOK {
				t.Fatalf("allowed=%v, want %v (reason=%q)", ok, tc.wantOK, reason)
			}
			if tc.wantSub != "" && !strings.Contains(reason, tc.wantSub) {
				t.Fatalf("reason=%q, want 含 %q", reason, tc.wantSub)
			}
		})
	}
}

// email_verified 的解析容忍布尔与字符串两种形态（部分 IdP 返回 "true"）；
// 未知形态按「未验证」处理（fail-closed）。
func TestOIDCEmailVerified_parsesBoolAndStringForms(t *testing.T) {
	cases := []struct {
		raw          string
		wantVerified bool
		wantKnown    bool
	}{
		{`true`, true, true},
		{`false`, false, true},
		{`"true"`, true, true},
		{`"false"`, false, true},
		{`null`, false, false},
		{``, false, false},
		{`"yes"`, false, false},
	}
	for _, tc := range cases {
		verified, known := oidcEmailVerified(json.RawMessage(tc.raw))
		if verified != tc.wantVerified || known != tc.wantKnown {
			t.Fatalf("raw=%q → (%v,%v), want (%v,%v)", tc.raw, verified, known, tc.wantVerified, tc.wantKnown)
		}
	}
}

// 端到端：IdP 返回 email_verified=false 时，域名单即使命中也必须拒登
// （未验证的自定义邮箱可被任意指向允许域），且不发生 JIT 开户、审计写明原因。
func TestOIDCCallback_unverifiedEmailRejected(t *testing.T) {
	for _, mode := range []string{"false", "absent"} {
		t.Run(mode, func(t *testing.T) {
			idp := newMockIdP(t)
			idp.emailVerifiedMode.Store(mode)
			router, _ := setupOIDCTest(t, idp)
			putOIDCConfig(t, router, `{"issuer":"`+idp.issuer+`","client_id":"test-client","client_secret":"s","enabled":true,"allowed_email_domains":["example.com"]}`)

			front := runOIDCLoginFlow(t, router)
			if !strings.Contains(front, "error=") {
				t.Fatalf("未验证邮箱必须拒登（mode=%s），got redirect: %s", mode, front)
			}
			var cnt int
			if err := db.DB.QueryRow("SELECT COUNT(*) FROM users WHERE auth_provider='oidc'").Scan(&cnt); err != nil {
				t.Fatal(err)
			}
			if cnt != 0 {
				t.Fatalf("oidc users=%d, want 0（未验证邮箱不得开户）", cnt)
			}
			var audits int
			if err := db.AuditDB.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action='认证拒绝' AND detail LIKE '%email_verified%'`).Scan(&audits); err != nil {
				t.Fatal(err)
			}
			if audits == 0 {
				t.Fatal("拒登审计必须写明 email_verified 原因")
			}
		})
	}
}

// groups 声明形态归一：IdP 以空白/逗号分隔的字符串返回（自建 Keycloak 自定义
// mapper、SAML 桥接、部分 ADFS 部署常见）不得导致 claims 解析失败——否则配置
// 组白名单后全员拒登，且原因只落在服务端日志。
func TestOIDCCallback_groupsDelimitedStringAccepted(t *testing.T) {
	idp := newMockIdP(t)
	idp.groupsClaim.Store(`"ops, dev"`)
	router, _ := setupOIDCTest(t, idp)
	putOIDCConfig(t, router, `{"issuer":"`+idp.issuer+`","client_id":"test-client","client_secret":"s","enabled":true,"allowed_groups":["dev"]}`)

	assertOIDCAllowedAsPending(t, runOIDCLoginFlow(t, router))
}

// 数组元素逐项 trim：IdP 的 " ops " 不得因逐字比较失败拒登。
func TestOIDCCallback_groupsArrayTrimmed(t *testing.T) {
	idp := newMockIdP(t)
	idp.groupsClaim.Store(`[" ops "]`)
	router, _ := setupOIDCTest(t, idp)
	putOIDCConfig(t, router, `{"issuer":"`+idp.issuer+`","client_id":"test-client","client_secret":"s","enabled":true,"allowed_groups":["ops"]}`)

	assertOIDCAllowedAsPending(t, runOIDCLoginFlow(t, router))
}

// groups 声明存在但形态不可解析（数字/对象）→ 拒登，且审计 reason 与「未返回
// 声明」区分开（管理员能定位到 IdP 声明类型不兼容）。
func TestOIDCCallback_groupsMalformedRejected(t *testing.T) {
	idp := newMockIdP(t)
	idp.groupsClaim.Store(`42`)
	router, _ := setupOIDCTest(t, idp)
	putOIDCConfig(t, router, `{"issuer":"`+idp.issuer+`","client_id":"test-client","client_secret":"s","enabled":true,"allowed_groups":["ops"]}`)

	front := runOIDCLoginFlow(t, router)
	if !strings.Contains(front, "error=") {
		t.Fatalf("不可解析的 groups 必须拒登, got: %s", front)
	}
	var audits int
	if err := db.AuditDB.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action='认证拒绝' AND detail LIKE '%groups 声明类型不支持%'`).Scan(&audits); err != nil {
		t.Fatalf("query audit: %v", err)
	}
	if audits == 0 {
		t.Fatal("拒登审计必须写明“groups 声明类型不支持”而非“未返回声明”")
	}
}

// oidcGroups 单元面：数组 / 分隔字符串 / 缺失 / 不可解析四形态。
func TestOIDCGroups_parsesIdPShapes(t *testing.T) {
	cases := []struct {
		name      string
		raw       string
		want      []string
		malformed bool
	}{
		{"数组", `["ops","dev"]`, []string{"ops", "dev"}, false},
		{"数组去空白去空项", `[" ops ","", "  "]`, []string{"ops"}, false},
		{"逗号分隔字符串", `"ops,dev,sre"`, []string{"ops", "dev", "sre"}, false},
		{"空白与分号分隔", `"ops dev;sre"`, []string{"ops", "dev", "sre"}, false},
		{"缺失", ``, nil, false},
		{"null", `null`, nil, false},
		{"空数组", `[]`, nil, false},
		{"数字", `42`, nil, true},
		{"对象", `{"a":"b"}`, nil, true},
		{"数字数组", `[1,2]`, nil, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, malformed := oidcGroups([]byte(tc.raw))
			if malformed != tc.malformed {
				t.Fatalf("malformed=%v, want %v", malformed, tc.malformed)
			}
			if strings.Join(got, "|") != strings.Join(tc.want, "|") {
				t.Fatalf("groups=%v, want %v", got, tc.want)
			}
		})
	}
}

// malformed 在 oidcAccessAllowed 层与「缺失」分判：配置组名单时表述不同。
func TestOIDCAccessAllowed_malformedGroupsReason(t *testing.T) {
	cfg := OIDCConfig{AllowedGroups: []string{"ops"}}
	if ok, reason := oidcAccessAllowed(cfg, oidcAccessClaims{GroupsMalformed: true}); ok || !strings.Contains(reason, "类型不支持") {
		t.Fatalf("allowed=%v reason=%q, want 拒登且写明类型不支持", ok, reason)
	}
	if ok, reason := oidcAccessAllowed(cfg, oidcAccessClaims{}); ok || !strings.Contains(reason, "未返回") {
		t.Fatalf("allowed=%v reason=%q, want 拒登且写明未返回声明", ok, reason)
	}
}
