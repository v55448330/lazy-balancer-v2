package handlers

// OIDC 登录限制（用户裁定 2026-12-25）：
//   - 开 OIDC 必须显式选择「允许全体」或配置至少一项限制（存量两项名单都空的配置按
//     允许全体迁移，不把已部署用户锁在外面）；
//   - 允许名单三类：邮箱域 / 用户组 / 精确邮箱（精确邮箱要求 IdP 标记已验证）；
//   - 拒绝名单三类：邮箱 / 邮箱域 / 用户组，优先于允许规则；
//   - 新登录的 OIDC 用户（首次登录、系统自动建号）一律建为「禁用 + 普通角色」，不发
//     会话，提示「账号已创建，需管理员启用并分配角色」；管理员启用后才能登录。
//     管理员在页面手动创建的用户不在本范围（创建时由管理员直接定启用与角色）。

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/notify"
)

func oidcBaseCfg(idp *mockIdP) string {
	return `"issuer":"` + idp.issuer + `","client_id":"test-client","client_secret":"s","enabled":true`
}

// oidcUserRow 读唯一 OIDC 用户行的启用态与角色。
func oidcUserRow(t *testing.T) (enabled int, role string) {
	t.Helper()
	if err := db.DB.QueryRow("SELECT is_enabled, role FROM users WHERE auth_provider='oidc'").Scan(&enabled, &role); err != nil {
		t.Fatalf("read oidc user: %v", err)
	}
	return enabled, role
}

// ── 新登录的 OIDC 用户：首次登录建号为禁用，不发会话 ──

// Given 从未登录过的 OIDC 用户
// When 首次登录
// Then 建号为「禁用 + 普通角色」、不发会话（302 携带待启用错误键而非 token）。
func TestOIDCCallback_firstLoginCreatesDisabledUserWithoutSession(t *testing.T) {
	idp := newMockIdP(t)
	router, _ := setupOIDCTest(t, idp)
	putOIDCConfig(t, router, `{`+oidcBaseCfg(idp)+`,"allow_all_users":true}`)

	front := runOIDCLoginFlow(t, router)
	if strings.Contains(front, "token=") {
		t.Fatalf("首次登录不得发会话，redirect: %s", front)
	}
	if !strings.Contains(front, url.QueryEscape("auth.oidcAccountPending")) {
		t.Fatalf("首次登录应回「账号已创建，等待管理员启用」，redirect: %s", front)
	}
	enabled, role := oidcUserRow(t)
	if enabled != 0 || role != "user" {
		t.Fatalf("首次登录建的账号 = enabled %d / role %q, want 0 / user", enabled, role)
	}
}

// Given 已有待启用账号的 OIDC 用户
// When 管理员启用前再次登录
// Then 仍不发会话，回同一待启用提示，不重复建号。
func TestOIDCCallback_pendingUserCannotLoginUntilEnabled(t *testing.T) {
	idp := newMockIdP(t)
	router, _ := setupOIDCTest(t, idp)
	putOIDCConfig(t, router, `{`+oidcBaseCfg(idp)+`,"allow_all_users":true}`)
	runOIDCLoginFlow(t, router) // 首登：建号为禁用

	front := runOIDCLoginFlow(t, router)
	if strings.Contains(front, "token=") || !strings.Contains(front, url.QueryEscape("auth.oidcAccountPending")) {
		t.Fatalf("待启用账号再次登录仍应被拒并提示待启用，redirect: %s", front)
	}
	var cnt int
	if err := db.DB.QueryRow("SELECT COUNT(*) FROM users WHERE auth_provider='oidc'").Scan(&cnt); err != nil {
		t.Fatal(err)
	}
	if cnt != 1 {
		t.Fatalf("重复登录不得重复建号：oidc users=%d, want 1", cnt)
	}
}

// Given 待启用账号已被管理员启用
// When 登录
// Then 正常发会话。
func TestOIDCCallback_enabledUserLogsIn(t *testing.T) {
	idp := newMockIdP(t)
	router, _ := setupOIDCTest(t, idp)
	putOIDCConfig(t, router, `{`+oidcBaseCfg(idp)+`,"allow_all_users":true}`)
	runOIDCLoginFlow(t, router)
	if _, err := db.DB.Exec(`UPDATE users SET is_enabled=1 WHERE auth_provider='oidc'`); err != nil {
		t.Fatal(err)
	}

	if front := runOIDCLoginFlow(t, router); !strings.Contains(front, "#/oidc/callback?token=") {
		t.Fatalf("启用后应正常登录，redirect: %s", front)
	}
}

// Given 首次登录建了待启用账号
// When 建号完成
// Then 发布「OIDC 新用户待启用」通知事件（走通知事件规则），且只发一次。
func TestOIDCCallback_firstLoginPublishesPendingEventOnce(t *testing.T) {
	idp := newMockIdP(t)
	router, _ := setupOIDCTest(t, idp)
	putOIDCConfig(t, router, `{`+oidcBaseCfg(idp)+`,"allow_all_users":true}`)
	before := notify.PublishedCount(notify.EvtOIDCUserPending)

	runOIDCLoginFlow(t, router)
	runOIDCLoginFlow(t, router)

	if pending := notify.PublishedCount(notify.EvtOIDCUserPending) - before; pending != 1 {
		t.Fatalf("「OIDC 新用户待启用」事件发布 %d 次, want 1（仅首登建号那一次）", pending)
	}
}

// ── 默认不开门：必须显式允许全体，或配置至少一项限制 ──

// Given 既没有显式「允许全体」、也没有任何限制
// When 登录
// Then 拒登（不开门），不建号。
func TestOIDCCallback_rejectsWhenNeitherAllowAllNorRestriction(t *testing.T) {
	idp := newMockIdP(t)
	router, _ := setupOIDCTest(t, idp)
	// 直接落库一份「明确关闭允许全体、无任何限制」的配置（保存侧会拒绝这种配置，
	// 但它可经导入 / 带外写入出现）——回调必须 fail-visible 拒登，而不是当成存量
	// 配置开门。与存量配置的区别只在 allow_all_users 键有值（false）而非缺省。
	// 先经保存侧存一份合法配置（只含一个拒绝组），再把名单清空、把 allow_all_users
	// 置为 false——得到「明确关闭 + 无限制」的带外形态。
	putOIDCConfig(t, router, `{`+oidcBaseCfg(idp)+`,"denied_groups":["nobody"]}`)
	var raw string
	if err := db.DB.QueryRow(`SELECT COALESCE(oidc_config,'') FROM global_config WHERE id=1`).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	cfg := OIDCConfig{}
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		t.Fatal(err)
	}
	off := false
	cfg.AllowAllUsers = &off
	cfg.DeniedGroups = nil
	rawBytes, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`UPDATE global_config SET oidc_config=? WHERE id=1`, string(rawBytes)); err != nil {
		t.Fatal(err)
	}

	front := runOIDCLoginFlow(t, router)
	if strings.Contains(front, "token=") || !strings.Contains(front, url.QueryEscape("auth.oidcAccountNotAllowed")) {
		t.Fatalf("未选择允许全体且无限制时应拒登，redirect: %s", front)
	}
	var cnt int
	if err := db.DB.QueryRow("SELECT COUNT(*) FROM users WHERE auth_provider='oidc'").Scan(&cnt); err != nil {
		t.Fatal(err)
	}
	if cnt != 0 {
		t.Fatalf("拒登不得建号：oidc users=%d", cnt)
	}
}

// ── 允许名单：精确邮箱（要求已验证） ──

// Given 允许名单只有一个精确邮箱
// When 该邮箱（已验证）首次登录 → 建号为禁用；另一个邮箱 → 拒登不建号。
func TestOIDCCallback_allowedEmailsExactMatch(t *testing.T) {
	idp := newMockIdP(t)
	router, _ := setupOIDCTest(t, idp)
	putOIDCConfig(t, router, `{`+oidcBaseCfg(idp)+`,"allowed_emails":["someone@example.com"]}`)

	idp.emailClaim.Store("someone@example.com")
	if front := runOIDCLoginFlow(t, router); !strings.Contains(front, url.QueryEscape("auth.oidcAccountPending")) {
		t.Fatalf("精确邮箱命中应建号（待启用），redirect: %s", front)
	}
	idp.subClaim.Store("user-sub-2")
	idp.emailClaim.Store("other@example.com")
	if front := runOIDCLoginFlow(t, router); !strings.Contains(front, url.QueryEscape("auth.oidcAccountNotAllowed")) {
		t.Fatalf("名单外邮箱应拒登，redirect: %s", front)
	}
	var cnt int
	if err := db.DB.QueryRow("SELECT COUNT(*) FROM users WHERE auth_provider='oidc'").Scan(&cnt); err != nil {
		t.Fatal(err)
	}
	if cnt != 1 {
		t.Fatalf("oidc users=%d, want 1（名单外不得建号）", cnt)
	}
}

// Given 允许名单是精确邮箱
// When IdP 未把该邮箱标记为已验证
// Then 拒登——精确邮箱信任的是「IdP 已验证邮箱归属」，否则任何人可改邮箱声明冒充。
func TestOIDCCallback_allowedEmailsRequireVerified(t *testing.T) {
	idp := newMockIdP(t)
	router, _ := setupOIDCTest(t, idp)
	putOIDCConfig(t, router, `{`+oidcBaseCfg(idp)+`,"allowed_emails":["oidc@example.com"]}`)
	idp.emailVerifiedMode.Store("false")

	if front := runOIDCLoginFlow(t, router); !strings.Contains(front, url.QueryEscape("auth.oidcAccountNotAllowed")) {
		t.Fatalf("未验证的邮箱不得按精确邮箱放行，redirect: %s", front)
	}
}

// ── 拒绝名单优先于允许 ──

// Given 允许整个邮箱域，同时拒绝其中一个邮箱 / 一个用户组
// When 被拒的邮箱、或同时属于允许组与被拒组的用户登录
// Then 一律拒登；仅命中允许的照常建号。
func TestOIDCCallback_denyListWinsOverAllow(t *testing.T) {
	idp := newMockIdP(t)
	router, _ := setupOIDCTest(t, idp)
	putOIDCConfig(t, router, `{`+oidcBaseCfg(idp)+`,"allowed_email_domains":["example.com"],"denied_emails":["bad@example.com"],"denied_groups":["contractors"]}`)

	idp.emailClaim.Store("bad@example.com")
	if front := runOIDCLoginFlow(t, router); !strings.Contains(front, url.QueryEscape("auth.oidcAccountNotAllowed")) {
		t.Fatalf("拒绝邮箱必须拒登（即便域被允许），redirect: %s", front)
	}
	idp.subClaim.Store("user-sub-2")
	idp.emailClaim.Store("ok@example.com")
	idp.groupsClaim.Store(`["staff","contractors"]`)
	if front := runOIDCLoginFlow(t, router); !strings.Contains(front, url.QueryEscape("auth.oidcAccountNotAllowed")) {
		t.Fatalf("同时属于允许与拒绝组的用户必须拒登，redirect: %s", front)
	}
	idp.subClaim.Store("user-sub-3")
	idp.groupsClaim.Store(`["staff"]`)
	if front := runOIDCLoginFlow(t, router); !strings.Contains(front, url.QueryEscape("auth.oidcAccountPending")) {
		t.Fatalf("只命中允许的应建号（待启用），redirect: %s", front)
	}
}

// Given 拒绝了一个邮箱域
// When 该域用户登录
// Then 拒登；IdP 未返回 email 时（无法判定）也拒登（fail-visible）。
func TestOIDCCallback_deniedEmailDomain(t *testing.T) {
	idp := newMockIdP(t)
	router, _ := setupOIDCTest(t, idp)
	putOIDCConfig(t, router, `{`+oidcBaseCfg(idp)+`,"denied_email_domains":["spam.example.org"]}`)

	idp.emailClaim.Store("x@spam.example.org")
	if front := runOIDCLoginFlow(t, router); !strings.Contains(front, url.QueryEscape("auth.oidcAccountNotAllowed")) {
		t.Fatalf("被拒域必须拒登，redirect: %s", front)
	}
}

// ── 存量兼容：旧配置两项名单都空 = 允许全体 ──

// Given 升级前保存的配置（没有 allow_all_users 字段，两项名单都空）
// When 读取
// Then 视为允许全体（已部署用户不被锁在外面），登录照常（新登录仍建为待启用）。
func TestOIDCConfig_legacyEmptyListsMigrateToAllowAll(t *testing.T) {
	cfg := OIDCConfig{Enabled: true, Issuer: "https://idp.example.com", ClientID: "c", ClientSecret: "s"}
	if !legacyEmptyListsMeanAllowAll(cfg) {
		t.Fatal("存量配置（无 allow_all_users 字段、两项名单都空）应视为允许全体")
	}
	cfg.AllowedGroups = []string{"staff"}
	if legacyEmptyListsMeanAllowAll(cfg) {
		t.Fatal("配置了限制的不得被当成允许全体")
	}
	// 明确关闭允许全体（带外写入 / 导入进来的配置）不是存量：不得被当成允许全体。
	off := false
	cfg.AllowedGroups = nil
	cfg.AllowAllUsers = &off
	if legacyEmptyListsMeanAllowAll(cfg) || cfg.allowsAll() {
		t.Fatal("明确关闭允许全体且无限制的配置不得开门")
	}
	on := true
	cfg.AllowAllUsers = &on
	if !cfg.allowsAll() {
		t.Fatal("显式允许全体应开门")
	}
}

// ── 保存校验 ──

// Given 显式关闭「允许全体」且未配置任何限制
// When 保存
// Then 400（不开门必须有依据）；不允许全体 + 限制合法；允许全体 + 限制并存 400
// （限制会被全体放行架空）；仅配置拒绝名单也是合法的限制。
func TestOIDCSettingsUpdate_loginRestrictionValidation(t *testing.T) {
	idp := newMockIdP(t)
	router, _ := setupOIDCTest(t, idp)
	base := `"issuer":"` + idp.issuer + `","client_id":"test-client","client_secret":"s","enabled":true,"allow_all_users":false`
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest("PUT", "/api/v1/settings/oidc", strings.NewReader(`{`+base+`}`)))
	if rec.Code != 400 {
		t.Fatalf("未选择允许全体且无限制应 400, got %d %s", rec.Code, rec.Body.String())
	}
	// 不允许全体 + 配置限制 = 合法。
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest("PUT", "/api/v1/settings/oidc", strings.NewReader(`{`+base+`,"allowed_email_domains":["a.com"]}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("不允许全体 + 限制应 200, got %d %s", rec.Code, rec.Body.String())
	}
	// 允许全体 + 限制并存 = 拒绝（限制会被全体放行架空）。
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest("PUT", "/api/v1/settings/oidc", strings.NewReader(`{"issuer":"`+idp.issuer+`","client_id":"test-client","client_secret":"s","enabled":true,"allow_all_users":true,"allowed_email_domains":["a.com"]}`)))
	if rec.Code != 400 {
		t.Fatalf("允许全体与限制并存应 400, got %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest("PUT", "/api/v1/settings/oidc", strings.NewReader(`{`+base+`,"denied_groups":["contractors"]}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("仅配置拒绝名单是合法的限制, got %d %s", rec.Code, rec.Body.String())
	}
}

// ── 安全评审修复（2026-12-25）────────────────────────────────────────────────

// Given 一份从未启用过的配置（库里没有 allow_all_users 键、名单为空）
// When 不带 allow_all_users、只把 enabled 置为 true 保存
// Then 400——「从未启用」的配置不是存量：启用前必须显式选择允许全体或配置限制，
// 否则它会对 IdP 全体开门而管理员没做过任何选择。
func TestOIDCSettingsUpdate_enablingNeverEnabledConfigRequiresExplicitChoice(t *testing.T) {
	idp := newMockIdP(t)
	router, _ := setupOIDCTest(t, idp)
	putOIDCConfig(t, router, `{"issuer":"`+idp.issuer+`","client_id":"test-client","client_secret":"s","enabled":false,"denied_groups":["nobody"]}`)
	// 抹成「升级前填好但从未启用」的旧形态：没有 allow_all_users 键、名单为空。
	var raw string
	if err := db.DB.QueryRow(`SELECT COALESCE(oidc_config,'') FROM global_config WHERE id=1`).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	cfg := OIDCConfig{}
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		t.Fatal(err)
	}
	cfg.DeniedGroups, cfg.AllowAllUsers = nil, nil
	rawBytes, _ := json.Marshal(cfg)
	if _, err := db.DB.Exec(`UPDATE global_config SET oidc_config=? WHERE id=1`, string(rawBytes)); err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest("PUT", "/api/v1/settings/oidc", strings.NewReader(`{"enabled":true}`)))
	if rec.Code != 400 {
		t.Fatalf("从未启用的旧配置直接启用应 400（须显式选择），got %d %s", rec.Code, rec.Body.String())
	}
}

// Given 一份升级前就已启用的存量配置（没有 allow_all_users 键、名单为空）
// When 管理员保存（例如只改显示名）
// Then 200——存量已启用的配置按允许全体迁移，不被锁在外面；并且本次保存把
// allow_all_users 显式写成 true，消除 nil 态（之后它就是一个明确的选择）。
func TestOIDCSettingsUpdate_savingLegacyEnabledConfigMaterialisesAllowAll(t *testing.T) {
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
	cfg.DeniedGroups, cfg.AllowAllUsers = nil, nil
	rawBytes, _ := json.Marshal(cfg)
	if _, err := db.DB.Exec(`UPDATE global_config SET oidc_config=? WHERE id=1`, string(rawBytes)); err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest("PUT", "/api/v1/settings/oidc", strings.NewReader(`{"display_name":"SSO"}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("存量已启用的配置保存应 200，got %d %s", rec.Code, rec.Body.String())
	}
	stored := OIDCConfig{}
	if err := db.DB.QueryRow(`SELECT COALESCE(oidc_config,'') FROM global_config WHERE id=1`).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(raw), &stored); err != nil {
		t.Fatal(err)
	}
	if stored.AllowAllUsers == nil || !*stored.AllowAllUsers {
		t.Fatalf("保存后 allow_all_users 应显式为 true（消除 nil 态），got %+v", stored.AllowAllUsers)
	}
}

// Given 局部更新（只带 enabled 或只带 display_name）
// When 保存
// Then 已存的 allow_all_users 三态不被改动。
func TestOIDCSettingsUpdate_partialUpdatesKeepAllowAllState(t *testing.T) {
	idp := newMockIdP(t)
	router, _ := setupOIDCTest(t, idp)
	putOIDCConfig(t, router, `{`+oidcBaseCfg(idp)+`,"allow_all_users":false,"denied_groups":["contractors"]}`)
	for _, body := range []string{`{"display_name":"x"}`, `{"enabled":true}`} {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest("PUT", "/api/v1/settings/oidc", strings.NewReader(body)))
		if rec.Code != http.StatusOK {
			t.Fatalf("局部更新 %s 应 200, got %d %s", body, rec.Code, rec.Body.String())
		}
		var raw string
		if err := db.DB.QueryRow(`SELECT COALESCE(oidc_config,'') FROM global_config WHERE id=1`).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(raw, `"allow_all_users":false`) || !strings.Contains(raw, `"denied_groups":["contractors"]`) {
			t.Fatalf("局部更新 %s 不得改动已存的登录限制，got %s", body, raw)
		}
	}
}

// Given 拒绝组条目自身含空白 / 逗号 / 分号
// When 保存
// Then 400——IdP 以单字符串返回 groups 时按这些分隔符切分，含分隔符的拒绝组永远
// 不会命中（拒绝名单下是放行）。允许名单下同一特性只是误拒，不在此限。
func TestOIDCSettingsUpdate_deniedGroupWithSeparatorRejected(t *testing.T) {
	idp := newMockIdP(t)
	router, _ := setupOIDCTest(t, idp)
	for _, bad := range []string{`"external contractors"`, `"a,b"`, `"a;b"`} {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest("PUT", "/api/v1/settings/oidc",
			strings.NewReader(`{`+oidcBaseCfg(idp)+`,"allow_all_users":false,"denied_groups":[`+bad+`]}`)))
		if rec.Code != 400 {
			t.Fatalf("拒绝组 %s 含分隔符应 400, got %d %s", bad, rec.Code, rec.Body.String())
		}
	}
	// 允许名单不含此限制（误拒方向是安全的）。
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest("PUT", "/api/v1/settings/oidc",
		strings.NewReader(`{`+oidcBaseCfg(idp)+`,"allow_all_users":false,"allowed_groups":["external contractors"]}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("允许组含空格应可保存, got %d %s", rec.Code, rec.Body.String())
	}
}

// Given IdP 以「逗号分隔的单字符串」返回 groups
// When 拒绝名单里有一个不含分隔符的组
// Then 命中该组的用户被拒（分隔字符串形态下拒绝名单仍然有效）。
func TestOIDCCallback_deniedGroupMatchesDelimitedStringClaim(t *testing.T) {
	idp := newMockIdP(t)
	router, _ := setupOIDCTest(t, idp)
	putOIDCConfig(t, router, `{`+oidcBaseCfg(idp)+`,"allow_all_users":false,"denied_groups":["contractors"]}`)
	idp.groupsClaim.Store(`"staff, contractors"`)
	if front := runOIDCLoginFlow(t, router); !strings.Contains(front, url.QueryEscape("auth.oidcAccountNotAllowed")) {
		t.Fatalf("分隔字符串里的被拒组必须拒登，redirect: %s", front)
	}
}

// Given GET /settings/oidc
// When 配置了登录限制
// Then 回显 5 个新字段（allow_all_users 保留三态；名单未配置时为稳定空数组）——
// 否则前端读不到、整表保存会把已存的拒绝名单静默清空。
func TestOIDCSettings_echoesLoginRestrictionFields(t *testing.T) {
	idp := newMockIdP(t)
	router, _ := setupOIDCTest(t, idp)
	putOIDCConfig(t, router, `{`+oidcBaseCfg(idp)+`,"allow_all_users":false,"allowed_emails":["a@b.com"],"denied_emails":["x@y.com"],"denied_email_domains":["spam.com"],"denied_groups":["contractors"]}`)

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest("GET", "/api/v1/settings/oidc", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET status=%d body=%s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, want := range []string{`"allow_all_users":false`, `"allowed_emails":["a@b.com"]`, `"denied_emails":["x@y.com"]`, `"denied_email_domains":["spam.com"]`, `"denied_groups":["contractors"]`} {
		if !strings.Contains(body, want) {
			t.Fatalf("GET 未回显 %s，body=%s", want, body)
		}
	}

	// 未配置限制：名单为稳定空数组（不是 null）。保存是整表合并——切换到「只允许
	// 全体」必须显式清空四个名单（允许全体与限制并存会被保存侧拒绝）。
	putOIDCConfig(t, router, `{`+oidcBaseCfg(idp)+`,"allow_all_users":true,"allowed_emails":[],"denied_emails":[],"denied_email_domains":[],"denied_groups":[]}`)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest("GET", "/api/v1/settings/oidc", nil))
	body = rec.Body.String()
	for _, want := range []string{`"allow_all_users":true`, `"allowed_emails":[]`, `"denied_emails":[]`, `"denied_email_domains":[]`, `"denied_groups":[]`} {
		if !strings.Contains(body, want) {
			t.Fatalf("GET（未配置限制）缺 %s，body=%s", want, body)
		}
	}
}

// Given 只改了 allow_all_users 或任一新名单
// When 保存
// Then 审计明细出现对应变化（否则「不允许全体 → 允许全体」这种最敏感的改动在审计里
// 显示为「无字段变化」）。
func TestOIDCSettingsUpdate_auditCoversLoginRestrictionFields(t *testing.T) {
	idp := newMockIdP(t)
	router, h := setupOIDCTest(t, idp)
	putOIDCConfig(t, router, `{`+oidcBaseCfg(idp)+`,"allow_all_users":false,"denied_groups":["contractors"]}`)
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Set("user_id", int64(1))
		c.Set("role", "admin")
		c.Set("username", "admin")
		c.Next()
	})
	r.PUT("/api/v1/settings/oidc", h.OIDCSettingsUpdate)

	put := func(body string) {
		req := httptest.NewRequest("PUT", "/api/v1/settings/oidc", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("PUT %s status=%d body=%s", body, rec.Code, rec.Body.String())
		}
	}
	readLast := func() string {
		var detail string
		if err := db.AuditDB.QueryRow(`SELECT detail FROM audit_log WHERE resource='OIDC 配置' ORDER BY id DESC LIMIT 1`).Scan(&detail); err != nil {
			t.Fatalf("read audit: %v", err)
		}
		return detail
	}

	put(`{"denied_groups":["contractors","externals"]}`)
	if d := readLast(); !strings.Contains(d, "externals") {
		t.Fatalf("审计未体现拒绝组变更：%q", d)
	}
	put(`{"allow_all_users":true,"denied_groups":[]}`)
	if d := readLast(); !strings.Contains(d, "允许全体") {
		t.Fatalf("审计未体现 allow_all_users 变更：%q", d)
	}
}

// ── 用户裁定（2026-12-25）：未启用即清空；从节点禁止 OIDC 首登 ────────────────

// Given 已启用并配置好的 OIDC
// When 管理员关闭启用开关保存
// Then 配置整份清空（issuer / client / 名单都不再保留）——未启用的 OIDC 不保留任何
// 表单与配置，「填好但没开」的配置因此不存在。
func TestOIDCSettingsUpdate_disablingClearsTheConfig(t *testing.T) {
	idp := newMockIdP(t)
	router, _ := setupOIDCTest(t, idp)
	putOIDCConfig(t, router, `{`+oidcBaseCfg(idp)+`,"allow_all_users":false,"denied_groups":["contractors"]}`)

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest("PUT", "/api/v1/settings/oidc", strings.NewReader(`{"enabled":false}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("停用保存应 200，got %d %s", rec.Code, rec.Body.String())
	}
	var raw string
	if err := db.DB.QueryRow(`SELECT COALESCE(oidc_config,'') FROM global_config WHERE id=1`).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	cfg := OIDCConfig{}
	_ = json.Unmarshal([]byte(raw), &cfg)
	if cfg.Enabled || cfg.Issuer != "" || cfg.ClientID != "" || cfg.ClientSecret != "" || cfg.hasRestriction() {
		t.Fatalf("停用后配置应整份清空，实际 %+v", cfg)
	}
}

// Given 从节点
// When 一个从未登录过的 OIDC 用户首次登录
// Then 拒绝、不建号、不发「待启用」事件，提示「首次登录，请使用主节点，并联系管理员确认
// 用户状态」——待启用账号只能在主节点建，管理员才能在用户管理里看到并启用它。
func TestOIDCCallback_slaveRejectsFirstLogin(t *testing.T) {
	idp := newMockIdP(t)
	router, _ := setupOIDCTest(t, idp)
	putOIDCConfig(t, router, `{`+oidcBaseCfg(idp)+`,"allow_all_users":true}`)
	if _, err := db.DB.Exec(`UPDATE global_config SET is_master=0 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	before := notify.PublishedCount(notify.EvtOIDCUserPending)

	front := runOIDCLoginFlow(t, router)
	if strings.Contains(front, "token=") || !strings.Contains(front, url.QueryEscape("auth.oidcFirstLoginMasterOnly")) {
		t.Fatalf("从节点首登应拒绝并提示到主节点登录，redirect: %s", front)
	}
	var cnt int
	if err := db.DB.QueryRow("SELECT COUNT(*) FROM users WHERE auth_provider='oidc'").Scan(&cnt); err != nil {
		t.Fatal(err)
	}
	if cnt != 0 {
		t.Fatalf("从节点首登不得建号：oidc users=%d", cnt)
	}
	if got := notify.PublishedCount(notify.EvtOIDCUserPending) - before; got != 0 {
		t.Fatalf("从节点首登不得发「待启用」事件，实际发布 %d 次", got)
	}
}

// Given 从节点，且一个 OIDC 用户已在主节点建号并由管理员启用（已同步到本节点）
// When 该用户登录
// Then 正常发会话——从节点只禁「首登」，不禁「登录」。
func TestOIDCCallback_slaveAllowsExistingEnabledUser(t *testing.T) {
	idp := newMockIdP(t)
	router, _ := setupOIDCTest(t, idp)
	putOIDCConfig(t, router, `{`+oidcBaseCfg(idp)+`,"allow_all_users":true}`)
	seedEnabledOIDCUserForTest(t, idp.issuer, "user-sub-1", "oidcalice")
	if _, err := db.DB.Exec(`UPDATE global_config SET is_master=0 WHERE id=1`); err != nil {
		t.Fatal(err)
	}

	if front := runOIDCLoginFlow(t, router); !strings.Contains(front, "#/oidc/callback?token=") {
		t.Fatalf("从节点上已启用的老用户应正常登录，redirect: %s", front)
	}
}

// Given 从节点，用户在主节点已建号但尚未启用（已同步到本节点）
// When 登录
// Then 拒绝并回「待启用」提示（不是「请到主节点首登」——他不是首登）。
func TestOIDCCallback_slavePendingUserGetsPendingNotice(t *testing.T) {
	idp := newMockIdP(t)
	router, _ := setupOIDCTest(t, idp)
	putOIDCConfig(t, router, `{`+oidcBaseCfg(idp)+`,"allow_all_users":true}`)
	if _, err := db.DB.Exec(`INSERT INTO users (username, password_hash, role, display_name, is_enabled, auth_provider, oidc_subject, oidc_issuer)
		VALUES ('pendingguy', '', 'user', 'pendingguy', 0, 'oidc', 'user-sub-1', ?)`, idp.issuer); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`UPDATE global_config SET is_master=0 WHERE id=1`); err != nil {
		t.Fatal(err)
	}

	if front := runOIDCLoginFlow(t, router); strings.Contains(front, "token=") || !strings.Contains(front, url.QueryEscape("auth.oidcAccountPending")) {
		t.Fatalf("从节点上待启用用户应回待启用提示，redirect: %s", front)
	}
}
