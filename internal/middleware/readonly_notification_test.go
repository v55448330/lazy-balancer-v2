package middleware

import (
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/notify"
)

// 通知中心写路由的分类（2026-12-07 用户裁定：非管理员可以管理自己的通知及事件）：
//   - 自助写：主节点上非管理员放行到 handler（属主校验在各 handler）——事件与日报
//     7 条（订阅、规则更新与测试、日报保存/预览/测试、重发自己的投递）+ 通道与绑定
//     9 条（通道的新建/修改/删除/测试、绑定会话的发起与取消、QQ 绑定码、飞书配对的
//     发起与取消）。通道这 9 条在出站与凭据防护落地后才加进登记，见 readonly.go 的
//     说明；
//   - 管理写：admin 组，非管理员 403「需要管理员权限」。
//
// 两份清单合起来必须恰好覆盖路由表里 /api/v1/notification 下的全部写路由：新增
// 通知写路由必须先归类。通知中心上线时正是漏了这一步，非管理员的保存请求全部 403。

const notificationRoutePrefix = "/api/v1/notification"

// notificationRouteProbe 一条路由级探针：具体路径 + 最小请求体（只求走到 handler）。
type notificationRouteProbe struct {
	method string
	path   string
	body   string
}

// notificationSelfServiceProbes 自助写路由的探针，键 = 「方法 + 路由模板」，与守卫登记
// （notificationSelfServiceWrites）同键——登记里的每一条都必须被路由级测到。
var notificationSelfServiceProbes = map[string]notificationRouteProbe{
	"PUT /api/v1/notification/subscriptions":          {http.MethodPut, "/api/v1/notification/subscriptions", `{}`},
	"POST /api/v1/notification/deliveries/:id/resend": {http.MethodPost, "/api/v1/notification/deliveries/999999/resend", ``},
	"POST /api/v1/notification/rules/:id":             {http.MethodPost, "/api/v1/notification/rules/group:none", `{}`},
	"POST /api/v1/notification/rules/:id/test":        {http.MethodPost, "/api/v1/notification/rules/group:none/test", ``},
	"PUT /api/v1/notification/daily":                  {http.MethodPut, "/api/v1/notification/daily", `{}`},
	"POST /api/v1/notification/daily/preview":         {http.MethodPost, "/api/v1/notification/daily/preview", `{}`},
	"POST /api/v1/notification/daily/test":            {http.MethodPost, "/api/v1/notification/daily/test", ``},
	"POST /api/v1/notification/channels":              {http.MethodPost, "/api/v1/notification/channels", `{}`},
	"PUT /api/v1/notification/channels/:id":           {http.MethodPut, "/api/v1/notification/channels/999999", `{}`},
	"DELETE /api/v1/notification/channels/:id":        {http.MethodDelete, "/api/v1/notification/channels/999999", ``},
	"POST /api/v1/notification/channels/:id/test":     {http.MethodPost, "/api/v1/notification/channels/999999/test", `{}`},
	"POST /api/v1/notification/bind-session":          {http.MethodPost, "/api/v1/notification/bind-session", `{}`},
	"DELETE /api/v1/notification/bind-session":        {http.MethodDelete, "/api/v1/notification/bind-session", ``},
	"POST /api/v1/notification/qq/bind-code":          {http.MethodPost, "/api/v1/notification/qq/bind-code", `{}`},
	"POST /api/v1/notification/feishu/pair":           {http.MethodPost, "/api/v1/notification/feishu/pair", `{}`},
	"DELETE /api/v1/notification/feishu/pair":         {http.MethodDelete, "/api/v1/notification/feishu/pair", ``},
}

// notificationAdminOnlyProbes 通知中心的管理写路由（admin 组）：对非管理员恒 403「需要管理员权限」。
var notificationAdminOnlyProbes = map[string]notificationRouteProbe{
	"PUT /api/v1/notification/settings":            {http.MethodPut, "/api/v1/notification/settings", `{}`},
	"POST /api/v1/notification/settings/smtp-test": {http.MethodPost, "/api/v1/notification/settings/smtp-test", `{}`},
	"POST /api/v1/notification/daily/trigger":      {http.MethodPost, "/api/v1/notification/daily/trigger", ``},
}

func signNotificationRouteTestToken(t *testing.T, id int, username string) string {
	t.Helper()
	token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"user_id": float64(id), "username": username, "pwd_ver": float64(0),
		"jti": username + "-jti", "exp": time.Now().Add(time.Hour).Unix(),
	}).SignedString([]byte("test-secret"))
	if err != nil {
		t.Fatalf("sign token: %v", err)
	}
	return token
}

func serveNotificationProbe(router *gin.Engine, token, method, path, body string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, path, strings.NewReader(body))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	return response
}

func sortedNotificationProbeRoutes(probes map[string]notificationRouteProbe) []string {
	routes := make([]string, 0, len(probes))
	for route := range probes {
		routes = append(routes, route)
	}
	sort.Strings(routes)
	return routes
}

// isolateBindTaskEndpoints 让「QQ 绑定码」探针密闭：handler 会真实调用第三方的建码
// 接口，测试里把端点指到本机封闭端口（连接被拒，handler 回 502），不向第三方发请求。
func isolateBindTaskEndpoints(t *testing.T) {
	t.Helper()
	oldQQ := notify.BindTaskURL
	notify.BindTaskURL = "http://127.0.0.1:1/a166-closed-port"
	t.Cleanup(func() { notify.BindTaskURL = oldQQ })
}

func TestSetupRouter_nonAdminCanManageOwnNotificationEvents(t *testing.T) {
	router := newMiddlewareTestRouter(t)
	isolateBindTaskEndpoints(t)
	if _, err := db.DB.Exec(`INSERT INTO users (id,username,password_hash,role,is_enabled,password_version)
		VALUES (402,'notify-user','x','user',1,0)`); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	token := signNotificationRouteTestToken(t, 402, "notify-user")

	// When 非管理员在主节点逐个打通知中心的自助写路由
	for _, route := range sortedNotificationProbeRoutes(notificationSelfServiceProbes) {
		probe := notificationSelfServiceProbes[route]
		response := serveNotificationProbe(router, token, probe.method, probe.path, probe.body)
		// Then 到达 handler：handler 自己的校验结果（2xx / 400 / 404 / 502 …）都算，
		// 任何 403 都说明被某一道守卫拦下（挪进 admin 组、被别的门拦下都在内）。
		if response.Code == http.StatusForbidden {
			t.Errorf("%s 被 403 拦下，未到达 handler: %s", route, response.Body.String())
		}
	}
	// 回归形状：微信通道已整体下线（2026-12-08），其扫码状态轮询路由必须不存在——
	// 任何登录用户访问都是 404。此前这里对同一路由断言「非 403」，路由删掉后 gin
	// 回 404，断言恒真（死探针，audit167 A167-B05-P3-01）。
	if response := serveNotificationProbe(router, token, http.MethodGet, "/api/v1/notification/wx/qr/status", ``); response.Code != http.StatusNotFound {
		t.Errorf("GET /notification/wx/qr/status = %d, want 404（微信路由已下线）: %s", response.Code, response.Body.String())
	}
}

func TestSetupRouter_notificationAdminOnlyWritesStayAdminOnly(t *testing.T) {
	router := newMiddlewareTestRouter(t)
	if _, err := db.DB.Exec(`INSERT INTO users (id,username,password_hash,role,is_enabled,password_version)
		VALUES (403,'notify-user2','x','user',1,0)`); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	token := signNotificationRouteTestToken(t, 403, "notify-user2")

	// 管理动作不随自助写一起放开
	for _, route := range sortedNotificationProbeRoutes(notificationAdminOnlyProbes) {
		probe := notificationAdminOnlyProbes[route]
		response := serveNotificationProbe(router, token, probe.method, probe.path, probe.body)
		if response.Code != http.StatusForbidden || !strings.Contains(response.Body.String(), "需要管理员权限") {
			t.Errorf("%s status=%d body=%q, want 403 需要管理员权限", route, response.Code, response.Body.String())
		}
	}
	// 只读的管理面（全平台概览）同样不对非管理员开放
	if response := serveNotificationProbe(router, token, http.MethodGet, "/api/v1/notification/admin/overview", ``); response.Code != http.StatusForbidden {
		t.Errorf("GET /notification/admin/overview status=%d, want 403", response.Code)
	}
}

func TestSetupRouter_nonAdminNotificationWritesStillBlockedOnSlaveAndForReadOnlyKeys(t *testing.T) {
	router := newMiddlewareTestRouter(t)
	isolateBindTaskEndpoints(t)
	// 夹具同时建用户与其只读 Key（非管理员属主的 Key 生产写侧恒 read_only=1）。
	const userKey = "lb_sk_notify-user3-key"
	addRouteTestAPIKeyWithReadOnly(t, 404, "notify-user3", "user", userKey, true)
	token := signNotificationRouteTestToken(t, 404, "notify-user3")

	// 回归形状 ①：与通知无关的写路由对非管理员仍 403
	if response := serveNotificationProbe(router, token, http.MethodPost, "/api/v1/rules", `{}`); response.Code != http.StatusForbidden || !strings.Contains(response.Body.String(), "非管理员用户只读") {
		t.Fatalf("POST /rules status=%d body=%q, want 403 非管理员用户只读", response.Code, response.Body.String())
	}
	// 回归形状 ②：非管理员属主的只读 Key 仍被 API Key 只读守卫先行拦下（先于只读门）
	for _, route := range sortedNotificationProbeRoutes(notificationSelfServiceProbes) {
		probe := notificationSelfServiceProbes[route]
		response := requestWithAPIKey(router, probe.method, probe.path, userKey)
		if response.Code != http.StatusForbidden || !strings.Contains(response.Body.String(), "只读 API 密钥禁止写操作") {
			t.Errorf("只读 Key %s status=%d body=%q, want 403 只读 API 密钥禁止写操作", route, response.Code, response.Body.String())
		}
	}
	// 回归形状 ③：从节点对一切写请求仍只读
	if _, err := db.DB.Exec("UPDATE global_config SET is_master=0, mfa_write_guard=0 WHERE id=1"); err != nil {
		t.Fatalf("set slave node: %v", err)
	}
	for _, route := range sortedNotificationProbeRoutes(notificationSelfServiceProbes) {
		probe := notificationSelfServiceProbes[route]
		response := serveNotificationProbe(router, token, probe.method, probe.path, probe.body)
		if response.Code != http.StatusForbidden || !strings.Contains(response.Body.String(), "从节点只读") {
			t.Errorf("从节点 %s status=%d body=%q, want 403 从节点只读", route, response.Code, response.Body.String())
		}
	}
}

// 登记完整性：路由表里 /api/v1/notification 下的写路由，必须恰好等于「自助写 ∪ 管理写」。
// 少归类 = 新路由上线时没人决定它对非管理员开不开（本批缺陷的成因）；多登记 = 清单里
// 有已下线或拼错的路由（永远不会命中）。探针清单与守卫登记同键，杜绝两处清单漂移。
func TestNotificationWriteRoutes_areAllClassified(t *testing.T) {
	router := newMiddlewareTestRouter(t)
	registered := map[string]struct{}{}
	for _, route := range router.Routes() {
		if !writeMethods[route.Method] || !strings.HasPrefix(route.Path, notificationRoutePrefix+"/") {
			continue
		}
		registered[route.Method+" "+route.Path] = struct{}{}
	}
	classified := map[string]struct{}{}
	for _, probes := range []map[string]notificationRouteProbe{notificationSelfServiceProbes, notificationAdminOnlyProbes} {
		for route := range probes {
			if _, dup := classified[route]; dup {
				t.Errorf("路由在两份清单里重复出现: %s", route)
			}
			classified[route] = struct{}{}
		}
	}
	for route := range registered {
		if _, ok := classified[route]; !ok {
			t.Errorf("通知写路由未归类（新增路由必须先归入自助写或管理写）: %s", route)
		}
	}
	for route := range classified {
		if _, ok := registered[route]; !ok {
			t.Errorf("清单里的路由不在路由表中（拼错或已下线）: %s", route)
		}
	}
	// 守卫登记 == 自助写探针清单
	if len(notificationSelfServiceWrites) != len(notificationSelfServiceProbes) {
		t.Errorf("自助写登记 %d 条 ≠ 探针 %d 条", len(notificationSelfServiceWrites), len(notificationSelfServiceProbes))
	}
	for route := range notificationSelfServiceWrites {
		if _, ok := notificationSelfServiceProbes[route]; !ok {
			t.Errorf("自助写登记缺少路由级探针: %s", route)
		}
	}
	for route := range notificationSelfServiceProbes {
		method, path, _ := strings.Cut(route, " ")
		if !isNotificationSelfServiceWrite(method, path) {
			t.Errorf("探针清单里的路由没有登记进守卫: %s", route)
		}
	}
}
