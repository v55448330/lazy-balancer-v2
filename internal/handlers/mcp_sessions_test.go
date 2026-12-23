package handlers

// MCP 会话可见性/强制断开/统计聚合 REST 钉测：JOIN 展示名与在线口径、
// mine=1 收敛、断开删行+显式审计留痕+未知会话 404、统计形状（今日调用/
// 在线会话/错误率/TOP 工具/7 天趋势含补零）。

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/mcpserver"
	"lazy-balancer-v2/internal/services"
)

// withIsolatedMCPDatabase 三句柄隔离夹具（与 mcpserver 同形：只还原 db.DB
// 会把已关闭的 MetricsDB/AuditDB 留给后续用例，-shuffle 下顺序依赖假红）。
func withIsolatedMCPDatabase(t *testing.T) {
	t.Helper()
	oldDB, oldMetricsDB, oldAuditDB := db.DB, db.MetricsDB, db.AuditDB
	if err := db.Initialize(t.TempDir()); err != nil {
		t.Fatalf("initialize database: %v", err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
		db.DB, db.MetricsDB, db.AuditDB = oldDB, oldMetricsDB, oldAuditDB
		db.SetDB(oldDB)
	})
}

// seedMCPSessionFixture 用户/Key/会话/统计种子。
//   - 用户：1=root(admin)、7=alice、8=bob；Key：42=ci-key(属主 7)。
//   - 会话：sid-alice-online（7，在线）、sid-alice-stale（7，过期）、
//     sid-bob-online（8，在线，用户行在）。
//   - 统计：今日 list_rules 10/1、今日 get_rule 2/2、3 天前 list_rules 5/0、
//     8 天前 audit_out 100/0（趋势窗外）。
func seedMCPSessionFixture(t *testing.T) {
	t.Helper()
	seeds := []string{
		`INSERT INTO users (id, username, password_hash, role) VALUES (1,'root','x','admin')`,
		`INSERT INTO users (id, username, password_hash, role) VALUES (7,'alice','x','user')`,
		`INSERT INTO users (id, username, password_hash, role) VALUES (8,'bob','x','user')`,
		`INSERT INTO api_keys (id, name, key_hash, key_prefix, created_by) VALUES (42,'ci-key','hash','lb_sk_ci',7)`,
		`INSERT INTO mcp_sessions (session_id, user_id, api_key_id, ip, user_agent, first_seen, last_seen)
			VALUES ('sid-alice-online', 7, 42, '10.0.0.1', 'agent/1', datetime('now'), datetime('now'))`,
		`INSERT INTO mcp_sessions (session_id, user_id, api_key_id, ip, user_agent, first_seen, last_seen)
			VALUES ('sid-alice-stale', 7, 42, '10.0.0.1', 'agent/1', '2020-01-01 00:00:00', '2020-01-01 00:00:00')`,
		`INSERT INTO mcp_sessions (session_id, user_id, api_key_id, ip, user_agent, first_seen, last_seen)
			VALUES ('sid-bob-online', 8, 0, '10.0.0.2', 'agent/2', datetime('now'), datetime('now'))`,
		"INSERT INTO mcp_tool_stats (date, tool, key_id, calls, errors) VALUES ('" + mcpserver.DayKey(time.Now()) + "', 'list_rules', 42, 10, 1)",
		"INSERT INTO mcp_tool_stats (date, tool, key_id, calls, errors) VALUES ('" + mcpserver.DayKey(time.Now()) + "', 'get_rule', 42, 2, 2)",
		"INSERT INTO mcp_tool_stats (date, tool, key_id, calls, errors) VALUES ('" + mcpserver.DayKey(time.Now().AddDate(0, 0, -3)) + "', 'list_rules', 42, 5, 0)",
		"INSERT INTO mcp_tool_stats (date, tool, key_id, calls, errors) VALUES ('" + mcpserver.DayKey(time.Now().AddDate(0, 0, -8)) + "', 'list_rules', 42, 100, 0)",
	}
	for _, seed := range seeds {
		if _, err := db.DB.Exec(seed); err != nil {
			t.Fatalf("seed %q: %v", seed, err)
		}
	}
}

// newMCPSessionRouter 装配被测路由并模拟认证注入（identity=uid/role）。
func newMCPSessionRouter(uid int64, role string) (*Handlers, *gin.Engine) {
	h := &Handlers{}
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Set("user_id", uid)
		c.Set("username", "root")
		c.Set("role", role)
		c.Set("auth_type", "session")
		c.Next()
	})
	r.GET("/security/mcp-sessions", h.ListMCPSessions)
	r.POST("/security/mcp-sessions/:id/disconnect", h.DisconnectMCPSession)
	r.GET("/notification/mcp/stats", h.GetMCPStats)
	return h, r
}

func TestListMCPSessionsAdminSeesAllWithJoins(t *testing.T) {
	withIsolatedMCPDatabase(t)
	seedMCPSessionFixture(t)
	_, router := newMCPSessionRouter(1, "admin")

	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/security/mcp-sessions", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	var payload struct {
		Code int `json:"code"`
		Data struct {
			Sessions []struct {
				SessionID string `json:"session_id"`
				UserID    int64  `json:"user_id"`
				Username  string `json:"username"`
				KeyID     int64  `json:"key_id"`
				KeyName   string `json:"key_name"`
				Online    bool   `json:"online"`
			} `json:"sessions"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode: %v body=%s", err, response.Body.String())
	}
	byID := map[string]int{}
	for i, s := range payload.Data.Sessions {
		byID[s.SessionID] = i
	}
	if len(payload.Data.Sessions) != 3 {
		t.Fatalf("sessions=%d, want 3（管理员全量）", len(payload.Data.Sessions))
	}
	alice := payload.Data.Sessions[byID["sid-alice-online"]]
	if alice.Username != "alice" || alice.KeyID != 42 || alice.KeyName != "ci-key" {
		t.Errorf("JOIN 展示名不符: %+v", alice)
	}
	if !alice.Online {
		t.Errorf("在线会话 online=false")
	}
	if stale := payload.Data.Sessions[byID["sid-alice-stale"]]; stale.Online {
		t.Errorf("过期会话 online=true")
	}
	bob := payload.Data.Sessions[byID["sid-bob-online"]]
	if bob.Username != "bob" || bob.KeyName != "" {
		t.Errorf("无 Key 会话 JOIN 兜底不符: %+v", bob)
	}
}

func TestListMCPSessionsMineFiltersToOwner(t *testing.T) {
	withIsolatedMCPDatabase(t)
	seedMCPSessionFixture(t)
	_, router := newMCPSessionRouter(7, "user")

	request := httptest.NewRequest(http.MethodGet, "/security/mcp-sessions?mine=1", nil)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d", response.Code)
	}
	var payload struct {
		Data struct {
			Sessions []struct {
				SessionID string `json:"session_id"`
				UserID    int64  `json:"user_id"`
			} `json:"sessions"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(payload.Data.Sessions) != 2 {
		t.Fatalf("mine=1 sessions=%d, want 2（仅本人）", len(payload.Data.Sessions))
	}
	for _, s := range payload.Data.Sessions {
		if s.UserID != 7 {
			t.Errorf("他人会话泄漏: %+v", s)
		}
	}
}

func TestDisconnectMCPSessionDeletesRowAndAudits(t *testing.T) {
	withIsolatedMCPDatabase(t)
	seedMCPSessionFixture(t)
	_, router := newMCPSessionRouter(1, "admin")

	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/security/mcp-sessions/sid-alice-online/disconnect", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	var rows int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM mcp_sessions WHERE session_id='sid-alice-online'`).Scan(&rows); err != nil {
		t.Fatalf("count: %v", err)
	}
	if rows != 0 {
		t.Fatalf("会话行未删")
	}
	var action, resource, detail string
	if err := db.AuditDB.QueryRow(`SELECT action, resource, detail FROM audit_log ORDER BY id DESC LIMIT 1`).
		Scan(&action, &resource, &detail); err != nil {
		t.Fatalf("审计行缺失: %v", err)
	}
	if action != "断开" || resource != "MCP 会话" || !strings.Contains(detail, "sid-alice-online") {
		t.Errorf("审计留痕不符: action=%q resource=%q detail=%q", action, resource, detail)
	}

	// 未知会话 404。
	response = httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/security/mcp-sessions/sid-missing/disconnect", nil))
	if response.Code != http.StatusNotFound {
		t.Errorf("未知会话 status=%d, want 404", response.Code)
	}
}

// Given 会话预查询本身失败（非缺行：库瞬时故障）。When 断开会话。
// Then 500 + 稳定键（不得误报「会话不存在」）、不写「断开」审计、会话行不动——
// 与同包 404 查询缺行写点 dbQueryNotFoundKey 的口径一致。
func TestDisconnectMCPSession_queryFailureIs500NotNotFound(t *testing.T) {
	withIsolatedMCPDatabase(t)
	seedMCPSessionFixture(t)
	_, router := newMCPSessionRouter(1, "admin")

	// 故障注入：会话表被改名 → 预查询返回非 ErrNoRows 错误（真实 SQL 失败）。
	if _, err := db.DB.Exec(`ALTER TABLE mcp_sessions RENAME TO mcp_sessions_renamed`); err != nil {
		t.Fatalf("inject fault: %v", err)
	}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/security/mcp-sessions/sid-alice-online/disconnect", nil))
	if response.Code != http.StatusInternalServerError || !strings.Contains(response.Body.String(), `"message_key":"common.databaseError"`) {
		t.Fatalf("status=%d body=%s, want 500 + common.databaseError", response.Code, response.Body.String())
	}
	if strings.Contains(response.Body.String(), "no such table") {
		t.Fatalf("500 响应不得回显驱动错误文本: %s", response.Body.String())
	}
	var rows int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM mcp_sessions_renamed WHERE session_id='sid-alice-online'`).Scan(&rows); err != nil {
		t.Fatalf("count: %v", err)
	}
	if rows != 1 {
		t.Fatalf("查询失败时会话行不得被删除: rows=%d", rows)
	}
	var audits int
	if err := db.AuditDB.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action='断开' AND resource='MCP 会话'`).Scan(&audits); err != nil {
		t.Fatalf("count audit: %v", err)
	}
	if audits != 0 {
		t.Fatalf("断开未执行却留了断开审计: %d", audits)
	}
}

func TestGetMCPStatsAggregatesShape(t *testing.T) {
	withIsolatedMCPDatabase(t)
	seedMCPSessionFixture(t)
	_, router := newMCPSessionRouter(1, "admin")

	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/notification/mcp/stats", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	var payload struct {
		Code int `json:"code"`
		Data struct {
			TodayCalls     int64   `json:"today_calls"`
			ActiveSessions int64   `json:"active_sessions"`
			ErrorRate      float64 `json:"error_rate"`
			TopTools       []struct {
				Tool  string `json:"tool"`
				Calls int64  `json:"calls"`
			} `json:"top_tools"`
			Trend []struct {
				Date  string `json:"date"`
				Calls int64  `json:"calls"`
			} `json:"trend"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode: %v body=%s", err, response.Body.String())
	}
	if payload.Data.TodayCalls != 12 {
		t.Errorf("today_calls=%d, want 12", payload.Data.TodayCalls)
	}
	if payload.Data.ActiveSessions != 2 {
		t.Errorf("active_sessions=%d, want 2（过期会话不计）", payload.Data.ActiveSessions)
	}
	if payload.Data.ErrorRate != 0.25 {
		t.Errorf("error_rate=%v, want 0.25（3/12）", payload.Data.ErrorRate)
	}
	if len(payload.Data.TopTools) != 2 || payload.Data.TopTools[0].Tool != "list_rules" || payload.Data.TopTools[0].Calls != 10 {
		t.Errorf("top_tools=%+v, want list_rules=10 在首", payload.Data.TopTools)
	}
	if len(payload.Data.Trend) != 7 {
		t.Fatalf("trend=%d 点, want 7（含补零）", len(payload.Data.Trend))
	}
	var trendSum int64
	for _, point := range payload.Data.Trend {
		trendSum += point.Calls
	}
	if trendSum != 17 {
		t.Errorf("trend 合计=%d, want 17（12 今日+5 三天前；8 天前窗外不计）", trendSum)
	}
}

// MCP 工具调用趋势的 7 日桶日期序列契约：7 个日桶必须由同一时间快照派生——
// 循环体内逐次取当前时间会在跨午夜的请求里输出不连续序列（缺当日、多出明日），
// 与投递趋势（deliveryTrendDayBuckets）同形缺陷。日键单源 mcpserver.DayKey
// （配置时区推导），时区切换后序列整体平移。
func TestMCPToolCallTrendDayBuckets_contiguousFromSingleSnapshot(t *testing.T) {
	if _, err := services.ConfigureLocation("UTC"); err != nil {
		t.Fatalf("configure location: %v", err)
	}
	t.Cleanup(func() { _, _ = services.ConfigureLocation("Asia/Shanghai") })

	cases := []struct {
		name string
		now  time.Time
		want []string
	}{
		{
			name: "普通日",
			now:  time.Date(2026, 12, 20, 9, 30, 0, 0, time.UTC),
			want: []string{"2026-12-14", "2026-12-15", "2026-12-16", "2026-12-17", "2026-12-18", "2026-12-19", "2026-12-20"},
		},
		{
			name: "跨年午夜",
			now:  time.Date(2027, 1, 1, 0, 0, 30, 0, time.UTC),
			want: []string{"2026-12-26", "2026-12-27", "2026-12-28", "2026-12-29", "2026-12-30", "2026-12-31", "2027-01-01"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := mcpToolCallTrendDayBuckets(tc.now)
			if len(got) != 7 {
				t.Fatalf("日桶数=%d, want 7", len(got))
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("日桶序列=%v, want %v（单一时间快照派生、逐日递增、末日=输入日）", got, tc.want)
			}
		})
	}

	// 时区跟随：配置时区决定日历日（DayKey 单源），非服务器本地时区。
	if _, err := services.ConfigureLocation("Etc/GMT+12"); err != nil {
		t.Fatalf("configure location: %v", err)
	}
	got := mcpToolCallTrendDayBuckets(time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC))
	want := []string{"2026-12-14", "2026-12-15", "2026-12-16", "2026-12-17", "2026-12-18", "2026-12-19", "2026-12-20"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("配置时区下日桶序列=%v, want %v", got, want)
	}
}

// pickMCPZoneWithDifferentLocalDate 选一个此刻日历日 != time.Local 的 IANA
// 时区（取两个日历日恒不同的固定偏移区，本机时区必与其中之一不同）。
func pickMCPZoneWithDifferentLocalDate(t *testing.T) string {
	t.Helper()
	for _, name := range []string{"Etc/GMT+12", "Etc/GMT-14"} {
		if loc, err := time.LoadLocation(name); err == nil &&
			time.Now().In(loc).Format("2006-01-02") != time.Now().Format("2006-01-02") {
			return name
		}
	}
	t.Fatal("no candidate zone with a different calendar date than time.Local")
	return ""
}

// TestGetMCPStats_dayKeysFollowConfiguredLocation 读侧日键单源：MCP 统计的
// 今日/趋势日键必须与写侧（mcpserver.DayKey=CurrentLocation 推导）同推导——
// 运行期改时区不重启窗口内，写侧落键当天即可被面板读到，趋势尾点跟随配置
// 时区。
func TestGetMCPStats_dayKeysFollowConfiguredLocation(t *testing.T) {
	withIsolatedMCPDatabase(t)
	zone := pickMCPZoneWithDifferentLocalDate(t)
	if _, err := services.ConfigureLocation(zone); err != nil {
		t.Fatalf("configure location: %v", err)
	}
	// 默认时区是 +08:00 固定区（init），Asia/Shanghai 与其偏移等价。
	t.Cleanup(func() { _, _ = services.ConfigureLocation("Asia/Shanghai") })
	wantDate := time.Now().In(services.CurrentLocation()).Format("2006-01-02")
	if wantDate == time.Now().Format("2006-01-02") {
		t.Fatalf("setup: zone %s must differ in calendar date from time.Local", zone)
	}

	// When 写侧（同推导日键）落一行今日统计，读侧聚合。
	if _, err := db.DB.Exec(`INSERT INTO mcp_tool_stats (date, tool, key_id, calls, errors) VALUES (?, 'list_rules', 42, 3, 1)`, wantDate); err != nil {
		t.Fatalf("seed: %v", err)
	}
	_, router := newMCPSessionRouter(1, "admin")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/notification/mcp/stats", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	var payload struct {
		Code int `json:"code"`
		Data struct {
			TodayCalls int64 `json:"today_calls"`
			Trend      []struct {
				Date  string `json:"date"`
				Calls int64  `json:"calls"`
			} `json:"trend"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode: %v body=%s", err, response.Body.String())
	}

	// Then 今日行可读（写读同键），趋势尾点 = 配置时区今日。
	if payload.Data.TodayCalls != 3 {
		t.Errorf("today_calls=%d, want 3（读侧日键必须与写侧同推导=配置时区）", payload.Data.TodayCalls)
	}
	if n := len(payload.Data.Trend); n != 7 {
		t.Fatalf("trend=%d 点, want 7", n)
	}
	last := payload.Data.Trend[len(payload.Data.Trend)-1]
	if last.Date != wantDate || last.Calls != 3 {
		t.Errorf("trend last=%+v, want date=%q calls=3（趋势按配置时区分桶）", last, wantDate)
	}
}
