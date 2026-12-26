package lbhuman

// 等待室（queue_config，max_active>0 启用）规格测试：
//   - 站点维度有效通行会话数（持有有效期内通行 cookie 的会话，签发计数+到期
//     回收）达到 max_active 后，无 cookie 的新会话进入有界 FIFO 队列（按 IP
//     去重），队满直接 429；已有 cookie 的请求不受影响。
//   - 等待页自动轮询 /__lb/human/queue（admitted/position/eta_sec），轮到时
//     下发通行 cookie；GET/HEAD 导航给页面，API/非幂等给 429 JSON+Retry-After。
//   - force 模式不进等待室；CC 触发的 queue 动作不受影响。

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func waitRoomHandler(ruleID string, cfg HumanQueueConfig) *HumanHandler {
	return &HumanHandler{HumanConfig{
		Mode: "auto", Type: "js", TTLMinutes: 30, Secret: "waitroom-secret",
		CCEnabled: false, RuleID: ruleID,
		QueueConfig: cfg,
	}}
}

// resetWaitRoomsForTest 清空房间注册表与运行态计数（测试隔离；生产无此路径）。
func resetWaitRoomsForTest(t *testing.T) {
	t.Helper()
	waitRoomsMu.Lock()
	waitRooms = map[string]*siteRoom{}
	waitRoomsMu.Unlock()
	queueAdmittedTotal.Store(0)
	queueRejectedTotal.Store(0)
}

func browserReq(method, target, ip, ua string) *http.Request {
	req := httptest.NewRequest(method, target, nil)
	req.RemoteAddr = ip + ":4321"
	req.Header.Set("User-Agent", ua)
	req.Header.Set("Accept", "text/html")
	return req
}

func pollQueue(h *HumanHandler, ip, ua string) *httptest.ResponseRecorder {
	req := browserReq(http.MethodGet, humanQueuePath, ip, ua)
	rec := httptest.NewRecorder()
	_ = h.ServeHTTP(rec, req, okNext())
	return rec
}

func pollResult(t *testing.T, rec *httptest.ResponseRecorder) (admitted bool, position int, eta int) {
	t.Helper()
	var out struct {
		Admitted bool `json:"admitted"`
		Position int  `json:"position"`
		EtaSec   int  `json:"eta_sec"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("poll 响应必须为 JSON: %v body=%s", err, rec.Body.String())
	}
	return out.Admitted, out.Position, out.EtaSec
}

func roomSessions(t *testing.T, ruleID string) map[string]time.Time {
	t.Helper()
	waitRoomsMu.Lock()
	rm := waitRooms[ruleID]
	waitRoomsMu.Unlock()
	if rm == nil {
		t.Fatalf("房间 %s 未注册", ruleID)
	}
	rm.mu.Lock()
	defer rm.mu.Unlock()
	out := make(map[string]time.Time, len(rm.sessions))
	for k, v := range rm.sessions {
		out[k] = v
	}
	return out
}

// Given max_active=0（缺省形态）与非法 capacity/ttl。
// When Provision。
// Then 启用时畸形配置拒绝；禁用时忽略其余字段。
func TestProvision_queueConfigValidation(t *testing.T) {
	if err := waitRoomHandler("wr-v", HumanQueueConfig{MaxActive: 10, Capacity: 0, TTLMinutes: 5}).Provision(caddy.Context{}); err == nil {
		t.Fatal("启用等待室时 capacity 必须为正")
	}
	if err := waitRoomHandler("wr-v", HumanQueueConfig{MaxActive: 10, Capacity: 5, TTLMinutes: 0}).Provision(caddy.Context{}); err == nil {
		t.Fatal("启用等待室时 ttl_minutes 必须为正")
	}
	if err := waitRoomHandler("wr-v", HumanQueueConfig{}).Provision(caddy.Context{}); err != nil {
		t.Fatalf("max_active=0（不启用）不得校验其余字段: %v", err)
	}
	if err := waitRoomHandler("wr-v", HumanQueueConfig{MaxActive: 10, Capacity: 100, TTLMinutes: 30}).Provision(caddy.Context{}); err != nil {
		t.Fatalf("合法等待室配置不得被拒绝: %v", err)
	}
}

// Given max_active=2、capacity=1 的等待室。
// When 三个无 cookie 客户端先后到达，第四个挤队。
// Then 前两个直接准入（Set-Cookie+下游到达）；第三个拿排队等待页（无
// cookie、下游不达）；队满的第四个拿 429。
func TestWaitRoom_admissionQueueAndReject(t *testing.T) {
	resetWaitRoomsForTest(t)
	h := waitRoomHandler("wr-a", HumanQueueConfig{MaxActive: 2, Capacity: 1, TTLMinutes: 30})

	for i, ip := range []string{"203.0.113.70", "203.0.113.71"} {
		rec, called := serveReq(h, http.MethodGet, "/p", ip)
		if !called {
			t.Fatalf("客户端 %d 在名额内必须直接准入（下游到达）", i+1)
		}
		if !strings.HasPrefix(rec.Header().Get("Set-Cookie"), cookieName+"=") {
			t.Fatalf("准入响应必须下发通行 cookie: %q", rec.Header().Get("Set-Cookie"))
		}
	}

	// 第三个：排队等待页（200 HTML，含轮询端点与位置；无 cookie；下游不达）
	recQ, calledQ := serveReq(h, http.MethodGet, "/p", "203.0.113.72")
	if calledQ {
		t.Fatal("排队请求下游不得到达")
	}
	if recQ.Code != http.StatusOK || recQ.Header().Get("Set-Cookie") != "" {
		t.Fatalf("等待页必须 200 且不下发 cookie: code=%d", recQ.Code)
	}
	if !strings.Contains(recQ.Body.String(), humanQueuePath) || !strings.Contains(recQ.Body.String(), "lb-room") {
		t.Fatalf("等待页必须自动轮询 %s（含 room 组件）: %s", humanQueuePath, recQ.Body.String()[:min(300, len(recQ.Body.String()))])
	}
	if _, got := roomSessions(t, "wr-a")["203.0.113.72|"]; got {
		t.Fatal("排队客户端不得占会话名额")
	}

	// 第四个：队满 429（沿用现有 reject 形态：Retry-After）
	recR, calledR := serveReq(h, http.MethodGet, "/p", "203.0.113.73")
	if calledR || recR.Code != http.StatusTooManyRequests || recR.Header().Get("Retry-After") == "" {
		t.Fatalf("队满必须 429+Retry-After 且下游不达: code=%d ra=%q called=%v", recR.Code, recR.Header().Get("Retry-After"), calledR)
	}
	// API 客户端同样 429 JSON
	req := browserReq(http.MethodGet, "/p", "203.0.113.74", "api-agent/1.0")
	req.Header.Set("Accept", "application/json")
	recJ := httptest.NewRecorder()
	_ = h.ServeHTTP(recJ, req, okNext())
	if recJ.Code != http.StatusTooManyRequests || !strings.Contains(recJ.Body.String(), "rate_limited") {
		t.Fatalf("队满 JSON 客户端必须 429 JSON: code=%d body=%s", recJ.Code, recJ.Body.String())
	}
}

// Given 房间满、客户端 B 已排队。
// When 持有效通行 cookie 的 A 再请求。
// Then A 不受影响直接放行（cookie 判定先于等待室）。
func TestWaitRoom_cookieHolderBypassesFullRoom(t *testing.T) {
	resetWaitRoomsForTest(t)
	h := waitRoomHandler("wr-b", HumanQueueConfig{MaxActive: 1, Capacity: 5, TTLMinutes: 30})

	recA, calledA := serveReq(h, http.MethodGet, "/p", "203.0.113.80")
	if !calledA {
		t.Fatal("第一个客户端必须直接准入")
	}
	cookie := extractSessionCookie(t, recA)
	serveReq(h, http.MethodGet, "/p", "203.0.113.81") // B 排队

	value := cookie.Value
	req := browserReq(http.MethodGet, "/p", "203.0.113.80", "")
	req.AddCookie(&http.Cookie{Name: cookieName, Value: value})
	rec := httptest.NewRecorder()
	called := false
	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		called = true
		return nil
	})
	if err := h.ServeHTTP(rec, req, next); err != nil || !called {
		t.Fatalf("已有有效 cookie 的请求在房间满时必须放行: err=%v called=%v", err, called)
	}
}

func extractSessionCookie(t *testing.T, rec *httptest.ResponseRecorder) *http.Cookie {
	t.Helper()
	header := rec.Header().Get("Set-Cookie")
	if header == "" {
		t.Fatal("响应未下发 Set-Cookie")
	}
	parts := strings.SplitN(header, ";", 2)
	kv := strings.SplitN(parts[0], "=", 2)
	if len(kv) != 2 || kv[0] != cookieName {
		t.Fatalf("Set-Cookie 非 %s 形态: %q", cookieName, header)
	}
	return &http.Cookie{Name: cookieName, Value: kv[1]}
}

// Given 房间满、队首为 B。
// When 名额释放（A 的通行 cookie 过期）后 B 轮询端点。
// Then B 拿到 admitted=true + 通行 cookie（有效期=ttl_minutes），随后带
// cookie 的请求放行；未轮到时返回 admitted=false+位置。
func TestWaitRoom_pollAdmitsHeadWhenSlotFrees(t *testing.T) {
	resetWaitRoomsForTest(t)
	frozen := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	saved := timeNow
	timeNow = func() time.Time { return frozen }
	t.Cleanup(func() { timeNow = saved })

	h := waitRoomHandler("wr-c", HumanQueueConfig{MaxActive: 1, Capacity: 5, TTLMinutes: 30})
	serveReq(h, http.MethodGet, "/p", "203.0.113.90") // A 准入
	serveReq(h, http.MethodGet, "/p", "203.0.113.91") // B 排队（等待页）

	// 名额未释放：admitted=false + 位置 1（顺带触活条目）
	rec := pollQueue(h, "203.0.113.91", "")
	admitted, position, _ := pollResult(t, rec)
	if admitted || position != 1 {
		t.Fatalf("名额未释放时必须 admitted=false position=1: got %v/%d", admitted, position)
	}
	frozen = frozen.Add(30 * time.Minute)
	if admitted, _, _ = pollResult(t, pollQueue(h, "203.0.113.91", "")); admitted {
		t.Fatal("A 未过期时 B 不得被准入")
	}
	beforeAdmitted := queueAdmittedTotal.Load()

	// A 的 cookie 过期 → 队首 B 轮询准入（队列准入计数 +1）
	frozen = frozen.Add(time.Minute)
	rec = pollQueue(h, "203.0.113.91", "")
	if rec.Header().Get("Set-Cookie") == "" {
		t.Fatal("准入轮询必须下发通行 cookie")
	}
	admitted, _, _ = pollResult(t, rec)
	if !admitted {
		t.Fatal("名额释放后队首轮询必须 admitted=true")
	}
	if got := queueAdmittedTotal.Load() - beforeAdmitted; got != 1 {
		t.Fatalf("队列准入计数增量=%d, want 1（直接准入不计数）", got)
	}
	cookie := extractSessionCookie(t, rec)
	req := browserReq(http.MethodGet, "/p", "203.0.113.91", "")
	req.AddCookie(cookie)
	recP := httptest.NewRecorder()
	called := false
	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		called = true
		return nil
	})
	if err := h.ServeHTTP(recP, req, next); err != nil || !called {
		t.Fatalf("准入后带 cookie 的请求必须放行: err=%v called=%v", err, called)
	}
}

// Given FIFO 队列与按 IP 去重。
// When B、C 先后排队，B 重复请求。
// Then 队列只有 2 项（去重），位置不变；名额释放后按 FIFO 顺序准入（B 先）。
func TestWaitRoom_fifoAndDedup(t *testing.T) {
	resetWaitRoomsForTest(t)
	frozen := time.Date(2026, 3, 2, 0, 0, 0, 0, time.UTC)
	saved := timeNow
	timeNow = func() time.Time { return frozen }
	t.Cleanup(func() { timeNow = saved })

	h := waitRoomHandler("wr-d", HumanQueueConfig{MaxActive: 1, Capacity: 5, TTLMinutes: 30})
	serveReq(h, http.MethodGet, "/p", "203.0.113.95") // A 准入
	serveReq(h, http.MethodGet, "/p", "203.0.113.96") // B 排队 pos 1
	serveReq(h, http.MethodGet, "/p", "203.0.113.97") // C 排队 pos 2

	waitRoomsMu.Lock()
	queueLen := len(waitRooms["wr-d"].queue)
	waitRoomsMu.Unlock()
	if queueLen != 2 {
		t.Fatalf("队列长度=%d, want 2", queueLen)
	}

	// B 重复请求：去重（队列仍 2 项，位置不变）
	serveReq(h, http.MethodGet, "/p", "203.0.113.96")
	waitRoomsMu.Lock()
	queueLen = len(waitRooms["wr-d"].queue)
	waitRoomsMu.Unlock()
	if queueLen != 2 {
		t.Fatalf("同 IP 重复排队必须去重: 队列长度=%d", queueLen)
	}

	// 保持条目活跃（短轮询），避免 30 分钟推进后被当作放弃回收
	frozen = frozen.Add(30 * time.Minute)
	pollQueue(h, "203.0.113.96", "")
	pollQueue(h, "203.0.113.97", "")
	frozen = frozen.Add(time.Minute)

	// A 过期 → B（队首）先准入，C 仍在队列
	if admitted, _, _ := pollResult(t, pollQueue(h, "203.0.113.96", "")); !admitted {
		t.Fatal("队首 B 必须先准入（FIFO）")
	}
	if admitted, position, _ := pollResult(t, pollQueue(h, "203.0.113.97", "")); admitted || position != 1 {
		t.Fatalf("C 必须仍在队列且位置前进为 1: admitted=%v position=%d", admitted, position)
	}
}

// Given 排队条目不再轮询。
// When 超过活跃窗（60s）无轮询。
// Then 条目回收，后续新会话获得其位置（队列不被僵尸条目占死）。
func TestWaitRoom_staleEntryReclaimed(t *testing.T) {
	resetWaitRoomsForTest(t)
	frozen := time.Date(2026, 3, 3, 0, 0, 0, 0, time.UTC)
	saved := timeNow
	timeNow = func() time.Time { return frozen }
	t.Cleanup(func() { timeNow = saved })

	h := waitRoomHandler("wr-e", HumanQueueConfig{MaxActive: 1, Capacity: 5, TTLMinutes: 30})
	serveReq(h, http.MethodGet, "/p", "203.0.113.100") // A 准入
	serveReq(h, http.MethodGet, "/p", "203.0.113.101") // B 排队（之后不再轮询）

	frozen = frozen.Add(61 * time.Second)
	if _, called := serveReq(h, http.MethodGet, "/p", "203.0.113.102"); called {
		t.Fatal("C 必须排队（名额仍被 A 占），下游不得到达")
	}
	waitRoomsMu.Lock()
	q := waitRooms["wr-e"].queue
	queueLen := len(q)
	firstIP := ""
	if queueLen > 0 {
		firstIP = q[0].ip
	}
	waitRoomsMu.Unlock()
	if queueLen != 1 || firstIP != "203.0.113.102" {
		t.Fatalf("队列必须只含 C: len=%d head=%q", queueLen, firstIP)
	}
}

// Given 等待室运行态。
// Then /lb/human/stats 携带 queue_waiting/queue_admitted_total/
// queue_rejected_total；/lb/human/live 携带排队会话列表（位置、进入时间、
// 客户端 IP、站点规则 id）。
func TestWaitRoom_statsAndLive(t *testing.T) {
	resetWaitRoomsForTest(t)
	beforeAdmitted, beforeRejected := queueAdmittedTotal.Load(), queueRejectedTotal.Load()

	h := waitRoomHandler("wr-f", HumanQueueConfig{MaxActive: 1, Capacity: 4, TTLMinutes: 30})
	serveReq(h, http.MethodGet, "/p", "203.0.113.105") // A 准入
	serveReq(h, http.MethodGet, "/p", "203.0.113.106") // B 排队
	serveReq(h, http.MethodGet, "/p", "203.0.113.107") // C 排队
	serveReq(h, http.MethodGet, "/p", "203.0.113.108") // D 排队
	serveReq(h, http.MethodGet, "/p", "203.0.113.109") // E 排队
	serveReq(h, http.MethodGet, "/p", "203.0.113.110") // F → 队满 429

	stats := func(t *testing.T) map[string]any {
		t.Helper()
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/lb/human/stats", nil)
		if err := serveHumanStats(rec, req); err != nil {
			t.Fatalf("serveHumanStats: %v", err)
		}
		var payload map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
			t.Fatalf("decode stats: %v", err)
		}
		return payload
	}
	st := stats(t)
	for _, key := range []string{"queue_waiting", "queue_admitted_total", "queue_rejected_total"} {
		if _, ok := st[key]; !ok {
			t.Fatalf("stats 缺少 %s: %v", key, st)
		}
	}
	if got := int(st["queue_waiting"].(float64)); got != 4 {
		t.Fatalf("queue_waiting=%d, want 4", got)
	}
	if int64(st["queue_admitted_total"].(float64)) != beforeAdmitted {
		t.Fatalf("直接准入不得计入 queue_admitted_total（仅队列准入计数）")
	}
	if got := int64(st["queue_rejected_total"].(float64)) - beforeRejected; got != 1 {
		t.Fatalf("queue_rejected_total 增量=%d, want 1", got)
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/lb/human/live", nil)
	if err := serveHumanLive(rec, req); err != nil {
		t.Fatalf("serveHumanLive: %v", err)
	}
	var live struct {
		Queue struct {
			Waiting int `json:"waiting"`
			Items   []struct {
				Position    int    `json:"position"`
				EnteredAtMS int64  `json:"entered_at_ms"`
				ClientIP    string `json:"client_ip"`
				RuleID      string `json:"rule_id"`
			} `json:"items"`
		} `json:"queue"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &live); err != nil {
		t.Fatalf("decode live: %v body=%s", err, rec.Body.String())
	}
	if live.Queue.Waiting != 4 || len(live.Queue.Items) != 4 {
		t.Fatalf("live 排队列表 waiting=%d items=%d, want 4/4", live.Queue.Waiting, len(live.Queue.Items))
	}
	first := live.Queue.Items[0]
	if first.Position != 1 || first.ClientIP != "203.0.113.106" || first.RuleID != "wr-f" || first.EnteredAtMS <= 0 {
		t.Fatalf("排队列表首项形状错误: %+v", first)
	}
	if live.Queue.Items[3].Position != 4 {
		t.Fatalf("位置必须按队列顺序 1..4: %+v", live.Queue.Items)
	}
}

// Given 等待室启用 + CC 启用，客户端 A 先经等待室准入（room 用途 cookie）。
// When A 超 CC 阈值被挑战，通过人机验证。
// Then 签发 challenge 用途 cookie（升级），等待室名额同步释放，新会话可直接准入。
func TestWaitRoom_challengePassUpgradesAndReleasesSlot(t *testing.T) {
	resetWaitRoomsForTest(t)
	h := &HumanHandler{HumanConfig{
		Mode: "auto", Type: "js", TTLMinutes: 30, Secret: "waitroom-secret",
		CCEnabled: true, CCRPSLimit: 1, CCWindowSec: 10,
		RuleID:      "wr-g",
		QueueConfig: HumanQueueConfig{MaxActive: 1, Capacity: 5, TTLMinutes: 30},
	}}
	ip, ua := "203.0.113.120", "force-agent/1.0"

	// 名额内直接准入（room cookie；cookie 绑定 UA，全流程同 UA；本次放行也记 1 次 CC）
	recAdmit := httptest.NewRecorder()
	admitReq := browserReq(http.MethodGet, "/p", ip, ua)
	calledAdmit := false
	if err := h.ServeHTTP(recAdmit, admitReq, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		calledAdmit = true
		return nil
	})); err != nil || !calledAdmit {
		t.Fatalf("首个请求必须经等待室直接准入: err=%v called=%v", err, calledAdmit)
	}
	extractSessionCookie(t, recAdmit)
	key := h.RuleID + "|" + ip
	for range 20 {
		ccRecord(key, 10, false, "ua")
	}

	// room cookie 照常过 CC → 触发挑战（action 缺省 challenge）
	recChallenge := httptest.NewRecorder()
	req := browserReq(http.MethodGet, "/p", ip, ua)
	req.AddCookie(&http.Cookie{Name: cookieName, Value: extractRoomCookieLocked(t, "wr-g", ip)})
	called := false
	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		called = true
		return nil
	})
	_ = h.ServeHTTP(recChallenge, req, next)
	if called {
		t.Fatal("room cookie 超 CC 阈值必须被挑战（下游不得到达）")
	}
	re := regexp.MustCompile(`token="([0-9a-f]+)"`)
	m := re.FindStringSubmatch(recChallenge.Body.String())
	if m == nil {
		t.Fatal("挑战页必须携带 token")
	}
	token := m[1]
	nonce := ""
	for i := range 2000000 {
		candidate := fmt.Sprintf("%d", i)
		if powValid(token, candidate) {
			nonce = candidate
			break
		}
	}
	if nonce == "" {
		t.Fatal("200 万次内未找到合法 nonce")
	}
	verifyReq := httptest.NewRequest(http.MethodPost, humanVerifyPath, strings.NewReader("token="+token+"&nonce="+nonce))
	verifyReq.RemoteAddr = ip + ":4321"
	verifyReq.Header.Set("User-Agent", ua)
	verifyReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recVerify := httptest.NewRecorder()
	_ = h.ServeHTTP(recVerify, verifyReq, next)
	if !strings.Contains(recVerify.Body.String(), `"ok":true`) {
		t.Fatalf("PoW 校验必须通过: %s", recVerify.Body.String())
	}
	cookie := extractSessionCookie(t, recVerify)
	if got := len(roomSessions(t, "wr-g")); got != 0 {
		t.Fatalf("人机验证通过升级为 challenge 用途后必须释放等待室名额: sessions=%d", got)
	}

	// challenge cookie 全跳过：名额已空的新会话直接准入；challenge 持有者不进队列
	_, calledNew := serveReq(h, http.MethodGet, "/p", "203.0.113.122")
	if !calledNew {
		t.Fatal("名额释放后新会话必须直接准入")
	}
	passReq := browserReq(http.MethodGet, "/p", ip, ua)
	passReq.AddCookie(cookie)
	recPass := httptest.NewRecorder()
	calledPass := false
	if err := h.ServeHTTP(recPass, passReq, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		calledPass = true
		return nil
	})); err != nil || !calledPass {
		t.Fatalf("challenge 用途 cookie 持有者不得进队列: err=%v called=%v", err, calledPass)
	}
}

// extractRoomCookieLocked 取房间内该 IP 当前通行 cookie 的值（测试内省）。
// sessions 存的是 exp，cookie 值无法反查——这里直接重新签发一个同参 room
// cookie（同 ip/ua/exp 有效期内签名一致，等价于准入响应下发的值）。
func extractRoomCookieLocked(t *testing.T, ruleID, ip string) string {
	t.Helper()
	waitRoomsMu.Lock()
	rm := waitRooms[ruleID]
	waitRoomsMu.Unlock()
	if rm == nil {
		t.Fatalf("房间 %s 未注册", ruleID)
	}
	rm.mu.Lock()
	ttl := rm.ttl
	rm.mu.Unlock()
	value, _ := signCookie([]byte("waitroom-secret"), ip, "force-agent/1.0", ttl, cookiePurposeRoom)
	return value
}

// Given 100 并发请求（名额 10、队列 200）。
// Then 恰好 max_active 个会话准入且下游到达，其余全部排队且不超容量；
// -race 下无数据竞争、无越界增长。
func TestWaitRoom_concurrent100(t *testing.T) {
	resetWaitRoomsForTest(t)
	h := waitRoomHandler("wr-h", HumanQueueConfig{MaxActive: 10, Capacity: 200, TTLMinutes: 30})

	const clients = 100
	var wg sync.WaitGroup
	admittedSeen := make(chan bool, clients)
	for i := range clients {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			ip := fmt.Sprintf("203.0.113.%d", 130+n)
			rec, called := serveReq(h, http.MethodGet, "/p", ip)
			admittedSeen <- called && rec.Code == http.StatusOK && strings.HasPrefix(rec.Header().Get("Set-Cookie"), cookieName+"=")
		}(i)
	}
	wg.Wait()
	close(admittedSeen)

	admitted := 0
	for ok := range admittedSeen {
		if ok {
			admitted++
		}
	}
	if admitted != 10 {
		t.Fatalf("准入会话数=%d, want 恰好 max_active=10", admitted)
	}
	sessions := roomSessions(t, "wr-h")
	if len(sessions) != 10 {
		t.Fatalf("会话登记数=%d, want 10", len(sessions))
	}
	waitRoomsMu.Lock()
	queueLen := len(waitRooms["wr-h"].queue)
	waitRoomsMu.Unlock()
	if queueLen != 90 {
		t.Fatalf("排队数=%d, want 90（按 IP 去重后全部入队）", queueLen)
	}
}

// Given 站点配置重载与移除。
// Then 房间按站点 rule_id 隔离；配置消失的房间经 GC 回收（lastSeen 超时）。
func TestWaitRoom_isolationAndGC(t *testing.T) {
	resetWaitRoomsForTest(t)
	frozen := time.Date(2026, 3, 4, 0, 0, 0, 0, time.UTC)
	saved := timeNow
	timeNow = func() time.Time { return frozen }
	t.Cleanup(func() { timeNow = saved })

	h1 := waitRoomHandler("wr-1", HumanQueueConfig{MaxActive: 1, Capacity: 5, TTLMinutes: 30})
	h2 := waitRoomHandler("wr-2", HumanQueueConfig{MaxActive: 3, Capacity: 5, TTLMinutes: 30})
	if err := h1.Provision(caddy.Context{}); err != nil {
		t.Fatalf("provision wr-1: %v", err)
	}
	if err := h2.Provision(caddy.Context{}); err != nil {
		t.Fatalf("provision wr-2: %v", err)
	}

	waitRoomsMu.Lock()
	r1, r2 := waitRooms["wr-1"], waitRooms["wr-2"]
	waitRoomsMu.Unlock()
	if r1 == nil || r2 == nil || r1 == r2 {
		t.Fatal("房间必须按站点 rule_id 隔离")
	}
	if r1.maxActive != 1 || r2.maxActive != 3 {
		t.Fatalf("房间配置必须各自独立: %d/%d", r1.maxActive, r2.maxActive)
	}

	// 配置消失（不再 Provision 刷新 lastSeen）→ GC 回收
	frozen = frozen.Add(11 * time.Minute)
	gcWaitRooms()
	waitRoomsMu.Lock()
	_, ok1 := waitRooms["wr-1"]
	_, ok2 := waitRooms["wr-2"]
	waitRoomsMu.Unlock()
	if ok1 || ok2 {
		t.Fatal("超时未刷新的房间必须被 GC 回收")
	}
}

// —— 通行 cookie 用途位（challenge=人机验证通过；room=等待室准入）——
// 等待室准入不得架空检测层：room 用途 cookie 只跳过等待室准入门，
// CC 检测与路径规则照常判定；challenge 用途才全跳过。

func admitViaRoom(t *testing.T, h *HumanHandler, ip string) string {
	t.Helper()
	rec, called := serveReq(h, http.MethodGet, "/p", ip)
	if !called {
		t.Fatalf("名额内请求必须直接准入 ip=%s", ip)
	}
	return extractSessionCookie(t, rec).Value
}

// Given 仅持 room 用途通行 cookie 的客户端。
// When 超过 CC 阈值。
// Then CC 照常触发（等待室不得架空 CC 检测）。
func TestWaitRoom_roomCookieStillUnderCC(t *testing.T) {
	resetWaitRoomsForTest(t)
	h := waitRoomHandler("wr-ru", HumanQueueConfig{MaxActive: 5, Capacity: 10, TTLMinutes: 30})
	h.CCEnabled = true
	h.CCRPSLimit = 1
	h.CCWindowSec = 10
	h.CCTriggerAction = "reject"

	cookie := admitViaRoom(t, h, "203.0.114.10")
	key := h.RuleID + "|203.0.114.10"
	for range 20 {
		ccRecord(key, 10, false, "ua")
	}

	req := browserReq(http.MethodGet, "/p", "203.0.114.10", "")
	req.AddCookie(&http.Cookie{Name: cookieName, Value: cookie})
	rec := httptest.NewRecorder()
	called := false
	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		called = true
		return nil
	})
	if err := h.ServeHTTP(rec, req, next); err != nil {
		t.Fatalf("serve: %v", err)
	}
	if called || rec.Code != http.StatusTooManyRequests {
		t.Fatalf("room 用途 cookie 不得跳过 CC 检测（应 429）: code=%d called=%v", rec.Code, called)
	}
}

// Given 仅持 room 用途通行 cookie 的客户端。
// When 命中已达阈值的路径规则。
// Then 路径规则照常限流。
func TestWaitRoom_roomCookieStillUnderPathRules(t *testing.T) {
	resetWaitRoomsForTest(t)
	h := waitRoomHandler("wr-rp", HumanQueueConfig{MaxActive: 5, Capacity: 10, TTLMinutes: 30})
	h.CCPathRules = []HumanPathRule{{ID: "pr", PathPrefixes: []string{"/"}, WindowSec: 60, MaxRequests: 1, Action: "reject"}}

	cookie := admitViaRoom(t, h, "203.0.114.20")

	req := browserReq(http.MethodGet, "/p", "203.0.114.20", "")
	req.AddCookie(&http.Cookie{Name: cookieName, Value: cookie})
	rec := httptest.NewRecorder()
	called := false
	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		called = true
		return nil
	})
	if err := h.ServeHTTP(rec, req, next); err != nil {
		t.Fatalf("serve: %v", err)
	}
	if called || rec.Code != http.StatusTooManyRequests {
		t.Fatalf("room 用途 cookie 不得跳过路径规则（应 429）: code=%d called=%v", rec.Code, called)
	}
}

// Given 持 challenge 用途通行 cookie 的客户端（房间已满）。
// Then 不进等待室队列（challenge=人机验证通过，全跳过）。
func TestWaitRoom_challengeCookieSkipsQueue(t *testing.T) {
	resetWaitRoomsForTest(t)
	h := waitRoomHandler("wr-cq", HumanQueueConfig{MaxActive: 1, Capacity: 5, TTLMinutes: 30})
	// 占满名额
	serveReq(h, http.MethodGet, "/p", "203.0.114.30")
	serveReq(h, http.MethodGet, "/p", "203.0.114.31") // 排队

	value, _ := signCookie([]byte(h.Secret), "203.0.114.32", "cq-agent/1.0", 30*time.Minute, cookiePurposeChallenge)
	req := browserReq(http.MethodGet, "/p", "203.0.114.32", "cq-agent/1.0")
	req.AddCookie(&http.Cookie{Name: cookieName, Value: value})
	rec := httptest.NewRecorder()
	called := false
	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		called = true
		return nil
	})
	if err := h.ServeHTTP(rec, req, next); err != nil || !called {
		t.Fatalf("challenge 用途 cookie 不得进等待室队列: err=%v called=%v code=%d", err, called, rec.Code)
	}
}

// Given 用途位签名。
// Then room cookie 校验用途=room（不得冒充 challenge）；无用途位的 legacy
// cookie 按 challenge；伪造用途段（MAC 不匹配）与非用途值校验失败。
func TestCookiePurpose_forgeryRejected(t *testing.T) {
	secret := []byte("purpose-secret")
	ip, ua := "203.0.114.40", "forge-agent/1.0"
	roomVal, _ := signCookie(secret, ip, ua, time.Minute, cookiePurposeRoom)
	chVal, _ := signCookie(secret, ip, ua, time.Minute, cookiePurposeChallenge)

	if p, ok := verifyCookiePurpose(secret, roomVal, ip, ua, timeNow()); !ok || p != cookiePurposeRoom {
		t.Fatalf("room cookie 用途=%q ok=%v, want room", p, ok)
	}
	if p, ok := verifyCookiePurpose(secret, chVal, ip, ua, timeNow()); !ok || p != cookiePurposeChallenge {
		t.Fatalf("challenge cookie 用途=%q ok=%v, want challenge", p, ok)
	}

	// 伪造：payload 段改为声称 challenge（MAC 不匹配）
	parts := strings.SplitN(roomVal, ".", 2)
	forgedPayload := fmt.Sprintf("%d|%s|%s", timeNow().Add(time.Minute).Unix(), cookiePurposeChallenge, "deadbeef")
	forged := base64.RawURLEncoding.EncodeToString([]byte(forgedPayload)) + "." + parts[1]
	if _, ok := verifyCookiePurpose(secret, forged, ip, ua, timeNow()); ok {
		t.Fatal("改用途位的 cookie 校验必须失败（MAC 覆盖用途）")
	}

	// 非用途值（MAC 合法但 purpose 非法）必须拒绝
	weirdPayload := fmt.Sprintf("%d|%s|%s", timeNow().Add(time.Minute).Unix(), "weird", "deadbeef")
	weird := base64.RawURLEncoding.EncodeToString([]byte(weirdPayload)) + "." + hex.EncodeToString(cookieMAC(secret, ip, ua, weirdPayload))
	if _, ok := verifyCookiePurpose(secret, weird, ip, ua, timeNow()); ok {
		t.Fatal("非法用途值必须拒绝")
	}

	// legacy 两段 payload（exp|nonce，无用途位）按 challenge（升级窗口不失效）
	legacyPayload := fmt.Sprintf("%d|%s", timeNow().Add(time.Minute).Unix(), "cafebabe")
	legacy := base64.RawURLEncoding.EncodeToString([]byte(legacyPayload)) + "." + hex.EncodeToString(cookieMAC(secret, ip, ua, legacyPayload))
	if p, ok := verifyCookiePurpose(secret, legacy, ip, ua, timeNow()); !ok || p != cookiePurposeChallenge {
		t.Fatalf("legacy cookie 用途=%q ok=%v, want challenge", p, ok)
	}
}
