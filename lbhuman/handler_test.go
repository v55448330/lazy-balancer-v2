package lbhuman

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func TestCookieSignAndVerify(t *testing.T) {
	secret := []byte("test-secret-32-bytes-for-hmac-sha256")
	ip := "203.0.113.7"
	ua := "Mozilla/5.0 Chrome/120"

	value, exp := signCookie(secret, ip, ua, 30*time.Minute, cookiePurposeChallenge)
	if exp.Before(time.Now()) {
		t.Fatal("cookie expiry must be in the future")
	}
	if purpose, ok := verifyCookiePurpose(secret, value, ip, ua, time.Now()); !ok || purpose != cookiePurposeChallenge {
		t.Fatal("valid cookie must verify as challenge purpose")
	}
	// IP 绑定：换 IP 必须失败
	if _, ok := verifyCookiePurpose(secret, value, "203.0.113.8", ua, time.Now()); ok {
		t.Fatal("cookie must be IP-bound")
	}
	// UA 绑定：换 UA 必须失败
	if _, ok := verifyCookiePurpose(secret, value, ip, "Different UA", time.Now()); ok {
		t.Fatal("cookie must be UA-bound")
	}
	// 过期拒绝
	if _, ok := verifyCookiePurpose(secret, value, ip, ua, exp.Add(time.Second)); ok {
		t.Fatal("expired cookie must reject")
	}
	// 篡改拒绝
	if _, ok := verifyCookiePurpose(secret, value+"x", ip, ua, time.Now()); ok {
		t.Fatal("tampered cookie must reject")
	}
}

func TestIPv6Normalization(t *testing.T) {
	// /64 归一：同 /64 前缀的不同地址视为同一身份
	a := "2001:db8:1234:5678::1"
	b := "2001:db8:1234:5678::9999"
	if normalizeIP(a) != normalizeIP(b) {
		t.Fatalf("same /64 must normalize equal: %s vs %s", normalizeIP(a), normalizeIP(b))
	}
	// 不同 /64 不归一
	c := "2001:db8:9999::1"
	if normalizeIP(a) == normalizeIP(c) {
		t.Fatal("different /64 must differ")
	}
}

func TestChallengeTokenOneTime(t *testing.T) {
	token := issueChallengeToken()
	if !consumeChallengeToken(token) {
		t.Fatal("fresh token must consume")
	}
	if consumeChallengeToken(token) {
		t.Fatal("used token must reject (one-time)")
	}
}

func TestPoWValidity(t *testing.T) {
	// 找一个合法 nonce（难度 4 前导零，命中概率 1/65536）——上限取 2000000
	// 使期望命中 ~30 次，消除小上限的概率性 flaky。nonce 用十进制数字串
	// （与浏览器提交同形；string(rune(i)) 在 i>0x10FFFF 退化为 U+FFFD）。
	token := "test-token"
	for i := range 2000000 {
		nonce := strconv.Itoa(i)
		if powValid(token, nonce) {
			// 确定性：同一输入重复校验结果一致。
			if !powValid(token, nonce) {
				t.Fatal("pow must be deterministic")
			}
			// 判别力：相邻 nonce 不得同样通过（恒真实现会在此显形）。
			if powValid(token, nonce+"x") {
				t.Fatal("perturbed nonce must not validate (pow predicate must discriminate)")
			}
			return
		}
	}
	t.Fatal("no valid nonce found within 2M iterations")
}

func TestCCWindowAndTrigger(t *testing.T) {
	key := "rule1|203.0.113.99"
	// 突刺触发：40 次/10s
	for i := 0; i < 45; i++ {
		ccRecord(key, 10, false, "ua1")
	}
	stats := ccPeek(key, 10)
	if stats.Count != 45 {
		t.Fatalf("count=%d want 45", stats.Count)
	}
	trig := evalCC(stats, ccThresholds{RPSLimit: 4})
	if !trig.Triggered || trig.Reason != "rps_spike" {
		t.Fatalf("rps spike must trigger: %+v", trig)
	}

	// 4xx 比例触发：70% 且请求≥20
	key2 := "rule1|203.0.113.100"
	for i := 0; i < 25; i++ {
		ccRecord(key2, 10, i < 20, "ua1") // 20 个 4xx，5 个正常
	}
	stats2 := ccPeek(key2, 10)
	trig2 := evalCC(stats2, ccThresholds{RPSLimit: 1000, Ratio4xx: 70})
	if !trig2.Triggered || trig2.Reason != "4xx_ratio" {
		t.Fatalf("4xx ratio must trigger: %+v", trig2)
	}

	// 会话异常：多 UA + RPS 超阈
	key3 := "rule1|203.0.113.101"
	for i := 0; i < 50; i++ {
		ccRecord(key3, 10, false, string(rune('a'+i%8)))
	}
	stats3 := ccPeek(key3, 10)
	trig3 := evalCC(stats3, ccThresholds{RPSLimit: 1000, SessionUACount: 5, SessionAnomaly: true})
	if !trig3.Triggered || trig3.Reason != "session_anomaly" {
		t.Fatalf("session anomaly must trigger: %+v", trig3)
	}
}

func TestExemptPaths(t *testing.T) {
	h := &HumanHandler{HumanConfig: HumanConfig{
		ExemptPaths: []string{"/api/", "/static/"},
	}}
	if err := h.Provision(caddy.Context{}); err != nil {
		t.Fatal(err)
	}
	if !h.isExempt("/api/users") {
		t.Fatal("path prefix exempt")
	}
	if !h.isExempt("/static/app.js") {
		t.Fatal("second path prefix exempt")
	}
	if h.isExempt("/admin") {
		t.Fatal("non-exempt path must not match")
	}
	if h.isExempt("") {
		t.Fatal("empty path must not match")
	}
}

// 1xx（信息性）不得充当最终状态：上游 103 Early Hints / 100 Continue 经
// reverse_proxy 先转发，最终状态码随后到达——statusCapture 钉住首个 1xx 会
// 把 4xx 计数漏掉（CC 4xx 比例信号被稀释）。101 例外：协议升级的 101 即
// 最终状态。
func TestStatusCapture_informational1xxNotPinned(t *testing.T) {
	cases := []struct {
		name  string
		codes []int
		want  int
	}{
		{"early hints then final 200", []int{103, 200}, 200},
		{"early hints then final 404", []int{103, 404}, 404},
		{"bare 101 stays pinned", []int{101}, 101},
		{"bare 200 regression", []int{200}, 200},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sw := &statusCapture{ResponseWriter: httptest.NewRecorder()}
			for _, code := range tc.codes {
				sw.WriteHeader(code)
			}
			if sw.status != tc.want {
				t.Fatalf("captured status=%d, want %d", sw.status, tc.want)
			}
		})
	}
}

// ServeHTTP 端到端：auto 模式放行的「103 → 最终码」请求必须按最终码进入
// CC 计数——103→404 计入 4xx（比例信号不失真），103→200 不计入。
func TestServeHTTP_earlyHintsNotCountedAsFinalStatus(t *testing.T) {
	h := &HumanHandler{HumanConfig: HumanConfig{
		Mode: "auto", Type: "js", TTLMinutes: 30, RuleID: "lb-1xx", Secret: "test-secret",
		CCEnabled: true, CCRPSLimit: 1000000, CCWindowSec: 10, CC4xxRatio: 100,
	}}
	if err := h.Provision(caddy.Context{}); err != nil {
		t.Fatal(err)
	}
	serve := func(status int) {
		t.Helper()
		next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			w.WriteHeader(103)
			w.WriteHeader(status)
			return nil
		})
		r := httptest.NewRequest(http.MethodGet, "/protected", nil)
		r.RemoteAddr = "203.0.113.77:5555"
		if err := h.ServeHTTP(httptest.NewRecorder(), r, next); err != nil {
			t.Fatalf("serve: %v", err)
		}
	}
	key := h.RuleID + "|" + normalizeIP("203.0.113.77")
	// 5 次 103→404：4xx 计数必须数到最终 404。
	for range 5 {
		serve(http.StatusNotFound)
	}
	stats := ccPeek(key, 10)
	if stats.Count != 5 || stats.Status4xx != 5 {
		t.Fatalf("after 5×(103→404): count=%d status4xx=%d, want 5/5", stats.Count, stats.Status4xx)
	}
	// 3 次 103→200：不得计入 4xx。
	for range 3 {
		serve(http.StatusOK)
	}
	stats = ccPeek(key, 10)
	if stats.Count != 8 || stats.Status4xx != 5 {
		t.Fatalf("after +3×(103→200): count=%d status4xx=%d, want 8/5", stats.Count, stats.Status4xx)
	}
	// 对照回归：纯 404（无 1xx）形状照常计数。
	for range 2 {
		r := httptest.NewRequest(http.MethodGet, "/protected", nil)
		r.RemoteAddr = "203.0.113.77:5555"
		next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			w.WriteHeader(http.StatusNotFound)
			return nil
		})
		if err := h.ServeHTTP(httptest.NewRecorder(), r, next); err != nil {
			t.Fatalf("serve: %v", err)
		}
	}
	stats = ccPeek(key, 10)
	if stats.Count != 10 || stats.Status4xx != 7 {
		t.Fatalf("after +2×404: count=%d status4xx=%d, want 10/7", stats.Count, stats.Status4xx)
	}
}

// 挑战请求类型分流（2026-11-12 约定）：API/XHR 与非幂等请求不得拿 HTML
// 挑战页——前者解析失败，后者重定向会丢请求体。
func TestChallengeResponseSplitsByRequestType(t *testing.T) {
	h := &HumanHandler{HumanConfig: HumanConfig{
		Mode: "force", Type: "js", TTLMinutes: 30, RuleID: "lb-rt",
		Secret: "test-secret", CCEnabled: true,
	}}
	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		w.WriteHeader(http.StatusOK)
		return nil
	})

	cases := []struct {
		name       string
		method     string
		headers    map[string]string
		wantStatus int
		wantJSON   bool
	}{
		{"browser navigation", http.MethodGet, map[string]string{"Accept": "text/html,application/xhtml+xml"}, http.StatusOK, false},
		{"api accept json", http.MethodGet, map[string]string{"Accept": "application/json"}, http.StatusUnauthorized, true},
		{"xhr header", http.MethodGet, map[string]string{"X-Requested-With": "XMLHttpRequest"}, http.StatusUnauthorized, true},
		{"fetch cors", http.MethodGet, map[string]string{"Sec-Fetch-Mode": "cors"}, http.StatusUnauthorized, true},
		{"post no body loss", http.MethodPost, map[string]string{"Accept": "text/html"}, http.StatusForbidden, true},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(tc.method, "https://example.test/path?q=1", nil)
		for k, v := range tc.headers {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		if err := h.ServeHTTP(rec, req, next); err != nil {
			t.Fatalf("%s: serve: %v", tc.name, err)
		}
		if rec.Code != tc.wantStatus {
			t.Fatalf("%s: status=%d, want %d (body=%s)", tc.name, rec.Code, tc.wantStatus, rec.Body.String())
		}
		ct := rec.Header().Get("Content-Type")
		if tc.wantJSON {
			if !strings.Contains(ct, "application/json") {
				t.Fatalf("%s: content-type=%q, want JSON", tc.name, ct)
			}
			if rec.Header().Get("X-Human-Challenge") != "1" {
				t.Fatalf("%s: 缺少 X-Human-Challenge 头", tc.name)
			}
			if !strings.Contains(rec.Body.String(), "human_challenge") {
				t.Fatalf("%s: body=%s, want human_challenge code", tc.name, rec.Body.String())
			}
		} else if !strings.Contains(ct, "text/html") {
			t.Fatalf("%s: content-type=%q, want HTML challenge page", tc.name, ct)
		}
	}
}

// cookie 是 bearer 凭证：exp 前可重复使用（verifyCookie 无 nonce 重放检查，
// nonce 只作签名熵）——钉住该语义，防止误加一次性消费破坏正常放行。
func TestCookieBearerReusableUntilExpiry(t *testing.T) {
	secret := []byte("bearer-secret")
	ip, ua := "203.0.113.160", "bearer-agent/1.0"
	value, exp := signCookie(secret, ip, ua, 30*time.Minute, cookiePurposeChallenge)
	for range 3 {
		if _, ok := verifyCookiePurpose(secret, value, ip, ua, time.Now()); !ok {
			t.Fatal("cookie must remain valid on repeated use before expiry (bearer semantics)")
		}
	}
	if _, ok := verifyCookiePurpose(secret, value, ip, ua, exp.Add(time.Second)); ok {
		t.Fatal("cookie must reject after expiry")
	}
}
