package lbhuman

// 挑战 / 排队 / 等待室页面回跳地址安全契约：完成后只允许跳回本站的本地绝对路径
// （以单个 / 开头、非 // 或 /\ 且不含控制字符），协议相对或外部地址一律回退为 /。

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"regexp"
	"strings"
	"testing"
)

func TestChallengeRedirect_localPathOnly(t *testing.T) {
	cases := []struct {
		name      string
		path      string
		rawQuery  string
		wantExact string // 非空时要求原样放行该安全本地目标
	}{
		{name: "双斜杠协议相对", path: "//evil.example/phish", rawQuery: "from=trusted"},
		{name: "三斜杠变形", path: "///evil.example/phish", rawQuery: ""},
		{name: "双斜杠裸主机", path: "//evil.example", rawQuery: ""},
		{name: "斜杠反斜杠变形", path: "/\\evil.example/phish", rawQuery: "from=trusted"},
		{name: "控制字符制表符变形", path: "/\t/evil.example", rawQuery: ""},
		{name: "正常带查询站内路径", path: "/dashboard", rawQuery: "x=1", wantExact: "/dashboard?x=1"},
		{name: "查询参数里的redirect不劫持", path: "/", rawQuery: "redirect=//evil.example", wantExact: "/?redirect=//evil.example"},
	}

	quotedAssignRe := func(key string) *regexp.Regexp {
		return regexp.MustCompile(key + `=("(?:\\.|[^"\\])*")`)
	}
	anyAssignRe := func(key string) *regexp.Regexp {
		return regexp.MustCompile(key + `=("[^"]*"|[^,;\n]+)`)
	}

	type surface struct {
		name    string
		render  func(rec *httptest.ResponseRecorder, r *http.Request)
		pattern *regexp.Regexp
	}

	jsHandler := &HumanHandler{HumanConfig{Mode: "force", Type: "js", TTLMinutes: 30, Secret: "redir-safe-secret", RuleID: "redir-js"}}
	sliderHandler := &HumanHandler{HumanConfig{Mode: "force", Type: "slider", TTLMinutes: 30, Secret: "redir-safe-secret", RuleID: "redir-slider"}}
	queueHandler := &HumanHandler{HumanConfig{Mode: "auto", Type: "js", TTLMinutes: 30, Secret: "redir-safe-secret", RuleID: "redir-queue"}}

	surfaces := []surface{
		{"js_challenge", func(rec *httptest.ResponseRecorder, r *http.Request) { _ = jsHandler.ServeHTTP(rec, r, okNext()) }, quotedAssignRe("redirect")},
		{"slider_challenge", func(rec *httptest.ResponseRecorder, r *http.Request) { _ = sliderHandler.ServeHTTP(rec, r, okNext()) }, quotedAssignRe("redirect")},
		{"cc_queue_wait", func(rec *httptest.ResponseRecorder, r *http.Request) {
			queueHandler.serveQueueWait(rec, r, "203.0.113.88", 5)
		}, quotedAssignRe("uri")},
		{"room_wait", func(rec *httptest.ResponseRecorder, r *http.Request) {
			queueHandler.serveRoomWaitPage(rec, r, "203.0.113.88", 1, 5)
		}, anyAssignRe("uri")},
	}

	nodePath, lookErr := exec.LookPath("node")
	hasNode := lookErr == nil

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, sf := range surfaces {
				// Given 访客携带特定路径形态的请求访问受保护站点。
				req := httptest.NewRequest(http.MethodGet, "/", nil)
				req.URL.Path = tc.path
				req.URL.RawPath = ""
				req.URL.RawQuery = tc.rawQuery
				req.RequestURI = req.URL.RequestURI()
				req.Host = "trusted.example"
				req.RemoteAddr = "203.0.113.88:4321"
				req.Header.Set("User-Agent", "Mozilla/5.0 Chrome/120")
				req.Header.Set("Accept", "text/html")

				// When 服务端渲染挑战 / 排队 / 等待室页面。
				rec := httptest.NewRecorder()
				sf.render(rec, req)
				if rec.Code != http.StatusOK {
					t.Fatalf("%s: 页面状态码 = %d, want 200", sf.name, rec.Code)
				}
				m := sf.pattern.FindStringSubmatch(rec.Body.String())
				if len(m) < 2 {
					t.Fatalf("%s: 未找到内嵌回跳目标赋值（匹配 %s）", sf.name, m)
				}
				var target string
				if err := json.Unmarshal([]byte(m[1]), &target); err != nil {
					t.Fatalf("%s: 回跳目标不是合法 JSON 字符串字面量 %s: %v", sf.name, m[1], err)
				}

				// Then 回跳目标必须是安全的站内本地路径（绝不为协议相对或外部 origin）。
				if target == "" || !strings.HasPrefix(target, "/") || strings.HasPrefix(target, "//") || strings.HasPrefix(target, "/\\") {
					t.Errorf("%s: 回跳目标非安全单斜杠本地路径 = %q（原始请求 %q）", sf.name, target, req.RequestURI)
				}
				if strings.ContainsAny(target, "\t\r\n\x00") {
					t.Errorf("%s: 回跳目标仍含控制字符 = %q", sf.name, target)
				}
				if hasNode {
					cmd := exec.Command(nodePath, "-e", `const u=new URL(process.env.REDIRECT_TARGET,"https://trusted.example");process.stdout.write(u.origin);`)
					cmd.Env = append(cmd.Environ(), "REDIRECT_TARGET="+target)
					originOut, err := cmd.Output()
					if err != nil {
						t.Errorf("%s: node 解析回跳目标 %q 失败: %v", sf.name, target, err)
					} else if string(originOut) != "https://trusted.example" {
						t.Errorf("%s: 回跳目标 %q 按浏览器 WHATWG URL 解析到外部 origin %s（跨站跳转）", sf.name, target, string(originOut))
					}
				}
				if tc.wantExact != "" && target != tc.wantExact {
					t.Errorf("%s: 正常本地路径应原样放行，得到 %q, want %q", sf.name, target, tc.wantExact)
				}
			}
		})
	}
}
