package lbhuman

// 等待室排队页内联脚本契约：渲染出的 <script> 必须是语法合法的 JavaScript，
// uri / ep / poll 三个参数以合法字面量传入，浏览器执行后注册轮询定时器、
// 请求轮询端点，并在 admitted=true 时跳回原请求地址。

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const roomScriptProbeJS = `
const fs = require("fs");
const vm = require("vm");
const code = fs.readFileSync(process.env.ROOM_SCRIPT_FILE, "utf8");
let timers = 0, intervalMs = 0, intervalCb = null;
const fetched = [];
const el = () => ({ textContent: "", classList: { add() {} }, querySelector: () => el() });
const sandbox = {
  document: { getElementById: () => el(), currentScript: { parentNode: el() } },
  window: { location: { href: "" } },
  setInterval: (cb, ms) => { timers++; intervalMs = ms; intervalCb = cb; return 1; },
  clearInterval: () => {},
  fetch: (url) => { fetched.push(String(url)); return Promise.resolve({ json: () => Promise.resolve({ admitted: true }) }); },
  console: { log() {}, error() {} }
};
vm.createContext(sandbox);
vm.runInContext(code, sandbox);
if (intervalCb) intervalCb();
setTimeout(() => {
  process.stdout.write(JSON.stringify({ timers, intervalMs, fetched, href: sandbox.window.location.href }));
}, 20);
`

func TestWaitingRoomScript_syntaxAndPollingContract(t *testing.T) {
	// Given 开启等待室（max_active=1）且名额已被客户端 A 占满。
	resetWaitRoomsForTest(t)
	h := waitRoomHandler("wr-script-contract", HumanQueueConfig{MaxActive: 1, Capacity: 4, TTLMinutes: 30})
	if _, called := serveReq(h, http.MethodGet, "/occupied", "203.0.113.61"); !called {
		t.Fatal("前置条件：客户端 A 应在名额内直接准入")
	}

	// When 客户端 B 请求 /protected/path?a=1&b=2 拿到排队等待页。
	const targetURI = "/protected/path?a=1&b=2"
	req := browserReq(http.MethodGet, targetURI, "203.0.113.62", "room-script-test/1.0")
	rec := httptest.NewRecorder()
	if err := h.ServeHTTP(rec, req, okNext()); err != nil {
		t.Fatalf("ServeHTTP err: %v", err)
	}
	html := rec.Body.String()
	if rec.Code != http.StatusOK {
		t.Fatalf("排队页状态码 = %d, want 200", rec.Code)
	}
	if strings.Contains(html, "{{") {
		t.Errorf("渲染后的等待页仍残留未替换模板占位符 {{...}}")
	}
	scriptRe := regexp.MustCompile(`(?s)<script[^>]*>(.*?)</script>`)
	var widgetScripts []string
	for _, m := range scriptRe.FindAllStringSubmatch(html, -1) {
		if strings.Contains(m[1], "fetch(") {
			widgetScripts = append(widgetScripts, m[1])
		}
	}
	if len(widgetScripts) == 0 {
		t.Fatal("排队等待页未包含自动轮询脚本")
	}

	nodePath, lookErr := exec.LookPath("node")
	hasNode := lookErr == nil
	varLiteralRe := regexp.MustCompile(`var\s+poll\s*=\s*\d+\s*,\s*uri\s*=\s*"(?:\\.|[^"\\])*"\s*,\s*ep\s*=\s*"(?:\\.|[^"\\])*"\s*;`)

	for i, script := range widgetScripts {
		// Then 无 node 时也必须满足占位参数为 JSON 字符串字面量的静态结构契约（不跳过）。
		if !varLiteralRe.MatchString(script) {
			t.Errorf("脚本 %d 的 var poll/uri/ep 声明不符合「整数 + JSON 字符串字面量」结构：\n%s", i, script)
		}
		if !strings.Contains(script, "setInterval(") {
			t.Errorf("脚本 %d 缺少 setInterval 轮询注册", i)
		}
		if !hasNode {
			continue
		}

		dir := t.TempDir()
		jsFile := filepath.Join(dir, "widget.js")
		if err := os.WriteFile(jsFile, []byte(script), 0o600); err != nil {
			t.Fatalf("写临时脚本失败: %v", err)
		}
		if out, err := exec.Command(nodePath, "--check", jsFile).CombinedOutput(); err != nil {
			t.Errorf("node --check 语法检查失败: %v\n%s\n脚本内容:\n%s", err, out, script)
			continue
		}
		cmd := exec.Command(nodePath, "-e", roomScriptProbeJS)
		cmd.Env = append(os.Environ(), "ROOM_SCRIPT_FILE="+jsFile)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Errorf("Node 沙箱执行等待页脚本失败: %v\n%s", err, out)
			continue
		}
		var probe struct {
			Timers     int      `json:"timers"`
			IntervalMS int      `json:"intervalMs"`
			Fetched    []string `json:"fetched"`
			Href       string   `json:"href"`
		}
		if err := json.Unmarshal(out, &probe); err != nil {
			t.Fatalf("解析沙箱探针输出失败: %v out=%s", err, out)
		}
		if probe.Timers == 0 || probe.IntervalMS <= 0 {
			t.Errorf("脚本未注册有效轮询定时器: %+v", probe)
		}
		if len(probe.Fetched) == 0 || probe.Fetched[0] != humanQueuePath {
			t.Errorf("轮询端点 ep 取值错误 = %v, want [%s]", probe.Fetched, humanQueuePath)
		}
		if probe.Href != targetURI {
			t.Errorf("准入后跳转目标 uri = %q, want 原请求地址 %q", probe.Href, targetURI)
		}
	}
}
