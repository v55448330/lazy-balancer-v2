package notify

// 微信 iLink 协议对齐（B0，2026-12-08 用户裁定立项）：对照腾讯 openclaw-weixin 协议文档。
//   - 取二维码：POST + {"local_token_list":[]}，带应用请求头与 AuthorizationType / X-WECHAT-UIN，
//     不带 Authorization；POST 被拒时回退旧的 GET。
//   - 状态轮询：只带应用请求头（不带鉴权头）；qrcode 编码；配对码随下一次轮询提交；
//     scaned_but_redirect 之后改到 redirect_host；verify_code_blocked / binded_redirect 终止会话。
//   - 公共元数据：iLink-App-Id / iLink-App-ClientVersion 请求头；base_info 带 channel_version
//     （官方插件版本 + 本产品后缀）与 bot_agent。

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// capturedReq 桩服务器收到的一次请求。
type capturedReq struct {
	method   string
	path     string
	rawQuery string
	body     string
	header   http.Header
}

type reqLog struct {
	mu   sync.Mutex
	reqs []capturedReq
}

func (l *reqLog) add(r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	l.mu.Lock()
	defer l.mu.Unlock()
	l.reqs = append(l.reqs, capturedReq{method: r.Method, path: r.URL.Path, rawQuery: r.URL.RawQuery, body: string(body), header: r.Header.Clone()})
}

func (l *reqLog) all() []capturedReq {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]capturedReq(nil), l.reqs...)
}

// isolateWxQREndpoints 把二维码两个端点指到桩；用完恢复。
func isolateWxQREndpoints(t *testing.T, base string) {
	t.Helper()
	oldCode, oldStatus := WxQRCodeURL, WxQRStatusURL
	WxQRCodeURL, WxQRStatusURL = base+"/ilink/bot/get_bot_qrcode", base+"/ilink/bot/get_qrcode_status"
	wxCtxMu.Lock()
	wxLoginSessions = map[int64]*wxLoginSession{}
	wxCtxMu.Unlock()
	t.Cleanup(func() {
		WxQRCodeURL, WxQRStatusURL = oldCode, oldStatus
		wxCtxMu.Lock()
		wxLoginSessions = map[int64]*wxLoginSession{}
		wxCtxMu.Unlock()
	})
}

func TestWxQRLoginStart_postsLocalTokenListWithAppHeaders(t *testing.T) {
	newNotifyConnectorDB(t)
	var log reqLog
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.add(r)
		switch r.URL.Path {
		case "/ilink/bot/get_bot_qrcode":
			_, _ = w.Write([]byte(`{"qrcode":"QR1","qrcode_img_content":"https://weixin.qq.com/x/IMG"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	isolateWxQREndpoints(t, srv.URL)

	// When 发起扫码登录
	img, err := WxQRLoginStart(context.Background(), 1, true)
	if err != nil {
		t.Fatalf("取二维码失败: %v", err)
	}
	if img != "https://weixin.qq.com/x/IMG" {
		t.Fatalf("二维码图片内容=%q", img)
	}

	// Then 官方形态：POST，请求体只有 local_token_list（空数组），带应用头与
	// AuthorizationType / X-WECHAT-UIN，不带 Authorization。
	reqs := log.all()
	if len(reqs) != 1 {
		t.Fatalf("取码请求数=%d, want 1", len(reqs))
	}
	r := reqs[0]
	if r.method != http.MethodPost {
		t.Errorf("取码方法=%s, want POST", r.method)
	}
	if r.body != `{"local_token_list":[]}` {
		t.Errorf("取码请求体=%s, want {\"local_token_list\":[]}", r.body)
	}
	if got := r.header.Get("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type=%q, want application/json", got)
	}
	if got := r.header.Get("AuthorizationType"); got != "ilink_bot_token" {
		t.Errorf("AuthorizationType=%q", got)
	}
	if r.header.Get("X-WECHAT-UIN") == "" {
		t.Errorf("缺 X-WECHAT-UIN")
	}
	assertWxAppHeaders(t, r.header)
	if r.header.Get("Authorization") != "" {
		t.Errorf("取码不得带 Authorization, got %q", r.header.Get("Authorization"))
	}
}

func TestWxQRLoginStart_fallsBackToGetWhenPostRejected(t *testing.T) {
	newNotifyConnectorDB(t)
	var log reqLog
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.add(r)
		if r.Method == http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		_, _ = w.Write([]byte(`{"qrcode":"QR2","qrcode_img_content":"IMG2"}`))
	}))
	defer srv.Close()
	isolateWxQREndpoints(t, srv.URL)

	// When 服务端拒绝 POST
	img, err := WxQRLoginStart(context.Background(), 1, true)
	if err != nil {
		t.Fatalf("回退 GET 后仍应取到二维码: %v", err)
	}

	// Then 回退旧形态 GET，拿到二维码
	var methods []string
	for _, r := range log.all() {
		methods = append(methods, r.method)
	}
	if strings.Join(methods, ",") != "POST,GET" || img != "IMG2" {
		t.Fatalf("请求序列=%v img=%q, want POST,GET + IMG2", methods, img)
	}
}

func TestWxQRLoginPoll_sendsOnlyAppHeadersAndEscapesQrcode(t *testing.T) {
	newNotifyConnectorDB(t)
	var log reqLog
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.add(r)
		switch r.URL.Path {
		case "/ilink/bot/get_bot_qrcode":
			_, _ = w.Write([]byte(`{"qrcode":"QR a+b/c","qrcode_img_content":"IMG"}`))
		case "/ilink/bot/get_qrcode_status":
			_, _ = w.Write([]byte(`{"status":"wait"}`))
		}
	}))
	defer srv.Close()
	isolateWxQREndpoints(t, srv.URL)
	ctx := context.Background()
	if _, err := WxQRLoginStart(ctx, 1, true); err != nil {
		t.Fatal(err)
	}
	status, confirmed, err := WxQRLoginPoll(ctx, 1, "")
	if err != nil || confirmed || status != "wait" {
		t.Fatalf("轮询 status=%q confirmed=%v err=%v, want wait/false/nil", status, confirmed, err)
	}

	// Then 状态轮询只带应用请求头：不带 AuthorizationType / Authorization / X-WECHAT-UIN；qrcode 编码
	var poll *capturedReq
	for _, r := range log.all() {
		if r.path == "/ilink/bot/get_qrcode_status" {
			x := r
			poll = &x
		}
	}
	if poll == nil {
		t.Fatal("没有发出状态轮询")
	}
	assertWxAppHeaders(t, poll.header)
	for _, h := range []string{"AuthorizationType", "Authorization", "X-WECHAT-UIN"} {
		if poll.header.Get(h) != "" {
			t.Errorf("状态轮询不得带 %s, got %q", h, poll.header.Get(h))
		}
	}
	if poll.rawQuery != "qrcode=QR+a%2Bb%2Fc" {
		t.Errorf("查询串=%q, want qrcode=QR+a%%2Bb%%2Fc（二维码值需编码）", poll.rawQuery)
	}
}

func TestWxQRLoginPoll_redirectSwitchesStatusHost(t *testing.T) {
	newNotifyConnectorDB(t)
	var log reqLog
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.add(r)
		switch r.URL.Path {
		case "/ilink/bot/get_bot_qrcode":
			_, _ = w.Write([]byte(`{"qrcode":"QR3","qrcode_img_content":"IMG"}`))
		case "/ilink/bot/get_qrcode_status":
			// 默认基址上的轮询：服务端要求换节点
			_, _ = w.Write([]byte(`{"status":"scaned_but_redirect","redirect_host":"ilink-redirect.weixin.qq.com"}`))
		default:
			_, _ = w.Write([]byte(`{"status":"wait"}`))
		}
	}))
	defer srv.Close()
	isolateWxQREndpoints(t, srv.URL)
	// 生产形态：跳转基址 = https://<redirect_host>。桩里把跳转基址换成桩的一个路径
	// 前缀，用来区分「默认基址」与「跳转基址」上的轮询。
	oldBase := wxRedirectBaseForHost
	var redirectHosts []string
	wxRedirectBaseForHost = func(host string) string {
		redirectHosts = append(redirectHosts, host)
		return srv.URL + "/redirect"
	}
	t.Cleanup(func() { wxRedirectBaseForHost = oldBase })
	ctx := context.Background()
	if _, err := WxQRLoginStart(ctx, 1, true); err != nil {
		t.Fatal(err)
	}

	// When 服务端要求换节点继续轮询
	status, _, err := WxQRLoginPoll(ctx, 1, "")
	if err != nil || status != "scaned_but_redirect" {
		t.Fatalf("首次轮询 status=%q err=%v, want scaned_but_redirect", status, err)
	}
	status, _, err = WxQRLoginPoll(ctx, 1, "")
	if err != nil || status != "wait" {
		t.Fatalf("跳转后轮询 status=%q err=%v, want wait", status, err)
	}

	// Then 之后的轮询改到 redirect_host 对应的基址
	var paths []string
	for _, r := range log.all() {
		if strings.HasSuffix(r.path, "/ilink/bot/get_qrcode_status") {
			paths = append(paths, r.path)
		}
	}
	if want := "/ilink/bot/get_qrcode_status|/redirect/ilink/bot/get_qrcode_status"; strings.Join(paths, "|") != want {
		t.Fatalf("状态轮询路径序列=%v, want %v", paths, want)
	}
	if strings.Join(redirectHosts, ",") != "ilink-redirect.weixin.qq.com" {
		t.Fatalf("跳转基址取自主机=%v", redirectHosts)
	}
}

func TestWxQRLoginPoll_malformedRedirectHostKeepsDefaultHost(t *testing.T) {
	newNotifyConnectorDB(t)
	var log reqLog
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.add(r)
		switch r.URL.Path {
		case "/ilink/bot/get_bot_qrcode":
			_, _ = w.Write([]byte(`{"qrcode":"QR7","qrcode_img_content":"IMG"}`))
		default:
			_, _ = w.Write([]byte(`{"status":"scaned_but_redirect","redirect_host":"https://evil.example"}`))
		}
	}))
	defer srv.Close()
	isolateWxQREndpoints(t, srv.URL)
	oldBase := wxRedirectBaseForHost
	wxRedirectBaseForHost = func(string) string { return srv.URL + "/redirect" }
	t.Cleanup(func() { wxRedirectBaseForHost = oldBase })
	ctx := context.Background()
	if _, err := WxQRLoginStart(ctx, 1, true); err != nil {
		t.Fatal(err)
	}

	// When redirect_host 不是「主机名[:端口]」形态
	_, _, err := WxQRLoginPoll(ctx, 1, "")
	if err == nil || !strings.Contains(err.Error(), "跳转地址无效") {
		t.Fatalf("畸形 redirect_host 应报错, err=%v", err)
	}
	// Then 会话不切走：后续轮询仍在默认基址上
	if _, _, err := WxQRLoginPoll(ctx, 1, ""); err == nil {
		t.Fatalf("仍应因畸形 redirect_host 报错, err=%v", err)
	}
	for _, r := range log.all() {
		if strings.HasPrefix(r.path, "/redirect") {
			t.Fatalf("畸形 redirect_host 不得把轮询切到外部地址: %s", r.path)
		}
	}
}

func TestWxQRLoginPoll_rejectsMalformedRedirectHost(t *testing.T) {
	for _, host := range []string{"https://evil.example", "evil.example/x", "user@evil.example", "evil.example?x=1", "127.0.0.1", "localhost", ""} {
		if wxRedirectBaseValid(host) {
			t.Errorf("redirect_host=%q 应判无效", host)
		}
	}
	for _, host := range []string{"ilink-redirect.weixin.qq.com", "ilink-redirect.weixin.qq.com:443", "a-b.c"} {
		if !wxRedirectBaseValid(host) {
			t.Errorf("redirect_host=%q 应判有效", host)
		}
	}
}

func TestWxQRLoginPoll_verifyCodeRidesTheNextPoll(t *testing.T) {
	newNotifyConnectorDB(t)
	var log reqLog
	answers := []string{`{"status":"need_verifycode"}`, `{"status":"scaned"}`, `{"status":"confirmed","bot_token":"TV","ilink_bot_id":"BV","ilink_user_id":"UV","baseurl":"http://b"}`}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.add(r)
		switch r.URL.Path {
		case "/ilink/bot/get_bot_qrcode":
			_, _ = w.Write([]byte(`{"qrcode":"QR4","qrcode_img_content":"IMG"}`))
		default:
			if len(answers) == 0 {
				_, _ = w.Write([]byte(`{"status":"wait"}`))
				return
			}
			_, _ = w.Write([]byte(answers[0]))
			answers = answers[1:]
		}
	}))
	defer srv.Close()
	isolateWxQREndpoints(t, srv.URL)
	ctx := context.Background()
	if _, err := WxQRLoginStart(ctx, 1, true); err != nil {
		t.Fatal(err)
	}

	// When 手机要求输入数字配对码
	status, _, err := WxQRLoginPoll(ctx, 1, "")
	if err != nil || status != "need_verifycode" {
		t.Fatalf("status=%q err=%v, want need_verifycode", status, err)
	}
	// And 前端把数字提交上来：随这一次轮询带上
	status, _, err = WxQRLoginPoll(ctx, 1, "123456")
	if err != nil || status != "scaned" {
		t.Fatalf("带配对码轮询 status=%q err=%v, want scaned（数字被接受）", status, err)
	}
	status, confirmed, err := WxQRLoginPoll(ctx, 1, "")
	if err != nil || !confirmed {
		t.Fatalf("确认 status=%q confirmed=%v err=%v", status, confirmed, err)
	}

	// Then 只有带数字的那一次请求带 verify_code；被接受（scaned）之后不再带
	var got []string
	for _, r := range log.all() {
		if r.path == "/ilink/bot/get_qrcode_status" {
			got = append(got, r.rawQuery)
		}
	}
	want := "qrcode=QR4|qrcode=QR4&verify_code=123456|qrcode=QR4"
	if strings.Join(got, "|") != want {
		t.Fatalf("状态轮询查询串序列=%q, want %q", got, want)
	}
}

func TestWxValidVerifyCode_acceptsOnlyShortDigitStrings(t *testing.T) {
	for _, code := range []string{"", "12ab", "123456789", " 12", "1 2", "+86"} {
		if wxValidVerifyCode(code) {
			t.Errorf("配对码 %q 应判无效", code)
		}
	}
	for _, code := range []string{"1", "000000", "12345678"} {
		if !wxValidVerifyCode(code) {
			t.Errorf("配对码 %q 应判有效", code)
		}
	}
}

func TestWxQRLoginPoll_verifyCodeMismatchIsDropped(t *testing.T) {
	newNotifyConnectorDB(t)
	var log reqLog
	answers := []string{`{"status":"need_verifycode"}`, `{"status":"confirmed_but_need_verifycode"}`}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.add(r)
		switch r.URL.Path {
		case "/ilink/bot/get_bot_qrcode":
			_, _ = w.Write([]byte(`{"qrcode":"QR5","qrcode_img_content":"IMG"}`))
		default:
			if len(answers) == 0 {
				_, _ = w.Write([]byte(`{"status":"wait"}`))
				return
			}
			_, _ = w.Write([]byte(answers[0]))
			answers = answers[1:]
		}
	}))
	defer srv.Close()
	isolateWxQREndpoints(t, srv.URL)
	ctx := context.Background()
	if _, err := WxQRLoginStart(ctx, 1, true); err != nil {
		t.Fatal(err)
	}
	if status, _, _ := WxQRLoginPoll(ctx, 1, ""); status != "need_verifycode" {
		t.Fatalf("status=%q, want need_verifycode", status)
	}
	// When 提交的数字不对：服务端再次要求配对码
	if status, _, _ := WxQRLoginPoll(ctx, 1, "000000"); status != "confirmed_but_need_verifycode" {
		t.Fatalf("status=%q, want confirmed_but_need_verifycode", status)
	}
	// Then 上一次的数字被丢弃：不带新数字的轮询不得再提交旧码
	if status, _, _ := WxQRLoginPoll(ctx, 1, ""); status != "wait" {
		t.Fatalf("status=%q, want wait", status)
	}
	var last string
	for _, r := range log.all() {
		if r.path == "/ilink/bot/get_qrcode_status" {
			last = r.rawQuery
		}
	}
	if last != "qrcode=QR5" {
		t.Fatalf("数字不匹配后仍提交旧码: 查询串=%q", last)
	}
}

func TestWxQRLoginPoll_terminalStatusesClearSession(t *testing.T) {
	for _, tc := range []struct {
		name   string
		answer string
		want   string
	}{
		{"数字错误次数过多", `{"status":"verify_code_blocked"}`, "verify_code_blocked"},
		{"已绑定不再签发新凭据", `{"status":"binded_redirect"}`, "binded_redirect"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			newNotifyConnectorDB(t)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/ilink/bot/get_bot_qrcode":
					_, _ = w.Write([]byte(`{"qrcode":"QR6","qrcode_img_content":"IMG"}`))
				default:
					_, _ = w.Write([]byte(tc.answer))
				}
			}))
			defer srv.Close()
			isolateWxQREndpoints(t, srv.URL)
			ctx := context.Background()
			if _, err := WxQRLoginStart(ctx, 1, true); err != nil {
				t.Fatal(err)
			}
			// When 服务端返回终止态
			status, confirmed, err := WxQRLoginPoll(ctx, 1, "")
			if err != nil || confirmed || status != tc.want {
				t.Fatalf("status=%q confirmed=%v err=%v, want %q", status, confirmed, err, tc.want)
			}
			// Then 会话结束：不再视为扫码进行中，后续轮询回 idle
			if WxQRLoginActiveFor(1) {
				t.Errorf("终止态后会话应结束")
			}
			if status, _, _ := WxQRLoginPoll(ctx, 1, ""); status != "idle" {
				t.Errorf("终止态后轮询 status=%q, want idle", status)
			}
		})
	}
}

func TestWxVersionHelpers_followOfficialEncoding(t *testing.T) {
	// iLink-App-ClientVersion = 插件版本按 0x00MMNNPP 编码后转十进制字符串
	cases := map[string]string{"2.4.10": "132106", "3.0.1": "196609", "3.0.0-beta-1": "196608", "v3.0.1": "196609"}
	for v, want := range cases {
		if got := encodeWxPluginVersion(v); got != want {
			t.Errorf("encodeWxPluginVersion(%q)=%s, want %s", v, got, want)
		}
	}
	for _, v := range []string{"", "1", "1.2", "hermes-1.2.0", "3..1", "unknown"} {
		if got := encodeWxPluginVersion(v); got != "" {
			t.Errorf("encodeWxPluginVersion(%q)=%q, want 空（无法识别）", v, got)
		}
	}
	// 对齐的官方插件版本是三段数字（channel_version 的前三段）
	if encodeWxPluginVersion(wxPluginVersion) == "" {
		t.Fatalf("wxPluginVersion=%q 必须以三段十进制整数开头", wxPluginVersion)
	}
}

func TestWxBaseInfo_carriesPluginVersionAndAgent(t *testing.T) {
	old := AppVersion
	t.Cleanup(func() { AppVersion = old })

	AppVersion = "v2.4.6-beta"
	info := wxBaseInfo()
	// channel_version：前三段=官方插件版本（后台按它判定），自己的版本放后缀
	if got, _ := info["channel_version"].(string); got != wxPluginVersion+"/lazybalancer-v2.4.6-beta" {
		t.Errorf("channel_version=%q", got)
	}
	if got, _ := info["bot_agent"].(string); got != "LazyBalancer/v2.4.6-beta" {
		t.Errorf("bot_agent=%q", got)
	}

	// 版本未知（启动早期 / 未注入）：不编造后缀
	AppVersion = "unknown"
	info = wxBaseInfo()
	if got, _ := info["channel_version"].(string); got != wxPluginVersion {
		t.Errorf("版本未知时 channel_version=%q, want %q", got, wxPluginVersion)
	}
	if got, _ := info["bot_agent"].(string); got != "LazyBalancer" {
		t.Errorf("版本未知时 bot_agent=%q", got)
	}
}

func TestWxSendRequest_carriesBaseInfoAndAppHeaders(t *testing.T) {
	newNotifyConnectorDB(t)
	var got capturedReq
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		l := &reqLog{}
		l.add(r)
		got = l.all()[0]
		_, _ = w.Write([]byte(`{"ret":0,"errmsg":""}`))
	}))
	defer srv.Close()
	old := AppVersion
	AppVersion = "v2.4.6-beta"
	t.Cleanup(func() { AppVersion = old })

	// When 发送一条文本
	err := sendWxMessage(context.Background(), wxBotCred{Token: "TK", BaseURL: srv.URL, AccountID: "B1"}, "u1@im.wechat", "你好", "CTX")
	if err != nil {
		t.Fatalf("发送失败: %v", err)
	}

	// Then 请求带 base_info（channel_version + bot_agent）与公共请求头
	if got.path != "/ilink/bot/sendmessage" {
		t.Fatalf("path=%s", got.path)
	}
	var payload struct {
		BaseInfo map[string]string `json:"base_info"`
	}
	if err := json.Unmarshal([]byte(got.body), &payload); err != nil {
		t.Fatalf("请求体不是 JSON: %v", err)
	}
	if payload.BaseInfo["channel_version"] != wxPluginVersion+"/lazybalancer-v2.4.6-beta" || payload.BaseInfo["bot_agent"] != "LazyBalancer/v2.4.6-beta" {
		t.Errorf("base_info=%v", payload.BaseInfo)
	}
	assertWxAppHeaders(t, got.header)
	if got.header.Get("Authorization") != "Bearer TK" || got.header.Get("AuthorizationType") != "ilink_bot_token" || got.header.Get("X-WECHAT-UIN") == "" {
		t.Errorf("鉴权头缺失: %v", got.header)
	}
}

func assertWxAppHeaders(t *testing.T, h http.Header) {
	t.Helper()
	if got := h.Get("iLink-App-Id"); got != "bot" {
		t.Errorf("iLink-App-Id=%q, want bot", got)
	}
	if got := h.Get("iLink-App-ClientVersion"); got != encodeWxPluginVersion(wxPluginVersion) {
		t.Errorf("iLink-App-ClientVersion=%q, want %s", got, encodeWxPluginVersion(wxPluginVersion))
	}
}
