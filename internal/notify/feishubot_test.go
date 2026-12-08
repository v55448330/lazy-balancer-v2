package notify

// 飞书发送器回归（httptest 假飞书，零真实外呼）：卡片缺省形态与标题配色、
// 富文本/纯文本形态、日报多值表格注入、30KB 超长截断（合法 UTF-8）、错误码
// → 稳定键映射、任务即服务闸门（未运行=不外呼）、target 缺键不外呼。

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	larkevent "github.com/larksuite/oapi-sdk-go/v3/event"
)

// feishuFake 假飞书：租户令牌 + 发消息两个端点；业务码/HTTP 状态可注入。
type feishuFake struct {
	mu        sync.Mutex
	messages  []string // 发消息端点捕获的 Content 原文
	recvTypes []string // 捕获的 receive_id_type
	code      int      // 发消息返回的业务码（0=成功）
	status    int      // 发消息返回的 HTTP 状态（0=200）
	tokenHits int
}

func (f *feishuFake) hits() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.tokenHits + len(f.messages)
}

func (f *feishuFake) server() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/open-apis/auth/v3/tenant_access_token/internal":
			f.mu.Lock()
			f.tokenHits++
			f.mu.Unlock()
			fmt.Fprintf(w, `{"code":0,"tenant_access_token":"t-test","expire":7200}`)
		case r.URL.Path == "/open-apis/im/v1/messages":
			body, _ := readAllBody(r)
			var payload struct {
				Content string `json:"content"`
			}
			_ = json.Unmarshal(body, &payload)
			f.mu.Lock()
			f.messages = append(f.messages, payload.Content)
			f.recvTypes = append(f.recvTypes, r.URL.Query().Get("receive_id_type"))
			code, status := f.code, f.status
			f.mu.Unlock()
			if status != 0 {
				w.WriteHeader(status)
				if code == 0 {
					// 非 2xx 时响应体不能带 code=0（SDK 以 Code==0 判成功）。
					code = -1
				}
			}
			fmt.Fprintf(w, `{"code":%d,"msg":"x"}`, code)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
}

func readAllBody(r *http.Request) ([]byte, error) {
	defer func() { _ = r.Body.Close() }()
	buf := make([]byte, 0, 4096)
	tmp := make([]byte, 4096)
	for {
		n, err := r.Body.Read(tmp)
		buf = append(buf, tmp[:n]...)
		if err != nil {
			return buf, nil
		}
	}
}

func withFeishuFake(t *testing.T, f *feishuFake) {
	t.Helper()
	oldBase := feishuBaseURL
	feishuBaseURL = f.server().URL
	t.Cleanup(func() {
		feishuBaseURL = oldBase
	})
	// 发送闸门开（任务即服务）：发送路径的行为测试需要过闸；闸门自身的
	// 关闭形态由 TestFeishuSend_gateOnTaskRunning 单独钉。
	oldProbe := taskRunningProbe
	SetTaskRunningProbe(func(string) bool { return true })
	t.Cleanup(func() { SetTaskRunningProbe(oldProbe) })
}

func feishuSendTarget(msgType string) string {
	tpl := ""
	if msgType != "" {
		tpl = `,"msg_type":"` + msgType + `"`
	}
	return `{"app_id":"cli_t","app_secret":"sec_t","receive_id_type":"open_id","receive_id":"ou_t1"` + tpl + `}`
}

func TestFeishuSend_cardDefault(t *testing.T) {
	newNotifyConnectorDB(t)
	f := &feishuFake{}
	withFeishuFake(t, f)

	msg := Message{Level: string(LevelCritical), EventType: "cfg.caddy_apply_failed", Title: "标题", Body: "正文", Time: time.Unix(0, 0), Node: "master"}
	if err := (feishuSender{}).Send(context.Background(), feishuSendTarget(""), msg); err != nil {
		t.Fatalf("发送失败: %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.messages) != 1 {
		t.Fatalf("消息数=%d, want 1", len(f.messages))
	}
	if f.recvTypes[0] != "open_id" {
		t.Fatalf("receive_id_type=%q, want open_id 原样", f.recvTypes[0])
	}
	var card struct {
		Schema string `json:"schema"`
		Header struct {
			Template string `json:"template"`
			Title    struct {
				Tag     string `json:"tag"`
				Content string `json:"content"`
			} `json:"title"`
		} `json:"header"`
		Body struct {
			Elements []struct {
				Tag     string `json:"tag"`
				Content string `json:"content"`
			} `json:"elements"`
		} `json:"body"`
	}
	if err := json.Unmarshal([]byte(f.messages[0]), &card); err != nil {
		t.Fatalf("卡片 JSON 解析失败: %v\n%s", err, f.messages[0])
	}
	if card.Schema != "2.0" {
		t.Errorf("schema=%q, want 2.0", card.Schema)
	}
	if card.Header.Template != "red" || card.Header.Title.Content != "标题" || card.Header.Title.Tag != "plain_text" {
		t.Errorf("header=%+v, want red/标题/plain_text", card.Header)
	}
	if len(card.Body.Elements) != 1 || card.Body.Elements[0].Tag != "markdown" {
		t.Fatalf("body.elements=%+v, want 单个 markdown 元素", card.Body.Elements)
	}
	if !strings.Contains(card.Body.Elements[0].Content, "正文") {
		t.Errorf("卡片正文缺模板渲染结果: %q", card.Body.Elements[0].Content)
	}
}

func TestFeishuSend_headerTemplatesByLevel(t *testing.T) {
	newNotifyConnectorDB(t)
	for _, tc := range []struct {
		level, evt, want string
	}{
		{string(LevelCritical), "cfg.caddy_apply_failed", "red"},
		{string(LevelWarn), "cfg.caddy_apply_failed", "orange"},
		{string(LevelInfo), "cfg.caddy_apply_failed", "blue"},
		{string(LevelInfo), EvtDailyReport, "turquoise"},
		{"", "", "green"}, // 通道测试消息
	} {
		f := &feishuFake{}
		withFeishuFake(t, f)
		msg := Message{Level: tc.level, EventType: tc.evt, Title: "标题", Body: "正文"}
		if err := (feishuSender{}).Send(context.Background(), feishuSendTarget(""), msg); err != nil {
			t.Fatalf("发送失败: %v", err)
		}
		var card struct {
			Header struct {
				Template string `json:"template"`
			} `json:"header"`
		}
		if err := json.Unmarshal([]byte(f.messages[0]), &card); err != nil {
			t.Fatalf("卡片解析失败: %v", err)
		}
		if card.Header.Template != tc.want {
			t.Errorf("level=%q evt=%q template=%q, want %q", tc.level, tc.evt, card.Header.Template, tc.want)
		}
	}
}

func TestFeishuSend_postAndText(t *testing.T) {
	newNotifyConnectorDB(t)
	// 富文本：zh_cn.title + content=[[{tag:md,text}]]
	f := &feishuFake{}
	withFeishuFake(t, f)
	if err := (feishuSender{}).Send(context.Background(), feishuSendTarget("post"), Message{Title: "标题", Body: "正文"}); err != nil {
		t.Fatalf("post 发送失败: %v", err)
	}
	var post struct {
		ZhCn struct {
			Title   string `json:"title"`
			Content [][]struct {
				Tag  string `json:"tag"`
				Text string `json:"text"`
			} `json:"content"`
		} `json:"zh_cn"`
	}
	if err := json.Unmarshal([]byte(f.messages[0]), &post); err != nil {
		t.Fatalf("post 解析失败: %v\n%s", err, f.messages[0])
	}
	if post.ZhCn.Title != "标题" || len(post.ZhCn.Content) != 1 || len(post.ZhCn.Content[0]) != 1 ||
		post.ZhCn.Content[0][0].Tag != "md" || !strings.Contains(post.ZhCn.Content[0][0].Text, "正文") {
		t.Fatalf("post 形态=%+v", post)
	}

	// 纯文本：无 markdown 标记
	f2 := &feishuFake{}
	withFeishuFake(t, f2)
	if err := (feishuSender{}).Send(context.Background(), feishuSendTarget("text"), Message{Title: "标题", Body: "正文"}); err != nil {
		t.Fatalf("text 发送失败: %v", err)
	}
	var text struct {
		Text string `json:"text"`
	}
	if err := json.Unmarshal([]byte(f2.messages[0]), &text); err != nil {
		t.Fatalf("text 解析失败: %v\n%s", err, f2.messages[0])
	}
	if !strings.Contains(text.Text, "标题") || !strings.Contains(text.Text, "正文") {
		t.Fatalf("text 内容=%q", text.Text)
	}
	if strings.Contains(text.Text, "**") || strings.Contains(text.Text, "##") {
		t.Fatalf("text 内容不得含 markdown 标记: %q", text.Text)
	}
}

func TestFeishuSend_dailyMultiValuePlaintext(t *testing.T) {
	newNotifyConnectorDB(t)
	f := &feishuFake{}
	withFeishuFake(t, f)
	// 2026-12-08 用户裁定（六轮实测 11310 表格超限）：飞书日报多值变量不再注入
	// md 表格——保持原始多行文本，由模板占位符原样替换（避免整卡拒收）。
	msg := Message{EventType: EvtDailyReport, Title: "每日日报", Body: "成品",
		Fields: map[string]string{
			"top_ips":       "45.33.32.9 ×321\n1.2.3.4 ×120",
			"cert_expiring": "a.com · 2026-11-25",
			"nodes_summary": "slave-a：请求 22014 · 拦截 156 · 独立IP 402",
			"requests":      "1200",
		}}
	target := `{"app_id":"cli_t","app_secret":"sec_t","receive_id_type":"open_id","receive_id":"ou_t1","content_template":"**TOP 攻击源 IP**\n{{top_ips}}\n**各节点摘要**\n{{nodes_summary}}\n请求 {{requests}}"}`
	if err := (feishuSender{}).Send(context.Background(), target, msg); err != nil {
		t.Fatalf("发送失败: %v", err)
	}
	f.mu.Lock()
	content := f.messages[0]
	f.mu.Unlock()
	if strings.Contains(content, "| 攻击源 IP | 次数 |") || strings.Contains(content, "| :---") {
		t.Fatalf("飞书多值不得注入 md 表格（11310 上限）:\n%s", content)
	}
	for _, want := range []string{"45.33.32.9 ×321", "1.2.3.4 ×120", "slave-a：请求 22014 · 拦截 156 · 独立IP 402", "请求 1200"} {
		if !strings.Contains(content, want) {
			t.Fatalf("卡片正文缺多值原始行 %q:\n%s", want, content)
		}
	}
}

func TestFeishuSend_truncatesToLimit(t *testing.T) {
	newNotifyConnectorDB(t)
	f := &feishuFake{}
	withFeishuFake(t, f)
	long := strings.Repeat("汉测字", 8000) // 40KB（UTF-8 每字 3 字节 ×3 字 = 9 字节/组 ×8000 ≈ 72KB）
	head := long[:30]
	if err := (feishuSender{}).Send(context.Background(), feishuSendTarget(""), Message{Title: "标题", Body: long}); err != nil {
		t.Fatalf("发送失败: %v", err)
	}
	f.mu.Lock()
	content := f.messages[0]
	f.mu.Unlock()
	if len(content) > feishuContentLimit {
		t.Fatalf("content=%d 字节, 超过 %d", len(content), feishuContentLimit)
	}
	if !utf8.ValidString(content) {
		t.Fatal("截断后的 content 不是合法 UTF-8")
	}
	if !strings.Contains(content, head[:30]) {
		t.Fatal("截断应保留正文开头")
	}
}

func TestFeishuSend_failureKeys(t *testing.T) {
	newNotifyConnectorDB(t)
	for _, tc := range []struct {
		name   string
		code   int
		status int
		want   string
	}{
		{"机器人不在会话", 230002, 0, "notify.feishuBotNotInChat"},
		{"接收者不可用", 230013, 0, "notify.feishuReceiverUnavailable"},
		{"消息超长", 230025, 0, "notify.feishuMessageTooLong"},
		{"接收者无效", 230034, 0, "notify.feishuReceiverInvalid"},
		{"频控", 99991400, 0, "notify.feishuRateLimited"},
		{"卡片创建失败", 230099, 0, "notify.feishuMessageRejected"},
		{"应用凭据无效", 10014, 0, "notify.feishuCredentialsInvalid"},
		{"未知业务码", 123456, 0, "notify.feishuSendFailed"},
		{"HTTP 500", 0, http.StatusInternalServerError, "notify.feishuSendFailed"},
		{"HTTP 429", 0, http.StatusTooManyRequests, "notify.feishuRateLimited"},
	} {
		f := &feishuFake{code: tc.code, status: tc.status}
		withFeishuFake(t, f)
		err := (feishuSender{}).Send(context.Background(), feishuSendTarget(""), Message{Title: "t", Body: "b"})
		if err == nil {
			t.Fatalf("%s: 未返回错误", tc.name)
		}
		if key := SendFailureKey(err); key != tc.want {
			t.Errorf("%s: key=%q, want %q", tc.name, key, tc.want)
		}
	}
}

func TestFeishuSend_gateOnTaskRunning(t *testing.T) {
	newNotifyConnectorDB(t)
	f := &feishuFake{}
	withFeishuFake(t, f)
	oldProbe := taskRunningProbe
	SetTaskRunningProbe(func(string) bool { return false })
	t.Cleanup(func() { SetTaskRunningProbe(oldProbe) })

	err := (feishuSender{}).Send(context.Background(), feishuSendTarget(""), Message{Title: "t"})
	if err == nil {
		t.Fatal("任务未运行应失败")
	}
	if key := SendFailureKey(err); key != "" {
		t.Fatalf("闸门错误不应带稳定键: %q", key)
	}
	if !strings.Contains(err.Error(), "服务未运行") {
		t.Fatalf("错误文案=%q, want 含「服务未运行」", err.Error())
	}
	if f.hits() != 0 {
		t.Fatalf("闸门关闭仍外呼 %d 次", f.hits())
	}
}

func TestFeishuSend_missingTargetKeys(t *testing.T) {
	newNotifyConnectorDB(t)
	f := &feishuFake{}
	withFeishuFake(t, f)
	for _, target := range []string{
		`{"app_id":"cli_t","app_secret":"sec_t","receive_id_type":"open_id"}`,
		`{"app_id":"cli_t","receive_id_type":"open_id","receive_id":"ou_1"}`,
		`{"receive_id_type":"open_id","receive_id":"ou_1"}`,
		`{"app_id":"cli_t","app_secret":"sec_t","receive_id":"ou_1"}`,
		`{bad`,
	} {
		err := (feishuSender{}).Send(context.Background(), target, Message{Title: "t"})
		if err == nil || SendFailureKey(err) != "notify.feishuSendFailed" {
			t.Fatalf("缺键 target %q 应回 notify.feishuSendFailed, got %v", target, err)
		}
	}
	if f.hits() != 0 {
		t.Fatalf("缺键 target 外呼 %d 次", f.hits())
	}
}

// TestFeishuDispatcher_routesTextToPair 入站 text 事件走到配对处理（跨模块接线）。
func TestFeishuDispatcher_routesTextToPair(t *testing.T) {
	newNotifyConnectorDB(t)
	clearFeishuPairs()
	t.Cleanup(clearFeishuPairs)
	code := startPair(t, 7, "cli_d", "sec_d")
	// 构造 P2MessageReceiveV1 形态的最小 JSON 并经 dispatcher 分发（WS 与 HTTP
	// 回调共用同一 Handle 入口）。
	d := feishuDispatcher("cli_d")
	payload := fmt.Sprintf(`{"schema":"2.0","header":{"event_id":"e1","event_type":"im.message.receive_v1","tenant_key":"tk","create_time":"1"},"event":{"message":{"message_type":"text","chat_type":"p2p","chat_id":"oc_x","content":"{\"text\":\"绑定 %s\"}"},"sender":{"sender_id":{"open_id":"ou_me"}}}}`, code)
	req := &larkevent.EventReq{Body: []byte(payload)}
	resp := d.Handle(context.Background(), req)
	if resp == nil || !strings.Contains(string(resp.Body), "success") {
		t.Fatalf("分发失败: %+v body=%s", resp, string(resp.Body))
	}
	_, _, r := PollFeishuPair(7)
	if !r.Bound || r.ReceiveID != "ou_me" {
		t.Fatalf("dispatcher 未把入站消息接到配对处理: %+v", r)
	}
}

// TestFeishuCard_shapesMultilineBody 卡片正文整形（2026-12-08 e2e 实测裁定）：
// 飞书卡片 lark_md 的单 \n 是软换行（行全粘连），formatBotText/BindConfirmReply
// 的多行正文 + 分隔线 + 署名直接进卡片会糊成一段。卡片路径统一整形：
//   - 纯分隔线行（--- / ———— / ───）剔除（卡片 header/footer 已有分隔面）；
//   - 署名行（—— 品牌）剔除（卡片页脚已署名）；
//   - 空值标签行（`* **事件名称**：` 值为空）剔除；
//   - 相邻非列表行之间补空行（\n\n，真分段）；连续列表行保持单 \n（同列表）。
func TestFeishuCard_shapesMultilineBody(t *testing.T) {
	newNotifyConnectorDB(t)
	body := strings.Join([]string{
		"✅ 通道连接正常",
		"通道：通知通道",
		"状态：消息可达，配置有效",
		"说明：收到这条消息，表示该通道已可用于接收通知。",
		"* **级别**： 信息",
		"* **事件名称**：",
		"* **所属节点**：",
		"* **发生时间**： 2026-12-08 13:27",
		"—— Lazy Balancer",
	}, "\n")
	content, err := feishuContent("interactive", Message{Title: "通知通道绑定成功"}, body)
	if err != nil {
		t.Fatalf("构造卡片: %v", err)
	}
	var card struct {
		Body struct {
			Elements []struct {
				Content string `json:"content"`
			} `json:"elements"`
		} `json:"body"`
	}
	if json.Unmarshal([]byte(content), &card) != nil || len(card.Body.Elements) != 1 {
		t.Fatalf("卡片形态异常: %.200s", content)
	}
	md := card.Body.Elements[0].Content
	for _, bad := range []string{"————", "—— Lazy Balancer", "**事件名称**：", "**所属节点**："} {
		if strings.Contains(md, bad) {
			t.Errorf("卡片正文残留 %q: %q", bad, md)
		}
	}
	// KV 行（通道/状态/说明）与标签列表统一为同一列表形态且标签加粗一致
	//（2026-12-08 四轮实测裁定：有的加粗有的不加粗=样式不一致）。
	if !strings.Contains(md, "✅ 通道连接正常\n\n* **通道**：通知通道\n* **状态**：消息可达，配置有效\n* **说明**：收到这条消息，表示该通道已可用于接收通知。\n* **级别**： 信息\n* **发生时间**： 2026-12-08 13:27") {
		t.Errorf("KV 行应转加粗标签列表并与标签行同段（单 \\n）: %q", md)
	}
}

// TestFeishuCard_keepsMarkdownTables 日报 markdown 表格必须整表连续（2026-12-08
// 六轮实测裁定：lark_md 的表格要求行间单 \n，整形补的空行把表格拆成独立段落，
// 表格语法失效——用户截图实证 | 指标 | 数值 | 字面量直出）。
// 规则：以 | 开头且以 | 结尾的行视为表格行，连续表格行保持单 \n，表块与其它
// 块之间仍空行分段。
func TestFeishuCard_keepsMarkdownTables(t *testing.T) {
	newNotifyConnectorDB(t)
	body := strings.Join([]string{
		"📊 Lazy Balancer 每日报告",
		"> 数据周期 2026-12-07 · 生成于 2026-12-08 14:51",
		"## 服务状态",
		"| 指标 | 数值 |",
		"| :--- | ---: |",
		"| 集群状态 | 正常（主节点） |",
		"| 应用版本 | v2.4.6-beta |",
		"",
		"## 全局概览",
		"| 指标 | 数值 |",
		"| :--- | ---: |",
		"| 请求数 | 0 |",
	}, "\n")
	content, err := feishuContent("interactive", Message{Title: "每日日报"}, body)
	if err != nil {
		t.Fatalf("构造卡片: %v", err)
	}
	var card struct {
		Body struct {
			Elements []struct {
				Content string `json:"content"`
			} `json:"elements"`
		} `json:"body"`
	}
	if json.Unmarshal([]byte(content), &card) != nil || len(card.Body.Elements) != 1 {
		t.Fatalf("卡片形态异常: %.200s", content)
	}
	md := card.Body.Elements[0].Content
	if !strings.Contains(md, "| 指标 | 数值 |\n| :--- | ---: |\n| 集群状态 | 正常（主节点） |\n| 应用版本 | v2.4.6-beta |") {
		t.Errorf("表格必须整表连续（行间单 \\n，表前后空行分段）: %q", md)
	}
	if !strings.Contains(md, "| 应用版本 | v2.4.6-beta |\n\n## 全局概览") {
		t.Errorf("表块与下一分节之间应空行分段: %q", md)
	}
}

// TestFeishuDailyTemplate_noMultiValueTables 模板模式日报（用户自定义模板）：
// 飞书多值变量不注入 md 表格（表格数上限 3，注入即可能整卡拒收 11310）——
// 多值保持原始多行文本，由模板占位符原样替换。
func TestFeishuDailyTemplate_noMultiValueTables(t *testing.T) {
	newNotifyConnectorDB(t)
	tpl := "{{body}}\n**TOP IP**\n{{top_ips}}"
	msg := Message{
		EventType: EvtDailyReport, Title: "每日日报", Level: string(LevelInfo),
		Body:   "自定义日报正文",
		Fields: map[string]string{"top_ips": "1.2.3.4 × 99\n5.6.7.8 × 12"},
	}
	out := renderBotMessage(tpl, msg, time.Unix(0, 0), ChannelTypeFeishu)
	if strings.Contains(out, "| :---") {
		t.Errorf("飞书模板模式多值不得注入 md 表格: %q", out)
	}
	if !strings.Contains(out, "1.2.3.4 × 99") {
		t.Errorf("多值原始行应保留: %q", out)
	}
}
