package notify

// 飞书应用机器人发送器（feishu 替代 wx_clawbot）：凭据（app_id/app_secret）钉在
// 通道 target 里，发送走 REST（不依赖长连接在线——长连接只承载入站绑定指令）。
// 消息形态三选一（style_config.msg_type，缺省=卡片）：interactive=卡片 JSON 2.0
// （标题按级别配色 + markdown 正文）；post=富文本（md 节点）；text=纯文本。
// 频控/错误码映射为稳定键（notify.feishu*），原文细节只进任务日志。

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	lark "github.com/larksuite/oapi-sdk-go/v3"
	larkim "github.com/larksuite/oapi-sdk-go/v3/service/im/v1"
)

// ChannelTypeFeishu 通道类型常量（handlers 侧 channelTypeFeishu 同值；notify
// 不依赖 handlers，各自声明）。
const ChannelTypeFeishu = "feishu"

// 飞书 content 大小护栏（官方：卡片/富文本 ≤30KB、text ≤150KB）。超限按 rune
// 截断正文（保留开头、不加省略字符）后重新序列化，直到不超限；标题不截断。
const (
	feishuContentLimit = 30 * 1024
	feishuTextLimit    = 150 * 1024
)

// feishuTarget 通道 target 契约（四键必填）。结构体解码对键不区分大小写，与
// 发送侧既有口径一致（QQ 同规则）。
type feishuTarget struct {
	AppID         string `json:"app_id"`
	AppSecret     string `json:"app_secret"`
	ReceiveIDType string `json:"receive_id_type"`
	ReceiveID     string `json:"receive_id"`
}

// feishuTargetFrom 解析并校验 target：四键任一为空=发送前即可判定的失败（稳定键）。
func feishuTargetFrom(targetJSON string) (feishuTarget, error) {
	var t feishuTarget
	_ = json.Unmarshal([]byte(targetJSON), &t)
	if t.AppID == "" || t.AppSecret == "" || t.ReceiveIDType == "" || t.ReceiveID == "" {
		return t, keyedSendError{key: "notify.feishuSendFailed"}
	}
	return t, nil
}

var (
	// feishuBaseURL 飞书开放平台根地址（var 供测试指向 httptest 假飞书）。
	feishuBaseURL = lark.FeishuBaseUrl
	// feishuClientFor client 构造接缝（var 供测试替换）；缓存键含 baseURL——
	// 测试改指假服务时不会命中指向真实域名的缓存 client。
	feishuClientFor = func(appID, appSecret string) *lark.Client {
		return lark.NewClient(appID, appSecret,
			lark.WithOpenBaseUrl(feishuBaseURL),
			lark.WithReqTimeout(15*time.Second))
	}
	feishuClientCache sync.Map
)

// feishuClient 同应用复用同一个 client（token 缓存随 client；键=baseURL+app_id+
// sha256(secret)——secret 不以明文进键）。
func feishuClient(appID, appSecret string) *lark.Client {
	sum := sha256.Sum256([]byte(appSecret))
	key := feishuBaseURL + "\x1f" + appID + "\x1f" + hex.EncodeToString(sum[:])
	if c, ok := feishuClientCache.Load(key); ok {
		return c.(*lark.Client)
	}
	c := feishuClientFor(appID, appSecret)
	feishuClientCache.Store(key, c)
	return c
}

// feishuSender 发送器（Send/Test 同路径：Test=测试消息走同一渲染与发送）。
type feishuSender struct{}

// Send 渲染+发送一条消息。缺省 msg_type=interactive（卡片）。
func (feishuSender) Send(ctx context.Context, targetJSON string, msg Message) error {
	t, err := feishuTargetFrom(targetJSON)
	if err != nil {
		return err
	}
	style := ParseChannelStyle(targetJSON)
	tpl := style.ContentTemplate
	if msg.EventType == EvtDailyReport {
		tpl = style.DailyContentTemplate
	}
	text := renderBotMessage(tpl, msg, time.Now(), ChannelTypeFeishu)
	msgType := style.MsgType
	if msgType == "" {
		msgType = "interactive"
	}
	content := feishuClampedContent(msgType, msg, text)
	return feishuSendMessage(ctx, t, msgType, content)
}

// Test 通道「测试」按钮：与真实投递同一渲染+发送路径。
func (feishuSender) Test(ctx context.Context, targetJSON string) error {
	return feishuSender{}.Send(ctx, targetJSON, testNotificationMessageFor("通知通道"))
}

func init() { RegisterSender(ChannelTypeFeishu, feishuSender{}) }

// feishuContent 按形态构造 content JSON。
func feishuContent(msgType string, msg Message, text string) (string, error) {
	switch msgType {
	case "interactive":
		return feishuCard(msg.Title, feishuCardBody(text), feishuHeaderTemplate(msg))
	case "post":
		payload := map[string]any{
			"zh_cn": map[string]any{
				"title":   msg.Title,
				"content": [][]map[string]string{{{"tag": tagMd, "text": text}}},
			},
		}
		return marshalJSON(payload)
	default: // text：纯文本布局（formatBotText），不套 markdown 模板
		return marshalJSON(map[string]string{"text": formatBotText(msg)})
	}
}

const tagMd = "md"

// feishuCardBody 卡片正文整形（2026-12-08 e2e 实测裁定）：飞书卡片 lark_md 的
// 单 \n 是软换行，formatBotText/BindConfirmReply/事件模板的多行正文（分隔线、
// 署名、空标签行）直接进卡片会糊成一段。整形规则：
//   - 纯分隔线行（--- / ———— / ───）剔除——卡片 header/footer 已有分隔面；
//   - 署名行（—— 开头）剔除——卡片页脚已署名；
//   - 空值标签行（`* **事件名称**：` 值为空）剔除——空行引用是噪声；
//   - 相邻非列表行之间补空行（\n\n，真分段）；连续列表行保持单 \n（同列表）。
//
// 只作用于 interactive 卡片路径；post/text 形态不整形（各自版式自承载）。
func feishuCardBody(text string) string {
	lines := strings.Split(text, "\n")
	kept := make([]string, 0, len(lines))
	for _, ln := range lines {
		t := strings.TrimSpace(ln)
		if t == "" {
			continue
		}
		if isDividerOrSignatureLine(t) {
			continue
		}
		if feishuEmptyLabelRowRe.MatchString(t) {
			continue
		}
		// 已知标签 KV 行 → 列表项且标签加粗（与模板标签行同形态；已是列表行的
		// 不重复加）。2026-12-08 四轮实测裁定：标签有的加粗有的不加粗=样式不一致。
		if !strings.HasPrefix(t, "* ") && !strings.HasPrefix(t, "- ") {
			if m := feishuKvLabelRe.FindStringSubmatch(t); m != nil {
				t = "* **" + m[1] + "**" + strings.TrimPrefix(t, m[1])
			}
		}
		kept = append(kept, t)
	}
	var b strings.Builder
	prevKind := ""
	for i, ln := range kept {
		kind := "para"
		switch {
		case strings.HasPrefix(ln, "* ") || strings.HasPrefix(ln, "- "):
			kind = "list"
		case strings.HasPrefix(ln, "|") && strings.HasSuffix(ln, "|"):
			// lark_md 表格行：必须整表连续（行间单 \n），拆成段落即失效。
			kind = "table"
		}
		if i > 0 {
			if kind != "para" && kind == prevKind {
				b.WriteByte('\n')
			} else {
				b.WriteString("\n\n")
			}
		}
		b.WriteString(ln)
		prevKind = kind
	}
	return b.String()
}

// isDividerOrSignatureLine 纯分隔线（全由 - / — / ─ / 空白组成）或署名行
// （—— 开头，如 "—— Lazy Balancer"）。
func isDividerOrSignatureLine(t string) bool {
	if strings.HasPrefix(t, "——") {
		return true
	}
	if !strings.ContainsAny(t, "-—─") {
		return false
	}
	return strings.Trim(t, "-—─ \t") == ""
}

// feishuEmptyLabelRowRe 事件模板的空值标签行：`* **事件名称**：`（冒号后无值）。
var feishuEmptyLabelRowRe = regexp.MustCompile(`^\* \*\*[^*]+\*\*[：:]\s*$`)

// feishuKvLabelRe 已知标签前缀的 KV 行（channelValidationBody/模板的固定标签
// 集，中英双语）——卡片路径转成列表项，与模板标签行统一形态（2026-12-08 二轮
// 实测裁定：前后标签行样式必须一致）。闭集匹配避免误改用户自定义正文。
var feishuKvLabelRe = regexp.MustCompile(`^((?:通道|状态|说明|级别|事件名称|所属节点|发生时间|Level|Event name|Node|Occurred at))[：:]`)

func marshalJSON(v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// feishuCard 卡片 JSON 2.0（schema=2.0；header.template 配色 + markdown 正文）。
func feishuCard(title, body, template string) (string, error) {
	return marshalJSON(map[string]any{
		"schema": "2.0",
		"header": map[string]any{
			"template": template,
			"title":    map[string]any{"tag": "plain_text", "content": title},
		},
		"body": map[string]any{
			"elements": []any{map[string]any{"tag": "markdown", "content": body}},
		},
	})
}

// feishuHeaderTemplate 卡片标题配色：日报=turquoise（青）、通道测试=green（绿）、
// critical=red、warn=orange、其余=blue。事件类型优先于级别。
func feishuHeaderTemplate(msg Message) string {
	if msg.EventType == EvtDailyReport {
		return "turquoise"
	}
	if msg.EventType == "" {
		return "green"
	}
	switch msg.Level {
	case string(LevelCritical):
		return "red"
	case string(LevelWarn):
		return "orange"
	}
	return "blue"
}

// feishuClampedContent 构造 content 并做大小护栏：超限时按 rune 截断正文重新
// 序列化（二分找可行长度），直到 ≤ 限额；最终必须是合法 UTF-8。
func feishuClampedContent(msgType string, msg Message, text string) string {
	limit := feishuContentLimit
	if msgType == "text" {
		limit = feishuTextLimit
	}
	content, err := feishuContent(msgType, msg, text)
	if err != nil {
		return ""
	}
	if len(content) <= limit {
		return content
	}
	runes := []rune(text)
	lo, hi := 0, len(runes)
	for lo < hi {
		mid := (lo + hi + 1) / 2
		candidate, cerr := feishuContent(msgType, msg, string(runes[:mid]))
		if cerr != nil || len(candidate) > limit {
			hi = mid - 1
			continue
		}
		lo = mid
		content = candidate
	}
	if !utf8.ValidString(content) {
		return ""
	}
	return content
}

// feishuSendMessage 任务即服务闸门 → REST 发送 → 错误映射为稳定键（细节进任务日志）。
func feishuSendMessage(ctx context.Context, t feishuTarget, msgType, content string) error {
	if !botServiceRunning("feishu-bot-connection", false) {
		return errors.New("飞书机器人服务未运行（连接任务已停止）")
	}
	req := larkim.NewCreateMessageReqBuilder().
		ReceiveIdType(t.ReceiveIDType).
		Body(larkim.NewCreateMessageReqBodyBuilder().
			MsgType(msgType).
			ReceiveId(t.ReceiveID).
			Content(content).
			Build()).
		Build()
	resp, err := feishuClient(t.AppID, t.AppSecret).Im.Message.Create(ctx, req)
	if err != nil {
		taskLogWarn(ctx, "delivery", "飞书消息发送失败（app=%s receiver=%s 传输错误）: %v", t.AppID, t.ReceiveID, err)
		return keyedSendError{key: "notify.feishuSendFailed"}
	}
	if resp.Success() {
		return nil
	}
	if resp.StatusCode == http429 {
		taskLogWarn(ctx, "delivery", "飞书消息发送限流（app=%s receiver=%s HTTP 429）", t.AppID, t.ReceiveID)
		return keyedSendError{key: "notify.feishuRateLimited"}
	}
	taskLogWarn(ctx, "delivery", "飞书消息发送失败（app=%s receiver=%s code=%d msg=%s）", t.AppID, t.ReceiveID, resp.Code, resp.Msg)
	return keyedSendError{key: feishuErrorKey(resp.Code)}
}

// http429 飞书网关限流的 HTTP 状态码。
const http429 = 429

// feishuErrorKey 飞书业务码 → 稳定键（未知码回通用键，原文留任务日志）。
func feishuErrorKey(code int) string {
	switch code {
	case 10003, 10014:
		return "notify.feishuCredentialsInvalid"
	case 99991400, 11232, 11233:
		return "notify.feishuRateLimited"
	case 230002:
		return "notify.feishuBotNotInChat"
	case 230013:
		return "notify.feishuReceiverUnavailable"
	case 230025:
		return "notify.feishuMessageTooLong"
	case 230034:
		return "notify.feishuReceiverInvalid"
	case 230001, 230099:
		return "notify.feishuMessageRejected"
	}
	return "notify.feishuSendFailed"
}
