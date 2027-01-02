package notify

// email 通道适配器：net/smtp 直发（STARTTLS 自动协商；465 端口隐式 TLS）。
// SMTP 凭据读全局设置（global_config 单行列 notify_smtp_host/port/user/pass/
// from，凭据管理端点写入同列）；收件人=通道 target 的 {"email":"..."}。
// 主题=标题、正文=正文（UTF-8，主题 Q 编码、正文 base64，中文安全）。
// Send 不 panic——任何失败以错误返回给投递 Daemon 留痕。

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"mime"
	"net"
	"net/smtp"
	"strconv"
	"strings"
	"time"
)

type emailSender struct{}

func (emailSender) Send(ctx context.Context, targetJSON string, msg Message) error {
	var cfg struct {
		Email string `json:"email"`
	}
	if err := json.Unmarshal([]byte(targetJSON), &cfg); err != nil {
		return fmt.Errorf("邮件通道目标解析失败: %w", err)
	}
	if cfg.Email == "" {
		return fmt.Errorf("邮件通道目标缺少 email")
	}
	host, port, user, pass, from, err := smtpSettings()
	if err != nil {
		return err
	}
	ts := msg.Time
	if ts.IsZero() {
		ts = time.Now()
	}
	// 模板键与正文格式统一经样式解析（含存量日报模板归一）。
	style := ParseChannelStyle(targetJSON)
	subject := msg.Title
	if style.SubjectTemplate != "" {
		if msg.TemplateApplied {
			// 事件模板已全量渲染：Body 是整篇正文，主题只能走窄渲染器
			// （否则「[告警] {{title}}」被整篇 markdown 顶替）。
			subject = renderSubjectTemplate(style.SubjectTemplate, msg, ts)
		} else {
			subject = renderStyleTemplate(style.SubjectTemplate, msg, ts)
		}
	}
	// 作用域分离：日报用 daily_body_template，事件用 body_template。
	bodyTemplate := style.BodyTemplate
	bodyFormat := style.BodyFormat
	if msg.EventType == EvtDailyReport {
		bodyTemplate = style.DailyBodyTemplate
	}
	// Content-Type 决策必须先于正文渲染：日报模板模式未显式声明 body_format
	// 时，emailHTMLBody 仍可能按实际渲染格式（ContentFormat=html）发 text/html，
	// 此时正文必须走 HTML 转义渲染器，否则占位符值（TOP 路径/正文）原样拼进
	// HTML 即注入面。
	htmlBody := emailHTMLBody(bodyTemplate, bodyFormat, msg)
	body := msg.Body
	if msg.TemplateApplied && msg.TemplateFormat == "html" {
		// 规则级通道模板已按邮件形态渲染（HTML 转义）：正文即最终 HTML。
	} else if bodyTemplate != "" && !msg.TemplateApplied && !msg.dailyTemplatesSuppressed() {
		// HTML 模板走转义渲染（占位符值 HTML 转义，模板字面量保持声明形态）：
		// 事件正文/日报变量来自外部输入，原样拼进 HTML 即注入面。
		if htmlBody {
			body = renderStyleTemplateHTML(bodyTemplate, msg, ts)
		} else {
			body = renderStyleTemplate(bodyTemplate, msg, ts)
		}
	}
	tlsEnabled, insecure := smtpTLSOptions()
	if htmlBody && msg.EventType != EvtDailyReport && bodyTemplate == "" && !msg.TemplateApplied {
		body = wrapEmailHTML(msg, subject, body, ts)
	}
	return sendSMTPMail(ctx, host, port, user, pass, from, cfg.Email, subject, body, htmlBody, tlsEnabled, insecure)
}

// emailHTMLBody 邮件 Content-Type 决策（单源）：
//   - TemplateApplied：事件模板已全量渲染，正文是 markdown 文本——不得再包
//     HTML 卡片（卡片标题/徽章/元信息与模板自身布局视觉重复），也不得进
//
// HTML 上下文（同源纪律），一律 text/plain 原文直发，显式
//
//	  html 格式不破例（模板产物不是 HTML）。
//	- 日报：跟随实际渲染格式 ContentFormat（派发侧写入，未知按纯文本
//	  fail-closed）。
//	- 事件缺省（无正文模板且非显式 text）：HTML 卡片（全站精美同口径）；
//	  通道正文模板存在时只有显式 html 才 text/html。
func emailHTMLBody(bodyTemplate, bodyFormat string, msg Message) bool {
	if msg.TemplateApplied {
		// 规则级通道模板按邮件形态渲染（TemplateFormat=html）时正文是转义后
		// 的 HTML；事件级文本模板（空）仍是 markdown/文本，必须 text/plain。
		return msg.TemplateFormat == "html"
	}
	if msg.EventType == EvtDailyReport {
		// 模板模式（通道正文模板生效）：Content-Type 纳入 body_format——用户
		// 显式声明 HTML 模板时必须 text/html（旧实现只看模块渲染格式，
		// HTML 模板可能以 text/plain 发出）；显式 text 反向
		// 收紧。模块拼装模式（模板被抑制）忽略 body_format，仍跟随实际渲染
		// 格式 ContentFormat（未知按纯文本 fail-closed）。
		if bodyTemplate != "" && !msg.dailyTemplatesSuppressed() {
			if bodyFormat == "html" {
				return true
			}
			if bodyFormat == "text" {
				return false
			}
		}
		return msg.ContentFormat == "html"
	}
	if bodyTemplate != "" {
		return bodyFormat == "html"
	}
	return bodyFormat != "text"
}

// emailLetterFrame 邮件信函外框（日报与事件邮件共用，2026-12-08 约定）：
// 浅灰画布 + 居中白卡 + 品牌行（内嵌 logo，MIME cid）+ 品牌色横线 + 正文。
// accent=横线色（事件随级别，日报恒品牌蓝）。全程直角、无渐变。
func emailLetterFrame(brand, accent, inner string) string {
	var b strings.Builder
	b.WriteString(`<div style="background:#f1f5f9;padding:32px 12px;font-family:'Helvetica Neue',Arial,'PingFang SC','Microsoft YaHei',sans-serif;">`)
	b.WriteString(`<div style="max-width:640px;margin:0 auto;background:#ffffff;border:1px solid #e5e7eb;color:#0f172a;">`)
	fmt.Fprintf(&b, `<div style="padding:28px 0 0;"><div style="padding:0 40px;"><table role="presentation" style="border-collapse:collapse;"><tr><td style="width:38px;vertical-align:middle;padding:0;"><img src="cid:%s" width="28" height="28" alt="" style="display:block;width:28px;height:28px;border:0;"></td><td style="vertical-align:middle;padding:0;font-size:20px;font-weight:600;line-height:28px;">%s</td></tr></table></div></div><div style="padding:14px 0 0;"><div style="padding:0 40px;"><div style="height:2px;line-height:2px;background:%s;font-size:0;">&nbsp;</div></div></div>`, emailLogoCID, html.EscapeString(brand), accent)
	fmt.Fprintf(&b, `<div style="padding:28px 0 20px;"><div style="padding:0 40px;">%s</div></div>`, inner)
	b.WriteString(`</div></div>`)
	return b.String()
}

// wrapEmailHTML 事件邮件（缺省正文模板）信函版式：与日报同一外框；标题、一句
// 引导、转义正文、「标签|数值」信息行（事件/节点/时间）、自动发送提示。
// 正文一律转义：事件正文来自目录模板/外部输入（IP、UA、规则名），原样拼进
// HTML 即注入面；日报受控 HTML 载荷走 htmlBody 分支、不经本函数。
func wrapEmailHTML(msg Message, subject, body string, ts time.Time) string {
	stamp := ts.Format("2006-01-02 15:04")
	accent := map[string]string{"critical": "#ef4444", "warn": "#f59e0b"}[msg.Level]
	if accent == "" {
		accent = "#3b82f6"
	}
	brand := BrandName()
	var inner strings.Builder
	fmt.Fprintf(&inner, `<div style="font-size:20px;font-weight:700;line-height:1.35;">%s</div>`, html.EscapeString(subject))
	fmt.Fprintf(&inner, `<p style="margin:16px 0 0;font-size:14px;line-height:1.8;color:#334155;">您好！以下是 %s 通知中心在 %s 发出的一条通知：</p>`, html.EscapeString(brand), stamp)
	fmt.Fprintf(&inner, `<div style="margin-top:16px;font-size:14px;line-height:1.8;color:#0f172a;white-space:pre-wrap;">%s</div>`, html.EscapeString(body))
	emailLetterRow := func(label, value string) {
		fmt.Fprintf(&inner, `<tr><td style="padding:7px 28px 7px 0;border-right:1px solid #e5e7eb;font-size:14px;font-weight:600;white-space:nowrap;">%s</td><td style="padding:7px 0 7px 28px;font-size:14px;">%s</td></tr>`, html.EscapeString(label), html.EscapeString(value))
	}
	inner.WriteString(`<table role="presentation" style="border-collapse:collapse;margin-top:20px;">`)
	if msg.EventType != "" {
		emailLetterRow("事件", eventDisplayTitle(msg.EventType))
	}
	if msg.Node != "" {
		emailLetterRow("节点", msg.Node)
	}
	emailLetterRow("时间", stamp)
	inner.WriteString(`</table>`)
	fmt.Fprintf(&inner, `<div style="margin-top:24px;border-top:1px solid #e5e7eb;font-size:0;line-height:0;">&nbsp;</div><p style="margin:20px 0 0;font-size:12px;line-height:1.8;color:#94a3b8;">此邮件由 %s 通知中心自动发送。</p>`, html.EscapeString(brand))
	return emailLetterFrame(brand, accent, inner.String())
}

func (s emailSender) Test(ctx context.Context, targetJSON string) error {
	return s.Send(ctx, targetJSON, testNotificationMessageFor("邮件"))
}

// smtpSettings 读全局 SMTP 发信凭据（notify_settings KV 表；host 空=未配置，
// fail-loud）。端口缺省 25；发件人缺省回落 SMTP 用户名。
func smtpSettings() (host, port, user, pass, from string, err error) {
	kv := GetSettings(KeySMTPHost, KeySMTPPort, KeySMTPUser, KeySMTPPass, KeySMTPFrom)
	host = kv[KeySMTPHost]
	port = kv[KeySMTPPort]
	user = kv[KeySMTPUser]
	pass = kv[KeySMTPPass]
	from = kv[KeySMTPFrom]
	if host == "" {
		return "", "", "", "", "", errors.New("SMTP 服务器未配置（全局设置→通知凭据）")
	}
	if port == "" {
		port = "25"
	}
	if from == "" {
		from = user
	}
	if from == "" {
		return "", "", "", "", "", errors.New("SMTP 发件人为空（未配置发件人与用户名）")
	}
	return host, port, user, pass, from, nil
}

const (
	smtpDialTimeout  = 10 * time.Second
	smtpTotalTimeout = 30 * time.Second
)

// sendSMTPMail 完成一次 SMTP 会话（隐式 TLS 于 465 端口；其余端口服务端
// 宣告 STARTTLS 则升级；认证仅在服务端宣告 AUTH 且已配置用户名时进行）。
func sendSMTPMail(ctx context.Context, host, port, user, pass, from, to, subject, body string, htmlBody, tlsEnabled, insecure bool) error {
	dialer := net.Dialer{Timeout: smtpDialTimeout}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return fmt.Errorf("SMTP 连接失败: %w", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(smtpTotalTimeout))
	// TLS 由调用方传入（全局设置或测试草稿），不再内部读全局。
	if tlsEnabled && port == "465" {
		conn = tlsClient(conn, host, insecure)
	}
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		return fmt.Errorf("SMTP 握手失败: %w", err)
	}
	defer c.Close()
	if tlsEnabled && port != "465" {
		if ok, _ := c.Extension("STARTTLS"); ok {
			if err := c.StartTLS(tlsConfigFor(host, insecure)); err != nil {
				return fmt.Errorf("SMTP STARTTLS 升级失败: %w", err)
			}
		} else {
			// 开启 TLS 但服务端未宣告 STARTTLS 必须 fail-closed：降级明文会把
			// AUTH 口令与邮件正文暴露给中间人（含 AUTH 被剥离的形态）。
			return errors.New("SMTP 服务端未宣告 STARTTLS，拒绝在明文通道认证或投递")
		}
	}
	if user != "" {
		if ok, mechs := c.Extension("AUTH"); ok {
			// 按服务端宣告机制择优 LOGIN > PLAIN > CRAM-MD5：Office365/Outlook
			// 仅宣告 LOGIN（PLAIN 报 504 5.7.4 Unrecognized authentication type）；
			// 部分企业/老旧服务器仅宣告 CRAM-MD5（挑战响应，net/smtp 内置）。
			// 未识别机制回退 PLAIN（保持旧行为）。
			upper := strings.ToUpper(mechs)
			var auth smtp.Auth
			switch {
			case strings.Contains(upper, "LOGIN"):
				auth = loginAuth{user: user, pass: pass}
			case strings.Contains(upper, "PLAIN"):
				auth = smtp.PlainAuth("", user, pass, host)
			case strings.Contains(upper, "CRAM-MD5"):
				auth = smtp.CRAMMD5Auth(user, pass)
			default:
				auth = smtp.PlainAuth("", user, pass, host)
			}
			if err := c.Auth(auth); err != nil {
				return fmt.Errorf("SMTP 认证失败: %w", err)
			}
		}
	}
	if err := c.Mail(from); err != nil {
		return fmt.Errorf("SMTP MAIL FROM 失败: %w", err)
	}
	if err := c.Rcpt(to); err != nil {
		return fmt.Errorf("SMTP RCPT TO 失败: %w", err)
	}
	w, err := c.Data()
	if err != nil {
		return fmt.Errorf("SMTP DATA 失败: %w", err)
	}
	if _, err := w.Write(buildRFC822Message(from, to, subject, body, htmlBody)); err != nil {
		return fmt.Errorf("SMTP 写入正文失败: %w", err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("SMTP 结束正文失败: %w", err)
	}
	return c.Quit()
}

// buildRFC822Message 组装邮件（主题 Q 编码、正文 base64 76 列折行）。
// htmlBody=false：单段 text/plain。htmlBody=true：multipart/related——首段
// text/html，其后品牌 logo 以 Content-ID 内联（正文 <img src="cid:…"> 引用）；
// 不走 data: URI（Gmail 等客户端拦截）也不走外链（离线/被代理实例显示破图）。
func buildRFC822Message(from, to, subject, body string, htmlBody bool) []byte {
	var b bytes.Buffer
	b.WriteString("From: " + from + "\r\n")
	b.WriteString("To: " + to + "\r\n")
	b.WriteString("Subject: " + mime.QEncoding.Encode("utf-8", subject) + "\r\n")
	b.WriteString("Date: " + time.Now().Format(time.RFC1123Z) + "\r\n")
	b.WriteString("MIME-Version: 1.0\r\n")
	if !htmlBody {
		b.WriteString("Content-Type: text/plain; charset=UTF-8\r\n")
		b.WriteString("Content-Transfer-Encoding: base64\r\n\r\n")
		writeBase64Lines(&b, body)
		return b.Bytes()
	}
	boundary := "lb-" + hex.EncodeToString(randomBoundary())
	fmt.Fprintf(&b, "Content-Type: multipart/related; boundary=\"%s\"\r\n\r\n", boundary)
	fmt.Fprintf(&b, "--%s\r\nContent-Type: text/html; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n", boundary)
	writeBase64Lines(&b, body)
	logo, _ := base64.StdEncoding.DecodeString(emailLogoPNGBase64)
	fmt.Fprintf(&b, "\r\n--%s\r\nContent-Type: image/png; name=\"logo.png\"\r\nContent-Transfer-Encoding: base64\r\nContent-ID: <%s>\r\nContent-Disposition: inline; filename=\"logo.png\"\r\n\r\n", boundary, emailLogoCID)
	writeBase64Lines(&b, string(logo))
	fmt.Fprintf(&b, "\r\n--%s--\r\n", boundary)
	return b.Bytes()
}

// writeBase64Lines 正文 base64 后按 76 列折行写入（RFC 2045）。
func writeBase64Lines(b *bytes.Buffer, body string) {
	enc := base64.StdEncoding.EncodeToString([]byte(body))
	for len(enc) > 76 {
		b.WriteString(enc[:76] + "\r\n")
		enc = enc[76:]
	}
	if enc != "" {
		b.WriteString(enc + "\r\n")
	}
}

// randomBoundary multipart 分界串的随机源（crypto/rand；失败回退时间戳，不影响发送）。
func randomBoundary() []byte {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return []byte(strconv.FormatInt(time.Now().UnixNano(), 16))
	}
	return buf
}

// SMTPDraft 未保存的 SMTP 配置草稿（测试先于保存：用户可先验证再保存，
// 避免保存无效配置）。Pass 空=沿用已保存密码。
type SMTPDraft struct {
	Host     string `json:"host"`
	Port     string `json:"port"`
	User     string `json:"user"`
	Pass     string `json:"pass"`
	From     string `json:"from"`
	TLS      bool   `json:"tls"`
	Insecure bool   `json:"insecure"`
}

// SmtpConnectivityTest SMTP 连通性测试：draft 非空且 Host 非空用草稿（测试
// 先于保存），否则用已保存全局凭据。testTo 空=发给自己（握手+投递验证）。
func SmtpConnectivityTest(ctx context.Context, testTo string, draft *SMTPDraft) error {
	host, port, user, pass, from, err := smtpSettings()
	tlsEnabled, insecure := smtpTLSOptions()
	if draft != nil && draft.Host != "" {
		host, port, user, from = draft.Host, draft.Port, draft.User, draft.From
		if draft.Pass != "" {
			pass = draft.Pass
		}
		tlsEnabled, insecure = draft.TLS, draft.Insecure
		if port == "" {
			port = "25"
		}
		if from == "" {
			from = user
		}
		if host == "" || from == "" {
			return errors.New("SMTP 草稿缺少服务器或发件人")
		}
	} else if err != nil {
		return err
	}
	to := testTo
	if to == "" {
		to = from
	}
	return sendSMTPMail(ctx, host, port, user, pass, from, to,
		"Lazy Balancer SMTP 测试", "这是一封 SMTP 连通性测试邮件（系统凭据页触发）。", false, tlsEnabled, insecure)
}

// loginAuth AUTH LOGIN（Office365/Outlook 等仅宣告 LOGIN 的服务器；net/smtp
// 只内置 PLAIN/CRAMMD5）。c.Auth 负责 base64 编解码，Next 收解码后的提示。
type loginAuth struct{ user, pass string }

func (a loginAuth) Start(*smtp.ServerInfo) (string, []byte, error) { return "LOGIN", nil, nil }
func (a loginAuth) Next(from []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	// Exchange 等变体提示为 "User Name:"（含空格/制表符），折叠大小写并去空白后匹配。
	prompt := strings.NewReplacer(" ", "", "\t", "").Replace(strings.ToLower(string(from)))
	switch {
	case strings.Contains(prompt, "username"):
		return []byte(a.user), nil
	case strings.Contains(prompt, "password"):
		return []byte(a.pass), nil
	}
	return nil, fmt.Errorf("unexpected AUTH LOGIN challenge: %q", from)
}

// smtpTLSOptions TLS 启用（缺省启用，"0"=明文）与忽略证书校验（"1"=跳过）。
func smtpTLSOptions() (enabled, insecure bool) {
	kv := GetSettings(KeySMTPTLS, KeySMTPInsecure)
	return kv[KeySMTPTLS] != "0", kv[KeySMTPInsecure] == "1"
}

// tlsConfigFor 服务器名用于证书校验；insecure=跳过校验（自签证书场景）。
func tlsConfigFor(host string, insecure bool) *tls.Config {
	return &tls.Config{ServerName: host, InsecureSkipVerify: insecure}
}

// tlsClient 在既有 TCP 连接上套隐式 TLS（465 端口形态）。
func tlsClient(conn net.Conn, host string, insecure bool) net.Conn {
	return tls.Client(conn, tlsConfigFor(host, insecure))
}

func init() { RegisterSender("email", emailSender{}) }
