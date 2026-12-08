package notify

// 邮件日报「信函版式」（2026-12-08 用户裁定：借鉴腾讯云月度账单邮件，整篇单栏
// 细线风格，维持直角原则）：浅灰画布+白卡、品牌行（内嵌 logo）+品牌色横线、
// 大标题、称呼与概述、关键指标汇总行（标签列右侧竖线）、各分节小号灰标题+
// 「标签|数值」行、结尾提示与署名。不复用指标卡网格/深色渐变头/圆角。

import (
	"bytes"
	"encoding/base64"
	"image/png"
	"strings"
	"testing"
	"time"
)

func letterHTML() string {
	data := DailyData{Date: "2026-12-08", ClusterNote: "正常（主节点）",
		NodesSummary: "主节点(127.0.0.1:8000)：请求 777 · 拦截 7 · 独立IP 5",
		Requests:     1200, Allowed: 1166, DistinctIPs: 820, Blocked: 34, Uptime: "3 天"}
	return RenderDaily(data, []string{"cluster_status", "nodes_summary", "uptime", "requests", "allowed",
		"distinct_ips", "blocked"}, "html")
}

func TestRenderDailyHTML_letterLayout(t *testing.T) {
	h := letterHTML()
	for _, want := range []string{
		`src="cid:` + emailLogoCID + `"`, // 品牌行内嵌 logo（MIME 内联资源）
		"border-right:1px solid #e5e7eb", // 汇总行标签列右侧竖线
		"2026-12-08 每日报告",
		"主节点(127.0.0.1:8000)", // 明细表仍承载多值
		"运行情况概览",
	} {
		if !strings.Contains(h, want) {
			t.Fatalf("信函版式缺 %q", want)
		}
	}
	// 直角原则与旧版式残留：无圆角、无渐变、无指标卡网格、分节标题无表情符号
	for _, legacy := range []string{"border-radius", "linear-gradient", "📊", "font-size:17px;font-weight:700", "#1e293b", "此致", "团队"} {
		if strings.Contains(h, legacy) {
			t.Fatalf("遗留样式 %q 仍存在", legacy)
		}
	}
	// 单栏内容列：唯一水平内边距值贯穿品牌行与正文
	if strings.Count(h, "padding:0 40px") < 2 || strings.Contains(h, "padding:22px 28px") {
		t.Fatal("品牌行与正文未共享同一 40px 内容列")
	}
	// 汇总行在分节之前，顺序固定：请求→放行→拦截→独立 IP
	summary := []string{"请求数", "放行次数", "拦截次数", "独立 IP 数"}
	last := 0
	for _, s := range summary {
		i := strings.Index(h, s)
		if i < 0 || i < last || i > strings.Index(h, "服务状态") {
			t.Fatalf("汇总行 %q 缺失或顺序错误", s)
		}
		last = i
	}
}

// 汇总行与节点表的纯数字值按千位分组（224641 → 224,641）；带单位/文字的值
// （3.2 GB、正常）原样。
func TestRenderDailyHTML_summaryThousandsGrouping(t *testing.T) {
	data := DailyData{Date: "2026-12-08", ClusterNote: "正常", Requests: 224641, Allowed: 224143, DistinctIPs: 14181, Blocked: 498,
		Bandwidth: "3.2 GB", NodesSummary: "lb-node-02：请求 96210 · 拦截 121 · 独立IP 5977"}
	h := RenderDaily(data, []string{"cluster_status", "nodes_summary", "requests", "allowed", "distinct_ips", "blocked", "bandwidth"}, "html")
	for _, want := range []string{">224,641<", ">224,143<", ">14,181<", ">498<", ">3.2 GB<", ">96,210<", ">5,977<"} {
		if !strings.Contains(h, want) {
			t.Fatalf("缺 %q", want)
		}
	}
	for _, bad := range []string{">224641<", ">96210<"} {
		if strings.Contains(h, bad) {
			t.Fatalf("未分组的数字 %q", bad)
		}
	}
}

func TestRenderDailyHTML_letterLayoutNoSummaryWhenDisabled(t *testing.T) {
	h := RenderDaily(DailyData{Date: "2026-12-08", Uptime: "3 天"}, []string{"uptime"}, "html")
	if strings.Contains(h, "border-right:1px solid #e5e7eb") || !strings.Contains(h, "运行时长") {
		t.Fatalf("未启用指标时不应出汇总行，且分节照常:\n%s", h)
	}
}

func TestEmailLogoPNG(t *testing.T) {
	raw, err := base64.StdEncoding.DecodeString(emailLogoPNGBase64)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := png.DecodeConfig(bytes.NewReader(raw))
	if err != nil || cfg.Width != 80 || cfg.Height != 80 {
		t.Fatalf("logo 应为 80x80 PNG, got %+v err=%v", cfg, err)
	}
}

func TestBuildRFC822Message_inlineLogoForHTML(t *testing.T) {
	// html 正文：multipart/related，logo 以 Content-ID 内联，正文部分仍是 text/html
	msg := string(buildRFC822Message("a@x.com", "b@y.com", "s", "<p>hi</p>", true))
	for _, want := range []string{"Content-Type: multipart/related;", "Content-ID: <" + emailLogoCID + ">",
		"Content-Type: image/png", "Content-Type: text/html; charset=UTF-8", "Content-Transfer-Encoding: base64"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("html 邮件缺 %q:\n%s", want, msg)
		}
	}
	if !strings.Contains(msg, "\r\n--"+mimeBoundary(msg)+"--\r\n") {
		t.Fatal("multipart 结束标记缺失")
	}
	// 汇总指标只在汇总区出现一次，不在分节里重复
	h := letterHTML()
	if c := strings.Count(h, "请求数"); c != 1 {
		t.Fatalf("汇总指标在分节重复出现 %d 次", c)
	}
	// 纯文本正文：保持单段 text/plain，不内嵌 logo
	plain := string(buildRFC822Message("a@x.com", "b@y.com", "s", "hi", false))
	if !strings.Contains(plain, "Content-Type: text/plain; charset=UTF-8") || strings.Contains(plain, "multipart") || strings.Contains(plain, "image/png") {
		t.Fatalf("纯文本邮件不应变为 multipart:\n%s", plain)
	}
}

func mimeBoundary(msg string) string {
	i := strings.Index(msg, "boundary=")
	if i < 0 {
		return "??"
	}
	rest := msg[i+len("boundary="):]
	if strings.HasPrefix(rest, "\"") {
		return rest[1 : strings.Index(rest[1:], "\"")+1]
	}
	return rest[:strings.IndexAny(rest, ";\r\n")]
}

// 事件邮件（缺省正文模板）与日报同一信函版式（2026-12-08 用户裁定）：品牌行
// （内嵌 logo）+横线、标题、一句引导、转义正文、「标签|数值」信息行、自动发送
// 提示；横线色随级别。无深色头/徽章/正文面板/圆角，无「此致」署名。
func TestWrapEmailHTML_letterLayout(t *testing.T) {
	body := `外部输入 <a href="http://evil.example/x">点我</a>`
	got := wrapEmailHTML(Message{EventType: EvtLoginFailed, Level: string(LevelWarn), Title: "登录失败", Node: "lb-node-01"},
		"登录失败", body, time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC))
	for _, want := range []string{`src="cid:` + emailLogoCID + `"`, ">登录失败<", "发出的一条通知", "&lt;a href=",
		">事件<", ">节点<", ">lb-node-01<", ">时间<", ">2026-12-08 10:00<", "通知中心自动发送", "border-right:1px solid #e5e7eb"} {
		if !strings.Contains(got, want) {
			t.Fatalf("事件信函缺 %q", want)
		}
	}
	for _, legacy := range []string{"border-radius", "linear-gradient", "#1e293b", "此致", "团队", `background:#f8fafc;border:1px solid #eef2f7`} {
		if strings.Contains(got, legacy) {
			t.Fatalf("事件邮件遗留样式 %q", legacy)
		}
	}
	// 横线色随级别：warn=橙、critical=红、其它=蓝
	for lv, color := range map[string]string{string(LevelWarn): "#f59e0b", string(LevelCritical): "#ef4444", string(LevelInfo): "#3b82f6"} {
		g := wrapEmailHTML(Message{EventType: EvtLoginFailed, Level: lv}, "t", "b", time.Now())
		if !strings.Contains(g, `background:`+color+`;`) {
			t.Fatalf("级别 %s 横线应为 %s", lv, color)
		}
	}
}
