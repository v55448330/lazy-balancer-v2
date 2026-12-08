package notify

// 飞书模板契约：事件缺省模板=QQ 版式去标题行（卡片头已显示标题）、日报格式
// 协议固定 markdown（表格），通道样式不可覆盖（与 QQ 同口径）。

import (
	"testing"
)

func TestDefaultEventTemplate_feishu(t *testing.T) {
	// Given 卡片原生版式（2026-12-08 e2e 实测裁定）：多行正文包 **…** 在 lark_md
	// 是坏 markdown（** 字面量残留），分隔线 --- 进卡片与 header/footer 重复——
	// 正文裸放 + 标签列表 + 页脚引用；分隔线由卡片结构承载。
	const want = "{{body}}\n* **级别**： {{level}}\n* **事件名称**：{{event_title}}\n* **所属节点**：{{node}}\n* **发生时间**：{{time}}\n> {{brand}} 通知中心"
	got := defaultEventTemplate(ChannelTypeFeishu)
	if got != want {
		t.Fatalf("defaultEventTemplate(feishu)=\n%q\nwant\n%q", got, want)
	}
	// 卡片头已显示标题：不得再含 {{title}} 行
	if contains := containsSub(got, "{{title}}"); contains {
		t.Fatal("feishu 缺省模板不得含 {{title}}（卡片头展示标题）")
	}
	// 正文不得整段包 **…**（多行正文时 ** 字面量残留）
	if containsSub(got, "**{{body}}**") {
		t.Fatal("feishu 缺省模板不得整段加粗包裹 {{body}}（多行正文坏 markdown）")
	}
}

func containsSub(s, sub string) bool {
	return len(sub) == 0 || (len(s) >= len(sub) && indexOf(s, sub) >= 0)
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

func TestDailyFormatForChannel_feishu(t *testing.T) {
	if got := DefaultFormatForChannel(ChannelTypeFeishu); got != "markdown" {
		t.Fatalf("DefaultFormatForChannel(feishu)=%q, want markdown", got)
	}
	// 协议固定：通道样式 text 与日报页配置都不得覆盖（与 QQ 同口径）
	if got := dailyChannelFormat(map[string]string{"feishu": "text"}, ChannelTypeFeishu, "text"); got != "markdown" {
		t.Fatalf("dailyChannelFormat(feishu)=%q, want markdown（协议固定）", got)
	}
	// 格式可配白名单含 feishu（日报卡写入口）
	found := false
	for _, c := range DailyFormatChannels {
		if c == ChannelTypeFeishu {
			found = true
		}
	}
	if !found {
		t.Fatal("DailyFormatChannels 缺 feishu")
	}
}
