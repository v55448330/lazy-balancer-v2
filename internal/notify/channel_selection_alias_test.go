package notify

// 订阅行 channel_templates 的同数值别名键（"1"/"01"/"001" 经数值归一指向同
// 一通道）派发契约：保存侧已拒绝新的重复键，派发侧对存量重复键必须确定性
// 放弃该通道模板（回默认链）——不得按 JSON map 遍历序随机选一份，否则「通过
// 校验的值」与「实际派发的值」可能不同。别名冲突的处置单源在
// applyChannelTemplateAliases，批量/单查两条解析路径共用。

import (
	"testing"

	"lazy-balancer-v2/internal/db"
)

func TestChannelTemplateAliases_duplicateIDsDroppedDeterministically(t *testing.T) {
	const evtType = "cert.failed"
	seed := func(t *testing.T, tplRaw string) {
		t.Helper()
		if _, err := db.DB.Exec(`INSERT INTO notification_subscriptions (user_id, event_type, channel_templates) VALUES (7, ?, ?)`, evtType, tplRaw); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("批量解析：同数值别名确定性放弃该通道模板", func(t *testing.T) {
		database := newNotifyTestDB(t)
		_ = database
		seed(t, `{"1":"{\"a\":{{event}}}","01":"not json","001":"{\"b\":{{event}}}"}`)
		// 重复 20 次：JSON map 遍历序不定——任何一次随机保留都判红。
		for range 20 {
			out, err := subscriptionChannelSelectionsFor(evtType, []int64{7})
			if err != nil {
				t.Fatalf("selections: %v", err)
			}
			sel := out[7]
			if _, present := sel.templates[1]; present {
				t.Fatalf("同数值别名随机保留模板: %v（want 通道 1 无模板）", sel.templates)
			}
		}
	})

	t.Run("单查解析：同数值别名确定性放弃该通道模板", func(t *testing.T) {
		newNotifyTestDB(t)
		seed(t, `{"1":"{\"a\":{{event}}}","001":"{\"b\":{{event}}}"}`)
		for range 20 {
			sel, err := subscriptionChannelSelectionFor(7, evtType)
			if err != nil {
				t.Fatalf("selection: %v", err)
			}
			if _, present := sel.templates[1]; present {
				t.Fatalf("同数值别名随机保留模板: %v（want 通道 1 无模板）", sel.templates)
			}
		}
	})

	t.Run("规范单键保留、空值与不可解析键不入表", func(t *testing.T) {
		newNotifyTestDB(t)
		seed(t, `{"1":"{\"a\":{{event}}}","01":"","abc":"ignored"}`)
		sel, err := subscriptionChannelSelectionFor(7, evtType)
		if err != nil {
			t.Fatalf("selection: %v", err)
		}
		if got := sel.templates[1]; got != `{"a":{{event}}}` {
			t.Fatalf("规范键模板丢失: %q", got)
		}
		if len(sel.templates) != 1 {
			t.Fatalf("空值/不可解析键不得入模板表: %v", sel.templates)
		}
	})
}
