package notify

// dispatch 订阅选择批查等价（收尾）：批查结果必须与逐用户
// 单查同口径（显式 '[]' → explicitEmpty；缺行 → 零值=默认订阅）。基线钉
// （钉既有正确行为，R-1 豁免；RED 证据= 审计实读的循环内单查）。

import "testing"

func TestSubscriptionChannelSelectionsFor_matchesSingleLookup(t *testing.T) {
	database := newNotifySchemaDB(t)
	for _, ddl := range []string{
		`CREATE TABLE IF NOT EXISTS notification_subscriptions (user_id INTEGER NOT NULL, event_type TEXT NOT NULL,
			min_level TEXT NOT NULL DEFAULT 'info', body_template TEXT NOT NULL DEFAULT '',
			channel_ids TEXT NOT NULL DEFAULT '', channel_templates TEXT NOT NULL DEFAULT '',
			updated_at DATETIME, updated_by INTEGER NOT NULL DEFAULT 0, enabled INTEGER NOT NULL DEFAULT 1,
			PRIMARY KEY (user_id, event_type))`,
	} {
		if _, err := database.Exec(ddl); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := database.Exec(`INSERT INTO notification_subscriptions (user_id, event_type, channel_ids) VALUES
		(11, 'cfg.caddy_apply_failed', '[]'),
		(12, 'cfg.caddy_apply_failed', '[7,8]'),
		(13, 'cfg.caddy_apply_failed', '')`); err != nil {
		t.Fatal(err)
	}
	got, err := subscriptionChannelSelectionsFor("cfg.caddy_apply_failed", []int64{11, 12, 13, 99})
	if err != nil {
		t.Fatal(err)
	}
	if !got[11].explicitEmpty {
		t.Fatal("user 11 显式空选未识别（explicitEmpty）")
	}
	if got[12].explicitEmpty || !got[12].ids[7] || !got[12].ids[8] {
		t.Fatalf("user 12 选择集错误: %+v", got[12])
	}
	if got[13].explicitEmpty || len(got[13].ids) != 0 {
		t.Fatalf("user 13 缺省空串应=零值默认语义: %+v", got[13])
	}
	if _, ok := got[99]; ok {
		t.Fatal("缺行用户不应出现在批查结果（零值默认）")
	}
	// 与单查逐字段等价
	for _, uid := range []int64{11, 12, 13} {
		single, err := subscriptionChannelSelectionFor(uid, "cfg.caddy_apply_failed")
		if err != nil {
			t.Fatal(err)
		}
		if single.explicitEmpty != got[uid].explicitEmpty || len(single.ids) != len(got[uid].ids) {
			t.Fatalf("user %d 批查/单查口径分叉: single=%+v batch=%+v", uid, single, got[uid])
		}
	}
}

// TestSubscriptionSelection_badJSONFallsBackToZeroValue 坏 JSON=零值兜底（既有
// 裁定：配置损坏不中断投递，按「全部启用通道+无模板」处理）。基线钉（钉既有
// 正确行为，R-1 豁免）；与读错误 fail-closed（delivery_read_failure_test.go）
// 形成对照：坏 JSON 是数据态、读错误是查询态，二者处置必须相反。
func TestSubscriptionSelection_badJSONFallsBackToZeroValue(t *testing.T) {
	database := newNotifySchemaDB(t)
	for _, ddl := range []string{
		`CREATE TABLE IF NOT EXISTS notification_subscriptions (user_id INTEGER NOT NULL, event_type TEXT NOT NULL,
			min_level TEXT NOT NULL DEFAULT 'info', body_template TEXT NOT NULL DEFAULT '',
			channel_ids TEXT NOT NULL DEFAULT '', channel_templates TEXT NOT NULL DEFAULT '',
			updated_at DATETIME, updated_by INTEGER NOT NULL DEFAULT 0, enabled INTEGER NOT NULL DEFAULT 1,
			PRIMARY KEY (user_id, event_type))`,
	} {
		if _, err := database.Exec(ddl); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := database.Exec(`INSERT INTO notification_subscriptions (user_id, event_type, channel_ids, channel_templates) VALUES
		(21, 'cfg.caddy_apply_failed', '{not-json', '{"7":'),
		(22, 'cfg.caddy_apply_failed', '[21]', 'not-json')`); err != nil {
		t.Fatal(err)
	}
	got, err := subscriptionChannelSelectionsFor("cfg.caddy_apply_failed", []int64{21, 22})
	if err != nil {
		t.Fatalf("坏 JSON 是数据态不是查询态，不得上抛: %v", err)
	}
	// 兜底按字段粒度：坏 JSON 的字段零值，合法 JSON 的字段正常解析。
	if got[21].explicitEmpty || len(got[21].ids) != 0 || len(got[21].templates) != 0 {
		t.Fatalf("user 21 两字段均坏 JSON，应全零值兜底: %+v", got[21])
	}
	if got[22].explicitEmpty || !got[22].ids[21] || len(got[22].templates) != 0 {
		t.Fatalf("user 22 ids 合法应解析、templates 坏应零值兜底: %+v", got[22])
	}
	for _, uid := range []int64{21, 22} {
		single, err := subscriptionChannelSelectionFor(uid, "cfg.caddy_apply_failed")
		if err != nil {
			t.Fatalf("user %d 单查坏 JSON 不得上抛: %v", uid, err)
		}
		batch := got[uid]
		if single.explicitEmpty != batch.explicitEmpty || len(single.ids) != len(batch.ids) || len(single.templates) != len(batch.templates) {
			t.Fatalf("user %d 单查/批查坏 JSON 兜底口径分叉: single=%+v batch=%+v", uid, single, batch)
		}
	}
}
