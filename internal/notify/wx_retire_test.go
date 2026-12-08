package notify

// 微信机器人下线迁移回归（feishu 替代 wx_clawbot）：启动期删除全部 wx_clawbot
// 通道行，并清理订阅/日报对它们的引用（channel_ids 数组与 channel_templates 的
// 键）；notify_settings 里的微信凭据/上下文/游标键一并删除；其余键与其它类型
// 通道不动；幂等；坏 JSON 字段原样跳过不改写。

import (
	"context"
	"database/sql"
	"testing"

	"lazy-balancer-v2/internal/db"
)

// newRetireTestDB 建迁移所需三张表（notification_channels / notification_subscriptions /
// notify_settings），列与生产 schema 对齐。
func newRetireTestDB(t *testing.T) {
	t.Helper()
	old := db.DB
	database, err := sql.Open("sqlite", t.TempDir()+"/wx-retire.db")
	if err != nil {
		t.Fatalf("测试库打开失败: %v", err)
	}
	for _, ddl := range []string{
		`CREATE TABLE notification_channels (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			user_id INTEGER NOT NULL,
			type TEXT NOT NULL,
			name TEXT NOT NULL,
			target TEXT NOT NULL DEFAULT '',
			style_config TEXT NOT NULL DEFAULT '{}',
			enabled INTEGER NOT NULL DEFAULT 1,
			last_test_at DATETIME,
			last_test_ok INTEGER,
			created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
			updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
			UNIQUE(user_id, type, target))`,
		`CREATE TABLE notification_subscriptions (
			user_id INTEGER NOT NULL,
			event_type TEXT NOT NULL,
			min_level TEXT NOT NULL DEFAULT 'info',
			body_template TEXT NOT NULL DEFAULT '',
			channel_ids TEXT NOT NULL DEFAULT '',
			channel_templates TEXT NOT NULL DEFAULT '',
			enabled INTEGER NOT NULL DEFAULT 1,
			updated_at DATETIME DEFAULT (datetime('now')),
			updated_by INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (user_id, event_type))`,
		`CREATE TABLE notify_settings (
			key TEXT PRIMARY KEY,
			value TEXT NOT NULL DEFAULT '')`,
	} {
		if _, err := database.Exec(ddl); err != nil {
			t.Fatalf("建表失败: %v", err)
		}
	}
	db.DB = database
	t.Cleanup(func() {
		db.DB = old
		_ = database.Close()
	})
}

func TestRetireWxChannels_deletesRowsAndReferences(t *testing.T) {
	newRetireTestDB(t)
	// Given 两条 wx 通道、一条 feishu 通道；订阅行引用 1/2/3；notify_settings
	// 含微信三类键与一个无关键
	if _, err := db.DB.Exec(`INSERT INTO notification_channels (user_id, type, name, target, enabled) VALUES
		(7, 'wx_clawbot', 'wx-1', '{"receiver":"a@im.wechat"}', 1),
		(7, 'wx_clawbot', 'wx-2', '{"receiver":"123@chatroom"}', 0),
		(7, 'feishu', 'fs', '{"app_id":"cli_x"}', 1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`INSERT INTO notification_subscriptions (user_id, event_type, min_level, enabled, channel_ids, channel_templates)
		VALUES (7, 'sys.daily_report', 'info', 1, '[1,2,3]', '{"1":"a","3":"c"}')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`INSERT INTO notify_settings (key, value) VALUES
		('notify.wx_bot_cred', 'x'),
		('notify.wx_ctx:b:t', 'y'),
		('notify.wx_cursor:b', 'z'),
		('unrelated', 'keep')`); err != nil {
		t.Fatal(err)
	}

	// When 执行迁移
	removed := retireWxChannels(context.Background())

	// Then wx 行与微信键删除、feishu 与无关键保留、引用清理，返回删除数 2
	if removed != 2 {
		t.Fatalf("removed=%d, want 2", removed)
	}
	var n int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM notification_channels WHERE type='wx_clawbot'`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("wx 通道残留 %d (err=%v)", n, err)
	}
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM notification_channels WHERE type='feishu'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("feishu 通道 = %d (err=%v), want 1", n, err)
	}
	var ids, tpls string
	if err := db.DB.QueryRow(`SELECT channel_ids, channel_templates FROM notification_subscriptions WHERE user_id=7 AND event_type='sys.daily_report'`).Scan(&ids, &tpls); err != nil {
		t.Fatal(err)
	}
	if ids != "[3]" {
		t.Errorf("channel_ids=%q, want [3]", ids)
	}
	if tpls != `{"3":"c"}` {
		t.Errorf("channel_templates=%q, want {\"3\":\"c\"}", tpls)
	}
	for _, key := range []string{"notify.wx_bot_cred", "notify.wx_ctx:b:t", "notify.wx_cursor:b"} {
		if err := db.DB.QueryRow(`SELECT COUNT(*) FROM notify_settings WHERE key=?`, key).Scan(&n); err != nil || n != 0 {
			t.Errorf("键 %s 残留 %d (err=%v)", key, n, err)
		}
	}
	if err := db.DB.QueryRow(`SELECT value FROM notify_settings WHERE key='unrelated'`).Scan(&ids); err != nil || ids != "keep" {
		t.Errorf("无关键被动了: value=%q err=%v", ids, err)
	}

	// And 幂等：再跑一次返回 0 且数据不变
	if removed2 := retireWxChannels(context.Background()); removed2 != 0 {
		t.Fatalf("二次执行 removed=%d, want 0", removed2)
	}
	if err := db.DB.QueryRow(`SELECT channel_ids, channel_templates FROM notification_subscriptions WHERE user_id=7 AND event_type='sys.daily_report'`).Scan(&ids, &tpls); err != nil {
		t.Fatal(err)
	}
	if ids != "[3]" || tpls != `{"3":"c"}` {
		t.Errorf("幂等执行改写了引用: ids=%q tpls=%q", ids, tpls)
	}
}

func TestRetireWxChannels_toleratesBadJSON(t *testing.T) {
	newRetireTestDB(t)
	if _, err := db.DB.Exec(`INSERT INTO notification_channels (user_id, type, name, target, enabled) VALUES
		(9, 'wx_clawbot', 'wx-bad', '{"receiver":"b@im.wechat"}', 1)`); err != nil {
		t.Fatal(err)
	}
	// Given 一行 channel_ids 是坏 JSON、channel_templates 为空；另一行引用合法
	if _, err := db.DB.Exec(`INSERT INTO notification_subscriptions (user_id, event_type, channel_ids, channel_templates)
		VALUES (9, 'sys.daily_report', 'not-json', '')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`INSERT INTO notification_subscriptions (user_id, event_type, channel_ids, channel_templates)
		VALUES (10, 'cert.failed', '[1]', '{"1":"x"}')`); err != nil {
		t.Fatal(err)
	}

	// When
	removed := retireWxChannels(context.Background())

	// Then 通道行删除、合法行清理、坏 JSON 行原样保留
	if removed != 1 {
		t.Fatalf("removed=%d, want 1", removed)
	}
	var ids, tpls string
	if err := db.DB.QueryRow(`SELECT channel_ids, channel_templates FROM notification_subscriptions WHERE user_id=9`).Scan(&ids, &tpls); err != nil {
		t.Fatal(err)
	}
	if ids != "not-json" || tpls != "" {
		t.Errorf("坏 JSON 行被改写: ids=%q tpls=%q", ids, tpls)
	}
	if err := db.DB.QueryRow(`SELECT channel_ids, channel_templates FROM notification_subscriptions WHERE user_id=10`).Scan(&ids, &tpls); err != nil {
		t.Fatal(err)
	}
	if ids != "[]" || tpls != "{}" {
		t.Errorf("合法引用行清理结果 ids=%q tpls=%q, want [] / {}", ids, tpls)
	}
}
