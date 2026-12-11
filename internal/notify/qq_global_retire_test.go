package notify

// 全局 QQ 凭据退役（2026-12-08 用户裁定：没有全局概念——通道都是用户自己绑定
// 的，每个常驻任务处理对应类型的全部机器人）：
//   - 入站枚举只扫 用户通道凭据 ∪ 活跃绑定会话待钉凭据，全局键（notify.qq_appid /
//     notify.qq_secret）不再参与枚举；
//   - 扫码绑定不再落全局（待钉凭据 → 保存通道时钉进本人通道）；
//   - 启动迁移在 pinLegacyQQChannels 钉完存量后删除全局两键（幂等）。

import (
	"testing"

	"lazy-balancer-v2/internal/db"
)

func TestQQEnumerateBots_ignoresGlobalKeys(t *testing.T) {
	newNotifyConnectorDB(t)
	// 只有全局键、无任何通道与绑定会话 → 枚举必须为空（全局凭据退役）。
	// qq_secret 是加密键：经 SetSettings 落库（真实存量形态=密文）。
	if err := SetSettings(map[string]string{"notify.qq_appid": "APP_GLOBAL", "notify.qq_secret": "SEC_GLOBAL"}); err != nil {
		t.Fatal(err)
	}
	bots, err := qqEnumerateBots()
	if err != nil {
		t.Fatalf("枚举不应读失败: %v", err)
	}
	if len(bots) != 0 {
		t.Fatalf("全局键不得参与入站枚举，实际 %d 个: %+v", len(bots), bots)
	}
}

func TestQQGlobalKeysRetired_migration(t *testing.T) {
	newNotifyConnectorDB(t)
	if _, err := db.DB.Exec(`INSERT OR REPLACE INTO notify_settings(key,value) VALUES('notify.qq_appid','APP_OLD'),('notify.qq_secret','enc:OLD'),('notify.smtp_host','smtp.example.com')`); err != nil {
		t.Fatal(err)
	}
	if n := retireQQGlobalCredentials(); n != 2 {
		t.Fatalf("退役删除数=%d, want 2", n)
	}
	var n int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM notify_settings WHERE key IN ('notify.qq_appid','notify.qq_secret')`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("全局键未删除（n=%d err=%v）", n, err)
	}
	// 无关键保留
	var smtpHost string
	if err := db.DB.QueryRow(`SELECT value FROM notify_settings WHERE key='notify.smtp_host'`).Scan(&smtpHost); err != nil || smtpHost != "smtp.example.com" {
		t.Fatalf("无关键被误删（host=%q err=%v）", smtpHost, err)
	}
	// 幂等：再次执行 0
	if n := retireQQGlobalCredentials(); n != 0 {
		t.Fatalf("幂等执行应返回 0, got %d", n)
	}
}
