package handlers

// 配置备份导入保留备份中的 Lazy 内容同步偏好（lazysoft_rule_packs_auto_update /
// lazysoft_ip_feed_auto_update）原值落库：云服务开关关闭只门控运行时云同步执行，
// 不篡改导入的配置开关意图，也不产生强制未生效的误导警告。

import (
	"net/http"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/entitlement"
)

func TestConfigImport_lazyAutoUpdatePrefsKeptOffWhileCloudServicesOff(t *testing.T) {
	h := newBackupTestHandlers(t)
	// 在线节点形态：授权持有云端凭据（token 非空=凭据在场）且云服务开关关闭。
	// 无凭据节点（社区版/离线授权）没有开关概念，保存路径允许写，导入同口径。
	entitlement.SetProvider(&recordingEntitlement{token: "tok-1"})
	t.Cleanup(func() { entitlement.SetProvider(entitledEntitlementForTests{}) })
	// cloud_opt_in 存 lazysoft_crowd_state 表（云服务开关与确认记录）；两项
	// Lazy 偏好存 global_config 同步列。
	if _, err := db.DB.Exec(`UPDATE lazysoft_crowd_state SET cloud_opt_in=0`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`UPDATE global_config SET
		lazysoft_rule_packs_auto_update=0, lazysoft_ip_feed_auto_update=0 WHERE id=1`); err != nil {
		t.Fatal(err)
	}

	backup := []byte(buildBackup(t, backupFixtureOptions{
		FillAll: true,
		Tables:  map[string][]map[string]any{},
		Config: map[string]any{
			"lazysoft_rule_packs_auto_update": true,
			"lazysoft_ip_feed_auto_update":    true,
		},
	}))
	rec := postImportBytes(t, h, backup)
	if rec.Code != http.StatusOK {
		t.Fatalf("导入本身应成功: %d %s", rec.Code, rec.Body.String())
	}
	for _, column := range []string{"lazysoft_rule_packs_auto_update", "lazysoft_ip_feed_auto_update"} {
		var enabled int
		if err := db.DB.QueryRow(`SELECT COALESCE(` + column + `,0) FROM global_config WHERE id=1`).Scan(&enabled); err != nil {
			t.Fatal(err)
		}
		if enabled != 1 {
			t.Fatalf("云服务关闭期间备份里的开启值应原值落库保留意图: %s=%d", column, enabled)
		}
	}
	if strings.Contains(rec.Body.String(), "importLazyAutoUpdateKeptOff") {
		t.Fatalf("云服务关闭不再强制改写开关，不应输出误导警告: %s", rec.Body.String())
	}

	// 对照：同一节点导入携带关闭值的备份 → 照常落库（0），不产生警告。
	backupOff := []byte(buildBackup(t, backupFixtureOptions{
		FillAll: true,
		Tables:  map[string][]map[string]any{},
		Config: map[string]any{
			"lazysoft_rule_packs_auto_update": false,
			"lazysoft_ip_feed_auto_update":    false,
		},
	}))
	recOff := postImportBytes(t, h, backupOff)
	if recOff.Code != http.StatusOK || strings.Contains(recOff.Body.String(), "backup.importLazyAutoUpdateKeptOff") {
		t.Fatalf("关闭值照常落库且无警告: %d %s", recOff.Code, recOff.Body.String())
	}

	// 对照：云服务关闭节点但无云端凭据（社区/离线形态）→ 保存路径允许写，导入照常落库。
	entitlement.SetProvider(&recordingEntitlement{})
	defer func() { entitlement.SetProvider(entitledEntitlementForTests{}) }()
	if _, err := db.DB.Exec(`UPDATE lazysoft_crowd_state SET cloud_opt_in=0`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`UPDATE global_config SET
		lazysoft_rule_packs_auto_update=0, lazysoft_ip_feed_auto_update=0 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	backupNoCred := []byte(buildBackup(t, backupFixtureOptions{
		FillAll: true,
		Tables:  map[string][]map[string]any{},
		Config: map[string]any{
			"lazysoft_rule_packs_auto_update": true,
			"lazysoft_ip_feed_auto_update":    true,
		},
	}))
	recNoCred := postImportBytes(t, h, backupNoCred)
	if recNoCred.Code != http.StatusOK || strings.Contains(recNoCred.Body.String(), "backup.importLazyAutoUpdateKeptOff") {
		t.Fatalf("无凭据节点没有开关概念，开启值应照常落库: %d %s", recNoCred.Code, recNoCred.Body.String())
	}
	for _, column := range []string{"lazysoft_rule_packs_auto_update", "lazysoft_ip_feed_auto_update"} {
		var enabled int
		if err := db.DB.QueryRow(`SELECT COALESCE(` + column + `,0) FROM global_config WHERE id=1`).Scan(&enabled); err != nil {
			t.Fatal(err)
		}
		if enabled != 1 {
			t.Fatalf("无凭据节点开启值应落库: %s=%d", column, enabled)
		}
	}
}
