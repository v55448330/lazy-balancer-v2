package handlers

import (
	"net/http"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/entitlement"
	"lazy-balancer-v2/internal/services"
)

// Given 持有云端凭据但云服务开关已关闭的节点，本地两项专业版库自动更新开关当前为关。
// When 导入一份 lazysoft_rule_packs_auto_update / lazysoft_ip_feed_auto_update 均为 true 的配置备份。
// Then 备份里原本开启的自动更新意图照常落库为开启（云服务关闭只暂停云同步执行、不抹掉开关），且不输出丢弃开关/要求先开云服务的误导警告。
func TestImportConfigBackup_ProAutoUpdateSurvivesCloudServicesOff(t *testing.T) {
	t.Run("cloud_off_keeps_backup_enabled_values_and_no_drop_warning", func(t *testing.T) {
		// Given
		h := newBackupTestHandlers(t)
		entitlement.SetProvider(&recordingEntitlement{token: "tok-1"})
		t.Cleanup(func() { entitlement.SetProvider(entitledEntitlementForTests{}) })
		if _, err := db.DB.Exec(`UPDATE lazysoft_crowd_state SET cloud_opt_in=0`); err != nil {
			t.Fatal(err)
		}
		if _, err := db.DB.Exec(`UPDATE global_config SET lazysoft_rule_packs_auto_update=0, lazysoft_ip_feed_auto_update=0 WHERE id=1`); err != nil {
			t.Fatal(err)
		}
		if services.CloudServicesUsable() {
			t.Fatal("前置条件不成立：云服务开关应为关闭状态")
		}
		backup := []byte(buildBackup(t, backupFixtureOptions{
			FillAll: true,
			Tables:  map[string][]map[string]any{},
			Config: map[string]any{
				"lazysoft_rule_packs_auto_update": true,
				"lazysoft_ip_feed_auto_update":    true,
			},
		}))

		// When
		rec := postImportBytes(t, h, backup)

		// Then
		if rec.Code != http.StatusOK {
			t.Fatalf("导入应成功: code=%d body=%s", rec.Code, rec.Body.String())
		}
		if services.CloudServicesUsable() {
			t.Fatal("导入不得顺带改变节点的云服务总开关状态（云服务仍应关闭）")
		}
		for _, column := range []string{"lazysoft_rule_packs_auto_update", "lazysoft_ip_feed_auto_update"} {
			var enabled int
			if err := db.DB.QueryRow(`SELECT COALESCE(` + column + `,0) FROM global_config WHERE id=1`).Scan(&enabled); err != nil {
				t.Fatal(err)
			}
			if enabled != 1 {
				t.Errorf("云服务关闭不应强制丢弃备份的自动更新开启意图: %s=%d，期望 1", column, enabled)
			}
		}
		body := rec.Body.String()
		if strings.Contains(body, "importLazyAutoUpdateKeptOff") || strings.Contains(body, "重新开启云服务") {
			t.Errorf("不应输出「自动更新未生效/重新开启云服务后再打开」类误导警告: %s", body)
		}
	})

	t.Run("backup_disabled_values_still_import_as_off", func(t *testing.T) {
		// Given：云服务关闭，本地当前为开，对照备份里的关闭值仍应照常落库。
		h := newBackupTestHandlers(t)
		entitlement.SetProvider(&recordingEntitlement{token: "tok-1"})
		t.Cleanup(func() { entitlement.SetProvider(entitledEntitlementForTests{}) })
		if _, err := db.DB.Exec(`UPDATE lazysoft_crowd_state SET cloud_opt_in=0`); err != nil {
			t.Fatal(err)
		}
		if _, err := db.DB.Exec(`UPDATE global_config SET lazysoft_rule_packs_auto_update=1, lazysoft_ip_feed_auto_update=1 WHERE id=1`); err != nil {
			t.Fatal(err)
		}
		backup := []byte(buildBackup(t, backupFixtureOptions{
			FillAll: true,
			Tables:  map[string][]map[string]any{},
			Config: map[string]any{
				"lazysoft_rule_packs_auto_update": false,
				"lazysoft_ip_feed_auto_update":    false,
			},
		}))

		// When
		rec := postImportBytes(t, h, backup)

		// Then
		if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "importLazyAutoUpdateKeptOff") {
			t.Fatalf("导入关闭值应成功且无丢弃警告: code=%d body=%s", rec.Code, rec.Body.String())
		}
		for _, column := range []string{"lazysoft_rule_packs_auto_update", "lazysoft_ip_feed_auto_update"} {
			var enabled int
			if err := db.DB.QueryRow(`SELECT COALESCE(` + column + `,0) FROM global_config WHERE id=1`).Scan(&enabled); err != nil {
				t.Fatal(err)
			}
			if enabled != 0 {
				t.Fatalf("备份关闭值应落库为 0: %s=%d", column, enabled)
			}
		}
	})
}
