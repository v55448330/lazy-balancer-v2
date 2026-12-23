package handlers

// 逐源自动更新偏好是管理员持久化偏好，随配置备份迁移：导出必须携带两项开关，
// 还原到新实例后保持用户选择——「明确关闭后必须保持关闭」，不得恢复默认开启
// 而重新同步用户已关闭的内容源。

import (
	"encoding/json"
	"net/http"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/services"
)

// Given 主节点已关闭规则库自动更新（地址库保持开启）。When 导出配置备份，
// 把本节点偏好复位成新实例默认（模拟迁移接管），再导入备份。Then 两项偏好
// 按备份恢复（关/开各一项）。
func TestConfigBackup_lazySoftAutoUpdatePrefsSurviveRestore(t *testing.T) {
	h := newBackupTestHandlers(t)
	g := newBackupSectionRouter(h)
	// 导出门禁拒绝 users 空表（导入将清空全部账户）：播种一名本地管理员
	// 让真实导出→导入链路可执行。
	if _, err := db.DB.Exec(`INSERT INTO users (id,username,password_hash,role,is_enabled,password_version) VALUES (1,'current-admin','hash','admin',1,7)`); err != nil {
		t.Fatal(err)
	}
	if err := services.SetManagedDefenseAutoUpdate("rule_packs", false); err != nil {
		t.Fatal(err)
	}

	// When 导出。
	rec := getRequest(t, g, "/config/export")
	if rec.Code != http.StatusOK {
		t.Fatalf("export: %d %s", rec.Code, rec.Body.String())
	}
	backupBytes := unpackExportBody(t, rec.Body.Bytes())
	var backup configBackup
	if err := json.Unmarshal(backupBytes, &backup); err != nil {
		t.Fatalf("decode export: %v", err)
	}
	if _, ok := backup.Config["lazysoft_rule_packs_auto_update"]; !ok {
		t.Fatal("导出必须携带 lazysoft_rule_packs_auto_update（偏好随配置备份迁移）")
	}
	if _, ok := backup.Config["lazysoft_ip_feed_auto_update"]; !ok {
		t.Fatal("导出必须携带 lazysoft_ip_feed_auto_update（偏好随配置备份迁移）")
	}

	// And 模拟新实例：偏好回到默认开启（真实迁移=目标节点从未见过用户选择；
	// 新旧两种存储位都按默认复位，用例在迁移前后两种实现下都可执行）。
	if _, err := db.DB.Exec(`UPDATE global_config SET lazysoft_rule_packs_auto_update=1, lazysoft_ip_feed_auto_update=1 WHERE id=1`); err != nil {
		if _, legacyErr := db.DB.Exec(`UPDATE lazysoft_ip_feed SET rule_packs_auto_update=1, ip_feed_auto_update=1 WHERE id=1`); legacyErr != nil {
			t.Fatalf("复位偏好失败: %v / %v", err, legacyErr)
		}
	}

	// Then 导入恢复用户选择。
	if rec := postJSONImport(t, g, string(backupBytes)); rec.Code != http.StatusOK {
		t.Fatalf("import: %d body=%s", rec.Code, rec.Body.String())
	}
	status := services.ManagedDefenseStatus()
	if !status.RulePacks.AutoUpdateKnown || !status.IPFeed.AutoUpdateKnown {
		t.Fatalf("还原后偏好必须可读: %+v", status)
	}
	if status.RulePacks.AutoUpdate || !status.IPFeed.AutoUpdate {
		t.Fatalf("还原后偏好应为（规则库=false，地址库=true），实际 (%t,%t)——明确关闭后必须保持关闭",
			status.RulePacks.AutoUpdate, status.IPFeed.AutoUpdate)
	}
}
