package handlers

// 配置备份导入与云备份保存走同一道门：当前节点不满足云备份条件（云服务关闭、
// 授权不含云端能力或没有节点凭据）时，备份携带的开启值不得落库——否则授权恢复
// 后云备份会自行开始，而这次导入从未经过保存路径的授权门。

import (
	"net/http"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/services"
)

func TestConfigImport_cloudBackupSwitchBlockedWhileCloudBackupUnavailable(t *testing.T) {
	h := newBackupTestHandlers(t)
	useCommunityEntitlement(t)

	if _, err := db.DB.Exec(`UPDATE global_config SET cloud_backup_enabled=0 WHERE id=1`); err != nil {
		t.Fatal(err)
	}

	// Given: 社区版导入携带云备份开启值的备份 → 导入本身成功，但开启值不落库，
	// 并给出结构化警告说明云备份未随备份启用。
	backup := []byte(buildBackup(t, backupFixtureOptions{
		FillAll: true,
		Tables:  map[string][]map[string]any{},
		Config:  map[string]any{"cloud_backup_enabled": true},
	}))
	rec := postImportBytes(t, h, backup)
	if rec.Code != http.StatusOK {
		t.Fatalf("导入本身应成功: %d %s", rec.Code, rec.Body.String())
	}
	var enabled int
	if err := db.DB.QueryRow(`SELECT COALESCE(cloud_backup_enabled,0) FROM global_config WHERE id=1`).Scan(&enabled); err != nil {
		t.Fatal(err)
	}
	if enabled != 0 {
		t.Fatalf("未满足云备份条件时，备份里的开启值不得落库: cloud_backup_enabled=%d", enabled)
	}
	if !strings.Contains(rec.Body.String(), "backup.importCloudBackupKeptOff") {
		t.Fatalf("应携带结构化警告键 backup.importCloudBackupKeptOff: %s", rec.Body.String())
	}

	// When: 同一节点导入携带关闭值的备份 → Then: 照常落库，不产生多余警告。
	backupOff := []byte(buildBackup(t, backupFixtureOptions{
		FillAll: true,
		Tables:  map[string][]map[string]any{},
		Config:  map[string]any{"cloud_backup_enabled": false},
	}))
	rec = postImportBytes(t, h, backupOff)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "backup.importCloudBackupKeptOff") {
		t.Fatalf("关闭值不得触发云备份警告: %d %s", rec.Code, rec.Body.String())
	}
}

func TestConfigImport_cloudBackupSwitchAppliesWhileLicensed(t *testing.T) {
	_, h, rec := setupLicenseTest(t)
	rec.token = "tok-1"
	// 授权与云服务齐备：备份里的开启值照常落库（与保存路径同一道门只拦不可用态）。
	if err := services.ConsentCloudOptIn(services.CloudConsentTextVersion, "zh-CN"); err != nil {
		t.Fatal(err)
	}

	backup := []byte(buildBackup(t, backupFixtureOptions{
		FillAll: true,
		Tables:  map[string][]map[string]any{},
		Config:  map[string]any{"cloud_backup_enabled": true},
	}))
	importRec := postImportBytes(t, h, backup)
	if importRec.Code != http.StatusOK {
		t.Fatalf("导入应成功: %d %s", importRec.Code, importRec.Body.String())
	}
	if importRec.Body.String() == "" || strings.Contains(importRec.Body.String(), "backup.importCloudBackupKeptOff") {
		t.Fatalf("可用态导入不得携带云备份警告: %s", importRec.Body.String())
	}
	var enabled int
	if err := db.DB.QueryRow(`SELECT COALESCE(cloud_backup_enabled,0) FROM global_config WHERE id=1`).Scan(&enabled); err != nil {
		t.Fatal(err)
	}
	if enabled != 1 {
		t.Fatalf("云备份可用时备份里的开启值应照常落库: cloud_backup_enabled=%d", enabled)
	}
}
