package handlers

// 云服务开关请求必须显式携带 enabled 选择：缺字段或 null 不得被解释成「显式关闭」
// ——那会级联关闭云备份、威胁数据共享与两类自动更新，而调用方可能只是键名漂移
// 或发了部分更新。显式 true / false 的两条路径行为不变。

import (
	"net/http"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/services"
)

func TestLicenseCloudOptIn_missingChoiceIsRejectedNotWithdrawn(t *testing.T) {
	router, _, rec := setupLicenseTest(t)
	rec.token = "tok-1"
	if err := services.ConsentCloudOptIn(services.CloudConsentTextVersion, "zh-CN"); err != nil {
		t.Fatal(err)
	}
	// 云服务开启的同时，依赖它的云备份也开着：一次误关闭会被级联收拢。
	if _, err := db.DB.Exec(`UPDATE global_config SET cloud_backup_enabled=1 WHERE id=1`); err != nil {
		t.Fatal(err)
	}

	// When/Then: 缺字段与 null 都是「没有给出选择」，必须 400 稳定键，且不得改动任何开关。
	for name, body := range map[string]string{
		"空对象":  `{}`,
		"null": `{"enabled":null}`,
	} {
		code, _, message := licenseCall(t, router, http.MethodPut, "/api/v1/license/cloud-opt-in", body)
		if code != http.StatusBadRequest || message[0] != "common.invalidRequestParams" {
			t.Fatalf("%s: 缺失选择应 400 common.invalidRequestParams: %d %v", name, code, message)
		}
	}
	var optIn int
	if err := db.DB.QueryRow(`SELECT COALESCE(cloud_opt_in,0) FROM lazysoft_crowd_state WHERE id=1`).Scan(&optIn); err != nil {
		t.Fatal(err)
	}
	if optIn != 1 {
		t.Fatalf("缺失选择不得关闭云服务: cloud_opt_in=%d", optIn)
	}
	var backupEnabled int
	if err := db.DB.QueryRow(`SELECT COALESCE(cloud_backup_enabled,0) FROM global_config WHERE id=1`).Scan(&backupEnabled); err != nil {
		t.Fatal(err)
	}
	if backupEnabled != 1 {
		t.Fatalf("缺失选择不得级联关闭云备份: cloud_backup_enabled=%d", backupEnabled)
	}

	// 显式 false：照常关闭并级联（既有行为不变）。
	if code, _, message := licenseCall(t, router, http.MethodPut, "/api/v1/license/cloud-opt-in", `{"enabled":false}`); code != http.StatusOK {
		t.Fatalf("显式关闭应 200: %d %v", code, message)
	}
	if err := db.DB.QueryRow(`SELECT COALESCE(cloud_opt_in,0) FROM lazysoft_crowd_state WHERE id=1`).Scan(&optIn); err != nil {
		t.Fatal(err)
	}
	if optIn != 0 {
		t.Fatalf("显式关闭应落库: cloud_opt_in=%d", optIn)
	}

	// 显式 true：照常开启（携带当前文本版本）。
	body := `{"enabled":true,"consent_version":"` + services.CloudConsentTextVersion + `","locale":"zh-CN"}`
	if code, _, message := licenseCall(t, router, http.MethodPut, "/api/v1/license/cloud-opt-in", body); code != http.StatusOK {
		t.Fatalf("显式开启应 200: %d %v", code, message)
	}
	if err := db.DB.QueryRow(`SELECT COALESCE(cloud_opt_in,0) FROM lazysoft_crowd_state WHERE id=1`).Scan(&optIn); err != nil {
		t.Fatal(err)
	}
	if optIn != 1 {
		t.Fatalf("显式开启应落库: cloud_opt_in=%d", optIn)
	}
}
