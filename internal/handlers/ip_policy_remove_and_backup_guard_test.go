package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/services"
)

func ipListStoredValues(t *testing.T, listID int64) []string {
	t.Helper()
	var raw string
	if err := db.DB.QueryRow(`SELECT COALESCE(entries,'[]') FROM security_ip_lists WHERE id=?`, listID).Scan(&raw); err != nil {
		t.Fatalf("read ip list entries: %v", err)
	}
	var rows []struct {
		Value string `json:"value"`
	}
	if err := json.Unmarshal([]byte(raw), &rows); err != nil {
		t.Fatalf("unmarshal entries %s: %v", raw, err)
	}
	out := make([]string, 0, len(rows))
	for _, row := range rows {
		out = append(out, row.Value)
	}
	return out
}

func hasIPAddrValue(values []string, want string) bool {
	wantAddr, err := netip.ParseAddr(want)
	if err != nil {
		return false
	}
	for _, v := range values {
		if addr, err := netip.ParseAddr(v); err == nil && addr == wantAddr {
			return true
		}
	}
	return false
}

func TestRemoveIPFromList_matchesIPv6RegardlessOfHexCase(t *testing.T) {
	cases := []struct {
		name   string
		stored string
		remove string
	}{
		{name: "stored_upper_remove_lower", stored: "2001:DB8::ABCD", remove: "2001:db8::abcd"},
		{name: "stored_lower_remove_upper", stored: "2001:db8::abcd", remove: "2001:DB8::ABCD"},
		{name: "stored_mixed_remove_lower", stored: "2001:Db8::AbCd", remove: "2001:db8::abcd"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			setupSecurityPolicyTestDB(t)
			router := ipRemoveRouter(t)
			id := seedIPListRow(t, "v6-remove-list",
				`[{"value":"`+tc.stored+`"},{"value":"2001:db8::99"},{"value":"203.0.113.7"}]`)

			rec := postRemove(t, router, fmt.Sprintf("/security/ip-lists/%d/remove-ip", id), map[string]any{"value": tc.remove})
			if rec.Code != http.StatusOK {
				t.Fatalf("remove status=%d body=%s, want 200", rec.Code, rec.Body.String())
			}
			parsed := decodeRemove(t, rec)
			remaining := ipListStoredValues(t, id)
			if !parsed.Data.Removed {
				t.Errorf("remove removed=false for %q stored as %q; want removed=true (语义同一 IPv6 地址应可移除), entries=%v", tc.remove, tc.stored, remaining)
			}
			if hasIPAddrValue(remaining, "2001:db8::abcd") {
				t.Errorf("移除后地址列表仍包含目标 IPv6 %s: %v", tc.remove, remaining)
			}
			if !hasIPAddrValue(remaining, "2001:db8::99") || !hasIPAddrValue(remaining, "203.0.113.7") {
				t.Errorf("非目标条目未保留: %v", remaining)
			}
		})
	}
}

func TestRemoveIPFromList_exactIPv6RemovalStillWorks(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	router := ipRemoveRouter(t)
	id := seedIPListRow(t, "v6-exact-list", `[{"value":"2001:db8::abcd"},{"value":"203.0.113.7"}]`)

	rec := postRemove(t, router, fmt.Sprintf("/security/ip-lists/%d/remove-ip", id), map[string]any{"value": "2001:db8::abcd"})
	if rec.Code != http.StatusOK || !decodeRemove(t, rec).Data.Removed {
		t.Fatalf("exact remove got status=%d body=%s", rec.Code, rec.Body.String())
	}
	remaining := ipListStoredValues(t, id)
	if hasIPAddrValue(remaining, "2001:db8::abcd") || !hasIPAddrValue(remaining, "203.0.113.7") {
		t.Fatalf("exact remove remaining=%v, want only 203.0.113.7", remaining)
	}
}

const v1BackupWithRuleJSON = `{
	"proxy_config":{"config":[{"pk":1,"fields":{"proxy_name":"v1-import-rule","protocol":true,"listen":8443,"server_name":"v1preview.example.test","status":true,"upstream_list":[1]}}]},
	"upstream_config":{"config":[{"pk":1,"fields":{"status":true,"address":"127.0.0.1","port":9000,"weight":100}}]}
}`

func seedExistingPolicyBindings(t *testing.T) {
	t.Helper()
	if _, err := db.DB.Exec(`INSERT INTO lb_rules (caddy_id, name, protocol, domain, listen_port, enabled) VALUES
		('lb_bound_a', 'bound-a', 'http', 'bound-a.example.test', 18091, 1),
		('lb_bound_b', 'bound-b', 'http', 'bound-b.example.test', 18092, 1);
		INSERT INTO security_policy_bindings (rule_caddy_id, policy_id) VALUES ('lb_bound_a', 11), ('lb_bound_b', 12)`); err != nil {
		t.Fatalf("seed policy bindings: %v", err)
	}
}

func TestValidateConfigImport_v1PreviewWarnsPolicyBindingsUnbound(t *testing.T) {
	h := newBackupTestHandlers(t)
	seedExistingPolicyBindings(t)

	rec := postImportShared(t, h.ValidateConfigImport, "/config/import/validate", v1BackupWithRuleJSON)
	if rec.Code != http.StatusOK {
		t.Fatalf("preview status=%d body=%s, want 200", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data importValidateResponse `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode preview: %v", err)
	}
	data := envelope.Data
	if !data.Valid || data.Type != "v1" {
		t.Fatalf("preview valid=%v type=%q err=%q, want valid v1", data.Valid, data.Type, data.Error)
	}

	expectedBindingWarning := importWarn("backup.importV1PolicyBindingsCleared", 2).render()
	found := false
	for _, w := range data.Warnings {
		if w == expectedBindingWarning ||
			(strings.Contains(w, "策略绑定") && (strings.Contains(w, "解除") || strings.Contains(w, "解绑") || strings.Contains(w, "不恢复") || strings.Contains(w, "清空"))) {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("V1 预览 warnings 未披露导入会解除现有 2 条安全策略绑定（与界面「其他数据不受影响/导入策略绑定」承诺相悖）: warnings=%q", data.Warnings)
	}
	var count int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_policy_bindings`).Scan(&count); err != nil || count != 2 {
		t.Fatalf("预览不得改动库内策略绑定: count=%d err=%v", count, err)
	}
}

func TestValidateConfigImport_v1PreviewNoBindingsNoWarningControl(t *testing.T) {
	h := newBackupTestHandlers(t)
	rec := postImportShared(t, h.ValidateConfigImport, "/config/import/validate", v1BackupWithRuleJSON)
	if rec.Code != http.StatusOK {
		t.Fatalf("preview status=%d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data importValidateResponse `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	if !envelope.Data.Valid {
		t.Fatalf("valid v1 preview invalid: %+v", envelope.Data)
	}
	for _, w := range envelope.Data.Warnings {
		if strings.Contains(w, "策略绑定") && strings.Contains(w, "解除") {
			t.Fatalf("库内无策略绑定时预览不应出现解绑预警: %s", w)
		}
	}
}

func TestImportCloudBackupPlanFields_rejectsInvalidValues(t *testing.T) {
	cases := []struct {
		field  string
		badVal any
	}{
		{field: "cloud_backup_keep", badVal: "abc"},
		{field: "cloud_backup_keep", badVal: 1.5},
		{field: "cloud_backup_day", badVal: 1.5},
		{field: "cloud_backup_day", badVal: "abc"},
		{field: "cloud_backup_day", badVal: -3},
		{field: "cloud_backup_sections", badVal: "[]"},
		{field: "cloud_backup_sections", badVal: "not-json"},
		{field: "cloud_backup_time", badVal: "25:00"},
		{field: "cloud_backup_time", badVal: "12:60"},
		{field: "cloud_backup_frequency", badVal: "hourly"},
		{field: "cloud_backup_frequency", badVal: 123.5},
	}
	seenFields := map[string]bool{}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.field, func(t *testing.T) {
			h := newBackupTestHandlers(t)
			if _, err := db.DB.Exec(`UPDATE global_config SET cloud_backup_enabled=0, cloud_backup_frequency='daily', cloud_backup_time='03:15', cloud_backup_day=2, cloud_backup_keep=7, cloud_backup_sections='["rules"]' WHERE id=1`); err != nil {
				t.Fatal(err)
			}
			body := legacyBackupJSON(t, nil, map[string]any{tc.field: tc.badVal}, nil)
			preview := validateResponseShared(t, h, body)
			if preview.Valid {
				t.Errorf("cloud_backup 计划字段 %s 非法值 %#v 预览应判 invalid", tc.field, tc.badVal)
			}
			rec := importBackupShared(h, t, body)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("cloud_backup 计划字段 %s 非法值 %#v 导入 status=%d body=%s, want 400", tc.field, tc.badVal, rec.Code, rec.Body.String())
			}
			var resp struct {
				MessageKey string `json:"message_key"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
				t.Fatalf("decode error envelope: %v", err)
			}
			if resp.MessageKey == "" || resp.MessageKey == "common.serverInternalError" {
				t.Errorf("导入拒绝必须返回稳定业务 message_key，实际 %q", resp.MessageKey)
			}
			var keepVal any
			if err := db.DB.QueryRow(`SELECT cloud_backup_keep FROM global_config WHERE id=1`).Scan(&keepVal); err != nil {
				t.Fatalf("read live cloud_backup_keep: %v", err)
			}
			if fmt.Sprint(keepVal) != "7" {
				t.Errorf("被拒绝的导入改动了原有合法计划值 cloud_backup_keep: got %v, want 7", keepVal)
			}
		})
		seenFields[tc.field] = true
	}
	for _, f := range []string{"cloud_backup_keep", "cloud_backup_day", "cloud_backup_sections", "cloud_backup_time", "cloud_backup_frequency"} {
		if !seenFields[f] {
			t.Fatalf("字段未覆盖: %s", f)
		}
	}
}

func TestImportCloudBackupPlanFields_acceptsValidPlan(t *testing.T) {
	h := newBackupTestHandlers(t)
	cfg := map[string]any{
		"cloud_backup_frequency": "weekly",
		"cloud_backup_time":      "04:30",
		"cloud_backup_day":       3,
		"cloud_backup_keep":      12,
		"cloud_backup_sections":  `["rules","security"]`,
	}
	body := legacyBackupJSON(t, nil, cfg, nil)
	if preview := validateResponseShared(t, h, body); !preview.Valid {
		t.Fatalf("合法云备份计划预览应通过: %+v", preview)
	}
	if rec := importBackupShared(h, t, body); rec.Code != http.StatusOK {
		t.Fatalf("合法云备份计划导入 status=%d body=%s, want 200", rec.Code, rec.Body.String())
	}
	_, plan, err := services.CloudBackupSettings()
	if err != nil {
		t.Fatalf("导入后 CloudBackupSettings 读取失败: %v", err)
	}
	if plan.Frequency != "weekly" || plan.Time != "04:30" || plan.Day != 3 || plan.Keep != 12 {
		t.Fatalf("导入计划值不符: %+v", plan)
	}
	if got := cloudBackupSectionsForView(plan.Sections); len(got) != 2 {
		t.Fatalf("导入计划分类不符: %v", got)
	}
}

func cloudFetchAttempt(t *testing.T, path string, cloudStatus int, cloudBody string) (int, []string) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	router, h, rec := setupLicenseTest(t)
	rec.token = "tok-1"
	if err := services.ConsentCloudOptIn(services.CloudConsentTextVersion, "zh-CN"); err != nil {
		t.Fatalf("cloud opt in: %v", err)
	}
	router.POST("/api/v1/settings/cloud-backup/download", h.CloudBackupDownload)
	router.POST("/api/v1/settings/cloud-backup/restore/preview", h.CloudBackupRestorePreview)

	cloud := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(cloudStatus)
		_, _ = w.Write([]byte(cloudBody))
	}))
	t.Cleanup(cloud.Close)
	services.ConfigureLazySoftCloud(cloud.URL, "")
	t.Cleanup(func() { services.ConfigureLazySoftCloud("", "") })
	services.SetCloudBackupDataDir(t.TempDir())
	t.Cleanup(func() { services.SetCloudBackupDataDir("") })

	code, _, msg := licenseCall(t, router, http.MethodPost, path, `{"backup_id":"bk-other","recovery_key":"cross-node-recovery-key"}`)
	return code, msg
}

func TestCloudBackupFetch_ticketInvalidReturnsBusinessStatusAndKey(t *testing.T) {
	cases := []struct {
		name string
		path string
	}{
		{name: "download", path: "/api/v1/settings/cloud-backup/download"},
		{name: "restore_preview", path: "/api/v1/settings/cloud-backup/restore/preview"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, msg := cloudFetchAttempt(t, tc.path, http.StatusForbidden,
				`{"error":{"code":"restore_ticket_invalid","message":"restore ticket required or invalid"}}`)
			if code != http.StatusBadRequest && code != http.StatusForbidden {
				t.Errorf("云端 403 restore_ticket_invalid（缺恢复票/票据前置条件）不应误报为云端连接/取回故障 502：got status=%d message=%v, want 400 或 403", code, msg)
			}
			if len(msg) == 0 || msg[0] != "cloudbackup.restoreTicketRequired" {
				t.Errorf("message_key 应指向稳定业务键 cloudbackup.restoreTicketRequired，实际 %v", msg)
			}
		})
	}
}

func TestCloudBackupFetch_cloud503StillReturns502Control(t *testing.T) {
	code, msg := cloudFetchAttempt(t, "/api/v1/settings/cloud-backup/download", http.StatusServiceUnavailable,
		`{"error":{"code":"cloud_down","message":"cloud temporarily unavailable"}}`)
	if code != http.StatusBadGateway || len(msg) == 0 || msg[0] != "license.cloudUnreachable" {
		t.Fatalf("云端 503 应维持 502 license.cloudUnreachable，实际 status=%d msg=%v", code, msg)
	}
}
