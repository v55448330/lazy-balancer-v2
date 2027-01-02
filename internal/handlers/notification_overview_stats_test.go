package handlers

// 通知概览统计口径：管理员「活跃规则」= 启用中的规则卡数（与用户视角「规则页里
// 启用的规则卡」同一语义）——事件组卡=组内存在启用订阅行；日报卡=日报启用
// （无配置行=默认启用）。订阅表行数不是规则数：停用行、承载模板的物化行都占行，
// 而只靠默认订阅收通知的零行用户却一行不占。口径=配置态：停用账号的规则卡照常计入
//（与其规则页一致），投递是否暂停由停用确认文案与投递记录原因表达。

import (
	"net/http"
	"testing"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/db"
)

// adminOverviewRulesStat 读管理员概览的 stats.rules。
func adminOverviewRulesStat(t *testing.T, r *gin.Engine, path string) float64 {
	t.Helper()
	status, out := doNotifyRequest(t, r, http.MethodGet, path, "")
	if status != http.StatusOK {
		t.Fatalf("overview status=%d body=%v", status, out)
	}
	data, _ := out["data"].(map[string]any)
	stats, _ := data["stats"].(map[string]any)
	v, _ := stats["rules"].(float64)
	return v
}

// enabledRulesCountFromAPI 直接按规则聚合接口 enabled=true 卡片数计数（与规则页口径同源）。
func enabledRulesCountFromAPI(t *testing.T, r *gin.Engine) int {
	t.Helper()
	status, out := doNotifyRequest(t, r, http.MethodGet, "/notification/rules", "")
	if status != http.StatusOK {
		t.Fatalf("GET /notification/rules status=%d body=%v", status, out)
	}
	data, _ := out["data"].(map[string]any)
	rules, _ := data["rules"].([]any)
	n := 0
	for _, raw := range rules {
		m, _ := raw.(map[string]any)
		if en, _ := m["enabled"].(bool); en {
			n++
		}
	}
	return n
}

func TestAdminNotificationOverview_rulesCountsEnabledRuleCards(t *testing.T) {
	withIsolatedGlobal(t)
	h := newBackupTestHandlers(t)
	admin := newRulesTestRouter(h, 1, "admin")
	user7 := newRulesTestRouter(h, 7, "user")
	if _, err := db.DB.Exec(`INSERT OR REPLACE INTO users (id, username, password_hash, role) VALUES (7, 'u7', 'x', 'user')`); err != nil {
		t.Fatalf("seed user 7: %v", err)
	}
	seedNotifyChannelForRule(t, 72, 7)
	gid := certGroupID(t)

	// 启用证书组：概览 stats.rules 与规则页 enabled=true 卡片数严格一致。
	postRuleChange(t, user7, "/notification/rules/"+gid, `{"events":["cert.failed","cert.expiry_warning","cert.issued"],"channel_ids":[72]}`)
	withCertAPI := enabledRulesCountFromAPI(t, user7)
	if got := adminOverviewRulesStat(t, admin, "/notification/admin/overview?user_id=7"); got != float64(withCertAPI) {
		t.Fatalf("启用证书组后 stats.rules=%v, want %d（与 GET /notification/rules enabled=true 卡片数一致）", got, withCertAPI)
	}

	// 关掉整组（行保留为 enabled=0 停用行）：该组不再计入，其余卡片数不变。
	postRuleChange(t, user7, "/notification/rules/"+gid, `{"enabled":false}`)
	afterOffAPI := enabledRulesCountFromAPI(t, user7)
	if withCertAPI-afterOffAPI != 1 {
		t.Fatalf("关闭证书组前后规则页启用卡数差=%d, want 1", withCertAPI-afterOffAPI)
	}
	if got := adminOverviewRulesStat(t, admin, "/notification/admin/overview?user_id=7"); got != float64(afterOffAPI) {
		t.Fatalf("关闭证书组后 stats.rules=%v, want %d（显式停用行不得被当作零行默认组计入）", got, afterOffAPI)
	}

	// 零订阅行用户：规则页默认订阅组呈启用态，概览必须计入这些默认启用组卡。
	if _, err := db.DB.Exec(`INSERT OR REPLACE INTO users (id, username, password_hash, role) VALUES (8, 'u8', 'x', 'user')`); err != nil {
		t.Fatalf("seed user 8: %v", err)
	}
	seedNotifyChannelForRule(t, 82, 8)
	want8 := enabledRulesCountFromAPI(t, newRulesTestRouter(h, 8, "user"))
	if want8 <= 1 {
		t.Fatalf("前提失效：零行用户规则页启用卡片数=%d，应大于 1（含目录默认订阅启用组卡）", want8)
	}
	if got := adminOverviewRulesStat(t, admin, "/notification/admin/overview?user_id=8"); got != float64(want8) {
		t.Fatalf("零行用户 stats.rules=%v, want %d（与规则页启用卡片数一致）", got, want8)
	}

	// 全平台口径：users 表各账号规则页启用卡片数之和。
	postRuleChange(t, user7, "/notification/rules/"+gid, `{"enabled":true}`)
	urows, err := db.DB.Query(`SELECT id FROM users`)
	if err != nil {
		t.Fatalf("query users: %v", err)
	}
	var uids []int64
	for urows.Next() {
		var id int64
		if urows.Scan(&id) == nil {
			uids = append(uids, id)
		}
	}
	urows.Close()
	wantAll := 0
	for _, id := range uids {
		wantAll += enabledRulesCountFromAPI(t, newRulesTestRouter(h, id, "user"))
	}
	if got := adminOverviewRulesStat(t, admin, "/notification/admin/overview"); got != float64(wantAll) {
		t.Fatalf("全平台 stats.rules=%v, want %d（各账号规则页启用卡数之和）", got, wantAll)
	}
	if _, err := db.DB.Exec(`UPDATE users SET is_enabled=0 WHERE id=7`); err != nil {
		t.Fatalf("disable user 7: %v", err)
	}
	want7Disabled := enabledRulesCountFromAPI(t, user7)
	if got := adminOverviewRulesStat(t, admin, "/notification/admin/overview?user_id=7"); got != float64(want7Disabled) {
		t.Fatalf("停用账号 stats.rules=%v, want %d（配置态口径：与其规则页的启用卡数一致）", got, want7Disabled)
	}
}
