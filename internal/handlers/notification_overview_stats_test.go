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

	// Given 用户 7 启用证书组的三个事件（3 条订阅行 = 1 张启用的事件规则卡）
	postRuleChange(t, user7, "/notification/rules/"+gid, `{"events":["cert.failed","cert.expiry_warning","cert.issued"],"channel_ids":[72]}`)
	// Then 活跃规则 = 证书组卡 + 日报卡（默认启用）
	if got := adminOverviewRulesStat(t, admin, "/notification/admin/overview?user_id=7"); got != 2 {
		t.Fatalf("启用证书组后 stats.rules=%v, want 2（1 张事件规则卡 + 1 张日报卡；订阅行数不是规则数）", got)
	}

	// When 关掉整组（行保留为停用行）
	postRuleChange(t, user7, "/notification/rules/"+gid, `{"enabled":false}`)
	// Then 只剩日报卡
	if got := adminOverviewRulesStat(t, admin, "/notification/admin/overview?user_id=7"); got != 1 {
		t.Fatalf("全部关闭后 stats.rules=%v, want 1（只剩日报卡；停用行不计入）", got)
	}

	// 回归形状：零订阅行、只靠默认订阅收通知的用户同样有日报卡
	if _, err := db.DB.Exec(`INSERT OR REPLACE INTO users (id, username, password_hash, role) VALUES (8, 'u8', 'x', 'user')`); err != nil {
		t.Fatalf("seed user 8: %v", err)
	}
	seedNotifyChannelForRule(t, 82, 8)
	if got := adminOverviewRulesStat(t, admin, "/notification/admin/overview?user_id=8"); got != 1 {
		t.Fatalf("零行用户 stats.rules=%v, want 1（与用户视角的启用规则卡数一致）", got)
	}

	// 回归形状：口径=配置态。停用账号的规则卡与其规则页一致——投递暂停由停用确认文案
	// 与投递记录原因表达，不靠概览数字表达
	postRuleChange(t, user7, "/notification/rules/"+gid, `{"enabled":true}`)
	// 全平台口径：各账号的启用规则卡数之和——本夹具 users 表只有用户 7、8
	//（证书组卡 + 日报卡 + 日报卡）
	if got := adminOverviewRulesStat(t, admin, "/notification/admin/overview"); got != 3 {
		t.Fatalf("全平台 stats.rules=%v, want 3（2 + 1：按账号汇总启用规则卡）", got)
	}
	if _, err := db.DB.Exec(`UPDATE users SET is_enabled=0 WHERE id=7`); err != nil {
		t.Fatalf("disable user 7: %v", err)
	}
	if got := adminOverviewRulesStat(t, admin, "/notification/admin/overview?user_id=7"); got != 2 {
		t.Fatalf("停用账号 stats.rules=%v, want 2（配置态口径：与其规则页的启用卡数一致）", got)
	}
}
