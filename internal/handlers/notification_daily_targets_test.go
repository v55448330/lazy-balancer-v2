package handlers

// 日报投递目标（每日摘要卡「投递目标」）必须与真实投递面一致：停用账号不收
// 通知；没有启用通道的用户不会被投递（不再落「无启用的通知通道」行）。

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/db"
)

func dailyTargetUsernames(t *testing.T, h *Handlers) []string {
	t.Helper()
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Set("user_id", int64(1))
		c.Set("role", "admin")
		c.Set("username", "tester")
		c.Next()
	})
	r.GET("/notification/daily/targets", h.GetDailyTargets)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/notification/daily/targets", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var out struct {
		Data struct {
			Targets []struct {
				Username string `json:"username"`
			} `json:"targets"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v body=%s", err, rec.Body.String())
	}
	names := make([]string, 0, len(out.Data.Targets))
	for _, tg := range out.Data.Targets {
		names = append(names, tg.Username)
	}
	return names
}

func TestGetDailyTargets_excludesNonDeliverableAccounts(t *testing.T) {
	h := newBackupTestHandlers(t)
	// Given 三个日报启用的用户：1 启用且有通道；2 账号停用；3 启用但通道全部停用
	if _, err := db.DB.Exec(`INSERT OR REPLACE INTO users (id, username, password_hash, role, is_enabled) VALUES
		(1, 'alice', 'x', 'user', 1), (2, 'bob', 'x', 'user', 0), (3, 'carol', 'x', 'user', 1)`); err != nil {
		t.Fatalf("seed users: %v", err)
	}
	if _, err := db.DB.Exec(`INSERT INTO notification_daily (user_id, config) VALUES
		(1, '{"enabled":true}'), (2, '{"enabled":true}'), (3, '{"enabled":true}')`); err != nil {
		t.Fatalf("seed daily: %v", err)
	}
	if _, err := db.DB.Exec(`INSERT INTO notification_channels (user_id, type, name, target, style_config, enabled, created_at, updated_at) VALUES
		(1, 'webhook', 'alice-hook', '{"url":"https://example.com/a"}', '{}', 1, datetime('now'), datetime('now')),
		(2, 'webhook', 'bob-hook', '{"url":"https://example.com/b"}', '{}', 1, datetime('now'), datetime('now')),
		(3, 'webhook', 'carol-hook', '{"url":"https://example.com/c"}', '{}', 0, datetime('now'), datetime('now'))`); err != nil {
		t.Fatalf("seed channels: %v", err)
	}

	// Then 只有 alice 是真实投递目标
	got := dailyTargetUsernames(t, h)
	if len(got) != 1 || got[0] != "alice" {
		t.Fatalf("投递目标=%v, want [alice]（停用账号与无启用通道的用户不会被投递）", got)
	}

	// 重新启用账号即恢复为目标
	if _, err := db.DB.Exec(`UPDATE users SET is_enabled=1 WHERE id=2`); err != nil {
		t.Fatalf("re-enable user 2: %v", err)
	}
	got = dailyTargetUsernames(t, h)
	if len(got) != 2 || got[0] != "alice" || got[1] != "bob" {
		t.Fatalf("重新启用后投递目标=%v, want [alice bob]", got)
	}
}
