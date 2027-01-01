package handlers

// 通知规则保存与日报投递目标的行为钉测（RED 阶段）。

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/notify"
)

func p3w305SeedUserAndChannel(t *testing.T, userID, chID int64, username string) {
	t.Helper()
	if _, err := db.DB.Exec(`INSERT INTO users (id, username, password_hash, role, is_enabled) VALUES (?, ?, 'x', 'user', 1)`, userID, username); err != nil {
		t.Fatal(err)
	}
	if chID > 0 {
		if _, err := db.DB.Exec(`INSERT INTO notification_channels (id, user_id, type, name, target, enabled) VALUES (?, ?, 'email', ?, '{"email":"a@b.c"}', 1)`, chID, userID, fmt.Sprintf("mail-%d", chID)); err != nil {
			t.Fatal(err)
		}
	}
}

func p3w305TargetsForUser(t *testing.T, r *gin.Engine, username string) (bool, []string) {
	t.Helper()
	status, out := doNotifyRequest(t, r, http.MethodGet, "/notification/daily/targets", "")
	if status != http.StatusOK {
		t.Fatalf("GET /notification/daily/targets status=%d body=%v", status, out)
	}
	data, ok := out["data"].(map[string]any)
	if !ok {
		t.Fatalf("missing data envelope: %v", out)
	}
	list, _ := data["targets"].([]any)
	for _, item := range list {
		m, _ := item.(map[string]any)
		if m["username"] == username {
			names := []string{}
			chs, _ := m["channels"].([]any)
			for _, c := range chs {
				cm, _ := c.(map[string]any)
				names = append(names, fmt.Sprint(cm["name"]))
			}
			return true, names
		}
	}
	return false, nil
}

// TestP3W3_05RuleChannelSanitizeDBError 目标：清洗查询 notification_channels 遇真实存储错误时返回 500 且零脏写。
func TestP3W3_05RuleChannelSanitizeDBError(t *testing.T) {
	t.Run("control_normal_channel_save_200", func(t *testing.T) {
		h := newBackupTestHandlers(t)
		p3w305SeedUserAndChannel(t, 7, 91, "u7")
		r := newRulesTestRouter(h, 7, "user")
		st, out := doNotifyRequest(t, r, http.MethodPost, "/notification/rules/daily", `{"channel_ids":[91]}`)
		if st != http.StatusOK {
			t.Fatalf("normal daily save status=%d want 200, out=%v", st, out)
		}
	})

	t.Run("control_disabled_channel_still_400_all_unavailable", func(t *testing.T) {
		h := newBackupTestHandlers(t)
		p3w305SeedUserAndChannel(t, 7, 91, "u7")
		if _, err := db.DB.Exec(`UPDATE notification_channels SET enabled=0 WHERE id=91`); err != nil {
			t.Fatal(err)
		}
		r := newRulesTestRouter(h, 7, "user")
		st, out := doNotifyRequest(t, r, http.MethodPost, "/notification/rules/daily", `{"channel_ids":[91]}`)
		if st != http.StatusBadRequest || out["message_key"] != "notify.selectedChannelsAllUnavailable" {
			t.Fatalf("disabled channel status=%d key=%v, want 400 notify.selectedChannelsAllUnavailable", st, out["message_key"])
		}
	})

	t.Run("daily_branch_store_error_returns_500_and_rolls_back", func(t *testing.T) {
		h := newBackupTestHandlers(t)
		p3w305SeedUserAndChannel(t, 7, 91, "u7")
		if _, err := db.DB.Exec(`INSERT INTO notification_daily (user_id, config) VALUES (7, '{"enabled":false,"send_time":"08:30"}')`); err != nil {
			t.Fatal(err)
		}
		r := newRulesTestRouter(h, 7, "user")
		if _, err := db.DB.Exec(`DROP TABLE notification_channels`); err != nil {
			t.Fatal(err)
		}
		st, out := doNotifyRequest(t, r, http.MethodPost, "/notification/rules/daily", `{"channel_ids":[91],"send_time":"09:45"}`)
		if st != http.StatusInternalServerError || out["message_key"] == "notify.selectedChannelsAllUnavailable" {
			t.Errorf("daily store fault: got status=%d key=%v, want 500 storage error key (not selectedChannelsAllUnavailable)", st, out["message_key"])
		}
		var subRows int
		if err := db.DB.QueryRow(`SELECT COUNT(*) FROM notification_subscriptions WHERE user_id=7 AND event_type=?`, notify.EvtDailyReport).Scan(&subRows); err != nil {
			t.Fatal(err)
		}
		if subRows != 0 {
			t.Errorf("daily store fault left %d subscription rows, want 0", subRows)
		}
		var sendTime string
		if err := db.DB.QueryRow(`SELECT json_extract(config,'$.send_time') FROM notification_daily WHERE user_id=7`).Scan(&sendTime); err != nil {
			t.Fatal(err)
		}
		if sendTime != "08:30" {
			t.Errorf("daily store fault changed send_time to %q, want original 08:30", sendTime)
		}
	})

	t.Run("group_branch_store_error_returns_500_and_rolls_back", func(t *testing.T) {
		h := newBackupTestHandlers(t)
		p3w305SeedUserAndChannel(t, 7, 91, "u7")
		r := newRulesTestRouter(h, 7, "user")
		if _, err := db.DB.Exec(`DROP TABLE notification_channels`); err != nil {
			t.Fatal(err)
		}
		st, out := doNotifyRequest(t, r, http.MethodPost, "/notification/rules/"+certGroupID(t), `{"enabled":true,"channel_ids":[91]}`)
		if st != http.StatusInternalServerError || out["message_key"] == "notify.selectedChannelsAllUnavailable" {
			t.Errorf("group store fault: got status=%d key=%v, want 500 storage error key (not selectedChannelsAllUnavailable)", st, out["message_key"])
		}
		var subRows int
		if err := db.DB.QueryRow(`SELECT COUNT(*) FROM notification_subscriptions WHERE user_id=7`).Scan(&subRows); err != nil {
			t.Fatal(err)
		}
		if subRows != 0 {
			t.Errorf("group store fault left %d subscription rows, want 0", subRows)
		}
	})
}

// TestP3W3_05DailyTargetsChannelSelection 目标：GetDailyTargets 与订阅 channel_ids 三态及真实投递面一致。
func TestP3W3_05DailyTargetsChannelSelection(t *testing.T) {
	setup := func(t *testing.T) *gin.Engine {
		h := newBackupTestHandlers(t)
		p3w305SeedUserAndChannel(t, 7, 0, "alice")
		p3w305SeedUserAndChannel(t, 8, 0, "bob")
		p3w305SeedUserAndChannel(t, 9, 0, "carol")
		if _, err := db.DB.Exec(`INSERT INTO notification_channels (id, user_id, type, name, target, enabled) VALUES
			(71, 7, 'email', 'alice-1', '{"email":"a@b.c"}', 1), (72, 7, 'email', 'alice-2', '{"email":"c@d.e"}', 1),
			(81, 8, 'email', 'bob-1', '{"email":"b@b.c"}', 1), (82, 8, 'email', 'bob-2', '{"email":"b2@b.c"}', 1),
			(91, 9, 'email', 'carol-1', '{"email":"e@f.g"}', 1), (92, 9, 'email', 'carol-2', '{"email":"e2@f.g"}', 1)`); err != nil {
			t.Fatal(err)
		}
		for _, uid := range []int{7, 8, 9} {
			if _, err := db.DB.Exec(`INSERT INTO notification_daily (user_id, config) VALUES (?, '{"enabled":true}')`, uid); err != nil {
				t.Fatal(err)
			}
		}
		r := newNotificationTestRouter(h, 1, "admin")
		r.GET("/notification/daily/targets", h.GetDailyTargets)
		return r
	}

	t.Run("control_default_selection_lists_all_enabled", func(t *testing.T) {
		r := setup(t)
		found, names := p3w305TargetsForUser(t, r, "alice")
		if !found || len(names) != 2 {
			t.Fatalf("default selection user should be listed with 2 channels, found=%v names=%v", found, names)
		}
	})

	t.Run("explicit_empty_selection_excluded_from_targets", func(t *testing.T) {
		r := setup(t)
		if _, err := db.DB.Exec(`INSERT INTO notification_subscriptions (user_id, event_type, channel_ids, enabled) VALUES (8, ?, '[]', 1)`, notify.EvtDailyReport); err != nil {
			t.Fatal(err)
		}
		found, names := p3w305TargetsForUser(t, r, "bob")
		if found {
			t.Errorf("explicit empty channel_ids='[]' user listed as delivery target with channels=%v, want excluded from targets", names)
		}
	})

	t.Run("subset_selection_lists_only_selected_enabled_channels", func(t *testing.T) {
		r := setup(t)
		if _, err := db.DB.Exec(`INSERT INTO notification_subscriptions (user_id, event_type, channel_ids, enabled) VALUES (9, ?, '[91]', 1)`, notify.EvtDailyReport); err != nil {
			t.Fatal(err)
		}
		found, names := p3w305TargetsForUser(t, r, "carol")
		if !found || len(names) != 1 || names[0] != "carol-1" {
			t.Errorf("subset channel_ids='[91]' user target channels=%v (found=%v), want only [carol-1]", names, found)
		}
	})
}
