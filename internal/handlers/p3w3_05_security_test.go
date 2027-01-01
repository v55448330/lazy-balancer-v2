package handlers

// 威胁库自动更新展示、策略复制规则包保留、批量换序单规则隔离的行为钉测（RED 阶段）。

import (
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/db"
)

// TestP3W3_05ThreatAutoUpdateOffHidesNextUpdate 目标：总开关关闭后 GetThreatLib 下发空 next_update，重开恢复显示。
func TestP3W3_05ThreatAutoUpdateOffHidesNextUpdate(t *testing.T) {
	router := newThreatTestRouter(t)
	future := "2099-01-01 04:00:00"
	if _, err := db.DB.Exec(`UPDATE security_threat_sources SET update_enabled=1, next_update=? WHERE name='ustc'`, future); err != nil {
		t.Fatal(err)
	}

	readState := func() (bool, map[string]string) {
		rec := getRequest(t, router, "/security/threat-lib")
		if rec.Code != http.StatusOK {
			t.Fatalf("GET threat-lib status=%d body=%s", rec.Code, rec.Body.String())
		}
		var body struct {
			Data struct {
				AutoUpdate bool `json:"auto_update"`
				Sources    []struct {
					Name       string `json:"name"`
					NextUpdate string `json:"next_update"`
				} `json:"sources"`
			} `json:"data"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		m := map[string]string{}
		for _, s := range body.Data.Sources {
			m[s.Name] = s.NextUpdate
		}
		return body.Data.AutoUpdate, m
	}

	t.Run("control_auto_update_on_shows_scheduled_next_update", func(t *testing.T) {
		auto, m := readState()
		if !auto || strings.TrimSpace(m["ustc"]) == "" {
			t.Fatalf("auto_update on: auto=%v next_update=%q, want enabled with scheduled time", auto, m["ustc"])
		}
	})

	t.Run("auto_update_off_masks_next_update_and_reopen_restores", func(t *testing.T) {
		rec := putJSON(t, router, "/security/threat-lib/auto-update", map[string]any{"auto_update": false})
		if rec.Code != http.StatusOK {
			t.Fatalf("PUT auto-update false status=%d body=%s", rec.Code, rec.Body.String())
		}
		auto, m := readState()
		nonEmpty := 0
		for _, v := range m {
			if strings.TrimSpace(v) != "" {
				nonEmpty++
			}
		}
		if auto || nonEmpty > 0 {
			t.Errorf("after auto_update=false: auto_update=%v sources_with_nonempty_next_update=%d (ustc=%q), want auto_update=false and all next_update empty", auto, nonEmpty, m["ustc"])
		}

		// 对照恢复：重新开启总闸后原槽位仍可读回（读侧屏蔽不清库）。
		rec = putJSON(t, router, "/security/threat-lib/auto-update", map[string]any{"auto_update": true})
		if rec.Code != http.StatusOK {
			t.Fatalf("PUT auto-update true status=%d body=%s", rec.Code, rec.Body.String())
		}
		auto, m = readState()
		if !auto || m["ustc"] != future {
			t.Errorf("reopen auto_update: auto=%v ustc next_update=%q, want %q restored", auto, m["ustc"], future)
		}
	})
}

func p3w305PolicyRouter(t *testing.T) *gin.Engine {
	t.Helper()
	h := newFakeCaddyHandlers(t)
	r := gin.New()
	r.POST("/security/policies/:id/duplicate", h.DuplicateSecurityPolicy)
	r.POST("/security/policies/:id/bindings/bulk", h.BulkUpdatePolicyBindings)
	return r
}

func p3w305EqualJSON(t *testing.T, raw string) any {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(raw), &v); err != nil {
		t.Fatalf("invalid JSON %q: %v", raw, err)
	}
	return v
}

// TestP3W3_05DuplicatePolicyRulePackRefs 目标：复制策略继承源 rule_pack_refs，且响应详情与落库一致。
func TestP3W3_05DuplicatePolicyRulePackRefs(t *testing.T) {
	t.Run("control_source_without_pack_refs_duplicates_cleanly", func(t *testing.T) {
		setupSecurityPolicyTestDB(t)
		r := p3w305PolicyRouter(t)
		res, err := db.DB.Exec(`INSERT INTO security_policies (name, mode, policy_type, enabled) VALUES ('plain-policy', 'custom_only', 'stage3', 1)`)
		if err != nil {
			t.Fatal(err)
		}
		id, _ := res.LastInsertId()
		rec := postJSON(t, r, fmt.Sprintf("/security/policies/%d/duplicate", id), map[string]any{})
		if rec.Code != http.StatusOK {
			t.Fatalf("duplicate status=%d body=%s", rec.Code, rec.Body.String())
		}
		var newRefs string
		if err := db.DB.QueryRow(`SELECT COALESCE(rule_pack_refs,'[]') FROM security_policies WHERE id != ? AND name LIKE 'plain-policy%' ORDER BY id DESC LIMIT 1`, id).Scan(&newRefs); err != nil {
			t.Fatal(err)
		}
		arr, ok := p3w305EqualJSON(t, newRefs).([]any)
		if !ok || len(arr) != 0 {
			t.Fatalf("plain policy copy refs=%s, want []", newRefs)
		}
	})

	t.Run("source_with_rule_pack_refs_copied_to_db_and_response", func(t *testing.T) {
		setupSecurityPolicyTestDB(t)
		r := p3w305PolicyRouter(t)
		srcRefs := `[{"pack_id":"cve-virtual-patches","rule_ids":["CVE-2026-0001"]}]`
		res, err := db.DB.Exec(`INSERT INTO security_policies (name, mode, policy_type, enabled, rule_pack_refs) VALUES ('pack-policy', 'custom_only', 'stage3', 1, ?)`, srcRefs)
		if err != nil {
			t.Fatal(err)
		}
		id, _ := res.LastInsertId()
		rec := postJSON(t, r, fmt.Sprintf("/security/policies/%d/duplicate", id), map[string]any{})
		if rec.Code != http.StatusOK {
			t.Fatalf("duplicate status=%d body=%s", rec.Code, rec.Body.String())
		}
		var body struct {
			Data struct {
				Policy struct {
					ID           int64           `json:"id"`
					RulePackRefs json.RawMessage `json:"rule_pack_refs"`
				} `json:"policy"`
			} `json:"data"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("parse duplicate body: %v raw=%s", err, rec.Body.String())
		}
		newID := body.Data.Policy.ID
		if newID == 0 || newID == id {
			t.Fatalf("response policy.id=%d invalid (source=%d) body=%s", newID, id, rec.Body.String())
		}
		var dbRefs string
		if err := db.DB.QueryRow(`SELECT COALESCE(rule_pack_refs,'[]') FROM security_policies WHERE id=?`, newID).Scan(&dbRefs); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(p3w305EqualJSON(t, dbRefs), p3w305EqualJSON(t, srcRefs)) {
			t.Errorf("duplicated row rule_pack_refs=%s, want source refs %s", dbRefs, srcRefs)
		}
		respRefs := string(body.Data.Policy.RulePackRefs)
		if !reflect.DeepEqual(p3w305EqualJSON(t, respRefs), p3w305EqualJSON(t, srcRefs)) {
			t.Errorf("duplicate response policy.rule_pack_refs=%s, want %s", respRefs, srcRefs)
		}
	})
}

// TestP3W3_05BulkOrdersHeaderConflictIsolation 目标：orders 中响应头冲突规则进 skipped，同批合法换序照常提交。
func TestP3W3_05BulkOrdersHeaderConflictIsolation(t *testing.T) {
	seedPolicies := func(t *testing.T) (rh1, rh2 int64, g1, g2 int) {
		mkRH := func(name string, hsts bool) int64 {
			res, err := db.DB.Exec(`INSERT INTO security_policies (name, mode, policy_type, enabled, response_headers_hsts_enabled, response_headers_hsts_max_age) VALUES (?, 'off', 'response_headers', 1, ?, 3600)`, name, hsts)
			if err != nil {
				t.Fatal(err)
			}
			id, _ := res.LastInsertId()
			return id
		}
		rh1 = mkRH("rh-policy-1", true)
		rh2 = mkRH("rh-policy-2", false)
		mkPlain := func(name string) int {
			res, err := db.DB.Exec(`INSERT INTO security_policies (name, mode, policy_type, enabled, ip_acl_mode, ip_acl_list) VALUES (?, 'off', 'stage1', 1, 'deny', '["1.2.3.4"]')`, name)
			if err != nil {
				t.Fatal(err)
			}
			id, _ := res.LastInsertId()
			return int(id)
		}
		g1 = mkPlain("plain-policy-1")
		g2 = mkPlain("plain-policy-2")
		return
	}
	bind := func(t *testing.T, ruleID string, rank int, pid int64) {
		if _, err := db.DB.Exec(`INSERT INTO security_policy_bindings (rule_caddy_id, policy_id, rank) VALUES (?, ?, ?)`, ruleID, pid, rank); err != nil {
			t.Fatal(err)
		}
	}
	orderedPolicies := func(t *testing.T, ruleID string) []int {
		rows, err := db.DB.Query(`SELECT policy_id FROM security_policy_bindings WHERE rule_caddy_id=? ORDER BY rank ASC, policy_id ASC`, ruleID)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var out []int
		for rows.Next() {
			var id int
			if err := rows.Scan(&id); err != nil {
				t.Fatal(err)
			}
			out = append(out, id)
		}
		return out
	}

	t.Run("control_valid_orders_reorder_all_rules", func(t *testing.T) {
		setupSecurityPolicyTestDB(t)
		r := p3w305PolicyRouter(t)
		_, _, g1, g2 := seedPolicies(t)
		seedGovernanceRule(t, "rule_ok")
		bind(t, "rule_ok", 1, int64(g1))
		bind(t, "rule_ok", 2, int64(g2))
		rec := postJSON(t, r, fmt.Sprintf("/security/policies/%d/bindings/bulk", g1), map[string]any{
			"orders": map[string][]int{"rule_ok": {g2, g1}},
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("valid reorder status=%d want 200 body=%s", rec.Code, rec.Body.String())
		}
		if got := orderedPolicies(t, "rule_ok"); !reflect.DeepEqual(got, []int{g2, g1}) {
			t.Fatalf("rule_ok order=%v want [%d %d]", got, g2, g1)
		}
	})

	t.Run("response_header_conflict_skipped_without_rolling_back_others", func(t *testing.T) {
		setupSecurityPolicyTestDB(t)
		r := p3w305PolicyRouter(t)
		rh1, rh2, g1, g2 := seedPolicies(t)
		seedGovernanceRule(t, "lb_a_bad_rh")
		seedGovernanceRule(t, "lb_b_good")
		bind(t, "lb_a_bad_rh", 1, rh1)
		bind(t, "lb_a_bad_rh", 2, rh2)
		bind(t, "lb_b_good", 1, int64(g1))
		bind(t, "lb_b_good", 2, int64(g2))

		rec := postJSON(t, r, fmt.Sprintf("/security/policies/%d/bindings/bulk", g1), map[string]any{
			"orders": map[string][]int{
				"lb_a_bad_rh": {int(rh2), int(rh1)},
				"lb_b_good":   {g2, g1},
			},
		})
		if rec.Code != http.StatusOK {
			t.Errorf("mixed batch status=%d, want 200 with conflicted rule in skipped (body=%s)", rec.Code, rec.Body.String())
		}
		if got := orderedPolicies(t, "lb_b_good"); !reflect.DeepEqual(got, []int{g2, g1}) {
			t.Errorf("good rule order after mixed batch=%v, want applied [%d %d]", got, g2, g1)
		}
		if got := orderedPolicies(t, "lb_a_bad_rh"); !reflect.DeepEqual(got, []int{int(rh1), int(rh2)}) {
			t.Errorf("conflicted rule order after mixed batch=%v, want unchanged [%d %d]", got, rh1, rh2)
		}

		var body struct {
			Data struct {
				Skipped []struct {
					RuleID string `json:"rule_id"`
					Reason string `json:"reason"`
				} `json:"skipped"`
			} `json:"data"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err == nil {
			foundSkipped := false
			for _, s := range body.Data.Skipped {
				if s.RuleID == "lb_a_bad_rh" && strings.TrimSpace(s.Reason) != "" {
					foundSkipped = true
				}
			}
			if rec.Code == http.StatusOK && !foundSkipped {
				t.Errorf("skipped=%+v does not contain lb_a_bad_rh with non-empty reason", body.Data.Skipped)
			}
		}
	})
}
