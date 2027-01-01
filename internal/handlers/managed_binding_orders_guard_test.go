package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"lazy-balancer-v2/internal/db"
)

// 批量绑定 orders 的全量替换语义与 PUT /security/rules/:caddy_id/policies 同门：
// 提交集省略该规则已绑定的托管策略（scenario_key 非空）属于托管解绑，必须拒绝
// （整批 400 security.scenarioPolicyLocked，或将该规则记入 data.skipped 且不删绑定），
// 与「允许自定义」开关无关；非托管自建策略的正常 orders 排序调整不受影响。

func TestBulkUpdatePolicyBindings_OrdersCannotUnbindManagedPolicy(t *testing.T) {
	for _, customizeAllowed := range []bool{false, true} {
		t.Run(fmt.Sprintf("customizeAllowed=%v", customizeAllowed), func(t *testing.T) {
			// Given 规则已绑定 1 条场景托管策略 + 2 条自建策略
			setupSecurityPolicyTestDB(t)
			router := scenarioGovernanceRouter(t)
			const (
				ruleID = "lb_orders_guard"
				key    = "webAttack"
			)
			managed := seedScenarioPolicyRow(t, "托管 WAF 策略", key)
			plain1 := seedScenarioPolicyRow(t, "自建策略一", "")
			plain2 := seedScenarioPolicyRow(t, "自建策略二", "")
			seedGovernanceRule(t, ruleID)
			seedGovernanceBinding(t, ruleID, managed)
			seedGovernanceBinding(t, ruleID, plain1)
			seedGovernanceBinding(t, ruleID, plain2)
			// 固定初始 rank：managed(1)、plain1(2)、plain2(3)
			for rank, pid := range []int64{managed, plain1, plain2} {
				if _, err := db.DB.Exec(`UPDATE security_policy_bindings SET rank=? WHERE rule_caddy_id=? AND policy_id=?`, rank+1, ruleID, pid); err != nil {
					t.Fatalf("set initial rank: %v", err)
				}
			}
			setScenarioCustomizeAllowed(t, key, customizeAllowed)

			// When orders 提交省略托管策略的全量列表
			rec := postJSON(t, router, fmt.Sprintf("/security/policies/%d/bindings/bulk", plain1), map[string]any{
				"orders": map[string][]int{ruleID: {int(plain1), int(plain2)}},
			})

			// Then 拒绝解绑（整批 400 托管锁，或 200 但进入 skipped）
			switch rec.Code {
			case http.StatusBadRequest:
				resp := decodeGovernanceResponse(t, rec)
				if resp.MessageKey != "security.scenarioPolicyLocked" {
					t.Errorf("400 message_key=%q body=%s, want security.scenarioPolicyLocked", resp.MessageKey, rec.Body.String())
				}
			case http.StatusOK:
				var body struct {
					Data struct {
						Skipped []struct {
							RuleID string `json:"rule_id"`
							Reason string `json:"reason"`
						} `json:"skipped"`
					} `json:"data"`
				}
				if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
					t.Fatalf("decode bulk response: %v body=%s", err, rec.Body.String())
				}
				skippedRule := false
				for _, s := range body.Data.Skipped {
					if s.RuleID == ruleID && s.Reason != "" {
						skippedRule = true
					}
				}
				if !skippedRule {
					t.Errorf("orders omitting managed policy returned 200 without skipping rule %s: %s", ruleID, rec.Body.String())
				}
			default:
				t.Errorf("orders omitting managed policy status=%d body=%s, want 400 or 200-with-skipped", rec.Code, rec.Body.String())
			}

			// And DB 中托管策略绑定未被删除
			if count := countBindingsOf(t, managed); count != 1 {
				t.Errorf("managed policy binding count after rejected orders = %d, want 1 (DB must stay unchanged)", count)
			}
			gotIDs := queryBoundPolicyIDs(t, ruleID)
			wantIDs := []int{int(managed), int(plain1), int(plain2)}
			if fmt.Sprint(gotIDs) != fmt.Sprint(wantIDs) {
				t.Errorf("rule bindings after rejected orders = %v, want %v (customizeAllowed=%v)", gotIDs, wantIDs, customizeAllowed)
			}
		})
	}

	t.Run("non_managed_orders_reorder_unaffected", func(t *testing.T) {
		// Given 规则只绑定两条自建策略
		setupSecurityPolicyTestDB(t)
		router := scenarioGovernanceRouter(t)
		p1 := seedScenarioPolicyRow(t, "自建甲", "")
		p2 := seedScenarioPolicyRow(t, "自建乙", "")
		seedGovernanceRule(t, "lb_orders_plain")
		seedGovernanceBinding(t, "lb_orders_plain", p1)
		seedGovernanceBinding(t, "lb_orders_plain", p2)
		for rank, pid := range []int64{p1, p2} {
			if _, err := db.DB.Exec(`UPDATE security_policy_bindings SET rank=? WHERE rule_caddy_id=? AND policy_id=?`, rank+1, "lb_orders_plain", pid); err != nil {
				t.Fatalf("set initial rank: %v", err)
			}
		}

		// When orders 仅对自建策略换序
		rec := postJSON(t, router, fmt.Sprintf("/security/policies/%d/bindings/bulk", int(p2)), map[string]any{
			"orders": map[string][]int{"lb_orders_plain": {int(p2), int(p1)}},
		})

		// Then 200 且 DB 顺序更新为 [p2, p1]
		if rec.Code != http.StatusOK {
			t.Fatalf("non-managed reorder status=%d body=%s, want 200", rec.Code, rec.Body.String())
		}
		got := queryBoundPolicyIDs(t, "lb_orders_plain")
		if fmt.Sprint(got) != fmt.Sprint([]int{int(p2), int(p1)}) {
			t.Errorf("non-managed reorder result = %v, want [%d %d]", got, p2, p1)
		}
	})
}
