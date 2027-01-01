package handlers

import (
	"encoding/json"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/entitlement"
)

// Given 云控「下发策略模板」sync_policy 下发阶段 3（WAF）策略模板。
// When 模式分别取云控表单的监控模式值 monitoring、节点本地标准模式 detection 与合法 blocking。
// Then monitoring 归一映射为节点标准 detection 并成功落库，detection 直接支持且落为 detection，blocking 照常生效。
func TestSyncPolicyStage3ModeAcceptsMonitoringAndDetection(t *testing.T) {
	cases := []struct {
		sub      string
		policy   string
		mode     string
		wantMode string
	}{
		{"cloud_monitoring_maps_to_detection", "cloud-waf-mon-enum", "monitoring", "detection"},
		{"node_standard_detection_accepted", "cloud-waf-std-det", "detection", "detection"},
		{"blocking_control_still_works", "cloud-waf-blocking-ok", "blocking", "blocking"},
	}
	for _, tc := range cases {
		t.Run(tc.sub, func(t *testing.T) {
			// Given
			h := newBackupTestHandlers(t)
			host := cloudCommandHost{h: h}
			payload, err := json.Marshal(map[string]any{
				"name":        tc.policy,
				"policy_type": "stage3",
				"mode":        tc.mode,
			})
			if err != nil {
				t.Fatal(err)
			}

			// When
			_, applyErr := host.SyncPolicy(payload)

			// Then
			if applyErr != nil {
				t.Fatalf("sync_policy stage3 mode=%q 下发应成功，实际报错: %v", tc.mode, applyErr)
			}
			_, gotMode, _, _, _, _, _, _, _, _ := cloudPolicyRow(t, tc.policy)
			if gotMode != tc.wantMode {
				t.Fatalf("策略 %s 落库 mode=%q，期望 %q（下发传入 %q）", tc.policy, gotMode, tc.wantMode, tc.mode)
			}
		})
	}
}

// Given 同名 WAF 策略此前已通过 sync_policy 下发非空商业规则包 pack-a。
// When 再次下发同模板并显式携带 "rule_packs":[]；对照组省略 rule_packs 字段。
// Then 显式空数组清空规则包（rule_pack_refs 落为 []，旧规则包不再绑定生效）；字段省略保持原选择不变。
func TestSyncPolicyStage3RulePacksExplicitEmptyClears(t *testing.T) {
	t.Run("explicit_empty_array_clears_previous_packs", func(t *testing.T) {
		// Given
		h := newBackupTestHandlers(t)
		host := cloudCommandHost{h: h}
		entitlement.SetProvider(&recordingEntitlement{catalog: []entitlement.RulePackInfo{{PackID: "pack-a", Version: "2026.12.15.1"}}})
		t.Cleanup(func() { entitlement.SetProvider(entitledEntitlementForTests{}) })

		seed := json.RawMessage(`{"name":"cloud-waf-packs","policy_type":"stage3","mode":"blocking","rule_packs":["pack-a"]}`)
		if _, err := host.SyncPolicy(seed); err != nil {
			t.Fatalf("首次下发带规则包策略失败: %v", err)
		}
		_, _, _, _, _, _, _, beforeRefs, _, _ := cloudPolicyRow(t, "cloud-waf-packs")
		if !strings.Contains(beforeRefs, "pack-a") {
			t.Fatalf("前置条件：首次下发后 rule_pack_refs 应含 pack-a，实际 %s", beforeRefs)
		}

		// When
		clearPayload := json.RawMessage(`{"name":"cloud-waf-packs","policy_type":"stage3","mode":"blocking","rule_packs":[]}`)
		_, err := host.SyncPolicy(clearPayload)

		// Then
		if err != nil {
			t.Fatalf("显式 rule_packs:[] 清空指令应成功，实际报错: %v", err)
		}
		_, _, _, _, _, _, _, afterRefs, _, _ := cloudPolicyRow(t, "cloud-waf-packs")
		var refs []any
		if uerr := json.Unmarshal([]byte(afterRefs), &refs); uerr != nil {
			t.Fatalf("rule_pack_refs 应为合法 JSON 数组: %s err=%v", afterRefs, uerr)
		}
		if len(refs) != 0 || strings.Contains(afterRefs, "pack-a") {
			t.Fatalf("显式 rule_packs:[] 返回成功后旧商业规则包仍保留在策略上: rule_pack_refs=%s（期望清空为 []）", afterRefs)
		}
	})

	t.Run("omitted_rule_packs_keeps_previous_selection", func(t *testing.T) {
		// Given
		h := newBackupTestHandlers(t)
		host := cloudCommandHost{h: h}
		entitlement.SetProvider(&recordingEntitlement{catalog: []entitlement.RulePackInfo{{PackID: "pack-a", Version: "2026.12.15.1"}}})
		t.Cleanup(func() { entitlement.SetProvider(entitledEntitlementForTests{}) })
		if _, err := host.SyncPolicy(json.RawMessage(`{"name":"cloud-waf-packs-keep","policy_type":"stage3","mode":"blocking","rule_packs":["pack-a"]}`)); err != nil {
			t.Fatalf("首次下发: %v", err)
		}

		// When：省略 rule_packs 字段的部分更新。
		_, err := host.SyncPolicy(json.RawMessage(`{"name":"cloud-waf-packs-keep","policy_type":"stage3","mode":"blocking","block_status_code":403}`))

		// Then：契约约定字段未提供（nil）时保留原选择不变。
		if err != nil {
			t.Fatalf("省略 rule_packs 的部分更新应成功: %v", err)
		}
		_, _, _, _, _, _, _, afterRefs, _, _ := cloudPolicyRow(t, "cloud-waf-packs-keep")
		if !strings.Contains(afterRefs, "pack-a") {
			t.Fatalf("省略 rule_packs 不得改动既有规则包选择: rule_pack_refs=%s", afterRefs)
		}
	})
}
