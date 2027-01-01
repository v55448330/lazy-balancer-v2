package handlers

import (
	"encoding/json"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/db"
)

// 备份导入安全策略校验与保存侧同门：
// 1. crs_direction=request 与 waf_check_response 开启互斥（保存侧恒拒）。真实导出与
//    布尔类型门允许数值 0/1 形态，数值 1 必须与布尔 true 一样在预览判 valid=false、
//    正式导入返回 400 校验拒绝且 DB 不落该策略；非互斥组合正常导入。
// 2. 预览与正式导入共用同一行级校验口径：security_custom_rules.conditions 写内联
//    JSON 数组时，不得出现预览 valid=true 而正式导入因 SQL 参数类型错误报 500 回滚。

func TestImportSecurityPolicy_CRSDirectionRequestRejectsWAFCheckResponseNumericOne(t *testing.T) {
	for _, tc := range []struct {
		name  string
		value any
	}{
		{"numeric_one", 1},
		{"bool_true", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Given 含 crs_direction=request 且 waf_check_response 开启的策略备份
			h := newBackupTestHandlers(t)
			body := buildBackup(t, backupFixtureOptions{FillAll: true, Tables: map[string][]map[string]any{
				"security_policies": {{
					"id": 11, "name": "crs-req-conflict-" + tc.name, "policy_type": "stage3", "mode": "blocking", "enabled": 1,
					"crs_direction": "request", "waf_check_response": tc.value,
					"crs_rule_groups": "[]", "crs_excluded_rules": "[]", "custom_rules": "[]",
				}},
			}, EmptyConfigIfNil: true})

			// When 预览与正式导入
			preview := validateResponseShared(t, h, body)
			rec := importBackupShared(h, t, body)

			// Then 预览判 invalid 且给出互斥原因
			if preview.Valid {
				t.Errorf("preview valid=true for crs_direction=request + waf_check_response=%v, want valid=false", tc.value)
			}
			if !strings.Contains(preview.Error, "互斥") && !strings.Contains(preview.Error, "crs_direction") && preview.ErrorNode == nil {
				t.Errorf("preview invalid reason missing conflict detail: error=%q error_node=%+v", preview.Error, preview.ErrorNode)
			}

			// And 行级策略校验函数同样拒绝（保存侧同源互斥错误）
			rowTables := map[string][]map[string]any{
				"security_policies": {{
					"id": 12, "name": "direct-check-" + tc.name, "policy_type": "stage3", "mode": "blocking",
					"crs_direction": "request", "waf_check_response": tc.value,
					"crs_rule_groups": "[]", "crs_excluded_rules": "[]", "custom_rules": "[]",
				}},
			}
			if err := validateV2BackupSecurityPolicies(rowTables, false); err == nil {
				t.Errorf("validateV2BackupSecurityPolicies accepted request + waf_check_response=%v", tc.value)
			} else if !strings.Contains(err.Error(), "互斥") && !strings.Contains(err.Error(), "request") {
				t.Errorf("validator rejected for unexpected reason: %v", err)
			}

			// And 正式导入以 400 校验拒绝（不是 200 落库、也不是 500），DB 无该行
			if rec.Code != 400 {
				t.Errorf("import status=%d body=%s, want 400 conflict rejection", rec.Code, rec.Body.String())
			}
			var resp struct {
				MessageKey string `json:"message_key"`
			}
			_ = json.Unmarshal(rec.Body.Bytes(), &resp)
			if resp.MessageKey != "security.crsDirectionResponseCheckConflict" && resp.MessageKey != "backup.importFailureDetail" {
				t.Errorf("import rejection message_key=%q body=%s, want conflict key or importFailureDetail", resp.MessageKey, rec.Body.String())
			}
			var count int
			if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_policies WHERE id=11 OR name=?`, "crs-req-conflict-"+tc.name).Scan(&count); err != nil {
				t.Fatalf("query security_policies: %v", err)
			}
			if count != 0 {
				t.Errorf("rejected policy was persisted to DB (count=%d)", count)
			}
		})
	}

	t.Run("non_conflicting_combinations_import_cleanly", func(t *testing.T) {
		// Given 两条非互斥策略：request+数值 0 与 both+数值 1
		h := newBackupTestHandlers(t)
		body := buildBackup(t, backupFixtureOptions{FillAll: true, Tables: map[string][]map[string]any{
			"security_policies": {
				{"id": 21, "name": "req-no-resp", "policy_type": "stage3", "mode": "blocking", "enabled": 1,
					"crs_direction": "request", "waf_check_response": 0,
					"crs_rule_groups": "[]", "crs_excluded_rules": "[]", "custom_rules": "[]"},
				{"id": 22, "name": "both-with-resp", "policy_type": "stage3", "mode": "blocking", "enabled": 1,
					"crs_direction": "both", "waf_check_response": 1,
					"crs_rule_groups": "[]", "crs_excluded_rules": "[]", "custom_rules": "[]"},
			},
		}, EmptyConfigIfNil: true})

		// When 预览与导入
		preview := validateResponseShared(t, h, body)
		rec := importBackupShared(h, t, body)

		// Then 均通过且落库
		if !preview.Valid {
			t.Fatalf("non-conflicting policies preview valid=false: error=%s", preview.Error)
		}
		if rec.Code != 200 {
			t.Fatalf("non-conflicting policies import status=%d body=%s, want 200", rec.Code, rec.Body.String())
		}
		var count int
		if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_policies WHERE id IN (21,22)`).Scan(&count); err != nil || count != 2 {
			t.Fatalf("expected 2 imported policies, got count=%d err=%v", count, err)
		}
	})
}

func TestImportCustomRule_InlineConditionsPreviewImportConsistent(t *testing.T) {
	conditions := []map[string]any{{"target": "uri", "operator": "contains", "pattern": "/inline-gate"}}

	t.Run("custom_rule_inline_conditions_consistency", func(t *testing.T) {
		// Given conditions 为内联 JSON 数组（非字符串）的自定义规则备份
		h := newBackupTestHandlers(t)
		body := buildBackup(t, backupFixtureOptions{FillAll: true, Tables: map[string][]map[string]any{
			"security_custom_rules": {{
				"id": 41, "name": "inline-cond-rule", "action": "block", "score": 5, "enabled": 1,
				"conditions": conditions, "condition_logic": "and",
			}},
		}, EmptyConfigIfNil: true})

		// When 先预览再正式导入同一份备份
		preview := validateResponseShared(t, h, body)
		rec := importBackupShared(h, t, body)

		// Then 绝不允许 500 裸 SQL 类型错误
		if rec.Code == 500 || strings.Contains(rec.Body.String(), "unsupported type") || strings.Contains(rec.Body.String(), "sql: converting argument") {
			t.Fatalf("import returned raw 500/SQL parameter error after preview valid=%v: status=%d body=%s", preview.Valid, rec.Code, rec.Body.String())
		}

		var storedCount int
		var storedConditions string
		_ = db.DB.QueryRow(`SELECT COALESCE(conditions,'') FROM security_custom_rules WHERE id=41`).Scan(&storedConditions)
		_ = db.DB.QueryRow(`SELECT COUNT(*) FROM security_custom_rules WHERE id=41`).Scan(&storedCount)

		if preview.Valid {
			// 推荐方向（suggestion）：内联数组在校验链归一为字符串写回，正式导入成功落库且内容等价
			if rec.Code != 200 {
				t.Errorf("preview valid=true but import status=%d body=%s (preview and import must agree)", rec.Code, rec.Body.String())
			}
			if storedCount != 1 {
				t.Fatalf("preview valid=true and import 200 but rule row count=%d, want 1", storedCount)
			}
			var parsed []map[string]any
			if err := json.Unmarshal([]byte(storedConditions), &parsed); err != nil {
				t.Fatalf("stored conditions is not valid JSON array text: %q err=%v", storedConditions, err)
			}
			if len(parsed) != 1 || parsed[0]["pattern"] != "/inline-gate" || parsed[0]["target"] != "uri" {
				t.Errorf("stored conditions mismatch: %q", storedConditions)
			}
		} else {
			// 兼容分支：预览即 invalid 并给稳定原因，正式导入同样 400 拒绝且不落行
			if preview.Error == "" && preview.ErrorNode == nil {
				t.Errorf("preview valid=false without stable error reason")
			}
			if rec.Code != 400 {
				t.Errorf("preview valid=false but import status=%d body=%s, want 400", rec.Code, rec.Body.String())
			}
			if storedCount != 0 {
				t.Errorf("rejected inline-conditions rule persisted (count=%d, raw=%s)", storedCount, storedConditions)
			}
		}
	})
}
