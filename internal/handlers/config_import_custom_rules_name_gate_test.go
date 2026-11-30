package handlers

// 导入校验行级门契约：security_custom_rules 行 name 为 nil/缺键/非字符串/
// 纯空白 → validateImportedSecurityCustomRules 以行级文案拒绝
//（security_custom_rules 第 %d 行 name 必须为非空字符串，与 nodes 行门同款）。
// 经导入端点：POST /config/import 400 且零写入；预览 /config/import/validate
// valid:false。合法行照常通过。
// 现状：name 经 fmt.Sprintf("%v", …) 归一，nil 变 "<nil>" 字符串放行 →
// 事务内 NOT NULL 约束失败 → 500 且无行号；预览则 valid:true。

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/db"
)

const customRuleConditionsFixture = `[{"target":"uri","operator":"contains","pattern":"/x"}]`

// customRuleRow 构造一行自定义规则导入行（name 恒显式写入键：nil=null 形态；
// 「缺键」形态在用例中单独构造）。
func customRuleRow(name any) map[string]any {
	row := map[string]any{"action": "block", "score": float64(5), "conditions": customRuleConditionsFixture}
	row["name"] = name
	return row
}

// 目标（单元级）：name nil/缺键/非字符串/纯空白 的行必须被行级门拒绝，
// 文案点名行号与字段；合法行照常通过。
func TestValidateImportedSecurityCustomRules_rejectsBlankName(t *testing.T) {
	for _, tc := range []struct {
		label string
		row   map[string]any
	}{
		{"name=null", customRuleRow(nil)},
		{"name 缺键", map[string]any{"action": "block", "score": float64(5), "conditions": customRuleConditionsFixture}},
		{"name=数字", customRuleRow(float64(123))},
		{"name=纯空白", customRuleRow("   ")},
	} {
		t.Run(tc.label, func(t *testing.T) {
			// When：行级门校验。
			err := validateImportedSecurityCustomRules([]map[string]any{tc.row})
			// Then：拒绝且文案点名行。
			if err == nil {
				t.Fatalf("name=%v 的导入行被放行, want 行级门拒绝", tc.row["name"])
			}
			if !strings.Contains(err.Error(), "security_custom_rules 第 1 行") || !strings.Contains(err.Error(), "name 必须为非空字符串") {
				t.Fatalf("错误文案未点名行与字段: %v", err)
			}
		})
	}
	// 对照：合法行照常通过。
	if err := validateImportedSecurityCustomRules([]map[string]any{customRuleRow("规则甲")}); err != nil {
		t.Fatalf("合法行被拒: %v", err)
	}
}

// 目标（导入端点）：同一份备份 POST /config/import → 400 且零写入。
// 对照锚：nodes 行 name=null 同形 400（既有行门）。
func TestImportConfigBackup_customRulesNullNameRejected400(t *testing.T) {
	for _, tc := range []struct {
		name     string
		sections []string
		tables   map[string][]map[string]any
	}{
		{"security_custom_rules name=null", []string{"security"}, map[string][]map[string]any{
			"security_custom_rules": {customRuleRow(nil)},
		}},
		{"nodes name=null（对照）", []string{"cluster"}, map[string][]map[string]any{
			"nodes": {{"name": nil, "ip_address": "10.0.0.5", "port": 8000}},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newBackupTestHandlers(t)
			seedAdminShared(t)
			body := buildBackup(t, backupFixtureOptions{Sections: tc.sections, Tables: tc.tables, EmptyConfigIfNil: true})

			// When：导入。
			rec := postBackupImport(t, h, body)
			t.Logf("import status=%d body=%s", rec.Code, strings.TrimSpace(rec.Body.String()))

			// Then：400（不得 500 无行号）且零写入。
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("导入畸形行 status=%d body=%s, want 400 点名行", rec.Code, rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), "security_custom_rules") && !strings.Contains(rec.Body.String(), "nodes") {
				t.Fatalf("错误文案未点名表: %s", rec.Body.String())
			}
			var n int
			if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_custom_rules`).Scan(&n); err != nil {
				t.Fatal(err)
			}
			if n != 0 {
				t.Fatalf("失败导入写入了 %d 行 security_custom_rules", n)
			}
		})
	}
}

// 目标（预览端点）：同一份畸形备份 → 预览 valid:false 且文案点名行；
// 合法行备份 → valid:true（照常通过）。
func TestValidateConfigImport_customRulesNullNamePreviewInvalid(t *testing.T) {
	build := func(name any) string {
		return buildBackup(t, backupFixtureOptions{
			Sections:         []string{"security"},
			Tables:           map[string][]map[string]any{"security_custom_rules": {customRuleRow(name)}},
			EmptyConfigIfNil: true,
		})
	}
	for _, tc := range []struct {
		label     string
		backup    string
		wantValid bool
	}{
		{"name=null", build(nil), false},
		{"name=纯空白", build("  "), false},
		{"合法行", build("规则乙"), true},
	} {
		t.Run(tc.label, func(t *testing.T) {
			// Given：畸形/合法备份落成服务器备份行。
			h := newBackupTestHandlers(t)
			h.cfg.BackupDir = t.TempDir()
			seedAdminShared(t)
			id := seedServerBackupRow(t, h, "preview-name-gate.json", []byte(tc.backup))

			// When：预览校验。
			rec := postImportValidateQuery(t, h, fmt.Sprintf("?backup_id=%d", id), "")
			if rec.Code != http.StatusOK {
				t.Fatalf("validate status=%d body=%s, want 200", rec.Code, rec.Body.String())
			}
			data := decodeImportValidateEnvelope(t, rec)

			// Then：valid 标记与文案符合契约。
			if data.Valid != tc.wantValid {
				t.Fatalf("预览 valid=%v, want %v（error=%q）", data.Valid, tc.wantValid, data.Error)
			}
			if !tc.wantValid {
				if !strings.Contains(data.Error, "security_custom_rules 第 1 行") || !strings.Contains(data.Error, "name 必须为非空字符串") {
					t.Fatalf("预览错误文案未点名行与字段: %q", data.Error)
				}
				var n int
				if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_custom_rules`).Scan(&n); err != nil {
					t.Fatal(err)
				}
				if n != 0 {
					t.Fatalf("预览写入了 %d 行", n)
				}
			}
		})
	}
}
