package handlers

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"testing"

	"lazy-balancer-v2/internal/db"
)

// 旧备份只有 read_only 而没有 api_read_only/mcp_read_only/api_enabled 键（或显式 NULL）时，
// 导入后协议只读列继承同行 read_only、api_enabled 回退 1；显式提交的轴值不得被覆盖。
func TestLegacyBackupAPIKeyReadOnlyInheritance(t *testing.T) {
	h := newBackupTestHandlers(t)
	seedLiveAdminShared(t)

	type rowSpec struct {
		id       int
		plain    string
		extra    map[string]any
		wantAPI  bool
		wantMCP  bool
		wantApiE bool
	}
	mkRow := func(s rowSpec) map[string]any {
		sum := sha256.Sum256([]byte(s.plain))
		row := map[string]any{
			"id": s.id, "name": fmt.Sprintf("k-%d", s.id), "key_hash": hex.EncodeToString(sum[:]),
			"key_prefix": s.plain[:12], "created_by": 1, "is_enabled": true, "mcp_enabled": true,
			"read_only": true,
		}
		for k, v := range s.extra {
			row[k] = v
		}
		return row
	}

	specs := []rowSpec{
		{
			id: 301, plain: "lb_sk_p3w314legacyro0000000000000001",
			extra:   map[string]any{},
			wantAPI: true, wantMCP: true, wantApiE: true,
		},
		{
			id: 302, plain: "lb_sk_p3w314nullro00000000000000002",
			extra:   map[string]any{"api_read_only": nil, "mcp_read_only": nil, "api_enabled": nil},
			wantAPI: true, wantMCP: true, wantApiE: true,
		},
		{
			id: 303, plain: "lb_sk_p3w314explicitapi0000000000003",
			extra:   map[string]any{"api_read_only": false},
			wantAPI: false, wantMCP: true, wantApiE: true,
		},
		{
			id: 304, plain: "lb_sk_p3w314writable0000000000000004",
			extra:   map[string]any{"read_only": false},
			wantAPI: false, wantMCP: false, wantApiE: true,
		},
		{
			id: 305, plain: "lb_sk_p3w314asymmodern00000000000005",
			extra:   map[string]any{"read_only": false, "api_read_only": true, "mcp_read_only": false},
			wantAPI: true, wantMCP: false, wantApiE: true,
		},
	}

	rows := make([]map[string]any, 0, len(specs))
	for _, s := range specs {
		rows = append(rows, mkRow(s))
	}
	body := backupJSONFixture(t, map[string][]map[string]any{"api_keys": rows}, map[string]any{}, []string{"users"})
	rec := postImportBytes(t, h, body)
	if rec.Code != http.StatusOK {
		t.Fatalf("旧备份导入被拒绝：status=%d body=%s, want 200", rec.Code, rec.Body.String())
	}

	for _, s := range specs {
		t.Run(fmt.Sprintf("key_%d", s.id), func(t *testing.T) {
			var dbLegacy, dbAPI, dbMCP, dbAPIEn bool
			if err := db.DB.QueryRow(`SELECT COALESCE(read_only,0), COALESCE(api_read_only,0), COALESCE(mcp_read_only,0), COALESCE(api_enabled,1) FROM api_keys WHERE id=?`, s.id).Scan(&dbLegacy, &dbAPI, &dbMCP, &dbAPIEn); err != nil {
				t.Fatal(err)
			}
			ident, err := db.ResolveAPIKeyIdentity(db.DB, s.plain)
			if err != nil {
				t.Fatalf("ResolveAPIKeyIdentity: %v", err)
			}
			t.Logf("row id=%d DB(apiRO=%v mcpRO=%v apiEn=%v legacyRO=%v) identity(apiRO=%v mcpRO=%v)", s.id, dbAPI, dbMCP, dbAPIEn, dbLegacy, ident.APIReadOnly, ident.MCPReadOnly)
			if dbAPI != s.wantAPI || dbMCP != s.wantMCP || dbAPIEn != s.wantApiE {
				t.Errorf("落库布尔列不符：api_read_only=%v mcp_read_only=%v api_enabled=%v, want %v/%v/%v",
					dbAPI, dbMCP, dbAPIEn, s.wantAPI, s.wantMCP, s.wantApiE)
			}
			if ident.APIReadOnly != s.wantAPI || ident.MCPReadOnly != s.wantMCP || ident.APIEnabled != s.wantApiE {
				t.Errorf("鉴权身份权限被放大或偏离预期：identity APIReadOnly=%v MCPReadOnly=%v APIEnabled=%v, want %v/%v/%v",
					ident.APIReadOnly, ident.MCPReadOnly, ident.APIEnabled, s.wantAPI, s.wantMCP, s.wantApiE)
			}
		})
	}
}

// api_enabled/api_read_only/mcp_read_only 必须与同表已登记的布尔列（mcp_enabled）走同一套 0/1 域类型门：
// 数值 2、负数、字符串布尔/数字一律在 validateV2BackupRows 拒绝；合法 true/false/0/1 放行。
func TestAPIKeyNewBooleanColumnsTypeGateParity(t *testing.T) {
	_ = newBackupTestHandlers(t)
	ctx := context.TODO()

	checkRow := func(col string, val any, present bool) error {
		row := map[string]any{
			"id": 401, "name": "gate-key", "key_hash": "hash-value", "key_prefix": "pref-1234567",
			"created_by": 1, "is_enabled": true, "read_only": false, "mcp_enabled": true,
		}
		if present {
			row[col] = val
		}
		bk := configBackup{Tables: map[string][]map[string]any{"api_keys": {row}}}
		return validateV2BackupRows(ctx, db.DB, bk)
	}

	invalidValues := []struct {
		label string
		val   any
	}{
		{"num_2_float", float64(2)},
		{"num_2_int", int(2)},
		{"num_minus_1", float64(-1)},
		{"str_true", "true"},
		{"str_yes", "yes"},
		{"str_1", "1"},
		{"str_0", "0"},
	}
	for _, col := range []string{"api_enabled", "api_read_only", "mcp_read_only"} {
		t.Run(col, func(t *testing.T) {
			// 正常对照：合法布尔与 0/1、缺键必须放行（与同表 mcp_enabled 判定一致）。
			for _, okVal := range []any{true, false, 0, 1, float64(0), float64(1)} {
				errTarget := checkRow(col, okVal, true)
				errRef := checkRow("mcp_enabled", okVal, true)
				if errTarget != nil || (errTarget == nil) != (errRef == nil) {
					t.Errorf("合法布尔值 %v(%T) 被误拒或与 mcp_enabled 不一致：err=%v refErr=%v", okVal, okVal, errTarget, errRef)
				}
			}
			if err := checkRow(col, nil, false); err != nil {
				t.Errorf("缺键不应报错：%v", err)
			}

			// 目标断言：非 0/1 数值与字符串布尔不得通过完整导入行校验。
			for _, tc := range invalidValues {
				errTarget := checkRow(col, tc.val, true)
				errRef := checkRow("mcp_enabled", tc.val, true)
				if errRef == nil {
					t.Fatalf("对照列 mcp_enabled 竟放行非法布尔值 %v(%T)", tc.val, tc.val)
				}
				if errTarget == nil {
					t.Errorf("布尔域缺口：%s=%v(%T) 通过了完整 validateV2BackupRows（同表布尔列 mcp_enabled 已正确拒绝）；数值 2 落库会使 ListAPIKeys 扫描 bool 失败返回 500",
						col, tc.val, tc.val)
				}
			}
		})
	}
}
