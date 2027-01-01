package services

import (
	"database/sql"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"lazy-balancer-v2/internal/db"
)

func p3w306CountReloadRows(t *testing.T, dbHandle *sql.DB) int {
	t.Helper()
	var n int
	if err := dbHandle.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action = '重载'`).Scan(&n); err != nil {
		t.Fatalf("count reload rows: %v", err)
	}
	return n
}

func p3w306StageReloadReceipt(t *testing.T, database *sql.DB) (*CaddyService, *sql.Tx) {
	t.Helper()
	useTemporaryCertDir(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(server.Close)

	svc := NewCaddyService(server.URL)
	tx, err := database.Begin()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		pendingReloadAudits.Delete(tx)
		_ = tx.Rollback()
	})

	applied, err := svc.ApplyConfigFromTx(tx, false, ReloadAuditMeta{Source: "config_import", Operator: "p3w306-receipt"})
	if err != nil {
		t.Fatalf("ApplyConfigFromTx failed: %v", err)
	}
	if len(applied) == 0 {
		t.Fatal("ApplyConfigFromTx returned empty payload without real /load")
	}
	if _, ok := pendingReloadAudits.Load(tx); !ok {
		t.Fatal("pendingReloadAudits should hold staged receipt after in-tx /load success")
	}
	return svc, tx
}

// TestP3W306ReloadReceiptCommitControl 对照：成功路径提交收尾落审计接口
// 恰好落一次重载审计并移除回执键。
func TestP3W306ReloadReceiptCommitControl(t *testing.T) {
	database := setupIsolatedDBWithMetrics(t)
	if db.AuditDB == nil {
		t.Fatal("audit database not initialized")
	}
	svc, tx := p3w306StageReloadReceipt(t, database)
	before := p3w306CountReloadRows(t, db.AuditDB)

	if !svc.RecordPendingReloadAudit(tx) {
		t.Fatal("首次提交收尾应返回 true")
	}
	if _, ok := pendingReloadAudits.Load(tx); ok {
		t.Fatal("提交收尾后回执键应已移除")
	}
	if got := p3w306CountReloadRows(t, db.AuditDB); got != before+1 {
		t.Fatalf("提交收尾审计行增量=%d, 期望 1", got-before)
	}
	if svc.RecordPendingReloadAudit(tx) {
		t.Fatal("重复提交收尾应返回 false（幂等）")
	}
	if got := p3w306CountReloadRows(t, db.AuditDB); got != before+1 {
		t.Fatalf("重复收尾后审计行数变化: %d, 期望 %d", got, before+1)
	}
	_ = tx.Commit()
}

// TestP3W306ReloadReceiptRollbackDiscard 目标：回执丢弃方法只删键、不写审计；
// 导入会话 abort 回滚路径调用该方法清理已挂回执，回滚后不再残留回执键。
func TestP3W306ReloadReceiptRollbackDiscard(t *testing.T) {
	t.Run("import_abort_wires_discard", func(t *testing.T) {
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, "../handlers/config_import_coordinator.go", nil, 0)
		if err != nil {
			t.Fatalf("parse import coordinator: %v", err)
		}
		foundAbort := false
		wiredDiscard := false
		wantMethod := "ForgetPendingReload" + "Audit"
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Name.Name != "abort" || fn.Recv == nil || len(fn.Recv.List) == 0 || fn.Body == nil {
				continue
			}
			recvType := fn.Recv.List[0].Type
			if star, ok := recvType.(*ast.StarExpr); ok {
				recvType = star.X
			}
			ident, ok := recvType.(*ast.Ident)
			if !ok || ident.Name != "configImportSession" {
				continue
			}
			foundAbort = true
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if ok && sel.Sel != nil && sel.Sel.Name == wantMethod {
					wiredDiscard = true
				}
				return true
			})
		}
		if !foundAbort {
			t.Fatal("未找到 configImportSession.abort 函数")
		}
		if !wiredDiscard {
			t.Errorf("configImportSession.abort 未调用 %s：ApplyConfigFromTxCertAwareForce 成功后的 BumpClusterVersion/清理计划/commit 失败回滚会残留 pendingReloadAudits 键", wantMethod)
		}
	})

	t.Run("discard_removes_key_without_audit", func(t *testing.T) {
		database := setupIsolatedDBWithMetrics(t)
		if db.AuditDB == nil {
			t.Fatal("audit database not initialized")
		}
		svc, tx := p3w306StageReloadReceipt(t, database)
		before := p3w306CountReloadRows(t, db.AuditDB)

		methodName := "ForgetPendingReload" + "Audit"
		m := reflect.ValueOf(svc).MethodByName(methodName)
		if !m.IsValid() {
			t.Fatalf("CaddyService 缺少只删回执键、不写成功重载审计的 %s(key any) 方法，回滚/丢弃路径无法消除回执驻留", methodName)
		}
		m.Call([]reflect.Value{reflect.ValueOf(tx)})

		if _, ok := pendingReloadAudits.Load(tx); ok {
			t.Fatal("丢弃回执后 pendingReloadAudits 仍持有该 tx 键")
		}
		if err := tx.Rollback(); err != nil {
			t.Fatalf("tx.Rollback failed: %v", err)
		}
		if svc.RecordPendingReloadAudit(tx) {
			t.Fatal("回滚后已丢弃的回执不应再被 RecordPendingReloadAudit 落盘")
		}
		if got := p3w306CountReloadRows(t, db.AuditDB); got != before {
			t.Fatalf("丢弃回执产生了假重载审计：行增量=%d, 期望 0", got-before)
		}
	})
}
