package handlers

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/services"
)

// 分析「BUSY 返回 503」用例：是否经真实 HTTP 入口驱动、是否仍在测试体内自行调用
// 可重试谓词手算状态码、是否断言 503。
func p3w3_17IngestBusyHTTPContract(fn *ast.FuncDecl) (drivesHTTP, selfMapsRetryable, asserts503 bool) {
	if fn == nil || fn.Body == nil {
		return false, false, false
	}
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CallExpr:
			switch fun := node.Fun.(type) {
			case *ast.SelectorExpr:
				switch fun.Sel.Name {
				case "ServeHTTP", "handleIngest", "postSecurityEventsBatch":
					drivesHTTP = true
				case "securityEventsIngestErrorRetryable":
					selfMapsRetryable = true
				}
			case *ast.Ident:
				switch fun.Name {
				case "handleIngest", "postSecurityEventsBatch":
					drivesHTTP = true
				case "securityEventsIngestErrorRetryable":
					selfMapsRetryable = true
				}
			}
		case *ast.SelectorExpr:
			if node.Sel.Name == "StatusServiceUnavailable" {
				asserts503 = true
			}
		}
		return true
	})
	return drivesHTTP, selfMapsRetryable, asserts503
}

func p3w3_17FindFuncDecl(file *ast.File, name string) *ast.FuncDecl {
	for _, decl := range file.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && fn.Name.Name == name {
			return fn
		}
	}
	return nil
}

// BUSY 503 测试契约：TestSecurityEventsIPCHandler_busyReturns503 必须真实驱动
// handleIngest/ingestRouter 并断言响应码 503，而不是在测试内用谓词自算 code。
func TestP3w3_17BusyReturns503TestDrivesRealHTTPHandler(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "securityevents_ingest_retryable_test.go", nil, 0)
	if err != nil {
		t.Fatalf("parse securityevents_ingest_retryable_test.go: %v", err)
	}
	fn := p3w3_17FindFuncDecl(file, "TestSecurityEventsIPCHandler_busyReturns503")
	if fn == nil {
		t.Fatal("未找到 TestSecurityEventsIPCHandler_busyReturns503")
	}
	drivesHTTP, selfMaps, asserts503 := p3w3_17IngestBusyHTTPContract(fn)
	if !drivesHTTP || selfMaps || !asserts503 {
		t.Fatalf("TestSecurityEventsIPCHandler_busyReturns503 未通过真实 HTTP handler 验证 BUSY→503：drives_http_handler=%v calls_retryable_helper_in_test=%v asserts_503=%v（want drives=true, helper=false, asserts503=true）",
			drivesHTTP, selfMaps, asserts503)
	}
}

// 正常对照：判据本身对正反样例判别正确，且当前生产 handler 在真实写锁下确实回 503。
func TestP3w3_17IngestBusyGuardAndHTTPControl(t *testing.T) {
	goodSrc := `package handlers
import ("net/http"; "net/http/httptest")
func TestGood(t *testingT) { h := &SecurityEventsIPCServer{}; rec := httptest.NewRecorder(); req := httptest.NewRequest("POST", "/x", nil); http.HandlerFunc(h.handleIngest).ServeHTTP(rec, req); if rec.Code != http.StatusServiceUnavailable { t.Fatal("bad") } }
`
	badSrc := `package handlers
import "net/http"
func TestBad(t *testingT) { code := http.StatusInternalServerError; if securityEventsIngestErrorRetryable(err) { code = http.StatusServiceUnavailable } }
`
	fset := token.NewFileSet()
	goodFile, err := parser.ParseFile(fset, "good_test.go", goodSrc, 0)
	if err != nil {
		t.Fatalf("parse good fixture: %v", err)
	}
	badFile, err := parser.ParseFile(fset, "bad_test.go", badSrc, 0)
	if err != nil {
		t.Fatalf("parse bad fixture: %v", err)
	}
	gHTTP, gSelf, g503 := p3w3_17IngestBusyHTTPContract(p3w3_17FindFuncDecl(goodFile, "TestGood"))
	if !gHTTP || gSelf || !g503 {
		t.Fatalf("判据误判合规样例：http=%v self=%v 503=%v", gHTTP, gSelf, g503)
	}
	bHTTP, bSelf, _ := p3w3_17IngestBusyHTTPContract(p3w3_17FindFuncDecl(badFile, "TestBad"))
	if bHTTP || !bSelf {
		t.Fatalf("判据误判自算状态码样例：http=%v self=%v", bHTTP, bSelf)
	}

	// 生产行为对照：持真实 MetricsDB 写锁时向 ingestRouter POST，应返回 503。
	setupSecurityPolicyTestDB(t)
	ctx := context.Background()
	if _, err := db.MetricsDB.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS p3w3_17_busy_probe (id INTEGER)`); err != nil {
		t.Fatalf("create probe table: %v", err)
	}
	locker, err := db.MetricsDB.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin metrics locker: %v", err)
	}
	defer locker.Rollback()
	if _, err := locker.ExecContext(ctx, `INSERT INTO p3w3_17_busy_probe (id) VALUES (0)`); err != nil {
		t.Fatalf("locker write: %v", err)
	}
	for range 4 {
		_, _ = db.MetricsDB.ExecContext(ctx, `PRAGMA busy_timeout = 20`)
	}
	h := &SecurityEventsIPCServer{}
	rec := postSecurityEventsBatch(t, h, securityEventsIPCTestLine("tx-p3w3-17-busy", "198.51.100.77", false, 1786447399)+"\n")
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("真实 HTTP 摄取在 BUSY 下 status=%d body=%s, want 503", rec.Code, rec.Body.String())
	}

	getRec := httptest.NewRecorder()
	http.HandlerFunc(h.ingestRouter).ServeHTTP(getRec, httptest.NewRequest(http.MethodGet, services.SecurityEventsIPCIngestPath, nil))
	if getRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("非 POST 方法 status=%d, want 405", getRec.Code)
	}
}
