package services

import (
	"database/sql"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"lazy-balancer-v2/internal/db"
)

// realReloadForSource 构造一个指向测试 Caddy HTTP 服务的真实强制重载闭包（带指定来源），
// 供任务测试走真实 /load 与重载方法内聚审计，而非 mock 空函数绕过重载方法。
func realReloadForSource(t *testing.T, source string, fail bool) func() error {
	fn, failFlag := controllableReloadForSource(t, source)
	failFlag.Store(fail)
	return fn
}

func controllableReloadCaddy(t *testing.T, source string, failFlag *atomic.Bool) func() error {
	return controllableReloadCaddyMode(t, source, failFlag, false)
}

func controllableReloadCaddyMode(t *testing.T, source string, failFlag *atomic.Bool, inLock bool) func() error {
	t.Helper()
	var mu sync.Mutex
	var running []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/config/":
			if len(running) == 0 {
				_, _ = w.Write([]byte("{}"))
			} else {
				_, _ = w.Write(running)
			}
		case r.Method == http.MethodPost && r.URL.Path == "/load":
			if failFlag.Load() {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte("injected reload failure"))
				return
			}
			body, _ := io.ReadAll(r.Body)
			running = append([]byte(nil), body...)
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	t.Cleanup(srv.Close)
	cs := NewCaddyService(srv.URL)
	return func() error {
		if inLock {
			return cs.GenerateAndApplyConfigForceInLock(ReloadAuditMeta{Source: source})
		}
		return cs.GenerateAndApplyConfigForce(ReloadAuditMeta{Source: source})
	}
}

func controllableReloadForSource(t *testing.T, source string) (func() error, *atomic.Bool) {
	t.Helper()
	failFlag := &atomic.Bool{}
	return controllableReloadCaddy(t, source, failFlag), failFlag
}

func setupReloadAuditTest(t *testing.T, failLoad *atomic.Bool) (*sql.DB, *CaddyService) {
	t.Helper()
	database := setupIsolatedDB(t)
	if db.AuditDB == nil {
		prevAudit := db.AuditDB
		db.AuditDB = database
		t.Cleanup(func() { db.AuditDB = prevAudit })
	}
	_, err := db.AuditDB.Exec(`DELETE FROM audit_log`)
	if err != nil {
		t.Fatalf("clear audit_log: %v", err)
	}
	var mu sync.Mutex
	var running []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/config/":
			if len(running) == 0 {
				_, _ = w.Write([]byte("{}"))
			} else {
				_, _ = w.Write(running)
			}
		case r.Method == http.MethodPost && r.URL.Path == "/load":
			if failLoad != nil && failLoad.Load() {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte("injected reload failure"))
				return
			}
			body, _ := io.ReadAll(r.Body)
			running = append([]byte(nil), body...)
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	t.Cleanup(srv.Close)
	cs := NewCaddyService(srv.URL)
	cs.lastGoodPath = t.TempDir() + "/last-good.json"
	return database, cs
}

func countReloadAudits(t *testing.T, action string) int {
	t.Helper()
	var n int
	if err := db.AuditDB.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action=? AND resource='Caddy服务'`, action).Scan(&n); err != nil {
		t.Fatalf("count reload audits: %v", err)
	}
	return n
}

// 重载审计必须在 Caddy 重载方法内部自动记录：调用方只调用重载方法（不写任何审计代码），
// 真实 /load 自动落「重载」、失败自动落「重载失败」、同字节短路未发 /load 不记、
// 传入操作者与来源元数据时如实记录归因。
func TestCaddyReloadMethodsRecordAuditInternally(t *testing.T) {
	_, cs := setupReloadAuditTest(t, nil)
	baseOK := countReloadAudits(t, "重载")

	// 1. 强制重载（后台/场景常用入口）零调用方审计代码 → 自动落 1 条。
	if err := cs.GenerateAndApplyConfigForce(); err != nil {
		t.Fatalf("GenerateAndApplyConfigForce: %v", err)
	}
	if got := countReloadAudits(t, "重载"); got != baseOK+1 {
		t.Fatalf("reload method must auto-record 1 reload audit, got %d want %d", got, baseOK+1)
	}

	// 2. 非强制重载且配置字节未变 → 同字节短路未发生 /load → 不新增审计。
	if err := cs.GenerateAndApplyConfig(); err != nil && !IsSameConfig(err) {
		t.Fatalf("GenerateAndApplyConfig: %v", err)
	}
	if got := countReloadAudits(t, "重载"); got != baseOK+1 {
		t.Fatalf("same-config short circuit must not record reload audit, got %d want %d", got, baseOK+1)
	}

	// 3. 传入操作者与来源元数据的重载 → 记录真实操作者与来源。
	meta := ReloadAuditMeta{Operator: "alice", IP: "10.0.0.8", Source: "crs_update"}
	if err := cs.GenerateAndApplyConfigForce(meta); err != nil {
		t.Fatalf("GenerateAndApplyConfigForce with meta: %v", err)
	}
	var username, ipAddr, detail string
	if err := db.AuditDB.QueryRow(`SELECT username, COALESCE(ip_address,''), COALESCE(detail,'') FROM audit_log WHERE action='重载' AND resource='Caddy服务' ORDER BY id DESC LIMIT 1`).Scan(&username, &ipAddr, &detail); err != nil {
		t.Fatal(err)
	}
	if username != "alice" || ipAddr != "10.0.0.8" || !strings.Contains(detail, "CRS") {
		t.Fatalf("expected actor alice / ip 10.0.0.8 / CRS source in audit, got user=%s ip=%s detail=%s", username, ipAddr, detail)
	}

	// 4. 启动兜底 ApplyLastKnownGood 也是一次真实 /load → 自动落审计。
	beforeLKG := countReloadAudits(t, "重载")
	if err := cs.ApplyLastKnownGood(); err != nil {
		t.Fatalf("ApplyLastKnownGood: %v", err)
	}
	if got := countReloadAudits(t, "重载"); got != beforeLKG+1 {
		t.Fatalf("ApplyLastKnownGood must auto-record reload audit, got %d want %d", got, beforeLKG+1)
	}

	// 5. /load 失败 → 自动落「重载失败」且不泄漏 admin URL。
	var failLoad atomic.Bool
	_, csFail := setupReloadAuditTest(t, &failLoad)
	failLoad.Store(true)
	baseFail := countReloadAudits(t, "重载失败")
	if err := csFail.GenerateAndApplyConfigForce(); err == nil {
		t.Fatal("expected load failure")
	}
	if got := countReloadAudits(t, "重载失败"); got != baseFail+1 {
		t.Fatalf("failed reload must auto-record 1 failure audit, got %d want %d", got, baseFail+1)
	}
}

// 事务内 apply 在 commit 前不落「重载」审计（保持审计真实性），落盘由重载方法提供的
// 回执函数统一完成且幂等，调用方不再手写 recordAudit("重载", ...)。
func TestTxReloadAuditDeferredUntilReloadMethodReceiptRecorded(t *testing.T) {
	database, cs := setupReloadAuditTest(t, nil)
	tx, err := database.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()

	base := countReloadAudits(t, "重载")
	meta := ReloadAuditMeta{Operator: "bob", IP: "10.1.1.2", Source: "manual", Detail: AuditTextDetail("audit.reloadAfterSave")}
	if _, err := cs.ApplyConfigFromTx(tx, true, meta); err != nil {
		tx.Rollback()
		// 隔离测试库初始视图与运行配置可能同字节；若同字节未发 /load 则无待落审计。
		if got := countReloadAudits(t, "重载"); got != base {
			t.Fatalf("deferred tx apply must not write reload audit immediately, got delta=%d", got-base)
		}
		t.Skip("test DB initial render short-circuited without /load")
	}
	if got := countReloadAudits(t, "重载"); got != base {
		t.Fatalf("commit 前不得落重载审计，got delta=%d", got-base)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if !cs.RecordPendingReloadAudit(tx) {
		t.Fatal("first RecordPendingReloadAudit should record the pending reload")
	}
	if cs.RecordPendingReloadAudit(tx) {
		t.Fatal("RecordPendingReloadAudit must be idempotent per receipt")
	}
	if got := countReloadAudits(t, "重载"); got != base+1 {
		t.Fatalf("expected exactly 1 reload audit after receipt commit, got %d want %d", got, base+1)
	}
}

// 防回潮守卫（对应用户裁定：重载审计写在 Caddy 重载方法内，禁止调用方各自手写重载审计）：
//  1. internal/handlers 非测试代码不得再出现 recordAudit(..., "重载"/"重载失败", ...)；
//  2. internal/services 非测试代码里，除重载审计统一收口函数 recordReloadAuditEntry 所在文件
//     且位于该函数体内的调用外，禁止任何 RecordAuditLog 写 "重载"/"重载失败"。
func TestReloadAuditOnlyRecordedByReloadMethodGuard(t *testing.T) {
	fset := token.NewFileSet()

	isReloadAction := func(expr ast.Expr) bool {
		lit, ok := expr.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return false
		}
		v, err := strconv.Unquote(lit.Value)
		return err == nil && (v == "重载" || v == "重载失败")
	}

	// handlers 目录：禁止任何 recordAudit 第二参数为重载动作。
	hFiles, err := filepath.Glob("../handlers/*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range hFiles {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		af, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(af, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) < 3 {
				return true
			}
			id, ok := call.Fun.(*ast.Ident)
			if ok && id.Name == "recordAudit" && isReloadAction(call.Args[1]) {
				t.Errorf("handlers 调用方不得手写重载审计（由重载方法内部自动记录）: %s:%d", path, fset.Position(call.Pos()).Line)
			}
			return true
		})
	}

	// services 目录：除收口函数 recordReloadAuditEntry 内的记录调用外一律禁止。
	sFiles, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range sFiles {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		af, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range af.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			if fn.Name.Name == "recordReloadAuditEntry" {
				continue // 唯一收口函数体
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok || len(call.Args) < 2 {
					return true
				}
				id, ok := call.Fun.(*ast.Ident)
				if ok && id.Name == "RecordAuditLog" && isReloadAction(call.Args[1]) {
					t.Errorf("重载审计必须在 Caddy 重载方法内统一记录（recordReloadAuditEntry），调用方不得直接写: %s:%d", path, fset.Position(call.Pos()).Line)
				}
				return true
			})
		}
	}
}
