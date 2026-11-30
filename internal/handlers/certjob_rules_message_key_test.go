package handlers

// 规则侧 cert_jobs 消息写点契约（与 services 侧 certjob_message_write_sites 同族，
// 同族扫描机器化）：任何覆盖 cert_jobs.message 的写点都必须同清
// message_key/message_params——否则前端（FreeCertificates.vue）按 message_key
// 渲染出与 message 矛盾的上一状态句子：禁用/退役的行仍显示「开始申请证书」
// 「签发失败：旧 CA 错误」。

import (
	"database/sql"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/db"
)

// seedKeyedCertJob 造一条带上一状态消息键的任务行（签发中途），返回任务 id。
func seedKeyedCertJob(t *testing.T, ruleID, domain, status, key, params string) int {
	t.Helper()
	var paramsArg any
	if params != "" {
		paramsArg = params
	}
	res, err := db.DB.Exec(`INSERT INTO cert_jobs (rule_id,domain,status,message,message_key,message_params,cert_pem,key_pem,ca_provider_id)
		VALUES (?,?,?, '开始申请证书', ?, ?, 'PEM','KEY',1)`, ruleID, domain, status, key, paramsArg)
	if err != nil {
		t.Fatalf("seed keyed cert job: %v", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		t.Fatalf("read seeded job id: %v", err)
	}
	return int(id)
}

// assertJobMessageKeyCleared 断言行的消息键/参数已清且 message 为新状态文案。
func assertJobMessageKeyCleared(t *testing.T, id int, wantMessage string) {
	t.Helper()
	var msg, key string
	var params sql.NullString
	if err := db.DB.QueryRow(`SELECT COALESCE(message,''), COALESCE(message_key,''), message_params FROM cert_jobs WHERE id=?`, id).
		Scan(&msg, &key, &params); err != nil {
		t.Fatalf("read cert job %d: %v", id, err)
	}
	if key != "" || params.Valid {
		t.Errorf("任务 %d 残留上一状态消息键 message_key=%q params=%q（气泡会显示旧句子），want 已清", id, key, params.String)
	}
	if msg != wantMessage {
		t.Errorf("任务 %d message=%q, want %q", id, msg, wantMessage)
	}
}

func TestDisableCertJobsForRule_clearsStaleMessageKey(t *testing.T) {
	initializeRuleFeatureTestDB(t)
	jobID := seedKeyedCertJob(t, "lb_disable_key", "a.test", "creating_order", "cert.jobIssuanceStarted", `["x"]`)

	tx, err := db.DB.Begin()
	if err != nil {
		t.Fatal(err)
	}
	n, err := disableCertJobsForRuleTx(tx, "lb_disable_key")
	if err != nil {
		tx.Rollback()
		t.Fatalf("disable cert jobs: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}
	if n != 1 {
		t.Fatalf("rows affected=%d, want 1", n)
	}
	assertJobMessageKeyCleared(t, jobID, "规则已禁用，任务已暂停")
}

func TestRetireCertJobsForDomain_clearsStaleMessageKey(t *testing.T) {
	initializeRuleFeatureTestDB(t)
	jobID := seedKeyedCertJob(t, "lb_retire_key", "b.test", "creating_order", "cert.jobIssuanceStarted", "")

	if err := retireCertJobsForDomain(db.DB, "lb_retire_key", "b.test", reversedACMEDomainForm("b.test"), "域名迁移事务开启失败"); err != nil {
		t.Fatalf("retire cert jobs: %v", err)
	}
	var msg string
	if err := db.DB.QueryRow(`SELECT COALESCE(message,'') FROM cert_jobs WHERE id=?`, jobID).Scan(&msg); err != nil {
		t.Fatal(err)
	}
	assertJobMessageKeyCleared(t, jobID, msg)
	if !strings.HasSuffix(msg, "旧域任务退役") {
		t.Errorf("退役 message=%q, want 以「旧域任务退役」结尾", msg)
	}
}

// TestCertJobMessageWriteSites_clearKeyColumnsTogether 源码级同族守卫：internal/
// 下生产代码里每条写 message 列的 UPDATE cert_jobs SET 语句必须同写 message_key
// 列。语句文本按 Go 字面量取（`+` 拼接链合并为一个片段），按 AST 取、注释里的
// 示例不计；所在函数源码已显式处理 message_key 的动态拼接（迁移按列存在性决定
// 是否清键）放行。
func TestCertJobMessageWriteSites_clearKeyColumnsTogether(t *testing.T) {
	root := filepath.Join("..", "..", "internal")
	stmtStart := regexp.MustCompile(`UPDATE cert_jobs SET`)
	writesMessage := regexp.MustCompile(`\bmessage\s*=`)
	writesKey := regexp.MustCompile(`\bmessage_key\s*=`)
	unquote := func(lit *ast.BasicLit) string {
		text, err := strconv.Unquote(lit.Value)
		if err != nil {
			return ""
		}
		return text
	}
	// check 在一段语句文本里找违规写点，命中按 pos 记入 offenders。
	check := func(text, pos string, offenders *[]string) {
		for _, loc := range stmtStart.FindAllStringIndex(text, -1) {
			frag := text[loc[0]:]
			if i := strings.IndexByte(frag, ';'); i >= 0 {
				frag = frag[:i]
			}
			if writesMessage.MatchString(frag) && !writesKey.MatchString(frag) {
				*offenders = append(*offenders, pos)
			}
		}
	}
	var offenders []string
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		file, err := parser.ParseFile(fset, path, src, 0)
		if err != nil {
			return err
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			fnSrc := string(src[fset.Position(fn.Pos()).Offset:fset.Position(fn.End()).Offset])
			if strings.Contains(fnSrc, "message_key") {
				continue // 函数已显式处理消息键（含按列存在性的动态拼接）
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				switch e := n.(type) {
				case *ast.BinaryExpr:
					if e.Op != token.ADD {
						return true
					}
					var joined strings.Builder
					ast.Inspect(e, func(part ast.Node) bool {
						if lit, ok := part.(*ast.BasicLit); ok && lit.Kind == token.STRING {
							joined.WriteString(unquote(lit))
						}
						return true
					})
					if !strings.Contains(joined.String(), "UPDATE cert_jobs SET") {
						return true
					}
					check(joined.String(), fset.Position(e.Pos()).String(), &offenders)
					return false
				case *ast.BasicLit:
					if e.Kind != token.STRING {
						return true
					}
					check(unquote(e), fset.Position(e.Pos()).String(), &offenders)
					return true
				}
				return true
			})
		}
		return nil
	})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if len(offenders) > 0 {
		t.Errorf("以下 UPDATE cert_jobs SET 写了 message 却不清 message_key/message_params（气泡会显示上一状态句子）：\n  %s", strings.Join(offenders, "\n  "))
	}
}
