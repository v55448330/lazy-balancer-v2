package services

import (
	"bytes"
	"context"
	"encoding/json"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 在内存 AST 上向 securityEventRecord 注入一个计入 rowBytes 的新文本字段
// ExtraEvidence，但不修改 securityEventsRowMaxBytes：真实的防回归守卫应当报错。
func p3w3_17InjectUnbudgetedRowField(src []byte, origPath string) ([]byte, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, origPath, src, 0)
	if err != nil {
		return nil, err
	}
	injectedStruct := false
	injectedSum := false
	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.GenDecl:
			if d.Tok != token.TYPE {
				continue
			}
			for _, spec := range d.Specs {
				ts, ok := spec.(*ast.TypeSpec)
				if !ok || ts.Name.Name != "securityEventRecord" {
					continue
				}
				st, ok := ts.Type.(*ast.StructType)
				if !ok {
					continue
				}
				st.Fields.List = append(st.Fields.List, &ast.Field{
					Names: []*ast.Ident{ast.NewIdent("ExtraEvidence")},
					Type:  ast.NewIdent("string"),
				})
				injectedStruct = true
			}
		case *ast.FuncDecl:
			if d.Name.Name != "rowBytes" || d.Recv == nil || len(d.Recv.List) == 0 || d.Body == nil {
				continue
			}
			for _, stmt := range d.Body.List {
				ret, ok := stmt.(*ast.ReturnStmt)
				if !ok || len(ret.Results) != 1 {
					continue
				}
				recVar := d.Recv.List[0].Names[0].Name
				lenCall := &ast.CallExpr{
					Fun: ast.NewIdent("len"),
					Args: []ast.Expr{&ast.SelectorExpr{
						X:   ast.NewIdent(recVar),
						Sel: ast.NewIdent("ExtraEvidence"),
					}},
				}
				ret.Results[0] = &ast.BinaryExpr{X: ret.Results[0], Op: token.ADD, Y: lenCall}
				injectedSum = true
			}
		}
	}
	if !injectedStruct || !injectedSum {
		return nil, &os.PathError{Op: "inject ExtraEvidence anchor", Path: origPath, Err: os.ErrNotExist}
	}
	var buf bytes.Buffer
	if err := format.Node(&buf, fset, file); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func p3w3_17RunRowBytesGuardTests(t *testing.T, overlayPath string) (int, string) {
	t.Helper()
	for attempt := 1; attempt <= 3; attempt++ {
		ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
		// -skip 排除本文件外层测试，严禁子测试递归调用自身。
		args := []string{"test", "-count=1", "-timeout=60s", "-p=1", "-run", "[rR]owBytes|RowMaxBytes", "-skip", "^TestP3w3_17"}
		if overlayPath != "" {
			args = append(args, "-overlay="+overlayPath)
		}
		args = append(args, ".")
		cmd := exec.CommandContext(ctx, "go", args...)
		cmd.Env = append(os.Environ(), "GOMAXPROCS=4")
		out, err := cmd.CombinedOutput()
		cancel()
		exitCode := 0
		if err != nil {
			if ee, ok := err.(*exec.ExitError); ok {
				exitCode = ee.ExitCode()
			} else {
				exitCode = -1
			}
		}
		// 并行批次临时写文件可能造成子进程编译瞬时失败；非测试断言失败时短暂重试。
		if exitCode != 0 && !strings.Contains(string(out), "--- FAIL:") && attempt < 3 {
			time.Sleep(5 * time.Second)
			continue
		}
		return exitCode, string(out)
	}
	return -1, "unreachable"
}

func TestP3w3_17RowBytesGuardDetectsUnbudgetedField(t *testing.T) {
	origAbs, err := filepath.Abs("securityevents.go")
	if err != nil {
		t.Fatal(err)
	}
	src, err := os.ReadFile(origAbs)
	if err != nil {
		t.Fatalf("read securityevents.go: %v", err)
	}
	mutated, err := p3w3_17InjectUnbudgetedRowField(src, origAbs)
	if err != nil {
		t.Fatalf("构造变异源码失败: %v", err)
	}
	if _, err := parser.ParseFile(token.NewFileSet(), "securityevents.go", mutated, 0); err != nil {
		t.Fatalf("变异后源码语法错误: %v", err)
	}
	tmp := t.TempDir()
	mutPath := filepath.Join(tmp, "securityevents.go")
	if err := os.WriteFile(mutPath, mutated, 0644); err != nil {
		t.Fatal(err)
	}
	overlayBytes, err := json.Marshal(map[string]map[string]string{"Replace": {origAbs: mutPath}})
	if err != nil {
		t.Fatal(err)
	}
	overlayPath := filepath.Join(tmp, "overlay.json")
	if err := os.WriteFile(overlayPath, overlayBytes, 0644); err != nil {
		t.Fatal(err)
	}

	exitCode, out := p3w3_17RunRowBytesGuardTests(t, overlayPath)
	if exitCode == 0 {
		t.Fatalf("rowBytes 防回归守卫未检出「新增 ExtraEvidence 计入 rowBytes 但未预留上限」：变异下相关守卫测试仍退出 0\n%s", out)
	}
	if !strings.Contains(out, "--- FAIL:") {
		t.Fatalf("变异测试以非断言方式失败（exit=%d），无法证明守卫捕获回归：\n%s", exitCode, out)
	}
}

// 正常对照：未变异基线下 rowBytes/RowMaxBytes 相关测试全绿，且变异注入器产物可解析。
func TestP3w3_17RowBytesGuardBaselineControl(t *testing.T) {
	src, err := os.ReadFile("securityevents.go")
	if err != nil {
		t.Fatal(err)
	}
	absPath, err := filepath.Abs("securityevents.go")
	if err != nil {
		t.Fatal(err)
	}
	mutated, err := p3w3_17InjectUnbudgetedRowField(src, absPath)
	if err != nil {
		t.Fatalf("注入器失败: %v", err)
	}
	if !bytes.Contains(mutated, []byte("ExtraEvidence")) {
		t.Fatal("变异产物缺少 ExtraEvidence 字段")
	}
	exitCode, out := p3w3_17RunRowBytesGuardTests(t, "")
	if exitCode != 0 {
		t.Fatalf("基线 rowBytes 相关测试未通过（exit=%d）：\n%s", exitCode, out)
	}
}
