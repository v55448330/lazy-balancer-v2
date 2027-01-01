package lbhuman

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strings"
	"testing"
)

// TestP3W306CCRPSFormulaControl 对照：evalCC 实际按「次/秒 × 窗口秒数」判定，
// RPS=5、窗口 10s 时 Count=50 不触发、Count=51 触发（证伪「次/窗口」口径）。
func TestP3W306CCRPSFormulaControl(t *testing.T) {
	th := ccThresholds{RPSLimit: 5}
	if res := evalCC(CCWindowStats{Count: 50, WindowSec: 10}, th); res.Triggered {
		t.Fatalf("Count=50, RPS=5, WindowSec=10 不应触发, got %+v", res)
	}
	res := evalCC(CCWindowStats{Count: 51, WindowSec: 10}, th)
	if !res.Triggered || res.Reason != "rps_spike" {
		t.Fatalf("Count=51, RPS=5, WindowSec=10 应触发 rps_spike, got %+v", res)
	}
	if res := evalCC(CCWindowStats{Count: 40, WindowSec: 10}, ccThresholds{RPSLimit: 50}); res.Triggered {
		t.Fatalf("Count=40 在 RPS=50 时不应触发, got %+v", res)
	}
}

// TestP3W306CCRPSLimitCommentMatchesRPS 目标：HumanConfig.CCRPSLimit 注释单位为次/秒（RPS），
// 不再写误导性的「次/窗口」。
func TestP3W306CCRPSLimitCommentMatchesRPS(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "handler.go", nil, parser.ParseComments)
	if err != nil {
		t.Fatalf("parse handler.go: %v", err)
	}

	var commentText string
	found := false
	for _, decl := range file.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.TYPE {
			continue
		}
		for _, spec := range gen.Specs {
			ts, ok := spec.(*ast.TypeSpec)
			if !ok || ts.Name.Name != "HumanConfig" {
				continue
			}
			st, ok := ts.Type.(*ast.StructType)
			if !ok {
				continue
			}
			for _, field := range st.Fields.List {
				for _, name := range field.Names {
					if name.Name != "CCRPSLimit" {
						continue
					}
					found = true
					if field.Comment != nil {
						commentText += " " + field.Comment.Text()
					}
					if field.Doc != nil {
						commentText += " " + field.Doc.Text()
					}
				}
			}
		}
	}
	if !found {
		t.Fatal("未在 HumanConfig 中找到 CCRPSLimit 字段")
	}
	commentText = strings.TrimSpace(commentText)
	if strings.Contains(commentText, "次/窗口") {
		t.Errorf("CCRPSLimit 注释仍写「次/窗口」（与 evalCC 的 RPS×窗口秒数公式及 JSON 键 cc_rps_limit 相反）：%s", commentText)
	}
	if !strings.Contains(commentText, "次/秒") && !strings.Contains(commentText, "RPS") {
		t.Errorf("CCRPSLimit 注释未标明次/秒（RPS）单位：%s", commentText)
	}
}
