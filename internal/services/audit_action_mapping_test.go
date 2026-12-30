package services

// 审计动作 → 前端标签颜色映射契约：色调表曾长期靠人肉与后端词条 diff
// 维护，反复出现漏映射。本测试把契约固化为 CI 卡口：
//  1. 用与 audit_vocabulary_test.go 相同的 AST 扫描提取后端全部可落库动作词条
//     （RecordAuditLog/recordAudit/recordSystemAudit 字面量 + FormatAuditAction
//     返回字面量 + 动态 allowlist 词条的取值解析）；
//  2. 解析前端单源 web/src/utils/auditActionTone.ts——视图只 import 该模块，
//     色调由「例外表 → danger/warning/success 关键词派生 → info 兜底」决定；
//  3. 断言每个后端动作都能被该单源判定为非 info 色调，且语义分类契约成立：
//     以「失败」结尾的动作与 {配置漂移, 应用失败, 部署失败, 认证拒绝, 提升失败}
//     必须判定为 danger。新增未覆盖/误分类动作此测试直接红。

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// auditMappingDangerContract 是不以「失败」结尾但必须 danger 分类的动作（与
// 前端 danger 行的语义约定）。
var auditMappingDangerContract = map[string]bool{
	"配置漂移": true, "应用失败": true, "部署失败": true, "认证拒绝": true, "提升失败": true,
}

// auditDynamicCallSite 记录一个动作参数为动态表达式的审计写入口调用点。
type auditDynamicCallSite struct {
	enclosing string
	argIdent  string
}

// auditPackageStringValues 收集包级 const/var 的静态字符串初值。审计动作允许
// 用包级单源常量，局部变量与运行时表达式仍走动态调用点边界。
func auditPackageStringValues(file *ast.File) map[string]string {
	values := map[string]string{}
	for _, decl := range file.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || (gen.Tok != token.CONST && gen.Tok != token.VAR) {
			continue
		}
		for _, rawSpec := range gen.Specs {
			spec, ok := rawSpec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for index, name := range spec.Names {
				if index >= len(spec.Values) {
					continue
				}
				if value, ok := auditVocabStringLit(spec.Values[index]); ok {
					values[name.Name] = value
				}
			}
		}
	}
	return values
}

// auditStaticStringValue 解析字面量及包级静态字符串标识符。本包标识符使用
// 跨文件合并值；选择子仅在其限定包已解析且成员存在时解析，未知选择子与动态
// 表达式不可静态判定。
func auditStaticStringValue(expr ast.Expr, packageValues map[string]string, packages map[string]map[string]string) (string, bool) {
	if value, ok := auditVocabStringLit(expr); ok {
		return value, true
	}
	switch value := expr.(type) {
	case *ast.Ident:
		resolved, ok := packageValues[value.Name]
		return resolved, ok
	case *ast.SelectorExpr:
		qualifier, ok := value.X.(*ast.Ident)
		if !ok {
			return "", false
		}
		values, ok := packages[qualifier.Name]
		if !ok {
			return "", false
		}
		resolved, ok := values[value.Sel.Name]
		return resolved, ok
	default:
		return "", false
	}
}

// backendAuditActions 提取后端全部可落库动作词条，返回 动作 → 首处证据位置。
func backendAuditActions(t *testing.T) map[string]string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", "..", "internal"))
	if err != nil {
		t.Fatalf("resolve internal dir: %v", err)
	}
	actions := map[string]string{}
	add := func(file string, line int, value string) {
		if value == "" {
			return
		}
		if _, exists := actions[value]; !exists {
			rel, _ := filepath.Rel(root, file)
			actions[value] = rel + ":" + strconv.Itoa(line)
		}
	}
	type parsedFile struct {
		fset           *token.FileSet
		file           *ast.File
		funcs          map[string]*ast.FuncDecl
		packageStrings map[string]string
	}
	parsed := map[string]*parsedFile{}
	err = filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			t.Errorf("parse %s: %v", path, err)
			return nil
		}
		parsed[path] = &parsedFile{fset: fset, file: f, funcs: map[string]*ast.FuncDecl{}, packageStrings: auditPackageStringValues(f)}
		return nil
	})
	if err != nil {
		t.Fatalf("walk internal: %v", err)
	}

	// 第一阶段已读完全部生产文件；先按包名合并包级常量/变量，再扫描函数，
	// 避免声明与审计调用分处同包不同文件时漏收。
	packages := map[string]map[string]string{}
	for _, pf := range parsed {
		packageName := pf.file.Name.Name
		if packages[packageName] == nil {
			packages[packageName] = map[string]string{}
		}
		for name, value := range pf.packageStrings {
			packages[packageName][name] = value
		}
	}
	for _, pf := range parsed {
		pf.packageStrings = packages[pf.file.Name.Name]
	}

	var dynamicSites []auditDynamicCallSite
	for path, pf := range parsed {
		for _, decl := range pf.file.Decls {
			d, ok := decl.(*ast.FuncDecl)
			if !ok || d.Body == nil {
				continue
			}
			pf.funcs[d.Name.Name] = d
			if d.Name.Name == "FormatAuditAction" {
				ast.Inspect(d.Body, func(inner ast.Node) bool {
					ret, ok := inner.(*ast.ReturnStmt)
					if !ok || len(ret.Results) < 1 {
						return true
					}
					if value, ok := auditStaticStringValue(ret.Results[0], pf.packageStrings, packages); ok && value != "" {
						add(path, pf.fset.Position(ret.Pos()).Line, value)
					}
					return true
				})
				continue
			}
			ast.Inspect(d.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				var name string
				switch fn := call.Fun.(type) {
				case *ast.SelectorExpr:
					name = fn.Sel.Name
				case *ast.Ident:
					name = fn.Name
				}
				spec, ok := auditVocabCallSpecs[name]
				if !ok || spec[0] >= len(call.Args) {
					return true
				}
				arg := call.Args[spec[0]]
				if value, ok := auditStaticStringValue(arg, pf.packageStrings, packages); ok {
					add(path, pf.fset.Position(call.Pos()).Line, value)
					return true
				}
				if ident, ok := arg.(*ast.Ident); ok {
					dynamicSites = append(dynamicSites, auditDynamicCallSite{enclosing: d.Name.Name, argIdent: ident.Name})
				}
				return true
			})
		}
	}

	// 解析动态动作实参的取值（auditVocabDynamicAllowlist 已核清的全部调用点）：
	//  1. 赋值解析：同一函数体内赋给该标识符的字符串字面量
	//     （renewExpiringCertificates 的 action、ImportConfigBackup/ImportV1Config
	//     的 auditAction）；
	//  2. 透传解析：动态实参是外层函数的形参时，按形参位次提取该函数全部调用点
	//     的字面量实参（clusterNodeAction 的 审批/拒绝/删除/更新地址、recordAudit
	//     封装——后者的调用点本身已在上面按字面量提取，重复收集无害）。
	// auditMiddleware 的动态值来自 FormatAuditAction（已按返回字面量提取），
	// 两种解析均为空属预期。
	for _, site := range dynamicSites {
		for path, pf := range parsed {
			fn, ok := pf.funcs[site.enclosing]
			if !ok {
				continue
			}
			// 赋值解析
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				assign, ok := n.(*ast.AssignStmt)
				if !ok {
					return true
				}
				for i, lhs := range assign.Lhs {
					ident, ok := lhs.(*ast.Ident)
					if !ok || ident.Name != site.argIdent || i >= len(assign.Rhs) {
						continue
					}
					if value, ok := auditStaticStringValue(assign.Rhs[i], pf.packageStrings, packages); ok {
						add(path, pf.fset.Position(assign.Pos()).Line, value)
					}
				}
				return true
			})
			// 形参位次
			paramPos := -1
			if fn.Type.Params != nil {
				pos := 0
				for _, field := range fn.Type.Params.List {
					for _, paramName := range field.Names {
						if paramName.Name == site.argIdent && paramPos < 0 {
							paramPos = pos
						}
						pos++
					}
				}
			}
			if paramPos < 0 {
				continue
			}
			for callerPath, callerPf := range parsed {
				ast.Inspect(callerPf.file, func(n ast.Node) bool {
					call, ok := n.(*ast.CallExpr)
					if !ok || paramPos >= len(call.Args) {
						return true
					}
					var name string
					switch fun := call.Fun.(type) {
					case *ast.SelectorExpr:
						name = fun.Sel.Name
					case *ast.Ident:
						name = fun.Name
					}
					if name != site.enclosing {
						return true
					}
					if value, ok := auditStaticStringValue(call.Args[paramPos], callerPf.packageStrings, packages); ok {
						add(callerPath, callerPf.fset.Position(call.Pos()).Line, value)
					}
					return true
				})
			}
		}
	}
	return actions
}

var (
	// 例外表条目行：'动作': '色调',
	auditTagTableEntryRe = regexp.MustCompile(`'([^']+)':\s*'(success|warning|danger|info)',`)
	// 块注释可能整段注释例外条目，必须先剥离再解析，否则幽灵映射掩盖漏登记。
	auditTagBlockCommentRe = regexp.MustCompile(`(?s)/\*.*?\*/`)
	// 关键词词表行：const DANGER_WORDS = ['失败', '拒绝'] as const
	auditTagWordListRe = regexp.MustCompile(`(?m)^const (DANGER|WARNING|SUCCESS)_WORDS\s*=\s*\[([^\]]*)\]`)
	auditTagWordRe     = regexp.MustCompile(`'([^']+)'`)
)

// frontendAuditToneSource 是审计动作色调的单一事实源：视图（AuditLog.vue）只
// import 该模块的 actionTagType，映射不再写在视图里。
const frontendAuditToneSource = "auditActionTone.ts"

// frontendAuditTone 复刻单源的分类顺序：例外表 → danger 关键词 → warning →
// success → info（兜底并告警一次）。解析基线漂移（缺例外表/缺词表/例外表出现
// info 值）直接失败，避免契约测试在单源重构后假绿。
type frontendAuditTone struct {
	exceptions map[string]string
	danger     []string
	warning    []string
	success    []string
}

// parseFrontendAuditTone 解析单源文本（剥离块注释与行内注释后逐行登记例外、
// 提取三组关键词），供真实单源与合成夹具共用同一解析口径。
func parseFrontendAuditTone(t *testing.T, data []byte, sourceName string) *frontendAuditTone {
	t.Helper()
	tone := &frontendAuditTone{exceptions: map[string]string{}}
	source := auditTagBlockCommentRe.ReplaceAllString(string(data), "")
	for _, rawLine := range strings.Split(source, "\n") {
		// 行内 `//` 之后的部分不参与匹配——例外表旁的注释会注册幽灵映射
		//（真条目被删时漏映射检查假绿/幽灵颜色误触 danger 契约）。
		line := rawLine
		if idx := strings.Index(line, "//"); idx >= 0 {
			line = line[:idx]
		}
		match := auditTagTableEntryRe.FindStringSubmatch(line)
		if match == nil {
			continue
		}
		if previous, dup := tone.exceptions[match[1]]; dup && previous != match[2] {
			t.Errorf("例外表动作 %q 被映射到多个色调（%s / %s）", match[1], previous, match[2])
		}
		tone.exceptions[match[1]] = match[2]
	}
	for _, spec := range auditTagWordListRe.FindAllStringSubmatch(source, -1) {
		words := make([]string, 0, 4)
		for _, word := range auditTagWordRe.FindAllStringSubmatch(spec[2], -1) {
			words = append(words, word[1])
		}
		if len(words) == 0 {
			t.Fatalf("%s 解析漂移：%s_WORDS 词表为空", sourceName, spec[1])
		}
		switch spec[1] {
		case "DANGER":
			tone.danger = words
		case "WARNING":
			tone.warning = words
		case "SUCCESS":
			tone.success = words
		}
	}
	if len(tone.danger) == 0 || len(tone.warning) == 0 || len(tone.success) == 0 {
		t.Fatalf("%s 解析漂移：关键词词表缺失（danger=%d warning=%d success=%d）", sourceName, len(tone.danger), len(tone.warning), len(tone.success))
	}
	// info 是兜底+告警分支，不是可登记的分类：例外表出现 info 会把「未识别」
	// 粉饰成「已分类」，本测试的漏覆盖检查随即失效。
	for action, color := range tone.exceptions {
		if color == "info" {
			t.Fatalf("例外表不得把动作 %q 显式映射为 info（info 是兜底+告警分支）", action)
		}
	}
	return tone
}

func loadFrontendAuditTone(t *testing.T) *frontendAuditTone {
	t.Helper()
	path := filepath.Join("..", "..", "web", "src", "utils", frontendAuditToneSource)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", frontendAuditToneSource, err)
	}
	tone := parseFrontendAuditTone(t, data, frontendAuditToneSource)
	// 当前单源登记 77 条（+ 停止重签）；
	// 等值门同时拦截整表漏解析与未经审查的新增/删除。
	// 2026-12-15：+2（查看/标记 → warning：恢复密钥查看与误报标记属需留意的动作）。
	const registeredExceptionCount = 82
	if len(tone.exceptions) != registeredExceptionCount {
		t.Fatalf("%s 解析漂移：例外表解析到 %d 条（登记值 %d）——请同步审查映射并更新解析", frontendAuditToneSource, len(tone.exceptions), registeredExceptionCount)
	}
	return tone
}

// 块注释内的例外条目不得注册为真映射：否则注释掉一条无关键词例外后，
// 前端落 info 灰标而本测试仍绿。
func TestParseFrontendAuditTone_ignoresBlockComments(t *testing.T) {
	fixture := []byte(`
'同步': 'warning',
/* '删除': 'danger',
   '禁用': 'danger' */
const DANGER_WORDS = ['失败'] as const
const WARNING_WORDS = ['跳过'] as const
const SUCCESS_WORDS = ['成功'] as const
`)
	tone := parseFrontendAuditTone(t, fixture, "fixture")
	if _, ok := tone.exceptions["删除"]; ok {
		t.Fatal("块注释中的例外条目被注册为真映射")
	}
	if _, ok := tone.exceptions["禁用"]; ok {
		t.Fatal("跨行块注释中的例外条目被注册为真映射")
	}
	if color := tone.exceptions["同步"]; color != "warning" {
		t.Fatalf("块注释外的真实条目未解析: %q", color)
	}
}

// mapped 判断动作是否会被前端归为非兜底色调（例外表精确命中，或含任一色调
// 关键词）。这里只判「可分类性」，**不复制前端判定优先级**——顺序契约
// （danger > warning > success）在前端自身用例 web/tests/auditActionTone.spec.ts
// 单点钉住；在 Go 侧复刻一份顺序会在前端改序后继续按旧序断言（双绿）。
func (f *frontendAuditTone) mapped(action string) bool {
	if _, ok := f.exceptions[action]; ok {
		return true
	}
	for _, words := range [][]string{f.danger, f.warning, f.success} {
		for _, word := range words {
			if strings.Contains(action, word) {
				return true
			}
		}
	}
	return false
}

// dangerMapped 判断动作在前端是否必定渲染为 danger：例外表精确命中优先
// （命中非 danger 即否），否则含任一 danger 关键词即为 danger。
func (f *frontendAuditTone) dangerMapped(action string) bool {
	if color, ok := f.exceptions[action]; ok {
		return color == "danger"
	}
	for _, word := range f.danger {
		if strings.Contains(action, word) {
			return true
		}
	}
	return false
}

func TestAuditActionMapping_staticPackageValueSyntax(t *testing.T) {
	const declarationsSource = `package fixture
const constAction = "自动封禁"
var varAction = "手动封禁"`
	const callsSource = `package fixture
func record(dynamicAction func() string) {
	RecordAuditLog("system", constAction, "资源", "", "")
	RecordAuditLog("system", varAction, "资源", "", "")
	RecordAuditLog("system", other.SelectorAction, "资源", "", "")
	RecordAuditLog("system", "删除", "资源", "", "")
	RecordAuditLog("system", unknownAction, "资源", "", "")
	RecordAuditLog("system", dynamicAction(), "资源", "", "")
	RecordAuditLog("system", missing.SelectorAction, "资源", "", "")
}`
	declarations, err := parser.ParseFile(token.NewFileSet(), "declarations.go", declarationsSource, 0)
	if err != nil {
		t.Fatalf("parse synthetic declarations: %v", err)
	}
	calls, err := parser.ParseFile(token.NewFileSet(), "calls.go", callsSource, 0)
	if err != nil {
		t.Fatalf("parse synthetic calls: %v", err)
	}
	packages := map[string]map[string]string{
		"fixture": auditPackageStringValues(declarations),
		"other":   {"SelectorAction": "选择封禁"},
	}
	values := packages[declarations.Name.Name]
	var arguments []ast.Expr
	ast.Inspect(calls, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		ident, ok := call.Fun.(*ast.Ident)
		if ok && ident.Name == "RecordAuditLog" {
			arguments = append(arguments, call.Args[1])
		}
		return true
	})
	want := []struct {
		value    string
		resolved bool
	}{
		{value: "自动封禁", resolved: true},
		{value: "手动封禁", resolved: true},
		{value: "选择封禁", resolved: true},
		{value: "删除", resolved: true},
		{resolved: false},
		{resolved: false},
		{resolved: false},
	}
	if len(arguments) != len(want) {
		t.Fatalf("arguments=%d, want %d", len(arguments), len(want))
	}
	for index, expected := range want {
		value, resolved := auditStaticStringValue(arguments[index], values, packages)
		if resolved != expected.resolved || value != expected.value {
			t.Errorf("argument %d resolved=(%q,%v), want (%q,%v)", index, value, resolved, expected.value, expected.resolved)
		}
	}
}

func TestAuditActionMapping_packageConstantAutobanDangerMapping(t *testing.T) {
	backend := backendAuditActions(t)
	evidence, found := backend[AutobanAuditAction]
	if !found {
		t.Fatalf("包级常量动作 %q 未进入后端动作集；删除其前端例外会绕过映射门禁", AutobanAuditAction)
	}
	tone := loadFrontendAuditTone(t)
	color, found := tone.exceptions[AutobanAuditAction]
	if !found || color != "danger" {
		t.Fatalf("动作 %q（%s）的前端例外=(%q,%v)，want (danger,true)", AutobanAuditAction, evidence, color, found)
	}
}

func TestAuditActionMapping_backendActionsAllMapped(t *testing.T) {
	backend := backendAuditActions(t)
	tone := loadFrontendAuditTone(t)
	var missing []string
	for action, evidence := range backend {
		if !tone.mapped(action) {
			missing = append(missing, action+"（首见 "+evidence+"）")
		}
	}
	if len(missing) > 0 {
		slices.Sort(missing)
		t.Fatalf("后端动作既不在例外表、也不含任何色调关键词——落库后渲染为兜底 info 灰标并告警（web/src/utils/%s）：\n%s",
			frontendAuditToneSource, strings.Join(missing, "\n"))
	}
}

func TestAuditActionMapping_dangerClassificationContract(t *testing.T) {
	backend := backendAuditActions(t)
	tone := loadFrontendAuditTone(t)
	var violations []string
	for action, evidence := range backend {
		if !strings.HasSuffix(action, "失败") && !auditMappingDangerContract[action] {
			continue
		}
		if !tone.dangerMapped(action) {
			violations = append(violations, action+"（首见 "+evidence+"）")
		}
	}
	if len(violations) > 0 {
		slices.Sort(violations)
		t.Fatalf("危险语义动作必须判定为 danger（失败后缀或 {配置漂移, 应用失败, 部署失败, 认证拒绝, 提升失败} 契约）：\n%s", strings.Join(violations, "\n"))
	}
}

// genericRouteRegistry Generic 路由的 exactly-once 登记表（引入，
// 提升为包级供穷尽性绊线共用）：handlerMustRecord=true 表示 handler 显式
// 记录（FormatAuditAction 映射必须为空）；false 表示中间件经映射记录（映射
// 必须非空且 handler 不得记录）。
var genericRouteRegistry = []struct {
	path              string
	handlerFunc       string
	handlerMustRecord bool
}{
	{"/api/v1/config/reload", "ReloadCaddy", true},
	{"/api/v1/system/restart", "RestartService", true},
	{"/api/v1/caddy/start", "StartCaddy", false},
	{"/api/v1/caddy/stop", "StopCaddy", false},
	{"/api/v1/caddy/restart", "RestartCaddy", false},
	// 通知通道（Generic 分类见 auditRoutePolicies）：
	// 创建由中间件经映射记录（handler 不自记）；
	// 更新/删除/测试为 Explicit（handler 显式留痕名称+结果）。
	{"/api/v1/notification/channels", "CreateNotificationChannel", false},
	{"/api/v1/notification/daily/test", "TestNotificationDaily", false},
	// SMTP 连通性测试：中间件经映射记录（handler 不自记）。
	{"/api/v1/notification/settings/smtp-test", "TestSMTPSettings", false},
}

// TestAuditGenericRoutesExactlyOnce Generic 路由 exactly-once 绊线
// Generic 分类的路由要么由中间件记录（FormatAuditAction 有映射、handler 不得
// 再记），要么由 handler 记录（映射为空、中间件跳过）——两侧同时激活即单次
// 动作双条 audit_log（/config/reload 曾如此；删除循环前的同断言重复——
// 子测试已覆盖）。
func TestAuditGenericRoutesExactlyOnce(t *testing.T) {
	handlersRoot, err := filepath.Abs(filepath.Join("..", "handlers"))
	if err != nil {
		t.Fatal(err)
	}
	for _, route := range genericRouteRegistry {
		t.Run(route.path, func(t *testing.T) {
			action, _, _ := FormatAuditAction(route.path)
			if route.handlerMustRecord && action != "" {
				t.Fatalf("FormatAuditAction 映射非空 %q——handler %s 已显式记录，会双条", action, route.handlerFunc)
			}
			if !route.handlerMustRecord && action == "" {
				t.Fatalf("FormatAuditAction 映射为空——handler %s 不记录，该路由将零审计", route.handlerFunc)
			}
			found, records := scanHandlerForAuditCallDirect(t, handlersRoot, route.handlerFunc)
			if !found {
				t.Fatalf("未找到 handler 函数 %s——路由→handler 映射表可能过期", route.handlerFunc)
			}
			// 重载审计内聚裁定：手动重载由 CaddyService 重载方法内部自动记录（含操作者与来源 meta），
			// 中间件映射与 handler 直接 recordAudit 都必须为空，防止双条。
			if route.handlerFunc == "ReloadCaddy" {
				if action != "" || records {
					t.Fatalf("ReloadCaddy 的重载审计由重载方法内聚记录，中间件映射须为空(%q)且 handler 不得直接写审计(%v)", action, records)
				}
				return
			}
			if route.handlerMustRecord && !records {
				t.Fatalf("handler %s 必须显式记录审计（映射为空、中间件跳过，否则零审计）", route.handlerFunc)
			}
			if !route.handlerMustRecord && records {
				t.Fatalf("handler %s 直接记录了审计——中间件已映射记录该用户动作，会双条", route.handlerFunc)
			}
		})
	}
}

// TestAuditExplicitRoutesMappingEmpty Explicit 路由映射漂移哨兵
// Explicit 路由由 handler 显式记录且被 HasExplicitAuditEvent 前置短路——
// FormatAuditAction 对它们必须返回空；映射非空意味着清单漂移漏掉该路由时
// 中间件会恢复映射记录，与 handler 记录叠加成双条。
func TestAuditExplicitRoutesMappingEmpty(t *testing.T) {
	for route, policy := range auditRoutePolicies {
		if policy != AuditPolicyExplicit {
			continue
		}
		_, path, ok := strings.Cut(route, " ")
		if !ok {
			t.Fatalf("策略键格式异常: %q", route)
		}
		if action, _, _ := FormatAuditAction(path); action != "" {
			t.Errorf("Explicit 路由 %s 的 FormatAuditAction 映射非空（%q）——handler 已显式记录，双条风险", route, action)
		}
	}
}

// TestAuditGenericRoutesExhaustive Generic 路由穷尽性绊线
// auditRoutePolicies 中每条 Generic 路由必须登记进 genericRouteRegistry——
// 新增 Generic 路由未登记时其 exactly-once 契约对测试套件不可见。
func TestAuditGenericRoutesExhaustive(t *testing.T) {
	registered := make(map[string]bool, len(genericRouteRegistry))
	for _, route := range genericRouteRegistry {
		registered[route.path] = true
		if policy, ok := auditRoutePolicies["POST "+route.path]; !ok || policy != AuditPolicyGeneric {
			t.Errorf("登记表含非 Generic 路由 %s（策略=%v）——登记表与策略清单漂移", route.path, policy)
		}
	}
	for route, policy := range auditRoutePolicies {
		_, path, ok := strings.Cut(route, " ")
		if !ok {
			t.Fatalf("策略键格式异常: %q", route)
		}
		if policy == AuditPolicyGeneric && !registered[path] {
			t.Errorf("Generic 路由 %s 未登记进 genericRouteRegistry——exactly-once 契约对该路由不可见", route)
		}
	}
}

// TestAuditPolicyListsEqual 后语义:HasExplicitAuditEvent 已从
// auditRoutePolicies 派生(原双清单 switch 已删)——本测试退化为「派生源
// 非空且含已知 Explicit 路由」的活性钉(防策略表被清空后 Explicit 全静默
// 降级为 Generic)。
func TestAuditPolicyListsEqual(t *testing.T) {
	// 冻结的独立期望（按类计数）：只遍历策略表再断言自身派生结果属自指——
	// 路由被降级/新增时计数两侧同步变化，测试仍绿。策略表变更必须同步本清单。
	const (
		// 119=117 基线+绑定会话注册/取消 2 路由+默认策略逐项创建（apply-defaults）
		// 1 路由 Explicit（handler 留痕）−1：已停用的零写入兼容端点
		// batch-block-pages 改登记 Skip（不再要求 handler 含审计调用）；
		// 8=Generic 不变；22=skip（+2：集群事件/统计上报机器接口；+1：上述
		// batch-block-pages）。新增见 auditpolicy.go 登记处注释。
		// +1 Explicit（2026-12-08）：飞书配对取消 DELETE /notification/feishu/pair
		//（handler 留痕「取消飞书配对」，与 bind-session 取消同口径）；
		// +1 Explicit（2026-12-09）：配对发起
		// POST /notification/feishu/pair 由 Skip 改 Explicit（handler 一直有留痕），
		// Skip −1。
		// +1 Skip（2026-12-09）：自定义规则草稿求值 POST /security/custom-rules/test
		//（面板交互的即时测试：不落库、不改运行配置，不留操作审计）。
		// 同日由安全策略测试两个端点取代（simulate / real）：面板交互的即时测试，
		// 不落库、不改运行配置，不留操作审计；真实请求的安全事件走自身管线。
		// Skip 净 +1。
		// +7 Explicit：授权与云端（在线激活/离线导入/清除授权/手动同步/众包开关/
		// 节点本地云服务开关，handler 显式留痕）与策略规则包选择（更新·安全策略）。
		// +1 Explicit：签名应用升级提交（StartAppUpgrade → TriggerTaskAsync
		// → RecordTaskTriggerResult）；+1 Skip：预检只写短时令牌与零字节探针。
		// +1 Explicit：托管内容逐源自动更新
		// PUT /license/managed-defense/auto-update（写操作，handler 显式留痕）。
		// +1 Explicit：Lazy 威胁库定时更新排程
		// PUT /license/managed-defense/schedule（写操作，handler 显式留痕，与其它
		// 规则库的排程保存端点同口径）。
		// +1 Explicit（2026-12-20）：云备份下载 POST /settings/cloud-backup/download
		//（取回并解密备份文件，handler 显式留痕，与云备份还原同口径）。
		// +1 Explicit：删除云备份 DELETE /settings/cloud-backup/:id（handler 显式留痕）。
		// +1 Explicit（2026-12-21）：主节点替从节点提交升级 POST /cluster/nodes/:id/app-upgrade
		//（下发签名清单，handler 显式留痕节点/目标版本/操作人）；+1 Skip：替从节点检查升级
		// POST /cluster/nodes/:id/app-upgrade/check（只读官网目录与节点上报状态，不签发令牌）。
		// +2 Explicit −1：场景防护应用/恢复（PUT /security/scenarios/apply、
		// POST /security/scenarios/:key/reset，handler 显式留痕）入表；默认策略
		// 逐项创建 apply-defaults 随该接口下线删除（场景防护取代）。
		wantExplicit = 144
		wantGeneric  = 8
		wantSkip     = 25
	)
	explicitCount, genericCount, skipCount := 0, 0, 0
	for _, policy := range auditRoutePolicies {
		switch policy {
		case AuditPolicyExplicit:
			explicitCount++
		case AuditPolicyGeneric:
			genericCount++
		case AuditPolicySkip:
			skipCount++
		}
	}
	if explicitCount != wantExplicit || genericCount != wantGeneric || skipCount != wantSkip {
		t.Fatalf("auditRoutePolicies 分类计数漂移：explicit=%d generic=%d skip=%d, want %d/%d/%d（策略口径变更须同步本清单）",
			explicitCount, genericCount, skipCount, wantExplicit, wantGeneric, wantSkip)
	}
	// 抽样验证已知 Explicit 路由
	known := []string{"POST /api/v1/auth/login", "POST /api/v1/auth/logout"}
	for _, k := range known {
		if !HasExplicitAuditEvent(k[:strings.Index(k, " ")], k[strings.Index(k, " ")+1:]) {
			t.Errorf("known Explicit route %q not derived as Explicit", k)
		}
	}
}

// TestAuditExplicitHandlersRecord Explicit 路由 handler-必须记录绊线
// Explicit 路由的审计完全依赖 handler 显式记录——从中间件路由注册（AST 提取
// METHOD("/path", h.Handler)）解析路由→handler 映射，断言每个 Explicit 路由的
// handler 函数体（含一层 h.X 委托，如 clusterNodeAction）包含审计记录调用；
// handler 删除记录或经未登记 helper 绕过时该路由静默零审计，本测试直接红。
// engineMediatedAuditRoutes：handler 经引擎 RunSync 执行
// ——审计在执行器链（main 注入的 executor→RunAutoBackupOnce 内 RecordAuditLog）
// 落盘，handler 体内无可达字面量（AST BFS 跨不过 main 装配闭包）。路由→执行
// 仍恒有审计（RunAutoBackupOnce 内成功/失败双路径），此处豁免的是静态扫
// 描的字面量可达性，不是审计本身。
var engineMediatedAuditRoutes = map[string]bool{
	"POST /api/v1/auto-backup/run":           true,
	"POST /api/v1/settings/cloud-backup/run": true,
	// 签名应用升级经 TriggerTaskAsync 的统一完成回调 RecordTaskTriggerResult
	// 留痕；handler 只预取 TriggerAuditContext，审计不在 handler 字面量体内。
	"POST /api/v1/system/app-upgrade": true,
}

func TestAuditExplicitHandlersRecord(t *testing.T) {
	registry := extractRouteHandlerRegistry(t)
	handlersRoot, err := filepath.Abs(filepath.Join("..", "handlers"))
	if err != nil {
		t.Fatal(err)
	}
	missing := 0
	for route, policy := range auditRoutePolicies {
		if policy != AuditPolicyExplicit {
			continue
		}
		handler, ok := registry[route]
		if !ok {
			t.Errorf("路由 %s 未在中间件注册表中解析到 handler——注册形态变更请同步更新提取器", route)
			missing++
			continue
		}
		found, records := scanHandlerForAuditCall(t, handlersRoot, handler)
		if !found {
			t.Errorf("未找到 handler 函数 %s（路由 %s）——路由→handler 映射过期", handler, route)
			continue
		}
		if !records && !engineMediatedAuditRoutes[route] {
			t.Errorf("Explicit 路由 %s 的 handler %s 不含审计记录调用——中间件已短路，该路由零审计", route, handler)
		}
	}
	if missing > 0 {
		t.Fatalf("%d 条 Explicit 路由无法解析 handler", missing)
	}
}

// extractRouteHandlerRegistry AST 解析 middleware.go 的路由注册
// （METHOD("/path", h.Handler) 形态，v1 组前缀 /api/v1），构建
// "METHOD /api/v1/path" → handler 函数名 映射。
func extractRouteHandlerRegistry(t *testing.T) map[string]string {
	t.Helper()
	path := filepath.Join("..", "middleware", "middleware.go")
	src, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read middleware.go: %v", err)
	}
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, src, 0)
	if err != nil {
		t.Fatalf("parse middleware.go: %v", err)
	}
	methods := map[string]bool{http.MethodPost: true, http.MethodPut: true, http.MethodDelete: true, http.MethodPatch: true}
	registry := make(map[string]string)
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) < 2 {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || !methods[sel.Sel.Name] {
			return true
		}
		// 注册形态：METHOD("/path"[, middleware...], h.Handler)——路径取首个
		//字符串字面量，handler 取末参选择子（auth 组带 loginRateLimit
		// 中间件为 3 参形态）。
		lit, ok := call.Args[0].(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return true
		}
		handlerSel, ok := call.Args[len(call.Args)-1].(*ast.SelectorExpr)
		if !ok {
			return true
		}
		routePath := strings.Trim(lit.Value, "`\"")
		registry[sel.Sel.Name+" /api/v1"+routePath] = handlerSel.Sel.Name
		return true
	})
	if len(registry) == 0 {
		t.Fatal("未能从 middleware.go 提取任何路由注册——注册形态变更请同步更新提取器")
	}
	return registry
}

// auditCallPattern / packageCallPattern：直接审计调用与包内函数调用的字面量匹配。
var (
	auditCallPattern   = regexp.MustCompile(`(recordAudit\(|RecordAuditLog\()`)
	packageCallPattern = regexp.MustCompile(`\b([A-Za-z_][A-Za-z0-9_]*)\s*\(`)
)

// scanHandlerForAuditCallDirect 只查函数体自身是否含审计记录字面量——用于
// 「handler 不得记录」方向：调用图深处的系统级诊断审计（如 applyCaddyConfigE
// 失败留痕）与本路由的用户动作记录是不同动作，不构成双条，不得计入。
func scanHandlerForAuditCallDirect(t *testing.T, root, funcName string) (bool, bool) {
	t.Helper()
	bodies := indexHandlerPackageFuncs(t, root)
	body, found := bodies[funcName]
	if !found {
		return false, false
	}
	return true, auditCallPattern.Match(body)
}

// scanHandlerForAuditCall 在 handlers 包源码中定位指定方法名的函数，返回
// （是否找到, 是否可达一次审计记录调用）。可达性沿函数体内调用的包内函数
// （含 h.X 方法委托如 clusterNodeAction、包级 helper 如 createAPIKeyInternal）
// BFS 追踪至多 3 层——handler 把记录委托给 helper 时字面量在 helper 体内。
func scanHandlerForAuditCall(t *testing.T, root, funcName string) (bool, bool) {
	t.Helper()
	bodies := indexHandlerPackageFuncs(t, root)
	body, found := bodies[funcName]
	if !found {
		return false, false
	}
	if auditCallPattern.Match(body) {
		return true, true
	}
	visited := map[string]bool{funcName: true}
	queue := []string{}
	for _, m := range packageCallPattern.FindAllStringSubmatch(string(body), -1) {
		if callee, ok := bodies[m[1]]; ok && !visited[m[1]] {
			visited[m[1]] = true
			queue = append(queue, m[1])
			if auditCallPattern.Match(callee) {
				return true, true
			}
		}
	}
	for depth := 0; depth < 2 && len(queue) > 0; depth++ {
		next := queue
		queue = nil
		for _, name := range next {
			for _, m := range packageCallPattern.FindAllStringSubmatch(string(bodies[name]), -1) {
				if callee, ok := bodies[m[1]]; ok && !visited[m[1]] {
					visited[m[1]] = true
					queue = append(queue, m[1])
					if auditCallPattern.Match(callee) {
						return true, true
					}
				}
			}
		}
	}
	return true, false
}

// indexHandlerPackageFuncs 索引 handlers 包全部函数/方法的函数体字节
// （同名冲突取首个——绊线用途下足够）。切出前按 AST 注释区间把
// 注释字节置零——字面量正则会命中「提及 recordAudit( 的注释」，删记录留
// 注释即假绿（零审计逃逸通道）；置零保持偏移对齐。
func indexHandlerPackageFuncs(t *testing.T, root string) map[string][]byte {
	t.Helper()
	bodies := make(map[string][]byte)
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, path, src, 0)
		if err != nil {
			return err
		}
		stripped := stripCommentBytes(fset, file, src)
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			if _, exists := bodies[fn.Name.Name]; exists {
				continue
			}
			start, end := fset.Position(fn.Pos()).Offset, fset.Position(fn.End()).Offset
			bodies[fn.Name.Name] = stripped[start:end]
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk handlers: %v", err)
	}
	return bodies
}

// stripCommentBytes 返回把注释区间字节置零的源码副本（长度与偏移不变）——
// 字面量正则对含注释的字节段会命中「提及目标 token 的注释」（假信号），置零
// 后只可能命中代码。引入于 indexHandlerPackageFuncs，提取
// 为共享 helper 供 INSERT 入口绊线同用。
func stripCommentBytes(fset *token.FileSet, file *ast.File, src []byte) []byte {
	stripped := make([]byte, len(src))
	copy(stripped, src)
	for _, group := range file.Comments {
		for _, comment := range group.List {
			start, end := fset.Position(comment.Pos()).Offset, fset.Position(comment.End()).Offset
			for i := start; i < end && i < len(stripped); i++ {
				stripped[i] = 0
			}
		}
	}
	return stripped
}

// TestAuditInsertEntryPointsExhaustive 审计写入入口穷尽性绊线
// 词汇/映射两个契约测试只扫描调用名命中 auditVocabCallSpecs 的调用点——若未来
// 新增绕过这 4 个入口、直接向 audit_log 表 INSERT 的低层写入函数，其动作词条对
// 两个契约测试均不可见（漏映射检查失效、超长词条不红，前端渲染兜底 info 灰标）。
// 本测试扫描 internal/ 全部生产代码中的 "INTO audit_log" 直接写入，断言其外围
// 函数 ∈ 允许集；新增写入函数时必须先走 RecordAuditLog/recordSystemAudit 等入口，
// 或同时更新两个契约测试的 auditVocabCallSpecs 并把函数名加入本允许集。
func TestAuditInsertEntryPointsExhaustive(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", "..", "internal"))
	if err != nil {
		t.Fatalf("resolve internal dir: %v", err)
	}
	allow := map[string]bool{
		"RecordAuditLog":       true, // services/auditlog.go —— auditVocabCallSpecs 已覆盖其调用点
		"flushSystemAuditLogs": true, // db/audit.go —— recordSystemAudit 缓冲的唯一落库点，无字面量动作
	}
	// SQL 关键字与表名大小写不敏感，正则加 (?i) 防 "insert into
	// audit_log" 等变体从文件级预筛静默漏过。
	pattern := regexp.MustCompile(`(?i)INTO\s+audit_log\b`)
	found := false
	err = filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if !pattern.Match(src) {
			return nil
		}
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, path, src, 0)
		if err != nil {
			return fmt.Errorf("parse %s: %w", path, err)
		}
		// 正文匹配改在注释置零副本上做——与 handlers 侧免疫
		// 同源：允许集函数体内「提及该 SQL 的注释」会假满足活性锚点（写入机制
		// 整体迁移后测试恒绿），非允许集函数的注释则误红。预筛仍用原始 src
		//（超集过滤，仅省解析），置零后无命中则 found 不置位。
		stripped := stripCommentBytes(fset, file, src)
		rel, _ := filepath.Rel(root, path)
		for _, decl := range file.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if d.Body == nil {
					continue
				}
				start, end := fset.Position(d.Pos()).Offset, fset.Position(d.End()).Offset
				if pattern.Match(stripped[start:end]) {
					found = true
					if !allow[d.Name.Name] {
						t.Errorf("%s: 函数 %s 直接 INSERT INTO audit_log——绕过了 auditVocabCallSpecs 所列入口，"+
							"其动作词条对词汇/映射契约测试不可见；请改走 RecordAuditLog/recordSystemAudit，"+
							"或同步更新两个契约测试并把函数名加入本允许集", rel, d.Name.Name)
					}
				}
			case *ast.GenDecl:
				// 包级函数字面量（var x = func(){...INSERT...}）无外围
				// FuncDecl，允许集检查对其永不触发——按整段文本命中即红（包级
				// 裸写入点无法按函数名归因，契约上不应存在；确有需要先重构为
				// 命名函数并加入允许集）。
				start, end := fset.Position(d.Pos()).Offset, fset.Position(d.End()).Offset
				if pattern.Match(stripped[start:end]) {
					found = true
					t.Errorf("%s: 包级声明直接包含 INSERT INTO audit_log——绕过按函数名的允许集检查；请改走 RecordAuditLog/recordSystemAudit 并重构为命名函数", rel)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk internal: %v", err)
	}
	if !found {
		t.Fatal("未发现任何 INTO audit_log 生产写入点——允许集可能已失效（写入改为其他表名/形态），请人工复核 auditVocabCallSpecs 与本测试的允许集")
	}
}

// TestAuditEntryAliasExhaustive 审计入口别名穷尽性绊线：两个契约
// 测试按「调用名 ∈ auditVocabCallSpecs」提取调用点——入口被函数变量别名后以
// 别名调用，别名未登记时该调用点对两测试整点不可见（动作词条不进后端动作集、
// 漏映射检查失明、danger 契约条目虚设；「认证拒绝」缺失即此类，
// 当时仅靠人工审计发现）。本测试扫描 internal/ 生产代码中 RHS 为入口名的
// var 值规格与赋值语句，断言 LHS 标识符 ∈ auditVocabCallSpecs；新别名未登记
// 即红。
func TestAuditEntryAliasExhaustive(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", "..", "internal"))
	if err != nil {
		t.Fatalf("resolve internal dir: %v", err)
	}
	entryNames := map[string]bool{
		"RecordAuditLog":    true,
		"recordAudit":       true,
		"recordSystemAudit": true,
	}
	rhsIsEntry := func(e ast.Expr) bool {
		switch v := e.(type) {
		case *ast.Ident:
			return entryNames[v.Name]
		case *ast.SelectorExpr:
			return entryNames[v.Sel.Name]
		}
		return false
	}
	found := false
	err = filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, path, src, 0)
		if err != nil {
			return fmt.Errorf("parse %s: %w", path, err)
		}
		rel, _ := filepath.Rel(root, path)
		line := func(n ast.Node) int { return fset.Position(n.Pos()).Line }
		ast.Inspect(file, func(n ast.Node) bool {
			switch d := n.(type) {
			case *ast.GenDecl:
				if d.Tok != token.VAR {
					return true
				}
				for _, spec := range d.Specs {
					vs, ok := spec.(*ast.ValueSpec)
					if !ok || len(vs.Names) != 1 || len(vs.Values) != 1 || !rhsIsEntry(vs.Values[0]) {
						continue
					}
					found = true
					if _, registered := auditVocabCallSpecs[vs.Names[0].Name]; !registered {
						t.Errorf("%s:%d: 入口别名 %s 未登记进 auditVocabCallSpecs——以别名调用时其动作词条对词汇/映射契约测试不可见；请同步登记或去掉别名", rel, line(vs), vs.Names[0].Name)
					}
				}
			case *ast.AssignStmt:
				if (d.Tok != token.ASSIGN && d.Tok != token.DEFINE) || len(d.Lhs) != 1 || len(d.Rhs) != 1 {
					return true
				}
				id, ok := d.Lhs[0].(*ast.Ident)
				if !ok || !rhsIsEntry(d.Rhs[0]) {
					return true
				}
				found = true
				if _, registered := auditVocabCallSpecs[id.Name]; !registered {
					t.Errorf("%s:%d: 入口别名 %s 未登记进 auditVocabCallSpecs——以别名调用时其动作词条对词汇/映射契约测试不可见；请同步登记或去掉别名", rel, line(d), id.Name)
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatalf("walk internal: %v", err)
	}
	if !found {
		t.Fatal("未发现任何审计入口别名——入口可能已被重命名/删除，请人工复核 auditVocabCallSpecs 与本测试")
	}
}
