package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/models"
)

func TestPlanConfigChangesUnchanged(t *testing.T) {
	logLevel := "info"
	req := models.UpdateConfigRequest{LogLevel: &logLevel, Source: "basic"}
	old := configSnapshot{LogLevel: "info"}

	plan := planConfigChanges(req, old)
	if plan.Changed {
		t.Fatalf("plan.Changed = true, want false; changes = %#v", plan.SectionChanges)
	}
	if plan.Section != "基础设置" {
		t.Fatalf("plan.Section = %q, want 基础设置", plan.Section)
	}
}

func TestPlanConfigChangesGroupsChangedFields(t *testing.T) {
	logLevel := "debug"
	req := models.UpdateConfigRequest{
		LogLevel: &logLevel,
		Source:   "basic",
	}
	old := configSnapshot{LogLevel: "info"}

	plan := planConfigChanges(req, old)
	if !plan.Changed {
		t.Fatal("plan.Changed = false, want true")
	}
	if got := len(plan.SectionChanges["基础设置"]); got != 1 {
		t.Fatalf("basic changes = %d, want 1", got)
	}
}

// 遗留 global_config.dns_credentials：请求体携带该键不再产生变更清单条目
// （写路径已移除，预览面不得对「不会发生的变化」报变更）。
func TestPlanConfigChanges_ignoresLegacyDNSCredentials(t *testing.T) {
	body := `{"source":"acme","dns_provider":"dnspod","dns_credentials":"legacy-id,legacy-token"}`
	var req models.UpdateConfigRequest
	if err := json.Unmarshal([]byte(body), &req); err != nil {
		t.Fatalf("decode request: %v", err)
	}
	plan := planConfigChanges(req, configSnapshot{})
	if plan.Changed {
		t.Fatalf("legacy dns_provider 未变化时报了变更: %#v", plan.SectionChanges)
	}
}

func TestLoadConfigSnapshotCanceledContext(t *testing.T) {
	newBackupTestHandlers(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := loadConfigSnapshot(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("snapshot error=%v, want context.Canceled", err)
	}
}

func TestPlanConfigChangesIncludesJWTExpire(t *testing.T) {
	minutes := 30
	req := models.UpdateConfigRequest{JWTExpireMinutes: &minutes, Source: "basic"}
	old := configSnapshot{JWTExpireMinutes: 20}
	plan := planConfigChanges(req, old)
	if !plan.Changed || len(plan.SectionChanges["基础设置"]) != 1 {
		t.Fatalf("JWT expiry change not planned: %#v", plan)
	}
}

// 大屏本站坐标 lat/lon 共用 label——同时变更时变更清单只列一项
// （原实现逐字段 add，同一 label 重复出现）。
func TestPlanConfigChangesDedupesSharedLabel(t *testing.T) {
	lat, lon := 31.2, 121.5
	req := models.UpdateConfigRequest{ServerMapLat: &lat, ServerMapLon: &lon, Source: "basic"}
	old := configSnapshot{ServerMapLat: 0, ServerMapLon: 0}

	plan := planConfigChanges(req, old)
	if !plan.Changed {
		t.Fatal("plan.Changed = false, want true（任一坐标变更）")
	}
	if len(plan.Changes) != 1 || plan.Changes[0] != "大屏本站坐标" {
		t.Fatalf("changes=%v, want 单条“大屏本站坐标”", plan.Changes)
	}
	got := plan.SectionChanges["基础设置"]
	if len(got) != 1 || got[0] != "大屏本站坐标" {
		t.Fatalf("section changes=%v, want 单条", got)
	}
}

func TestPlanConfigChanges_tracksEveryUpdateConfigPointerField(t *testing.T) {
	expected := map[string]bool{}
	typ := reflect.TypeOf(models.UpdateConfigRequest{})
	for i := range typ.NumField() {
		field := typ.Field(i)
		if field.Name == "Source" || field.Type.Kind() != reflect.Ptr {
			continue
		}
		jsonName, _, _ := strings.Cut(field.Tag.Get("json"), ",")
		expected[jsonName] = true
	}
	reqType := reflect.TypeOf(models.UpdateConfigRequest{})

	parsed, err := parser.ParseFile(token.NewFileSet(), "config_changes.go", nil, 0)
	if err != nil {
		t.Fatalf("parse config_changes.go: %v", err)
	}
	actual := map[string]bool{}
	ast.Inspect(parsed, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		ident, ok := call.Fun.(*ast.Ident)
		if !ok || ident.Name != "add" {
			return true
		}
		literal, ok := call.Args[0].(*ast.BasicLit)
		if !ok || literal.Kind != token.STRING {
			t.Fatalf("add first argument must be a field-name string literal, got %T", call.Args[0])
		}
		name, err := strconv.Unquote(literal.Value)
		if err != nil {
			t.Fatalf("unquote add field: %v", err)
		}
		// 只比对键集合会漏掉「交换两行首参键、第三参比较式不动」的串绑：
		// 进一步要求每行第三参为 req.<Field> != nil && *req.<Field> != old.<Field>，
		// 且首参键 == 该 req 字段在 UpdateConfigRequest 上的 json 名。
		if len(call.Args) != 3 {
			t.Fatalf("add(%q) 参数个数=%d, want 3", name, len(call.Args))
		}
		cond, ok := call.Args[2].(*ast.BinaryExpr)
		if !ok || cond.Op != token.LAND {
			t.Fatalf("add(%q) 第三参须为 req 与 old 比较式，got %T", name, call.Args[2])
		}
		leftCmp, ok := cond.X.(*ast.BinaryExpr)
		if !ok || leftCmp.Op != token.NEQ {
			t.Fatalf("add(%q) 第三参左侧须为 req.<Field> != nil", name)
		}
		reqSel, ok := leftCmp.X.(*ast.SelectorExpr)
		if !ok {
			t.Fatalf("add(%q) 第三参左侧不是 req 字段选择器", name)
		}
		rightCmp, ok := cond.Y.(*ast.BinaryExpr)
		if !ok || rightCmp.Op != token.NEQ {
			t.Fatalf("add(%q) 第三参右侧须为 *req.<Field> != old.<Field>", name)
		}
		starExpr, ok := rightCmp.X.(*ast.StarExpr)
		if !ok {
			t.Fatalf("add(%q) 第三参右侧未解引用 req 指针", name)
		}
		rightReqSel, ok := starExpr.X.(*ast.SelectorExpr)
		if !ok || rightReqSel.Sel.Name != reqSel.Sel.Name {
			t.Fatalf("add(%q) 判空字段 %s 与解引用比较字段不一致", name, reqSel.Sel.Name)
		}
		oldSel, ok := rightCmp.Y.(*ast.SelectorExpr)
		if !ok || oldSel.Sel.Name != reqSel.Sel.Name {
			t.Fatalf("add(%q) 请求字段与快照比较字段不一致", name)
		}
		wantJSON := ""
		for i := range reqType.NumField() {
			f := reqType.Field(i)
			if f.Name == reqSel.Sel.Name {
				wantJSON, _, _ = strings.Cut(f.Tag.Get("json"), ",")
				break
			}
		}
		if wantJSON == "" || wantJSON != name {
			t.Errorf("add 首参键 %q 绑定的 req 字段是 %s（json=%q），键与比较表达式串绑", name, reqSel.Sel.Name, wantJSON)
		}
		actual[name] = true
		return true
	})
	for name := range expected {
		if !actual[name] {
			t.Errorf("UpdateConfigRequest.%s is missing from planConfigChanges add calls", name)
		}
	}
	for name := range actual {
		if !expected[name] {
			t.Errorf("planConfigChanges tracks %q without an UpdateConfigRequest pointer field", name)
		}
	}
}

// 去重键必须是 (section,label)：跨段复用同一 label 时两个字段都必须保留
// 段落归因（此前按 label 全局去重，第二个字段的变更从清单消失）。
func TestAppendConfigChange_dedupesPerSectionNotGlobally(t *testing.T) {
	plan := configChangePlan{Changes: []string{}, SectionChanges: map[string][]string{}}
	seen := map[string]bool{}
	// task_log_size_mb（基础设置）与 caddy_log_size_mb（Caddy配置）分属两段，
	// 共用「日志大小」label 是现实形态（未来字段复用同一文案）。
	appendConfigChange(&plan, seen, "task_log_size_mb", "日志大小")
	appendConfigChange(&plan, seen, "caddy_log_size_mb", "日志大小")

	if len(plan.SectionChanges["基础设置"]) != 1 || len(plan.SectionChanges["Caddy配置"]) != 1 {
		t.Fatalf("跨段同 label 必须各自归因: %#v", plan.SectionChanges)
	}
	if len(plan.Changes) != 2 {
		t.Fatalf("changes=%v, want 两条（各段一条）", plan.Changes)
	}
	// 同段同 label 仍只列一次（lat/lon 形态）。
	appendConfigChange(&plan, seen, "task_log_size_mb", "日志大小")
	if len(plan.Changes) != 2 || len(plan.SectionChanges["基础设置"]) != 1 {
		t.Fatalf("同段同 label 重复追加: %#v", plan)
	}
}

// 快照 SQL 选择列、Scan 目标与结构字段三者必须等长且一一对应：
// 「两处同漏」可正常编译/启动、多数测试仍绿，而该字段快照恒零值 → 每次保存
// 都判为已变更、预览恒显示变更、字段级审计恒落一条不存在的变更。
func TestLoadConfigSnapshot_columnsAndScanTargetsMatchStructFields(t *testing.T) {
	fields := reflect.TypeOf(configSnapshot{})
	want := fields.NumField()

	parsed, err := parser.ParseFile(token.NewFileSet(), "config_changes.go", nil, 0)
	if err != nil {
		t.Fatalf("parse config_changes.go: %v", err)
	}
	var query string
	var bindArgs int
	scanTargets := map[string]int{}
	scanOrder := []string{}
	var scanCount int
	ast.Inspect(parsed, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		selector, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		switch selector.Sel.Name {
		// ctx 化后生产代码统一 QueryRowContext（不得回退无 ctx 形态——
		// 关停/取消时必须能中断快照读取）；两种形态都必须是「SQL 字面量 + 绑定值」。
		case "QueryRow", "QueryRowContext":
			for _, arg := range call.Args {
				literal, ok := arg.(*ast.BasicLit)
				if ok && literal.Kind == token.STRING {
					if unquoted, uerr := strconv.Unquote(literal.Value); uerr == nil && strings.Contains(unquoted, "FROM global_config") {
						query = unquoted
					}
				}
			}
			// QueryRow 参数 = SQL 字面量 + 绑定值；绑定值个数 = ? 占位符数。
			bindArgs = len(call.Args) - 1
			if selector.Sel.Name == "QueryRowContext" {
				bindArgs--
			}
		case "Scan":
			scanCount = len(call.Args)
			for _, arg := range call.Args {
				unary, ok := arg.(*ast.UnaryExpr)
				if !ok {
					t.Fatalf("Scan target must be &old.Field, got %T", arg)
				}
				oldSel, ok := unary.X.(*ast.SelectorExpr)
				if !ok {
					t.Fatalf("Scan target must select a struct field")
				}
				scanTargets[oldSel.Sel.Name]++
				scanOrder = append(scanOrder, oldSel.Sel.Name)
			}
		}
		return true
	})
	if query == "" {
		t.Fatal("loadConfigSnapshot SQL not found")
	}
	if scanCount != want {
		t.Fatalf("Scan targets=%d, configSnapshot fields=%d", scanCount, want)
	}
	for i := range want {
		name := fields.Field(i).Name
		if scanTargets[name] != 1 {
			t.Fatalf("字段 %s 的 Scan 目标数=%d, want 1（漏扫/重扫会让快照零值或错位）", name, scanTargets[name])
		}
	}
	for i := range want {
		if scanOrder[i] != fields.Field(i).Name {
			t.Fatalf("Scan 第 %d 个目标=%s，configSnapshot 第 %d 个字段=%s；同计数但列序错位仍会让快照串列", i+1, scanOrder[i], i+1, fields.Field(i).Name)
		}
	}
	if placeholders := strings.Count(query, "?"); placeholders != bindArgs {
		t.Fatalf("SQL 占位符=%d, 绑定参数=%d（漏绑会让参数错位）", placeholders, bindArgs)
	}
	// 选择列序：SELECT 与 FROM 之间按顶层逗号切分（COALESCE 括号内的逗号不算），
	// 逐位置比对列名序列与 configSnapshot 字段顺序——只比列数/集合会漏掉两列换位。
	body := strings.TrimSpace(query[strings.Index(query, "SELECT")+len("SELECT") : strings.Index(query, "FROM global_config")])
	var items []string
	start, depth := 0, 0
	for i, r := range body {
		switch r {
		case '(':
			depth++
		case ')':
			depth--
		case ',':
			if depth == 0 {
				items = append(items, strings.TrimSpace(body[start:i]))
				start = i + 1
			}
		}
	}
	items = append(items, strings.TrimSpace(body[start:]))
	if len(items) != want {
		t.Fatalf("SELECT 列数=%d, configSnapshot fields=%d（两处同漏会静默零值）", len(items), want)
	}
	gotColumns := make([]string, 0, len(items))
	for _, item := range items {
		if strings.HasPrefix(item, "COALESCE(") {
			inner := item[len("COALESCE("):]
			end := strings.IndexAny(inner, ",)")
			if end < 0 {
				t.Fatalf("无法解析 COALESCE 选择项 %q", item)
			}
			gotColumns = append(gotColumns, strings.TrimSpace(inner[:end]))
		} else {
			gotColumns = append(gotColumns, item)
		}
	}
	wantColumns := []string{
		"acme_email", "cert_expiry_days", "cert_renewal_days", "cert_renewal_attempts",
		"default_ca_provider_id", "log_level", "timezone",
		"caddy_log_level", "caddy_log_size_mb", "request_body_max_size_mb",
		"http_read_timeout", "http_write_timeout", "http_idle_timeout",
		"upstream_keepalive_timeout",
		"proxy_dial_timeout", "proxy_response_header_timeout", "proxy_read_timeout",
		"proxy_write_timeout", "proxy_stream_timeout", "proxy_flush_interval", "proxy_stream_close_delay",
		"server_tokens_hidden",
		"access_log_json", "access_log_format",
		"task_log_size_mb", "audit_log_size_mb", "runtime_log_size_mb", "audit_retention_months",
		"jwt_expire_minutes", "github_proxy_url", "github_token", "mfa_write_guard",
		"mfa_lockout_enabled", "trusted_proxy_enabled", "trusted_proxy_ranges", "trusted_proxy_range_refs",
		"trusted_proxy_headers", "trusted_proxy_strict",
		"server_map_lat", "server_map_lon", "threat_screen_mode", "threat_traffic_sample_n",
		"security_events_retention_days", "security_events_row_cap", "notification_delivery_retention_days",
	}
	if !reflect.DeepEqual(gotColumns, wantColumns) {
		for i := range wantColumns {
			if i >= len(gotColumns) || gotColumns[i] != wantColumns[i] {
				t.Fatalf("SELECT 第 %d 列=%q，期望列序第 %d 列=%q（SELECT 列序与 Scan/结构字段错位）", i+1, gotColumns[i], i+1, wantColumns[i])
			}
		}
		t.Fatalf("SELECT 列序不符: got %v want %v", gotColumns, wantColumns)
	}
}
