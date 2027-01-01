package services

// caddyl4sec 模块契约对账（与 geoip_plugin_contract_test.go 同手法）：
// C2 渲染侧发射的模块 ID / handler 字段与 A2 模块注册的字面量必须逐字一致。
// 模块目录缺席（并行实现未落地）时跳过；落地后任一侧改名即在此失败。
import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const l4SecModuleDir = "../../caddyl4sec"

func l4secModuleSource(t *testing.T) string {
	t.Helper()
	entries, err := os.ReadDir(l4SecModuleDir)
	if err != nil {
		// 目录缺失不是「可跳过」：跳过等于让模块契约守卫静默失效。
		t.Fatalf("caddyl4sec 模块目录缺席（模块目录路径变更须同步本守卫）: %v", err)
	}
	var sb strings.Builder
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(l4SecModuleDir, entry.Name()))
		if err != nil {
			t.Fatalf("read %s: %v", entry.Name(), err)
		}
		sb.Write(raw)
		sb.WriteByte('\n')
	}
	return sb.String()
}

// l4secRendererSource 是载荷键对账的渲染侧取材（路由拼装 + TCP 拦截提示行）。
func l4secRendererSource(t *testing.T) string {
	t.Helper()
	var sb strings.Builder
	for _, name := range []string{"l4_security_render.go", "l4_tcp_notice.go"} {
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		sb.Write(raw)
		sb.WriteByte('\n')
	}
	return sb.String()
}

// l4secStructJSONTags 解析模块源码并收集指定结构体上的全部 json tag 键（去 omitempty）。
func l4secStructJSONTags(t *testing.T, structNames []string) map[string]map[string]bool {
	t.Helper()
	out := map[string]map[string]bool{}
	for _, name := range structNames {
		out[name] = map[string]bool{}
	}
	entries, err := os.ReadDir(l4SecModuleDir)
	if err != nil {
		t.Fatalf("read module dir: %v", err)
	}
	fset := token.NewFileSet()
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		parsed, err := parser.ParseFile(fset, filepath.Join(l4SecModuleDir, entry.Name()), nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", entry.Name(), err)
		}
		for _, decl := range parsed.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok {
				continue
			}
			for _, spec := range gd.Specs {
				ts, ok := spec.(*ast.TypeSpec)
				if !ok {
					continue
				}
				if _, want := out[ts.Name.Name]; !want {
					continue
				}
				st, ok := ts.Type.(*ast.StructType)
				if !ok {
					continue
				}
				for _, field := range st.Fields.List {
					if field.Tag == nil {
						continue
					}
					tagVal, err := strconv.Unquote(field.Tag.Value)
					if err != nil {
						continue
					}
					for _, part := range strings.Split(tagVal, " ") {
						if !strings.HasPrefix(part, "json:") {
							continue
						}
						rawTag, err := strconv.Unquote(strings.TrimPrefix(part, "json:"))
						if err != nil {
							continue
						}
						key := strings.Split(rawTag, ",")[0]
						if key != "" && key != "-" {
							out[ts.Name.Name][key] = true
						}
					}
				}
			}
		}
	}
	return out
}

// l4secRendererEmittedKeys 收集渲染侧 map 字面量键与 map[...]= 赋值写入的键（AST 精确键集合）。
func l4secRendererEmittedKeys(t *testing.T) map[string]bool {
	t.Helper()
	keys := map[string]bool{}
	fset := token.NewFileSet()
	for _, name := range []string{"l4_security_render.go", "l4_tcp_notice.go"} {
		parsed, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		ast.Inspect(parsed, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.KeyValueExpr:
				if lit, ok := node.Key.(*ast.BasicLit); ok && lit.Kind == token.STRING {
					if k, err := strconv.Unquote(lit.Value); err == nil {
						keys[k] = true
					}
				}
			case *ast.AssignStmt:
				for _, lhs := range node.Lhs {
					if idx, ok := lhs.(*ast.IndexExpr); ok {
						if lit, ok := idx.Index.(*ast.BasicLit); ok && lit.Kind == token.STRING {
							if k, err := strconv.Unquote(lit.Value); err == nil {
								keys[k] = true
							}
						}
					}
				}
			}
			return true
		})
	}
	return keys
}

func TestL4SecContract_moduleRegistrationsMatchRender(t *testing.T) {
	src := l4secModuleSource(t)
	// 模块注册 ID（契约 C2 固定，两侧不得改名）。lb_ipfile 是仓内模块
	// （绕开 caddy-l4 v0.1.3 上游 remote_ip_list 残留缺陷②③——约定；①Cleanup 死锁 v0.1.3 已修）：
	// 注册已落地，与其余 ID 同列无条件断言。
	for _, literal := range []string{
		"layer4.handlers.lb_l4_sec",
		"layer4.handlers.lb_l4_pp",
		"layer4.matchers.lb_geoip",
		"layer4.matchers.lb_ipfile",
	} {
		if !strings.Contains(src, literal) {
			t.Errorf("caddyl4sec 模块源码缺注册 ID %q（渲染侧与模块侧契约断裂）", literal)
		}
	}
	// 事件上报/采样 handler 的 JSON 字段键（渲染侧字段名，模块侧解码用）。
	for _, field := range []string{"rule_caddy_id", "reason", "policy_id", "allow_sample"} {
		if !strings.Contains(src, field) {
			t.Errorf("caddyl4sec 模块源码缺字段 %q（lb_l4_sec 载荷契约断裂）", field)
		}
	}
	// 地域拦截 matcher 的名单字段键与名单文件 matcher 的单文件键。
	if !strings.Contains(src, "countries") {
		t.Errorf("caddyl4sec 模块源码缺 lb_geoip countries 字段")
	}
	if !strings.Contains(src, "\"file\"") {
		t.Errorf("caddyl4sec 模块源码缺 lb_ipfile file 字段（matcher 载荷契约断裂）")
	}
	// 载荷字段键契约两侧成对钉死（任一侧删键/改名即红）：模块侧钉解码
	// json tag 整串——裸词（allow/mode）在模块源码标识符与注释中处处出现，
	// 无判别力；渲染侧钉发射语句（空白归一，gofmt 列对齐不敏感）。
	for _, tag := range []string{
		`json:"block_notice,omitempty"`, // lb_l4_sec 断连路由的拦截提示行
		`json:"allow,omitempty"`,        // lb_l4_pp 受信代理网段
		`json:"mode,omitempty"`,         // lb_geoip 阻断方向 / lb_l4_sec 采样形态
		`json:"xdb_path,omitempty"`,     // ip2region v4 库路径（自定义 data_dir）
		`json:"xdb_v6_path,omitempty"`,  // ip2region v6 库路径
	} {
		if !strings.Contains(src, tag) {
			t.Errorf("caddyl4sec 模块源码缺载荷键 tag %s（渲染侧↔模块侧字段契约断裂）", tag)
		}
	}
	normalized := strings.Join(strings.Fields(l4secRendererSource(t)), " ")
	for _, emission := range []string{
		`handler["block_notice"] = notice`,     // l4_tcp_notice.go 断连路由
		`"allow": allow,`,                      // lb_l4_pp 受信代理网段
		`conf["mode"] = "allow"`,               // lb_geoip allow 方向
		`"mode": l4SecSampleModeValue,`,        // lb_l4_sec 采样形态
		`conf["xdb_path"] = ip2regionLivePath`, // lb_geoip v4
		`h["xdb_path"] = ip2regionLivePath`,    // lb_l4_sec 采样 v4
		`conf["xdb_v6_path"] = ip2regionV6LivePath`,
		`h["xdb_v6_path"] = ip2regionV6LivePath`,
	} {
		if !strings.Contains(normalized, emission) {
			t.Errorf("渲染侧源码缺载荷键发射 %s（渲染侧↔模块侧字段契约断裂）", emission)
		}
	}

	// 模块侧四个配置结构体的 json tag 键集合双向严格差集（多键/少键/改名均红）。
	wantTags := map[string]map[string]bool{
		"L4SecHandler": {
			"rule_caddy_id": true, "reason": true, "policy_id": true, "mode": true,
			"xdb_path": true, "xdb_v6_path": true, "block_notice": true,
		},
		"L4GeoIPMatcher": {
			"countries": true, "mode": true, "xdb_path": true, "xdb_v6_path": true,
		},
		"L4PPHandler":     {"allow": true},
		"L4IPFileMatcher": {"file": true},
	}
	names := make([]string, 0, len(wantTags))
	for name := range wantTags {
		names = append(names, name)
	}
	gotTags := l4secStructJSONTags(t, names)
	for _, name := range names {
		want, got := wantTags[name], gotTags[name]
		for k := range want {
			if !got[k] {
				t.Errorf("%s 缺 json 契约键 %q", name, k)
			}
		}
		for k := range got {
			if !want[k] {
				t.Errorf("%s 多出未登记 json 键 %q（契约键改名/漂移）", name, k)
			}
		}
	}

	// 渲染侧实际发射的载荷键集合必须完整覆盖模块侧 handler/matcher 消费键（漏发/改名即红）。
	emitted := l4secRendererEmittedKeys(t)
	for k := range map[string]bool{
		"rule_caddy_id": true, "reason": true, "policy_id": true, "mode": true,
		"xdb_path": true, "xdb_v6_path": true, "block_notice": true,
		"countries": true, "allow": true, "file": true,
	} {
		if !emitted[k] {
			t.Errorf("渲染侧 AST 未找到载荷键发射 %q（渲染侧↔模块侧字段契约断裂）", k)
		}
	}
}
