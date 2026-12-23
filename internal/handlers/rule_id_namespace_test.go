package handlers

import (
	"strings"
	"testing"
)

// 导入侧的生成式子路由 @id 命名空间保留：规则 ID 取
// <另一规则ID>_path_<n>/_geoip/_redirect 形态时，两条规则渲染出的子路由 @id
// 会与另一条规则的主路由 @id 相同，Caddy /load 以 duplicate ID 整份拒绝
// （事务回滚）。导入必须在字段层点名冲突的两条规则。
func TestValidateV2BackupRules_rejectsGeneratedRouteIDCollision(t *testing.T) {
	cases := []struct {
		name   string
		second string
	}{
		{name: "path", second: "lb_import_probe_path_0"},
		{name: "geoip", second: "lb_import_probe_geoip"},
		{name: "redirect", second: "lb_import_probe_redirect"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tables := ruleTablesShared()
			colliding := map[string]any{}
			for key, value := range tables["lb_rules"][0] {
				colliding[key] = value
			}
			colliding["caddy_id"] = tc.second
			colliding["name"] = "import-probe-collision"
			tables["lb_rules"] = append(tables["lb_rules"], colliding)

			err := validateV2BackupRules(tables)
			if err == nil {
				t.Fatalf("导入未拒绝 @id 命名空间冲突（%s）", tc.second)
			}
			if !strings.Contains(err.Error(), "命名空间冲突") ||
				!strings.Contains(err.Error(), "lb_import_probe") ||
				!strings.Contains(err.Error(), tc.second) {
				t.Fatalf("err=%v, want 点名冲突的两条规则", err)
			}
		})
	}

	// 正向对照：无冲突的生成式形态 ID 合法（不得过度拒绝单条规则）。
	tables := ruleTablesShared()
	tables["lb_rules"][0]["caddy_id"] = "lb_only_path_0"
	tables["upstreams"][0]["rule_id"] = "lb_only_path_0"
	if err := validateV2BackupRules(tables); err != nil {
		t.Fatalf("无冲突规则被拒绝: %v", err)
	}
}

// 内部保留路由 @id（HTTP→HTTPS 跳转自环诊断路由）同样进导入预检：规则占用它
// 时，任一规则开跳转，渲染出的诊断路由就会与该规则主路由 duplicate ID，整份
// 配置被 Caddy 运行期加载拒绝（caddy validate 盲）。门判据与集群快照侧同源：
// 精确等于保留 @id；前后缀相似与大小写变体不误拒（引擎按精确串比较，大小写
// 形态另被 ID 字母表门拒绝）。
func TestValidateV2BackupRules_rejectsReservedDiagnosticRouteID(t *testing.T) {
	reserved := "lb_https_redirect_loop_diagnostic"

	tables := ruleTablesShared()
	occupied := map[string]any{}
	for key, value := range tables["lb_rules"][0] {
		occupied[key] = value
	}
	occupied["caddy_id"] = reserved
	occupied["name"] = "reserved-id-probe"
	tables["lb_rules"] = append(tables["lb_rules"], occupied)

	err := validateV2BackupRules(tables)
	if err == nil {
		t.Fatalf("导入未拒绝占用内部保留路由 @id（%s）", reserved)
	}
	if !strings.Contains(err.Error(), reserved) || !strings.Contains(err.Error(), "保留") {
		t.Fatalf("err=%v, want 点名保留 @id 与保留原因", err)
	}

	// 正向对照：前后缀相似、大小写变体不冲突（不得过度拒绝）。
	tables = ruleTablesShared()
	similar := map[string]any{}
	for key, value := range tables["lb_rules"][0] {
		similar[key] = value
	}
	similar["caddy_id"] = "lb_https_redirect_loop_diagnosticx"
	similar["name"] = "similar-id-probe"
	tables["lb_rules"] = append(tables["lb_rules"], similar)
	if err := validateV2BackupRules(tables); err != nil {
		t.Fatalf("相似形态规则被过度拒绝: %v", err)
	}
}
