package services

// IPv6 地理库开关的双向生效：开关落库后面板内存里的
// 查询器必须跟着重建——此前只有启动与库更新会重建，运行中打开开关后引擎侧
// （Caddy）立即生效，面板侧 LookupRegion 对 IPv6 地址仍返回空，直到重启。

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"testing"

	"lazy-balancer-v2/internal/db"
)

func TestSetIP2RegionV6Enabled_rebuildsPanelSearcherBothWays(t *testing.T) {
	setupIsolatedDB(t)
	oldOverride := ip2RegionV6EnabledOverride
	ip2RegionV6EnabledOverride = nil // 生产读路径：直读 DB
	t.Cleanup(func() { ip2RegionV6EnabledOverride = oldOverride })

	dir := t.TempDir()
	v4 := filepath.Join(dir, "ip2region.xdb")
	writeTestXDB(t, v4, []xdbSegment{{startIP: 0x01020300, endIP: 0x010203FF, region: "中国|广东省|深圳市|电信|CN"}})
	v6 := filepath.Join(dir, "ip2region_v6.xdb")
	writeTestXDBV6(t, v6, defaultV6TestSegments())
	withIP2RegionPaths(t, v4, filepath.Join(dir, "missing-dist.xdb"))
	withIP2RegionV6Paths(t, v6, filepath.Join(dir, "missing-dist-v6.xdb"))

	if err := SetIP2RegionV6Enabled(false); err != nil {
		t.Fatalf("seed v6 flag: %v", err)
	}
	InitIP2Region()
	const v6Probe, v4Probe = "240e:56:4000:8000::1", "1.2.3.66"

	// Given 启动时开关关闭：IPv6 查询为空，IPv4 正常
	if got := LookupRegion(v6Probe); got != "" {
		t.Fatalf("前置不成立：开关关闭时 IPv6 查询非空 %q", got)
	}

	// When 运行中打开开关
	if err := SetIP2RegionV6Enabled(true); err != nil {
		t.Fatalf("toggle on: %v", err)
	}
	// Then 面板侧立即能查到 IPv6 归属，IPv4 不受影响
	if got := LookupRegion(v6Probe); got == "" {
		t.Fatalf("开关打开后面板 IPv6 查询仍为空（内存查询器未重建）")
	}
	if got := LookupRegion(v4Probe); got == "" {
		t.Fatalf("开关打开后 IPv4 查询变空")
	}

	// When 再关掉：关闭方向同样立即生效
	if err := SetIP2RegionV6Enabled(false); err != nil {
		t.Fatalf("toggle off: %v", err)
	}
	if got := LookupRegion(v6Probe); got != "" {
		t.Fatalf("开关关闭后面板 IPv6 查询仍非空 %q", got)
	}
	if got := LookupRegion(v4Probe); got == "" {
		t.Fatalf("开关关闭后 IPv4 查询变空")
	}
}

// IPv6 开关不只经设置页改动：从节点集群同步、备份导入也会整体替换版本行。这些路径
// 不经过 SetIP2RegionV6Enabled，面板查询器要靠运行期 30s 节拍对账收敛。
func TestRefreshIP2RegionV6Once_convergesAfterFlagChangedOutsideToggle(t *testing.T) {
	setupIsolatedDB(t)
	oldOverride := ip2RegionV6EnabledOverride
	ip2RegionV6EnabledOverride = nil
	t.Cleanup(func() { ip2RegionV6EnabledOverride = oldOverride })

	dir := t.TempDir()
	v4 := filepath.Join(dir, "ip2region.xdb")
	writeTestXDB(t, v4, []xdbSegment{{startIP: 0x01020300, endIP: 0x010203FF, region: "中国|广东省|深圳市|电信|CN"}})
	v6 := filepath.Join(dir, "ip2region_v6.xdb")
	writeTestXDBV6(t, v6, defaultV6TestSegments())
	withIP2RegionPaths(t, v4, filepath.Join(dir, "missing-dist.xdb"))
	withIP2RegionV6Paths(t, v6, filepath.Join(dir, "missing-dist-v6.xdb"))
	const v6Probe, v4Probe = "240e:56:4000:8000::1", "1.2.3.66"
	InitIP2Region()

	// Given 开关关闭（版本行被外部整体替换为开启，等价于集群同步/导入落库）
	setFlag := func(v bool) {
		t.Helper()
		if _, err := db.DB.Exec(`UPDATE security_ip2region_version SET v6_enabled=? WHERE id=1`, v); err != nil {
			t.Fatalf("set v6 flag: %v", err)
		}
	}
	setFlag(true)
	if got := LookupRegion(v6Probe); got != "" {
		t.Fatalf("前置不成立：查询器未重建却能查到 IPv6 %q", got)
	}
	// When 运行期节拍对账
	RefreshIP2RegionV6Once()
	// Then 面板查询器按新开关重建
	if got := LookupRegion(v6Probe); got == "" {
		t.Fatalf("开关被外部改开后，节拍对账没有重建面板查询器")
	}
	// 回归形状：开关未变时节拍是空操作（代际不变）
	gen := GeoIPDataGeneration()
	RefreshIP2RegionV6Once()
	if GeoIPDataGeneration() != gen {
		t.Fatalf("开关未变仍重建了查询器")
	}
	// 关闭方向同样收敛
	setFlag(false)
	RefreshIP2RegionV6Once()
	if got := LookupRegion(v6Probe); got != "" {
		t.Fatalf("开关被外部关掉后，节拍对账没有重建面板查询器 %q", got)
	}
	if got := LookupRegion(v4Probe); got == "" {
		t.Fatalf("对账后 IPv4 查询变空")
	}
}

// 只读降级节点（从节点、live 缺失、在役 searcher 来自 dist）：对账必须按在役来源重建，
// 否则永远不收敛且每拍失败。
func TestRefreshIP2RegionV6Once_convergesFromDistSourcedSearcher(t *testing.T) {
	setupIsolatedDB(t)
	if _, err := db.DB.Exec(`UPDATE global_config SET is_master=0 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	oldOverride := ip2RegionV6EnabledOverride
	ip2RegionV6EnabledOverride = nil
	t.Cleanup(func() { ip2RegionV6EnabledOverride = oldOverride })

	dir := t.TempDir()
	v4 := filepath.Join(dir, "dist-ip2region.xdb")
	writeTestXDB(t, v4, []xdbSegment{{startIP: 0x01020300, endIP: 0x010203FF, region: "中国|广东省|深圳市|电信|CN"}})
	v6 := filepath.Join(dir, "dist-ip2region_v6.xdb")
	writeTestXDBV6(t, v6, defaultV6TestSegments())
	withIP2RegionPaths(t, filepath.Join(dir, "missing-live.xdb"), v4)
	withIP2RegionV6Paths(t, filepath.Join(dir, "missing-live-v6.xdb"), v6)
	InitIP2Region()
	if ip2regionSearcherSource != v4 {
		t.Fatalf("前置不成立：从节点应只读装载 dist，实际来源 %q", ip2regionSearcherSource)
	}
	const v6Probe = "240e:56:4000:8000::1"
	if got := LookupRegion(v6Probe); got != "" {
		t.Fatalf("前置不成立：开关关闭却能查到 IPv6 %q", got)
	}
	if _, err := db.DB.Exec(`UPDATE security_ip2region_version SET v6_enabled=1 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	RefreshIP2RegionV6Once()
	if got := LookupRegion(v6Probe); got == "" {
		t.Fatalf("dist 在役的节点对账后仍查不到 IPv6（来源 %q，未按在役来源重建）", ip2regionSearcherSource)
	}
	// 第二拍是空操作
	gen := GeoIPDataGeneration()
	RefreshIP2RegionV6Once()
	if GeoIPDataGeneration() != gen {
		t.Fatal("已收敛后仍重建")
	}
}

// 节拍接线：runtime-tz-refresh 的每次节拍同时做 IPv6 开关对账（按源码钉，节拍体不在
// 导出面）。改名或漏接必须判红。
func TestRuntimeTzRefreshTick_alsoConvergesIPv6Flag(t *testing.T) {
	parsed, err := parser.ParseFile(token.NewFileSet(), "taskengine_wire_runtime.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	ast.Inspect(parsed, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "RunTicker" || len(call.Args) < 4 {
			return true
		}
		callsIPv6 := false
		ast.Inspect(call.Args[3], func(m ast.Node) bool {
			if c, ok := m.(*ast.CallExpr); ok {
				if id, ok := c.Fun.(*ast.Ident); ok && id.Name == "RefreshIP2RegionV6Once" {
					callsIPv6 = true
				}
			}
			return !callsIPv6
		})
		callsTZ := false
		ast.Inspect(call.Args[3], func(m ast.Node) bool {
			if c, ok := m.(*ast.CallExpr); ok {
				if id, ok := c.Fun.(*ast.Ident); ok && id.Name == "RefreshTimezoneOnce" {
					callsTZ = true
				}
			}
			return !callsTZ
		})
		if callsTZ {
			found = callsIPv6
		}
		return true
	})
	if !found {
		t.Fatal("runtime-tz-refresh 的节拍体没有调用 RefreshIP2RegionV6Once")
	}
}
