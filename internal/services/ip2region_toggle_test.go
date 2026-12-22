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
func TestRefreshIP2RegionOnce_convergesAfterFlagChangedOutsideToggle(t *testing.T) {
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
	RefreshIP2RegionOnce()
	// Then 面板查询器按新开关重建
	if got := LookupRegion(v6Probe); got == "" {
		t.Fatalf("开关被外部改开后，节拍对账没有重建面板查询器")
	}
	// 回归形状：开关未变时节拍是空操作（代际不变）
	gen := GeoIPDataGeneration()
	RefreshIP2RegionOnce()
	if GeoIPDataGeneration() != gen {
		t.Fatalf("开关未变仍重建了查询器")
	}
	// 关闭方向同样收敛
	setFlag(false)
	RefreshIP2RegionOnce()
	if got := LookupRegion(v6Probe); got != "" {
		t.Fatalf("开关被外部关掉后，节拍对账没有重建面板查询器 %q", got)
	}
	if got := LookupRegion(v4Probe); got == "" {
		t.Fatalf("对账后 IPv4 查询变空")
	}
}

// 只读降级节点（从节点、live 缺失、在役 searcher 来自 dist）：对账必须按在役来源重建，
// 否则永远不收敛且每拍失败。
func TestRefreshIP2RegionOnce_convergesFromDistSourcedSearcher(t *testing.T) {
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
	RefreshIP2RegionOnce()
	if got := LookupRegion(v6Probe); got == "" {
		t.Fatalf("dist 在役的节点对账后仍查不到 IPv6（来源 %q，未按在役来源重建）", ip2regionSearcherSource)
	}
	// 第二拍是空操作
	gen := GeoIPDataGeneration()
	RefreshIP2RegionOnce()
	if GeoIPDataGeneration() != gen {
		t.Fatal("已收敛后仍重建")
	}
}

// 节拍接线：运行态巡检的每次节拍同时做 IPv6 开关对账（按源码钉，节拍体不在导出面）。
// 改名或漏接必须判红。节拍体在 taskengine_runtime_patrol.go：每个节拍调 runtimePatrolRefresh，
// 它逐个调用三个 Once 工作体。
func TestRuntimePatrolTick_alsoConvergesIPv6Flag(t *testing.T) {
	parsed, err := parser.ParseFile(token.NewFileSet(), "taskengine_runtime_patrol.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var refreshBody *ast.FuncLit
	ast.Inspect(parsed, func(n ast.Node) bool {
		spec, ok := n.(*ast.ValueSpec)
		if !ok {
			return true
		}
		for i, name := range spec.Names {
			if name.Name == "runtimePatrolRefresh" && i < len(spec.Values) {
				if lit, ok := spec.Values[i].(*ast.FuncLit); ok {
					refreshBody = lit
				}
			}
		}
		return refreshBody == nil
	})
	if refreshBody == nil {
		t.Fatal("没找到 runtimePatrolRefresh 的工作体（参数刷新子步骤被改名或删除）")
	}
	calls := map[string]bool{}
	ast.Inspect(refreshBody, func(m ast.Node) bool {
		if c, ok := m.(*ast.CallExpr); ok {
			if id, ok := c.Fun.(*ast.Ident); ok {
				calls[id.Name] = true
			}
		}
		return true
	})
	for _, fn := range []string{"RefreshIP2RegionOnce", "RefreshTimezoneOnce", "RefreshRuntimeLogSizeOnce"} {
		if !calls[fn] {
			t.Fatalf("运行态巡检的参数刷新子步骤没有调用 %s", fn)
		}
	}
	// 节拍体本身必须经过这个子步骤（不是只在装配期首跑里调一次）。
	tickCallsRefresh := false
	ast.Inspect(parsed, func(n ast.Node) bool {
		fn, ok := n.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "runtimePatrolTick" {
			return true
		}
		ast.Inspect(fn.Body, func(m ast.Node) bool {
			if c, ok := m.(*ast.CallExpr); ok {
				if id, ok := c.Fun.(*ast.Ident); ok && id.Name == "runtimePatrolRefresh" {
					tickCallsRefresh = true
				}
			}
			return true
		})
		return false
	})
	if !tickCallsRefresh {
		t.Fatal("runtimePatrolTick 的节拍体没有调用 runtimePatrolRefresh（参数刷新不再逐拍执行）")
	}
}

// v4 与 v6 同一套判据：v4 库文件被带外原位替换（集群同步之外的任何写路径）同样在节拍
// 里收敛——形态比对含文件大小与修改时间，不是只看 v6 开关位。
func TestRefreshIP2RegionOnce_convergesAfterV4FileReplacedOutOfBand(t *testing.T) {
	setupIsolatedDB(t)
	oldOverride := ip2RegionV6EnabledOverride
	ip2RegionV6EnabledOverride = nil
	t.Cleanup(func() { ip2RegionV6EnabledOverride = oldOverride })

	dir := t.TempDir()
	v4 := filepath.Join(dir, "ip2region.xdb")
	writeTestXDB(t, v4, []xdbSegment{
		{startIP: 0x01020300, endIP: 0x010203FF, region: "中国|0|广东省|深圳市|电信"},
		{startIP: 0x72727200, endIP: 0x727272FF, region: "中国|0|江苏省|南京市|电信"},
	})
	withIP2RegionPaths(t, v4, filepath.Join(dir, "missing-dist.xdb"))
	InitIP2Region()
	const probe = "1.2.3.66"
	if got := LookupRegion(probe); got != "中国|0|广东省|深圳市|电信" {
		t.Fatalf("前置：装载后查询=%q", got)
	}

	// When 同一路径的库文件被换成另一份内容（仅内容变，路径不变）
	writeTestXDB(t, v4, []xdbSegment{
		{startIP: 0x01020300, endIP: 0x010203FF, region: "中国|0|浙江省|杭州市|阿里巴巴"},
		{startIP: 0x72727200, endIP: 0x727272FF, region: "中国|0|江苏省|南京市|电信"},
	})
	if got := LookupRegion(probe); got != "中国|0|广东省|深圳市|电信" {
		t.Fatalf("前置不成立：文件已换，在役 searcher 却已看到新内容 %q", got)
	}
	// Then 节拍对账后按新文件重建；再一拍是空操作
	RefreshIP2RegionOnce()
	if got := LookupRegion(probe); got != "中国|0|浙江省|杭州市|阿里巴巴" {
		t.Fatalf("v4 库被替换后对账未收敛: %q", got)
	}
	if IP2RegionSourceStale() {
		t.Fatal("收敛后仍判过期")
	}
}
