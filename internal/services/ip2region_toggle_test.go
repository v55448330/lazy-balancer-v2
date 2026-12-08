package services

// IPv6 地理库开关的双向生效（audit167 A167-S07-P3-02）：开关落库后面板内存里的
// 查询器必须跟着重建——此前只有启动与库更新会重建，运行中打开开关后引擎侧
// （Caddy）立即生效，面板侧 LookupRegion 对 IPv6 地址仍返回空，直到重启。

import (
	"path/filepath"
	"testing"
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
