package services

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	ip2regionService "github.com/lionsoul2014/ip2region/binding/golang/service"
)

// 主端 IPv6 库开关关闭但磁盘文件仍在时，同步引用与下发数据包均不声明/携带 v6 组件；
// 开关开启时正常声明与下发（v4 组件不受 v6 开关影响）。
func TestWafSyncOmitsDisabledIPv6Database(t *testing.T) {
	src := t.TempDir()
	crsDir := filepath.Join(src, "crs")
	if err := os.MkdirAll(filepath.Join(crsDir, "rules"), 0o755); err != nil {
		t.Fatal(err)
	}
	for path, body := range map[string]string{
		filepath.Join(crsDir, "rules", "a.conf"):    "SecRule X 1",
		filepath.Join(crsDir, "VERSION"):            "v4.14.0\n",
		filepath.Join(src, "ip2region.xdb"):         "fake-v4-xdb-payload",
		filepath.Join(src, "ip2region.xdb.version"): "v3.20.0\n",
	} {
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	v6Path := filepath.Join(src, "ip2region_v6.xdb")
	if err := os.WriteFile(v6Path, []byte("fake-v6-xdb-payload-on-disk"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(v6Path+".version", []byte("v3.20.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(OverrideWafLivePathsForTest(crsDir, filepath.Join(src, "ip2region.xdb")))
	withIP2RegionV6Paths(t, v6Path, filepath.Join(src, "missing-v6-dist.xdb"))
	t.Cleanup(invalidateWafFileRefCache)

	t.Run("开关开启时引用与数据包携带IPv6库", func(t *testing.T) {
		setIP2RegionV6EnabledForTest(t, true)
		invalidateWafFileRefCache()

		ref := BuildWafFileRef()
		if ref == nil || ref.IP2RegionV6Sha == "" || ref.IP2RegionV6Tag != "v3.20.0" {
			t.Fatalf("开启 v6 时 ref 必须声明 v6 sha 与版本标签: %+v", ref)
		}
		bundle := BuildWafFileBundle()
		if bundle == nil || len(bundle.XdbV6) == 0 || bundle.IP2RegionV6Sha != ref.IP2RegionV6Sha {
			t.Fatalf("开启 v6 时 bundle 必须携带匹配的 v6 数据: %+v", bundle)
		}
	})

	t.Run("开关关闭时引用与数据包不带IPv6库", func(t *testing.T) {
		setIP2RegionV6EnabledForTest(t, false)
		invalidateWafFileRefCache()

		ref := BuildWafFileRef()
		if ref == nil {
			t.Fatal("磁盘仍有 v4/CRS 组件时 ref 不得为 nil")
		}
		if ref.IP2RegionSha == "" {
			t.Fatalf("关闭 v6 开关不得影响 v4 引用声明: %+v", ref)
		}
		if ref.IP2RegionV6Sha != "" || ref.IP2RegionV6Tag != "" {
			t.Fatalf("v6 开关关闭时 ref 仍声明 v6 组件: v6Sha=%q v6Tag=%q", ref.IP2RegionV6Sha, ref.IP2RegionV6Tag)
		}
		bundle := BuildWafFileBundle()
		if bundle == nil || len(bundle.Xdb) == 0 {
			t.Fatalf("关闭 v6 时 bundle 仍须携带 v4 库: %+v", bundle)
		}
		if len(bundle.XdbV6) != 0 || bundle.IP2RegionV6Sha != "" || bundle.IP2RegionV6Tag != "" {
			t.Fatalf("v6 开关关闭时下发包仍携带 v6 库: xdbV6Len=%d v6Sha=%q v6Tag=%q",
				len(bundle.XdbV6), bundle.IP2RegionV6Sha, bundle.IP2RegionV6Tag)
		}
	})
}

// 安装已落盘、Caddy 重载前取消且无 .bak/dist 基线可回滚（restored=false）：
// live 为本次已验证新工件，按 fail-open 收敛为实际生效版本并触发 Caddy 重载，不得记干净 cancelled。
func TestIP2RegionCancelAfterInstallWithoutBaselineConvergesState(t *testing.T) {
	m := newTestIP2RegionManager(t)
	setIP2RegionV6EnabledForTest(t, false)
	seedIP2RegionVersionRow(t, "v3.0.0", true)
	// 前置：不预置 live 文件（首次部署无 live 基线），且 dist 路径指向不存在文件。
	if _, err := os.Stat(ip2regionLivePath); !os.IsNotExist(err) {
		t.Fatalf("前置：live 起初应不存在（stat err=%v）", err)
	}

	oldReload := reloadIP2RegionSearcher
	t.Cleanup(func() { reloadIP2RegionSearcher = oldReload })
	cancelIssued := false
	hotSwapCalls := 0
	reloadIP2RegionSearcher = func(searcher *ip2regionService.Ip2Region) error {
		hotSwapCalls++
		if hotSwapCalls == 1 {
			cancelIssued = m.CancelRunning()
		}
		return installValidatedIP2RegionSearcher(searcher, ip2regionLivePath)
	}
	m.fetchLatestTag = func(context.Context) (string, error) { return "v3.1.0", nil }
	m.downloadXDB = fakeIP2RegionDownload(t, true)
	caddyReloads := 0
	m.reloader = func() error { caddyReloads++; return nil }

	done, err := m.StartUpdate("manual", nil)
	if err != nil {
		t.Fatalf("start update: %v", err)
	}
	waitUpdateTestSignal(t, done, "无基线场景安装后取消的 IP2Region 更新")
	if !cancelIssued {
		t.Fatal("前置：安装段末取消必须命中在途运行（CancelRunning=false）")
	}

	version, status, message, _, _, _, _ := ip2RegionVersionRow(t)
	if status == "cancelled" {
		t.Fatalf("回滚未恢复旧基线时不得记为干净 cancelled：DB version=%q sidecar 与磁盘已是 v3.1.0，下一轮将误判已是最新（message=%q）", version, message)
	}
	if status != string(IP2RegionStatusSuccess) || version != "v3.1.0" {
		t.Fatalf("fail-open 收敛后应记录实际安装版本 success/v3.1.0，实得 status=%q version=%q message=%q", status, version, message)
	}
	if caddyReloads == 0 {
		t.Fatal("fail-open 收敛后必须尝试重载 Caddy 让实际拦截库追平磁盘新库（reloader 调用 0 次）")
	}
	if side, sErr := os.ReadFile(ip2regionLivePath + ".version"); sErr != nil || strings.TrimSpace(string(side)) != "v3.1.0" {
		t.Fatalf("收敛后 .version sidecar=%q err=%v, want v3.1.0", string(side), sErr)
	}
}

// 同一取消窗口但落盘 live 已损坏（failOpenPreconditionHolds 不成立）：不得冒称新 tag 生效，
// 须恢复更新前版本标识并记 failed，避免后续按错误版本短路或误判一致。
func TestIP2RegionCancelAfterInstallCorruptedLiveDoesNotClaimNewVersion(t *testing.T) {
	m := newTestIP2RegionManager(t)
	setIP2RegionV6EnabledForTest(t, false)
	seedIP2RegionVersionRow(t, "v3.0.0", true)

	oldReload := reloadIP2RegionSearcher
	t.Cleanup(func() { reloadIP2RegionSearcher = oldReload })
	hotSwapCalls := 0
	reloadIP2RegionSearcher = func(searcher *ip2regionService.Ip2Region) error {
		hotSwapCalls++
		if hotSwapCalls == 1 {
			_ = m.CancelRunning()
			// 模拟落盘后新工件被破坏/替换，使 fail-open 前置校验不成立。
			_ = os.WriteFile(ip2regionLivePath, []byte("corrupted-live-not-new-artifact"), 0o644)
		}
		return installValidatedIP2RegionSearcher(searcher, ip2regionLivePath)
	}
	m.fetchLatestTag = func(context.Context) (string, error) { return "v3.1.0", nil }
	m.downloadXDB = fakeIP2RegionDownload(t, true)
	m.reloader = func() error { return nil }

	done, err := m.StartUpdate("manual", nil)
	if err != nil {
		t.Fatalf("start update: %v", err)
	}
	waitUpdateTestSignal(t, done, "live 损坏场景安装后取消的 IP2Region 更新")

	version, status, _, _, _, _, _ := ip2RegionVersionRow(t)
	if version == "v3.1.0" || status == "cancelled" {
		t.Fatalf("回滚未恢复且 live 非已验证新工件时不得保留新 tag 或干净 cancelled：version=%q status=%q", version, status)
	}
	if version != "v3.0.0" && version != "bundled" {
		t.Fatalf("DB version=%q, want 恢复 prevVersion(v3.0.0) 或保守哨兵 bundled", version)
	}
	if status != "failed" {
		t.Fatalf("update_status=%q, want failed（触发退避重投收敛）", status)
	}
}
