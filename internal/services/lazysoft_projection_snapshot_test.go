package services

// 内存盘投影的启动桥：内存盘随容器重启清空，而 Caddy 先于面板按 last_good 快照恢复。
// 面板每次持久化 last_good 时把内存盘上的投影密封后存进数据目录；容器启动时由
// entrypoint 在回放 last_good 之前解回内存盘，引用商业地址库的名单投影从第一个请求
// 起就在位。这里钉住：快照里没有明文、能原样解回、解不开或落不进内存盘时什么都不写。

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestSealedProjectionSnapshot_persistsAndRestoresIntoRAMDisk(t *testing.T) {
	setupIsolatedDB(t)
	useLazySoftContentKeyForTest(t)
	clearSealedIPListDirForTest(t)
	dataDir := t.TempDir()
	ram := sealedIPListDir()
	if err := os.MkdirAll(ram, 0o755); err != nil {
		t.Fatal(err)
	}
	// 文件名带本用例独一的编号：磁盘投影目录全包共用，别的用例会留下 p3-acl.txt 之类
	// 的同名文件，「启动桥没往磁盘目录写」只能对独一名断言。
	ramFiles := map[string]string{"p990731-acl.txt": "10.0.0.0/8\n203.0.113.0/24\n", "u-deny-lb_e2e990731.txt": "203.0.113.0/24\n"}
	for name, content := range ramFiles {
		if err := os.WriteFile(filepath.Join(ram, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	diskPath, err := writeIPListFile("p4-acl", []string{"192.0.2.0/24"})
	if err != nil {
		t.Fatal(err)
	}

	// When 持久化快照（数据目录由调用方给出：启动桥与快照写入都不依赖数据库句柄）。
	if err := persistSealedProjectionSnapshotTo(dataDir); err != nil {
		t.Fatalf("persist: %v", err)
	}
	snapshotPath := sealedProjectionSnapshotPath(dataDir)
	raw, err := os.ReadFile(snapshotPath)
	if err != nil || !isCommercialSealEnvelope(raw) {
		t.Fatalf("快照应是密封信封: err=%v", err)
	}
	assertNoPlaintextUnder(t, dataDir, "203.0.113.0/24")

	// When 容器重启后内存盘被清空，启动桥把快照解回。
	for name := range ramFiles {
		if err := os.Remove(filepath.Join(ram, name)); err != nil {
			t.Fatal(err)
		}
	}
	restored, err := RestoreSealedProjectionsForBoot(dataDir)
	if err != nil || restored != len(ramFiles) {
		t.Fatalf("应解回 %d 个投影，实际 %d err=%v", len(ramFiles), restored, err)
	}
	for name, content := range ramFiles {
		got, err := os.ReadFile(filepath.Join(ram, name))
		if err != nil || string(got) != content {
			t.Fatalf("投影 %s 应原样解回: %q err=%v", name, got, err)
		}
	}
	if info, err := os.Stat(filepath.Join(ram, "p990731-acl.txt")); err != nil || info.Mode().Perm() != 0o644 {
		t.Fatalf("解回的投影须保持跨进程可读的 0644: %v %v", info, err)
	}
	// 磁盘目录的普通投影不进快照、也不被启动桥触碰。
	if _, err := os.Stat(diskPath); err != nil {
		t.Fatalf("普通投影应原样保留: %v", err)
	}
	entries, err := os.ReadDir(IPListDataDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.Name() == "p990731-acl.txt" || entry.Name() == "u-deny-lb_e2e990731.txt" {
			t.Fatalf("启动桥不得把内存盘投影 %s 写进磁盘目录", entry.Name())
		}
	}
}

func TestSealedProjectionSnapshot_emptyRAMDiskRemovesSnapshot(t *testing.T) {
	useLazySoftContentKeyForTest(t)
	clearSealedIPListDirForTest(t)
	dataDir := t.TempDir()
	path := sealedProjectionSnapshotPath(dataDir)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("stale"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(sealedIPListDir(), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := persistSealedProjectionSnapshotTo(dataDir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("内存盘上没有投影时快照应删除: %v", err)
	}
}

func TestRestoreSealedProjectionsForBoot_refusesWithoutKeyOrRAMDisk(t *testing.T) {
	useLazySoftContentKeyForTest(t)
	clearSealedIPListDirForTest(t)
	dataDir := t.TempDir()
	// 没有快照：无事可做，也不创建内存盘目录。
	ram := sealedIPListDir()
	_ = os.RemoveAll(ram)
	if n, err := RestoreSealedProjectionsForBoot(dataDir); err != nil || n != 0 {
		t.Fatalf("没有快照应无事可做: n=%d err=%v", n, err)
	}
	if _, err := os.Stat(ram); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("没有快照时不得创建内存盘目录: %v", err)
	}

	// Given 一份快照。
	if err := os.MkdirAll(ram, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ram, "p3-acl.txt"), []byte("203.0.113.0/24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := persistSealedProjectionSnapshotTo(dataDir); err != nil {
		t.Fatal(err)
	}
	// 同一容器内的 Caddy 重启：内存盘未清空，在役内容比快照新，启动桥不得改写它。
	if err := os.WriteFile(filepath.Join(ram, "p3-acl.txt"), []byte("198.51.100.0/24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if n, err := RestoreSealedProjectionsForBoot(dataDir); err != nil || n != 0 {
		t.Fatalf("内存盘上已有投影时不得回放快照: n=%d err=%v", n, err)
	}
	if got, _ := os.ReadFile(filepath.Join(ram, "p3-acl.txt")); string(got) != "198.51.100.0/24\n" {
		t.Fatalf("在役投影被快照改写: %q", got)
	}
	if err := os.Remove(filepath.Join(ram, "p3-acl.txt")); err != nil {
		t.Fatal(err)
	}

	// When 没有内容密钥。
	provider := &lazysoftFakeProvider{keyless: true}
	useLazySoftFakeProvider(t, provider)
	if n, err := RestoreSealedProjectionsForBoot(dataDir); !errors.Is(err, ErrCommercialContentKeyMissing) || n != 0 {
		t.Fatalf("没有内容密钥必须报错: n=%d err=%v", n, err)
	}

	// When 内存盘不是内存盘。
	provider.keyless = false
	useDiskBackedRAMForTest(t)
	if n, err := RestoreSealedProjectionsForBoot(dataDir); !errors.Is(err, ErrIPListRAMDiskMissing) || n != 0 {
		t.Fatalf("不是内存盘必须报错: n=%d err=%v", n, err)
	}
	if _, err := os.Stat(filepath.Join(ram, "p3-acl.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("被拒绝时不得写入任何投影: %v", err)
	}
	// 被拒绝的启动桥不得留下半个快照解出的文件。
	if left, _ := os.ReadFile(filepath.Join(ram, "p3-acl.txt")); len(left) != 0 {
		t.Fatalf("不得留下半截文件: %q", left)
	}
}
