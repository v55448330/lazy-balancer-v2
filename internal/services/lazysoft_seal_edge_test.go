package services

// 商业地址库存储的边界形状：内容密钥轮换后缓存必须作废、旧构建遗留的明文分级文件
// 启动时迁移成密文、失权后不再为残留的内存盘投影反复报错、界面预览在解不开时
// 给空集而不是报错。

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/wafiplist"
)

// 内容密钥轮换（授权换领、平台换了主密钥）：同一份信封用新密钥解不开——读取必须
// 报错而不是继续供出旧密钥解出后缓存的明文，信封也要判定为不可用，让下一次同步
// 重新密封。之前的用例都在换密钥时顺手清了缓存，掩盖了这一形状。
func TestCommercialTierEntries_keyRotationInvalidatesCachedPlaintext(t *testing.T) {
	setupIsolatedDB(t)
	restore := OverrideThreatWafDirForTest(t.TempDir())
	defer restore()
	oldKey := lazySoftTestContentKey()
	provider := &lazysoftFakeProvider{contentKey: bytes.Clone(oldKey)}
	useLazySoftFakeProvider(t, provider)
	feed := sampleIPFeed()
	if _, err := applyCommercialIPFeed(&feed); err != nil {
		t.Fatal(err)
	}
	name := db.CommercialSystemLists()[0].Name
	if entries, err := readThreatIplistEntries(name); err != nil || len(entries) != 2 {
		t.Fatalf("前置：旧密钥下应读到名单 %v err=%v", entries, err)
	}

	// When 授权换成另一把内容密钥（信封字节不变、缓存不清）。
	newKey := lazySoftTestContentKey()
	newKey[0] ^= 0xff
	provider.contentKey = newKey
	if entries, err := readThreatIplistEntries(name); err == nil || entries != nil {
		t.Fatalf("换密钥后必须报错，不得供出缓存的明文: %v err=%v", entries, err)
	}
	if !threatFilesUnusable(commercialTier1Source) {
		t.Fatal("新密钥解不开的信封应判定为不可用（下一次同步据此重新密封）")
	}

	// Then 同一份清单再落盘：快路径不得跳过，信封改用新密钥重新密封。
	applied, err := applyCommercialIPFeed(&feed)
	if err != nil {
		t.Fatal(err)
	}
	if !applied.Tier1Changed || !applied.Tier2Changed {
		t.Fatalf("换密钥后同一清单必须重新密封: %+v", applied)
	}
	if entries, err := readThreatIplistEntries(name); err != nil || len(entries) != 2 {
		t.Fatalf("重新密封后应按新密钥读到名单: %v err=%v", entries, err)
	}
}

// 旧构建把分级写成了明文（主节点形态：.iplist 文本 + .fast 二进制；从节点形态：只有
// .fast）。启动迁移把它们读入内存后重新密封，明文文件删除；重复执行无事可做。
func TestMigrateLegacyCommercialTiers_sealsPlaintextAndRemovesIt(t *testing.T) {
	setupIsolatedDB(t)
	restore := OverrideThreatWafDirForTest(t.TempDir())
	defer restore()
	useLazySoftContentKeyForTest(t)
	if err := os.MkdirAll(wafDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// 主节点形态。
	if err := os.WriteFile(filepath.Join(wafDir, "threat-lazysoft_tier1.iplist"), []byte("203.0.113.0/24\n192.0.2.0/24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := CompileFromIplistFile(filepath.Join(wafDir, "threat-lazysoft_tier1.iplist")); err != nil {
		t.Fatal(err)
	}
	// 从节点形态：只有 .fast。
	if err := writeLegacyFastForTest(t, filepath.Join(wafDir, "threat-lazysoft_tier2.iplist.fast"), []string{"198.51.100.0/24"}); err != nil {
		t.Fatal(err)
	}

	migrated, err := MigrateLegacyCommercialTiers()
	if err != nil || migrated != 2 {
		t.Fatalf("两份明文分级都应迁移: migrated=%d err=%v", migrated, err)
	}
	if _, err := os.Stat(filepath.Join(wafDir, "threat-lazysoft_tier1.iplist")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("明文文本文件必须删除: %v", err)
	}
	for _, sl := range db.CommercialSystemLists() {
		raw, err := os.ReadFile(commercialTierSealPath(sl.Source))
		if err != nil || !isCommercialSealEnvelope(raw) {
			t.Fatalf("%s 的 .fast 路径上应是信封: err=%v", sl.Source, err)
		}
	}
	assertNoPlaintextUnder(t, wafDir, "203.0.113.0/24", "192.0.2.0/24", "198.51.100.0/24")
	entries, err := readThreatIplistEntries(db.CommercialSystemLists()[0].Name)
	if err != nil || strings.Join(entries, ",") != "192.0.2.0/24,203.0.113.0/24" {
		t.Fatalf("迁移后应能读到一级名单: %v err=%v", entries, err)
	}

	// 幂等：再次执行无事可做。
	if migrated, err := MigrateLegacyCommercialTiers(); err != nil || migrated != 0 {
		t.Fatalf("重复迁移应无事可做: migrated=%d err=%v", migrated, err)
	}
}

// 读不出内容的非信封文件（损坏的字节）在磁盘上留着只是隐患：直接删除。
func TestMigrateLegacyCommercialTiers_removesUnreadableNonEnvelope(t *testing.T) {
	setupIsolatedDB(t)
	restore := OverrideThreatWafDirForTest(t.TempDir())
	defer restore()
	useLazySoftContentKeyForTest(t)
	if err := os.MkdirAll(wafDir, 0o755); err != nil {
		t.Fatal(err)
	}
	junk := commercialTierSealPath(commercialTier1Source)
	if err := os.WriteFile(junk, bytes.Repeat([]byte{0x7f}, 64), 0o644); err != nil {
		t.Fatal(err)
	}
	migrated, err := MigrateLegacyCommercialTiers()
	if err != nil || migrated != 1 {
		t.Fatalf("删除不可用文件同样算作迁移完成: migrated=%d err=%v", migrated, err)
	}
	if _, err := os.Stat(junk); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("读不出内容的非信封文件必须删除: %v", err)
	}
}

// 失权之后内存盘上仍有上一轮的投影、而内容密钥已取不到：持久化快照不应每次写
// last-good 都报错，旧快照应删除（付费内容不再保留）。
func TestPersistSealedProjectionSnapshot_withoutKeyDropsSnapshotQuietly(t *testing.T) {
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{keyless: true})
	dataDir := t.TempDir()
	path := sealedProjectionSnapshotPath(dataDir)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("stale"), 0o600); err != nil {
		t.Fatal(err)
	}
	clearSealedIPListDirForTest(t)
	ram := sealedIPListDir()
	if err := os.MkdirAll(ram, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ram, "p990734-acl.txt"), []byte("203.0.113.0/24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := persistSealedProjectionSnapshotTo(dataDir); err != nil {
		t.Fatalf("取不到密钥时不应报错（已失权，没有可持久化的付费内容）: %v", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("旧快照应删除: %v", err)
	}
}

// 界面预览：信封解不开（授权过期、密钥更换）时给空集并留痕，不让名单详情报 500。
func TestReadThreatIplistForUI_commercialUnreadableSealReadsAsEmpty(t *testing.T) {
	setupIsolatedDB(t)
	restore := OverrideThreatWafDirForTest(t.TempDir())
	defer restore()
	if err := os.MkdirAll(wafDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(commercialTierSealPath(commercialTier1Source), sealSampleForTest(t), 0o600); err != nil {
		t.Fatal(err)
	}
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{keyless: true})
	entries, err := ReadThreatIplistForUI(db.CommercialSystemLists()[0].Name)
	if err != nil || len(entries) != 0 {
		t.Fatalf("解不开的信封在界面预览里应为空集: %v err=%v", entries, err)
	}
}

// writeLegacyFastForTest 写出旧构建形态的明文 .fast 二进制。
func writeLegacyFastForTest(t *testing.T, path string, entries []string) error {
	t.Helper()
	return wafiplist.WriteFastFile(path, wafiplist.AggregatePrefixes(entries), nil)
}
