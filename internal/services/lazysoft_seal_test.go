package services

// 商业地址库（Lazy 地址库）的静态加密：节点磁盘上只有密文，明文只进面板进程
// 内存；引用它的策略名单投影只落内存盘。这里钉住四件事：信封绑定密钥与分级、
// 落盘的字节里没有名单明文、解密失败一律 fail-closed、含商业网段的投影不得
// 写进磁盘上的投影目录。

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/db"
)

// lazySoftTestContentKey 用例间固定的内容密钥（32 字节）。
func lazySoftTestContentKey() []byte {
	sum := sha256.Sum256([]byte("lazysoft-test-content-key"))
	return sum[:]
}

// useLazySoftContentKeyForTest 安装一个带内容密钥的已激活提供方（离线授权形态：
// 已激活、无云端凭据），并清掉上一个用例可能留下的分级缓存。
func useLazySoftContentKeyForTest(t *testing.T) {
	t.Helper()
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{})
	resetCommercialTierCacheForTest()
	t.Cleanup(resetCommercialTierCacheForTest)
}

// resetCommercialTierCacheForTest 清空分级缓存、前缀索引与落点备忘（同包测试换提供方
// 或换数据目录时调用）。
func resetCommercialTierCacheForTest() {
	commercialTiers.resetForTest()
	ipListSealedScopes.Lock()
	ipListSealedScopes.m = map[string]ipListSealedScopeEntry{}
	ipListSealedScopes.Unlock()
}

// ipListScopeSealedMemoSize 落点备忘的条数（测试观测）。
func ipListScopeSealedMemoSize() int {
	ipListSealedScopes.Lock()
	defer ipListSealedScopes.Unlock()
	return len(ipListSealedScopes.m)
}

// clearSealedIPListDirForTest 清空内存盘目录——该目录全包共用（见 TestMain），用例
// 之间不得互相看到对方留下的投影。
func clearSealedIPListDirForTest(t *testing.T) {
	t.Helper()
	dir := sealedIPListDir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return
		}
		t.Fatal(err)
	}
	for _, entry := range entries {
		if err := os.RemoveAll(filepath.Join(dir, entry.Name())); err != nil {
			t.Fatal(err)
		}
	}
}

// useDiskBackedRAMForTest 让内存盘判定如实返回「不是内存盘」（磁盘上的临时目录）。
func useDiskBackedRAMForTest(t *testing.T) {
	t.Helper()
	previous := dirIsMemoryBacked
	dirIsMemoryBacked = func(string) bool { return false }
	t.Cleanup(func() { dirIsMemoryBacked = previous })
}

// assertNoPlaintextUnder 断言 root 下任何文件都不含 given 网段字面量。
func assertNoPlaintextUnder(t *testing.T, root string, cidrs ...string) {
	t.Helper()
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		raw, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		for _, cidr := range cidrs {
			if bytes.Contains(raw, []byte(cidr)) {
				t.Errorf("%s 含名单明文 %q", path, cidr)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestSealCommercialTier_roundTripBindsKeyAndSource(t *testing.T) {
	key := lazySoftTestContentKey()
	plaintext := []byte("192.0.2.0/24\n203.0.113.0/24\n")

	sealed, err := sealCommercialTier("lazysoft_tier1", plaintext, key)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if !isCommercialSealEnvelope(sealed) {
		t.Fatal("密封结果必须是信封格式")
	}
	opened, err := openCommercialTier("lazysoft_tier1", sealed, key)
	if err != nil || !bytes.Equal(opened, plaintext) {
		t.Fatalf("解封结果与明文不符: %q err=%v", opened, err)
	}
	if bytes.Contains(sealed, []byte("192.0.2.0")) {
		t.Fatal("密文里不得出现名单明文")
	}
	again, err := sealCommercialTier("lazysoft_tier1", plaintext, key)
	if err != nil || bytes.Equal(again, sealed) {
		t.Fatalf("同一份名单两次密封必须得到不同密文（每次换 salt 与 nonce）: err=%v", err)
	}

	// 换分级、换密钥、改动一字节、截断、旧版明文 .fast——全部拒绝且不出明文。
	otherKey := lazySoftTestContentKey()
	otherKey[0] ^= 0xff
	tampered := bytes.Clone(sealed)
	tampered[len(tampered)-1] ^= 0x01
	cases := map[string]struct {
		source   string
		envelope []byte
		key      []byte
	}{
		"换分级名":      {"lazysoft_tier2", sealed, key},
		"换密钥":       {"lazysoft_tier1", sealed, otherKey},
		"改动一字节":     {"lazysoft_tier1", tampered, key},
		"截断":        {"lazysoft_tier1", sealed[:len(sealed)-1], key},
		"只有信封头":     {"lazysoft_tier1", sealed[:commercialSealHeaderSize], key},
		"旧版明文":      {"lazysoft_tier1", plaintext, key},
		"不是信封的随机字节": {"lazysoft_tier1", bytes.Repeat([]byte{0x7f}, 64), key},
	}
	for name, tc := range cases {
		got, err := openCommercialTier(tc.source, tc.envelope, tc.key)
		if err == nil || got != nil {
			t.Errorf("%s: 必须拒绝且不返回明文，实际 %q err=%v", name, got, err)
			continue
		}
		if !errors.Is(err, ErrCommercialSealInvalid) {
			t.Errorf("%s: 错误应为 ErrCommercialSealInvalid，实际 %v", name, err)
		}
	}
	if _, err := sealCommercialTier("lazysoft_tier1", plaintext, key[:16]); !errors.Is(err, ErrCommercialContentKeyMissing) {
		t.Fatalf("密钥长度不对必须报 ErrCommercialContentKeyMissing，实际 %v", err)
	}
	if isCommercialSealEnvelope(plaintext) {
		t.Fatal("明文不得被认成信封")
	}
}

// 落盘的只有密文：名单文本文件不再出现，原 .fast 路径上是信封；渲染层照常按名单名
// 读到条目（来自内存）。
func TestApplyCommercialIPFeed_persistsCiphertextOnlyAndServesFromMemory(t *testing.T) {
	setupIsolatedDB(t)
	restore := OverrideThreatWafDirForTest(t.TempDir())
	defer restore()
	useLazySoftContentKeyForTest(t)

	feed := sampleIPFeed()
	feed.SHA256, feed.SignatureB64 = "digest-of-sample", "sig"
	if _, err := applyCommercialIPFeed(&feed); err != nil {
		t.Fatalf("apply: %v", err)
	}
	for _, sl := range db.CommercialSystemLists() {
		if _, err := os.Stat(filepath.Join(wafDir, "threat-"+sl.Source+".iplist")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("名单明文文本文件不得落盘: %s err=%v", sl.Source, err)
		}
		raw, err := os.ReadFile(commercialTierSealPath(sl.Source))
		if err != nil || !isCommercialSealEnvelope(raw) {
			t.Fatalf("分级 %s 的 .fast 路径上应是密封信封: err=%v", sl.Source, err)
		}
	}
	assertNoPlaintextUnder(t, wafDir, "203.0.113.0/24", "192.0.2.0/24", "198.51.100.0/24")

	entries, err := readThreatIplistEntries(db.CommercialSystemLists()[0].Name)
	if err != nil || len(entries) != 2 {
		t.Fatalf("渲染层应从内存读到一级名单两条: %v err=%v", entries, err)
	}
	if !CommercialIPFeedDataPresent() {
		t.Fatal("密文在位应判定为本地有数据")
	}

	// 内容变化：信封重写，读取结果随之更新，磁盘上依旧没有明文。
	feed.Tier1CIDRs = []string{"192.0.2.0/24", "198.18.0.0/15"}
	if _, err := applyCommercialIPFeed(&feed); err != nil {
		t.Fatal(err)
	}
	entries, err = readThreatIplistEntries(db.CommercialSystemLists()[0].Name)
	if err != nil || len(entries) != 2 || entries[1] != "198.18.0.0/15" {
		t.Fatalf("内容变化后应读到新名单: %v err=%v", entries, err)
	}
	assertNoPlaintextUnder(t, wafDir, "203.0.113.0/24", "198.18.0.0/15")
}

// 密钥换了或信封被改动：读取必须报错（引用它的策略走严格模式），不得继续供出上一轮
// 缓存的明文。
func TestCommercialTierEntries_rekeyedOrTamperedSealFailsClosed(t *testing.T) {
	setupIsolatedDB(t)
	restore := OverrideThreatWafDirForTest(t.TempDir())
	defer restore()
	key := lazySoftTestContentKey()
	provider := &lazysoftFakeProvider{}
	provider.contentKey = bytes.Clone(key)
	useLazySoftFakeProvider(t, provider)
	resetCommercialTierCacheForTest()
	t.Cleanup(resetCommercialTierCacheForTest)

	feed := sampleIPFeed()
	if _, err := applyCommercialIPFeed(&feed); err != nil {
		t.Fatal(err)
	}
	name := db.CommercialSystemLists()[0].Name
	if entries, err := readThreatIplistEntries(name); err != nil || len(entries) != 2 {
		t.Fatalf("前置：应读到名单 %v err=%v", entries, err)
	}

	// When 授权换成不带内容密钥的声明（或密钥轮换后旧信封解不开）。
	provider.keyless = true
	if entries, err := readThreatIplistEntries(name); err == nil || entries != nil {
		t.Fatalf("没有内容密钥时必须报错，不得供出缓存的明文: %v err=%v", entries, err)
	}
	if !threatFilesUnusable(commercialTier1Source) {
		t.Fatal("解不开的信封应判定为名单文件不可用（下一次更新据此重写）")
	}

	// When 信封被改动一个字节。
	provider.keyless = false
	raw, err := os.ReadFile(commercialTierSealPath(commercialTier1Source))
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-1] ^= 0x01
	if err := os.WriteFile(commercialTierSealPath(commercialTier1Source), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if entries, err := readThreatIplistEntries(name); err == nil || entries != nil {
		t.Fatalf("信封被改动必须报错: %v err=%v", entries, err)
	}
}

// 授权声明不带内容密钥：下载之前就拒绝（不把明文清单取到本进程），任何写入都不发生。
func TestSyncCommercialIPFeed_refusesWithoutContentKeyBeforeDownload(t *testing.T) {
	setupIsolatedDB(t)
	restore := OverrideThreatWafDirForTest(t.TempDir())
	defer restore()
	private, public := lazySoftSigningKeyForTest(t)
	signed := signedIPFeedForTest(t, private, sampleIPFeed())
	var requests int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		_, _ = w.Write(signed)
	}))
	defer server.Close()
	ConfigureLazySoftCloud(server.URL, public)
	t.Cleanup(func() { ConfigureLazySoftCloud("", "") })

	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1", keyless: true})
	if _, err := syncCommercialIPFeed(t.Context()); !errors.Is(err, ErrCommercialContentKeyMissing) {
		t.Fatalf("没有内容密钥应报 ErrCommercialContentKeyMissing，实际 %v", err)
	}
	if requests != 0 {
		t.Fatalf("密封不了名单就不该下载清单，实际请求 %d 次", requests)
	}
	for _, sl := range db.CommercialSystemLists() {
		if _, err := os.Stat(commercialTierSealPath(sl.Source)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("被拒绝的同步不得留下任何名单文件: %v", err)
		}
	}
}

// 投影落点判定：条目与商业网段有交集（相同、被覆盖、覆盖、兄弟网段被聚合成更大
// 网段）都算触及；毫无交集的普通名单不算。
func TestIPListEntriesTouchCommercial_matchesOverlapInEveryDirection(t *testing.T) {
	setupIsolatedDB(t)
	restore := OverrideThreatWafDirForTest(t.TempDir())
	defer restore()
	useLazySoftContentKeyForTest(t)
	feed := CommercialIPFeed{Version: "v", Tier1CIDRs: []string{"203.0.113.0/24", "192.0.2.0/24"}}
	if _, err := applyCommercialIPFeed(&feed); err != nil {
		t.Fatal(err)
	}
	// 商业名单尚未装载进内存（比如失权后清掉）时不得把任何投影判成触及。
	if ipListEntriesTouchCommercial(nil) {
		t.Fatal("空输入不得判成触及")
	}

	cases := map[string]struct {
		entries []string
		want    bool
	}{
		"完全相同的网段":      {[]string{"203.0.113.0/24"}, true},
		"被商业网段覆盖的更小网段": {[]string{"203.0.113.128/25"}, true},
		"覆盖商业网段的更大网段":  {[]string{"203.0.0.0/16"}, true},
		"兄弟网段聚合成的更大网段": {[]string{"203.0.112.0/23"}, true},
		"无交集的普通名单":     {[]string{"10.0.0.0/8", "2001:db8::/32"}, false},
	}
	for name, tc := range cases {
		// Given 渲染先把商业名单装载进内存（装载是缓存索引的唯一来源）。
		if _, err := readThreatIplistEntries(db.CommercialSystemLists()[0].Name); err != nil {
			t.Fatal(err)
		}
		if got := ipListEntriesTouchCommercial(tc.entries); got != tc.want {
			t.Errorf("%s: 触及判定=%v, want %v", name, got, tc.want)
		}
	}
	if ipListEntriesTouchCommercial(nil) {
		t.Fatal("空输入不得判成触及")
	}
	if ipListEntriesTouchCommercial([]string{"10.0.0.0/8", "不是网段"}) {
		t.Fatal("普通名单与非法条目不得判成触及")
	}
}

// 含商业网段的投影写进内存盘子目录；普通投影仍在磁盘目录；内存盘不是内存盘时
// 报错而不是退回磁盘。
func TestWriteIPListFile_commercialContentLandsOnRAMDiskOnly(t *testing.T) {
	setupIsolatedDB(t)
	restore := OverrideThreatWafDirForTest(t.TempDir())
	defer restore()
	useLazySoftContentKeyForTest(t)
	feed := CommercialIPFeed{Version: "v", Tier1CIDRs: []string{"203.0.113.0/24"}}
	if _, err := applyCommercialIPFeed(&feed); err != nil {
		t.Fatal(err)
	}
	if _, err := readThreatIplistEntries(db.CommercialSystemLists()[0].Name); err != nil {
		t.Fatal(err)
	}

	// Given 普通投影已落在磁盘目录。
	plainPath, err := writeIPListFile("p7-acl", []string{"10.0.0.0/8"})
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Dir(plainPath) != IPListDataDir {
		t.Fatalf("普通投影应留在磁盘投影目录，实际 %s", plainPath)
	}

	// When 同一 scope 的内容开始含商业网段。
	ramPath, err := writeIPListFile("p7-acl", []string{"10.0.0.0/8", "203.0.113.0/24"})
	if err != nil {
		t.Fatalf("write sealed projection: %v", err)
	}
	if filepath.Dir(ramPath) != sealedIPListDir() {
		t.Fatalf("含商业网段的投影必须落在内存盘目录，实际 %s", ramPath)
	}
	raw, err := os.ReadFile(ramPath)
	if err != nil || strings.TrimSpace(string(raw)) != "10.0.0.0/8\n203.0.113.0/24" {
		t.Fatalf("内存盘上的投影内容不符: %q err=%v", raw, err)
	}
	if left, err := os.ReadFile(plainPath); err != nil || strings.Contains(string(left), "203.0.113.0/24") {
		t.Fatalf("磁盘上的同名投影不得被写入商业网段: %q err=%v", left, err)
	}

	// When 内存盘其实不是内存盘（部署没挂 tmpfs）。
	useDiskBackedRAMForTest(t)
	if path, err := writeIPListFile("p8-acl", []string{"203.0.113.0/24"}); !errors.Is(err, ErrIPListRAMDiskMissing) || path != "" {
		t.Fatalf("不是内存盘时必须报 ErrIPListRAMDiskMissing 且不返回路径，实际 path=%q err=%v", path, err)
	}
	if _, err := os.Stat(filepath.Join(sealedIPListDir(), "p8-acl.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("被拒绝的投影不得落盘: %v", err)
	}
	// 普通投影不受影响。
	if path, err := writeIPListFile("p9-acl", []string{"10.0.0.0/8"}); err != nil || filepath.Dir(path) != IPListDataDir {
		t.Fatalf("普通投影不应受内存盘缺失影响: path=%s err=%v", path, err)
	}
}

// 落点判定带一层按内容摘要的备忘（否则每次渲染都要把每个投影的全部条目解析一遍）；
// 备忘必须随商业名单的更新作废：同一份投影内容，商业名单变化前后可以得出相反的落点。
func TestIPListScopeSealed_memoIsInvalidatedWhenTheLibraryChanges(t *testing.T) {
	setupIsolatedDB(t)
	restore := OverrideThreatWafDirForTest(t.TempDir())
	defer restore()
	useLazySoftContentKeyForTest(t)
	clearSealedIPListDirForTest(t)
	merged := []string{"203.0.113.0/24", "10.0.0.0/8"}

	feed := CommercialIPFeed{Version: "v1", Tier1CIDRs: []string{"198.51.100.0/24"}}
	if _, err := applyCommercialIPFeed(&feed); err != nil {
		t.Fatal(err)
	}
	if _, err := readThreatIplistEntries(db.CommercialSystemLists()[0].Name); err != nil {
		t.Fatal(err)
	}
	path, err := writeIPListFile("p990732-acl", merged)
	if err != nil || filepath.Dir(path) != IPListDataDir {
		t.Fatalf("与商业名单无交集的投影应在磁盘目录: path=%s err=%v", path, err)
	}
	if got := ipListScopeSealedMemoSize(); got != 1 {
		t.Fatalf("应记下这份投影的落点判定，实际备忘 %d 条", got)
	}

	// When 商业名单更新后覆盖了这份投影的网段：同一内容必须改判为内存盘。
	feed.Version = "v2"
	feed.Tier1CIDRs = []string{"203.0.0.0/16"}
	if _, err := applyCommercialIPFeed(&feed); err != nil {
		t.Fatal(err)
	}
	if _, err := readThreatIplistEntries(db.CommercialSystemLists()[0].Name); err != nil {
		t.Fatal(err)
	}
	path, err = writeIPListFile("p990732-acl", merged)
	if err != nil || filepath.Dir(path) != sealedIPListDir() {
		t.Fatalf("商业名单更新后同一投影必须改判到内存盘: path=%s err=%v", path, err)
	}
	// 进程里从未出现过商业名单时（社区版）不产生备忘。提示索引在生产路径只增不减，
	// 这里用测试复位模拟「从未装载过」的进程。
	commercialTiers.resetForTest()
	if path, err := writeIPListFile("p990733-acl", merged); err != nil || filepath.Dir(path) != IPListDataDir {
		t.Fatalf("没有商业名单时投影应在磁盘目录: path=%s err=%v", path, err)
	}
	if got := ipListScopeSealedMemoSize(); got != 1 {
		t.Fatalf("没有商业名单时不得新增备忘，实际 %d 条", got)
	}
}

// Given 提示索引已有两个不相交前缀（10.0.0.0/24、10.0.2.0/24），本轮渲染已供出商业条目。
// When 商业名单更新为 10.0.0.0/22 + 192.0.2.0/24：旧两段被 /22 覆盖、新增一段——聚合后
// v4 段数不变（2→2）。Then 落点备忘必须按聚合后的集合内容作废（不是按长度）：同一份
// 投影（含新商业网段 192.0.2.0/24）必须改判内存盘，已落盘的明文副本在提交后的引用面
// 收敛中被一次孤儿回收清除。
func TestIPListScopeSealed_memoInvalidatedWhenAggregatedHintCountStaysTheSame(t *testing.T) {
	setupIsolatedDB(t)
	restore := OverrideThreatWafDirForTest(t.TempDir())
	defer restore()
	useLazySoftContentKeyForTest(t)
	clearSealedIPListDirForTest(t)
	scope, merged := "ch-same-len-acl", []string{"192.0.2.0/24"}

	feed := CommercialIPFeed{Version: "v1", Tier1CIDRs: []string{"10.0.0.0/24", "10.0.2.0/24"}}
	if _, err := applyCommercialIPFeed(&feed); err != nil {
		t.Fatal(err)
	}
	if _, err := readThreatIplistEntries(db.CommercialSystemLists()[0].Name); err != nil {
		t.Fatal(err)
	}
	path, err := writeIPListFile(scope, merged)
	if err != nil || filepath.Dir(path) != IPListDataDir {
		t.Fatalf("与商业网段无交集的投影应落磁盘目录: path=%s err=%v", path, err)
	}
	diskCopy := path

	// When 商业名单更新：聚合后段数不变（2→2），但集合已含 192.0.2.0/24。
	feed.Version = "v2"
	feed.Tier1CIDRs = []string{"10.0.0.0/22", "192.0.2.0/24"}
	if _, err := applyCommercialIPFeed(&feed); err != nil {
		t.Fatal(err)
	}
	if _, err := readThreatIplistEntries(db.CommercialSystemLists()[0].Name); err != nil {
		t.Fatal(err)
	}

	// Then 同一内容改判内存盘；旧磁盘副本不再是已提交配置的引用，孤儿回收清掉它。
	path, err = writeIPListFile(scope, merged)
	if err != nil || filepath.Dir(path) != sealedIPListDir() {
		t.Fatalf("提示索引集合已变（长度未变）后同一投影必须改判内存盘: path=%s err=%v", path, err)
	}
	noteCommittedProjectionPaths([]byte(`{"routes":[{"match":{"@ipListFast":"` + path + `"}}]}`))
	// 同进程内此前用例写入的其它投影也可能被回收（差集按当前提示索引与
	// 已提交引用集判定）；终态判据是本用例落盘的副本必须消失。
	if removed := purgeCommercialPlaintextProjections(); removed < 1 {
		t.Fatalf("已落盘的商业明文投影应被孤儿回收清除，实际 %d: %s", removed, diskCopy)
	}
	if _, err := os.Stat(diskCopy); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("磁盘上的商业明文副本应已删除: %s err=%v", diskCopy, err)
	}
}

// 从未装载商业名单（社区版、未激活）时：投影落点判定零成本放行，不查内存盘。
func TestWriteIPListFile_withoutCommercialLibraryNeverTouchesRAMDisk(t *testing.T) {
	useDiskBackedRAMForTest(t)
	resetCommercialTierCacheForTest()
	path, err := writeIPListFile("p1-acl", []string{"203.0.113.0/24"})
	if err != nil || filepath.Dir(path) != IPListDataDir {
		t.Fatalf("没有商业名单时普通网段就是普通投影: path=%s err=%v", path, err)
	}
}

// 空分级没有信封：数据在位判定按「空集」放行；非空分级信封丢失则不在位。
func TestCommercialIPFeedDataPresent_requiresSealedEnvelopeForNonEmptyTiers(t *testing.T) {
	setupIsolatedDB(t)
	defer OverrideThreatWafDirForTest(t.TempDir())()
	seedIPFeedStateForTest(t, "2026.12.19.test", 2, 0, "2026-12-19 03:00:00")
	if err := os.MkdirAll(wafDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// 旧版的明文名单文件不算在位。
	if err := os.WriteFile(filepath.Join(wafDir, "threat-lazysoft_tier1.iplist"), []byte("203.0.113.0/24\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if CommercialIPFeedDataPresent() {
		t.Fatal("只有明文旧文件、没有信封，不得判定为本地有数据")
	}
	if err := os.WriteFile(commercialTierSealPath(commercialTier1Source), sealSampleForTest(t), 0o600); err != nil {
		t.Fatal(err)
	}
	if !CommercialIPFeedDataPresent() {
		t.Fatal("非空分级的信封在位、空分级无文件，应判定为本地有数据")
	}
}

func sealSampleForTest(t *testing.T) []byte {
	t.Helper()
	sealed, err := sealCommercialTier(commercialTier1Source, []byte("203.0.113.0/24\n"), lazySoftTestContentKey())
	if err != nil {
		t.Fatal(err)
	}
	return sealed
}

// 清除付费情报（失权）：信封删除、内存里的名单随之失效、内存盘上的投影快照一并清掉。
func TestPurgeCommercialIPFeed_dropsSealAndMemory(t *testing.T) {
	setupIsolatedDB(t)
	restore := OverrideThreatWafDirForTest(t.TempDir())
	defer restore()
	useLazySoftContentKeyForTest(t)
	feed := sampleIPFeed()
	if _, err := applyCommercialIPFeed(&feed); err != nil {
		t.Fatal(err)
	}
	name := db.CommercialSystemLists()[0].Name
	if _, err := readThreatIplistEntries(name); err != nil {
		t.Fatal(err)
	}
	if err := persistSealedProjectionSnapshotTo(db.DataDir()); err != nil {
		t.Fatal(err)
	}

	if err := purgeCommercialIPFeed(); err != nil {
		t.Fatal(err)
	}
	for _, sl := range db.CommercialSystemLists() {
		if _, err := os.Stat(commercialTierSealPath(sl.Source)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("清除后信封不得残留: %s %v", sl.Source, err)
		}
	}
	// 清除后不得再供出名单明文（落点提示索引按设计保留，只影响投影落在哪）。
	if entries, err := readThreatIplistEntries(name); err != nil || len(entries) != 0 {
		t.Fatalf("清除后名单应读为空集，不得再供出商业名单: %v err=%v", entries, err)
	}
	if _, err := os.Stat(sealedProjectionSnapshotPath(db.DataDir())); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("清除后投影快照不得残留: %v", err)
	}
}
