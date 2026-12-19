package services

// 独立复审指出的边界形状：
//   - 渲染读到名单后、写投影前缓存被同步/清除作废：落点判定不得翻转（否则商业网段写进磁盘）；
//   - 没挂内存盘的节点：引用商业地址库的策略按空集渲染并给出降级说明，不让整份配置被拒；
//   - 旧构建留下的明文（分级文件、磁盘投影目录里的旧投影）即时清除；
//   - 离线导入换了密钥时强制重新密封；主节点上被回放的旧信封按不可用处理；
//   - 启动快照只在内存盘投影变化后写，事务视图不写。

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strconv"

	"testing"

	"lazy-balancer-v2/internal/db"
)

// sealedSnapshotWritesForTest 启动快照落盘次数（计数器由生产路径自增，宿主在 lazysoft_seal.go）。
func sealedSnapshotWritesForTest() int64 { return sealedSnapshotWrites.Load() }

func TestIPListScopeSealed_survivesCacheDropMidRender(t *testing.T) {
	setupIsolatedDB(t)
	restore := OverrideThreatWafDirForTest(t.TempDir())
	defer restore()
	useLazySoftContentKeyForTest(t)
	clearSealedIPListDirForTest(t)
	feed := sampleIPFeed()
	if _, err := applyCommercialIPFeed(&feed); err != nil {
		t.Fatal(err)
	}
	// Given 渲染已把分级装载进内存。
	if _, err := readThreatIplistEntries(db.CommercialSystemLists()[0].Name); err != nil {
		t.Fatal(err)
	}
	// When 同步、清除在渲染中途作废了缓存，渲染随后才写投影。
	commercialTiers.dropAll()
	path, err := writeIPListFile("p990735-acl", []string{"10.0.0.0/8", "203.0.113.0/24"})
	if err != nil || filepath.Dir(path) != sealedIPListDir() {
		t.Fatalf("缓存被作废不得让含商业网段的投影落到磁盘目录: path=%s err=%v", path, err)
	}
	if left, _ := os.ReadFile(filepath.Join(IPListDataDir, "p990735-acl.txt")); len(left) != 0 {
		t.Fatalf("磁盘目录不得出现这份投影: %q", left)
	}
}

// 用户自有名单里恰好落在商业网段内的地址（文档用示例网段被各处复用是常态）：商业条目
// 本轮并未供出（未授权、内存盘未挂载，或根本没引用）时，这类投影就是普通数据——没挂
// 内存盘也必须照常写磁盘，不得让整份配置被拒。
func TestWriteIPListFile_unservedOverlapsStayOnDiskWithoutRAMDisk(t *testing.T) {
	setupIsolatedDB(t)
	restore := OverrideThreatWafDirForTest(t.TempDir())
	defer restore()
	useLazySoftContentKeyForTest(t)
	commercialTiers.resetForTest()
	feed := sampleIPFeed()
	if _, err := applyCommercialIPFeed(&feed); err != nil {
		t.Fatal(err)
	}
	// 提示索引就绪（启动对账会预载），但商业条目没有供出：内存盘未挂载。
	commercialTiers.dropAll()
	if _, err := commercialTiers.load(commercialTier1Source); err != nil {
		t.Fatal(err)
	}
	ResetCommercialRenderStateForRender()
	useDiskBackedRAMForTest(t)
	path, err := writeIPListFile("p990738-acl", []string{"203.0.113.5/32", "10.0.0.0/8"})
	if err != nil || filepath.Dir(path) != IPListDataDir {
		t.Fatalf("未供出商业条目时，落在商业网段内的自有条目就是普通投影，应写磁盘: path=%s err=%v", path, err)
	}
	t.Cleanup(func() { _ = os.Remove(filepath.Join(IPListDataDir, "p990738-acl.txt")) })

	// 对照：存储就绪时装载（商业条目供出）之后，同一 scope 的同一份内容必须改判——落点
	// 备忘把「是否供出过」算进键里，不得沿用上一轮「写磁盘」的判定。此刻内存盘已不是
	// 内存盘：报错，不落磁盘。
	restoreReady := OverrideCommercialAddressStorageForTest(true)
	ids := commercialListIDsForTest(t)
	entries, failed, err := loadIPListEntriesVia(nil, ids)
	if err != nil || len(failed) != 0 || len(entries[ids[0]]) == 0 {
		t.Fatalf("前置：应装载到商业条目 %v failed=%v err=%v", entries, failed, err)
	}
	restoreReady()
	if path, err := writeIPListFile("p990738-acl", []string{"203.0.113.5/32", "10.0.0.0/8"}); !errors.Is(err, ErrIPListRAMDiskMissing) || path != "" {
		t.Fatalf("供出过商业条目后同一内容必须只进内存盘: path=%s err=%v", path, err)
	}
}

// 没挂内存盘的节点（旧 docker run 命令、自定义编排）：已引用 Lazy 名单的策略照常保存、
// 照常渲染——这两级名单暂按空集（与失权同形）并给出降级说明；存储就绪后自动恢复。
func TestLoadIPListEntries_commercialReferenceRendersEmptyWhenRAMDiskMissing(t *testing.T) {
	setupIsolatedDB(t)
	restore := OverrideThreatWafDirForTest(t.TempDir())
	defer restore()
	useLazySoftContentKeyForTest(t)
	clearSealedIPListDirForTest(t)
	_ = os.RemoveAll(sealedIPListDir())
	feed := sampleIPFeed()
	if _, err := applyCommercialIPFeed(&feed); err != nil {
		t.Fatal(err)
	}
	useDiskBackedRAMForTest(t)
	ids := commercialListIDsForTest(t)

	entries, failed, err := loadIPListEntriesVia(nil, ids)
	if err != nil || len(failed) != 0 {
		t.Fatalf("存储未就绪只应让这两级名单按空集，不得判为装载失败: failed=%v err=%v", failed, err)
	}
	for _, id := range ids {
		if entries[id] == nil || len(entries[id]) != 0 {
			t.Fatalf("名单 %d 应按空集渲染，实际 %v", id, entries[id])
		}
	}
	if commercialStorageDegradation() == "" {
		t.Fatal("引用了商业地址库而内存盘未挂载，应给出降级说明")
	}
	// 引用它的策略照常渲染（整份配置不因它被拒），名单部分为空集。
	seedHotPathPolicy(t, ids[0])
	directives := mustDirectives(BuildCorazaDirectives(GetSecurityPolicyForRule("lb-hot"), nil, "", false, 0, "lb-hot"))
	if got := readRenderedIPList(t, directives, "-acl"); got != "" {
		t.Fatalf("存储未就绪时名单应按空集投影，实际 %q", got)
	}
	// 存储就绪后：名单恢复、说明消失。
	restoreReady := OverrideCommercialAddressStorageForTest(true)
	defer restoreReady()
	entries, failed, err = loadIPListEntriesVia(nil, ids)
	if err != nil || len(failed) != 0 || len(entries[ids[0]]) != 2 {
		t.Fatalf("存储就绪后应读到名单: %v failed=%v err=%v", entries, failed, err)
	}
	if commercialStorageDegradation() != "" {
		t.Fatalf("存储就绪后不应再有降级说明: %q", commercialStorageDegradation())
	}
}

// 摘要路径与渲染同一道门：未授权或存储未就绪时，商业引用「无生效条目」而不是装载失败。
func TestLoadIPListRefPresence_commercialReferenceAbsentWhenUnlicensedOrStorageMissing(t *testing.T) {
	setupIsolatedDB(t)
	restore := OverrideThreatWafDirForTest(t.TempDir())
	defer restore()
	keyed := &lazysoftFakeProvider{}
	useLazySoftFakeProvider(t, keyed)
	feed := sampleIPFeed()
	if _, err := applyCommercialIPFeed(&feed); err != nil {
		t.Fatal(err)
	}
	ids := commercialListIDsForTest(t)
	presence, failed := loadIPListRefPresenceVia(db.DB, ids)
	if len(failed) != 0 || !presence[ids[0]] {
		t.Fatalf("前置：已授权且存储就绪时应判有条目: %v %v", presence, failed)
	}

	useDiskBackedRAMForTest(t)
	presence, failed = loadIPListRefPresenceVia(db.DB, ids)
	if len(failed) != 0 || presence[ids[0]] {
		t.Fatalf("存储未就绪：应判无条目且不算失败: %v %v", presence, failed)
	}

	keyed.inactive = true
	presence, failed = loadIPListRefPresenceVia(db.DB, ids)
	if len(failed) != 0 || presence[ids[0]] {
		t.Fatalf("未授权：应判无条目且不算失败: %v %v", presence, failed)
	}
}

// 旧明文在拿不到内容密钥时同样删除：这种授权下它本来就读不出来，留在磁盘上只是明文残留
// （名单由下一次更新或离线导入重新下发）。
func TestMigrateLegacyCommercialTiers_removesPlaintextEvenWithoutKey(t *testing.T) {
	setupIsolatedDB(t)
	restore := OverrideThreatWafDirForTest(t.TempDir())
	defer restore()
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{keyless: true})
	if err := os.MkdirAll(wafDir, 0o755); err != nil {
		t.Fatal(err)
	}
	legacy := filepath.Join(wafDir, "threat-lazysoft_tier1.iplist")
	if err := os.WriteFile(legacy, []byte("203.0.113.0/24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(commercialTierSealPath(commercialTier2Source), []byte("not an envelope"), 0o644); err != nil {
		t.Fatal(err)
	}
	migrated, err := MigrateLegacyCommercialTiers()
	if err != nil || migrated != 2 {
		t.Fatalf("两份旧明文都应清除: migrated=%d err=%v", migrated, err)
	}
	if _, err := os.Stat(legacy); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("明文文本文件必须删除: %v", err)
	}
	if _, err := os.Stat(commercialTierSealPath(commercialTier2Source)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("非信封文件必须删除: %v", err)
	}
}

// 分级已是密文、但旧版的明文文本文件还留着：迁移顺带删掉。
func TestMigrateLegacyCommercialTiers_sealedEnvelopeDropsLeftoverPlaintextText(t *testing.T) {
	setupIsolatedDB(t)
	restore := OverrideThreatWafDirForTest(t.TempDir())
	defer restore()
	useLazySoftContentKeyForTest(t)
	if err := os.MkdirAll(wafDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(commercialTierSealPath(commercialTier1Source), sealSampleForTest(t), 0o600); err != nil {
		t.Fatal(err)
	}
	legacy := filepath.Join(wafDir, "threat-lazysoft_tier1.iplist")
	if err := os.WriteFile(legacy, []byte("203.0.113.0/24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := MigrateLegacyCommercialTiers(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(legacy); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("遗留的明文文本文件必须删除: %v", err)
	}
	if _, err := os.Stat(commercialTierSealPath(commercialTier1Source)); err != nil {
		t.Fatalf("信封应保持不动: %v", err)
	}
}

// 清理不得误伤在役投影：用户自有名单里恰好落在商业网段内的地址（商业条目本轮没供出时
// 它就是普通投影，留在磁盘）只要仍被已提交配置引用，就必须原样保留；判定依据是已提交
// 配置里实际引用的 @ipListFast 路径集合，而不是内容。
func TestPurgeCommercialPlaintextProjections_keepsProjectionsTheCommittedConfigReferences(t *testing.T) {
	setupIsolatedDB(t)
	restore := OverrideThreatWafDirForTest(t.TempDir())
	defer restore()
	useLazySoftContentKeyForTest(t)
	commercialTiers.resetForTest()
	feed := sampleIPFeed()
	if _, err := applyCommercialIPFeed(&feed); err != nil {
		t.Fatal(err)
	}
	if _, err := readThreatIplistEntries(db.CommercialSystemLists()[0].Name); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(IPListDataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	live := filepath.Join(IPListDataDir, "p990739-acl.txt")
	if err := os.WriteFile(live, []byte("203.0.113.5/32\n192.0.2.44/32\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(live) })
	committedProjectionPaths.Store(nil)

	// 已提交配置尚未建立引用集：无从判断，什么都不清。
	if removed := purgeCommercialPlaintextProjections(); removed != 0 {
		t.Fatalf("没有已提交配置的引用集时不得清理，实际 %d", removed)
	}
	// 已提交配置引用着它：保留。
	committed := filepath.Join(t.TempDir(), "last_good.json")
	configJSON := `{"routes":[{"match":[{"ip_list_fast":{"files":["` + filepath.ToSlash(live) + `"]}}]}]}`
	if err := os.WriteFile(committed, []byte(configJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	s := NewCaddyService("http://127.0.0.1:1")
	s.SetLastGoodPath(committed)
	s.mu.Lock()
	s.persistLastGoodLocked([]byte(configJSON))
	s.mu.Unlock()
	if _, err := os.Stat(live); err != nil {
		t.Fatalf("被已提交配置引用的投影不得清理: %v", err)
	}
	// 新一版已提交配置不再引用它（比如同一 scope 改落内存盘）：这时它才是无人引用的旧明文。
	other := filepath.Join(sealedIPListDir(), "p990739-acl.txt")
	s.mu.Lock()
	s.persistLastGoodLocked([]byte(`{"routes":[{"match":[{"ip_list_fast":{"files":["` + filepath.ToSlash(other) + `"]}}]}]}`))
	s.mu.Unlock()
	if _, err := os.Stat(live); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("不再被已提交配置引用的含商业网段磁盘投影应随本次落盘清除: %v", err)
	}
}

// 引用集必须随每一份已提交配置更新，与是否落 last_good 无关：没有配置 last_good 路径的
// 服务（测试夹具、以及任何提前返回的形态）若沿用上一份陈旧引用集，就会把当前在役的
// 投影当成无人引用清掉。
func TestPurgeCommercialPlaintextProjections_referenceSetTracksEveryCommittedApply(t *testing.T) {
	stubSecurityLibsAvailable(t)
	newClusterTestService(t)
	restore := OverrideThreatWafDirForTest(t.TempDir())
	defer restore()
	useLazySoftContentKeyForTest(t)
	clearSealedIPListDirForTest(t)
	commercialTiers.resetForTest()
	feed := sampleIPFeed()
	if _, err := applyCommercialIPFeed(&feed); err != nil {
		t.Fatal(err)
	}
	if _, err := readThreatIplistEntries(db.CommercialSystemLists()[0].Name); err != nil {
		t.Fatal(err)
	}
	ResetCommercialRenderStateForRender()
	// 陈旧引用集：上一个用例（另一个数据目录）留下的。
	stale := filepath.Join(t.TempDir(), "p1-acl.txt")
	noteCommittedProjectionPaths([]byte(`{"p":"` + filepath.ToSlash(stale) + `"}`))

	admin := newHotPathTestAdmin(t)
	s := NewCaddyService(admin.srv.URL) // 故意不配置 last_good 路径
	listID := seedHotPathList(t, `[{"value":"203.0.113.5","remark":""}]`)
	policyID := seedHotPathPolicy(t, listID)
	if err := s.GenerateAndApplyConfig(); err != nil {
		t.Fatalf("首次应用: %v", err)
	}
	if hot, err := s.RefreshIPListProjections(); err != nil || hot != ProjectionConverged {
		t.Fatalf("已提交视图热路径: hot=%v err=%v", hot, err)
	}
	if _, err := os.Stat(filepath.Join(IPListDataDir, "p"+strconv.FormatInt(policyID, 10)+"-acl.txt")); err != nil {
		t.Fatalf("在役投影不得被陈旧引用集误清: %v", err)
	}
}

// 上一版本留在磁盘投影目录里、含商业网段的旧投影不等 24 小时 GC：发现即清；与商业网段
// 无关的普通投影不动。
func TestPurgeCommercialPlaintextProjections_removesDiskProjectionsTouchingCommercial(t *testing.T) {
	setupIsolatedDB(t)
	restore := OverrideThreatWafDirForTest(t.TempDir())
	defer restore()
	useLazySoftContentKeyForTest(t)
	clearSealedIPListDirForTest(t)
	// 提示索引在进程内只增不减（前面用例装载过的网段仍在）：复位后只装载本用例的
	// 名单，磁盘目录里别的用例留下的投影才不会被一并判成「含商业网段」。
	commercialTiers.resetForTest()
	feed := sampleIPFeed()
	if _, err := applyCommercialIPFeed(&feed); err != nil {
		t.Fatal(err)
	}
	if _, err := readThreatIplistEntries(db.CommercialSystemLists()[0].Name); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(IPListDataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{"p990736-acl.txt": "203.0.113.0/24\n", "p990737-acl.txt": "10.0.0.0/8\n"} {
		if err := os.WriteFile(filepath.Join(IPListDataDir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		_ = os.Remove(filepath.Join(IPListDataDir, "p990736-acl.txt"))
		_ = os.Remove(filepath.Join(IPListDataDir, "p990737-acl.txt"))
	})
	// 投影目录全包共用，别的用例留下的文件里也有落在这些网段内的条目（文档用示例网段
	// 被各处夹具复用）：清除数只要求 ≥1，精确口径由下面两份独一命名文件的存亡断言。
	if removed := purgeCommercialPlaintextProjections(); removed < 1 {
		t.Fatalf("含商业网段的旧投影必须清除，实际清除 %d 份", removed)
	}
	if _, err := os.Stat(filepath.Join(IPListDataDir, "p990736-acl.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("含商业网段的旧投影必须删除: %v", err)
	}
	if _, err := os.Stat(filepath.Join(IPListDataDir, "p990737-acl.txt")); err != nil {
		t.Fatalf("普通投影不得删除: %v", err)
	}
}

// 离线导入带着一把新的内容密钥（平台换了主密钥）：同一份清单也不能走「内容未变零写入」
// 快路径——信封必须用新密钥重新密封，否则导入提交后新授权解不开它。
func TestApplyOfflineIPFeed_resealsWhenTheKeyChanges(t *testing.T) {
	setupIsolatedDB(t)
	restore := OverrideThreatWafDirForTest(t.TempDir())
	defer restore()
	oldKey := lazySoftTestContentKey()
	provider := &lazysoftFakeProvider{contentKey: bytes.Clone(oldKey)}
	useLazySoftFakeProvider(t, provider)
	snapshot := LazySoftIPFeedSnapshot{Version: "rekey", UpdatedAt: "now", Tier1CIDRs: []string{"192.0.2.0/24"}, Tier2CIDRs: []string{"198.51.100.0/24"}}
	if _, err := ApplyOfflineIPFeed(snapshot, oldKey); err != nil {
		t.Fatal(err)
	}
	newKey := lazySoftTestContentKey()
	newKey[0] ^= 0xff
	applied, err := ApplyOfflineIPFeed(snapshot, newKey)
	if err != nil {
		t.Fatal(err)
	}
	if !applied.Tier1Changed || !applied.Tier2Changed {
		t.Fatalf("换了密钥即使内容未变也必须重新密封: %+v", applied)
	}
	// 导入提交后运行期授权换成新密钥：名单必须读得出来。
	provider.contentKey = newKey
	if entries, err := readThreatIplistEntries(db.CommercialSystemLists()[0].Name); err != nil || len(entries) != 1 {
		t.Fatalf("新密钥下应读到名单: %v err=%v", entries, err)
	}
}

// 主节点上有人把旧信封写回磁盘（名单被悄悄降级，界面仍显示新版本）：解封后的内容必须与
// 同步状态里的内容哈希一致，不一致按不可用处理。
func TestCommercialTierEntries_rejectsEnvelopeThatDoesNotMatchSyncedHash(t *testing.T) {
	setupIsolatedDB(t)
	restore := OverrideThreatWafDirForTest(t.TempDir())
	defer restore()
	useLazySoftContentKeyForTest(t)
	feed := sampleIPFeed()
	if _, err := applyCommercialIPFeed(&feed); err != nil {
		t.Fatal(err)
	}
	stale, err := os.ReadFile(commercialTierSealPath(commercialTier1Source))
	if err != nil {
		t.Fatal(err)
	}
	updated := sampleIPFeed()
	updated.Version = "v2"
	updated.Tier1CIDRs = []string{"198.18.0.0/15"}
	if _, err := applyCommercialIPFeed(&updated); err != nil {
		t.Fatal(err)
	}
	name := db.CommercialSystemLists()[0].Name
	if entries, err := readThreatIplistEntries(name); err != nil || len(entries) != 1 {
		t.Fatalf("前置：更新后应读到新名单: %v err=%v", entries, err)
	}

	// When 旧信封被原样写回。
	if err := os.WriteFile(commercialTierSealPath(commercialTier1Source), stale, 0o600); err != nil {
		t.Fatal(err)
	}
	if entries, err := readThreatIplistEntries(name); err == nil || entries != nil {
		t.Fatalf("与同步状态不符的旧信封必须按不可用处理: %v err=%v", entries, err)
	}
	if !threatFilesUnusable(commercialTier1Source) {
		t.Fatal("与同步状态不符的信封应判定为不可用（下一次同步据此重新密封）")
	}
}

// 启动快照只在内存盘投影变化之后写：热路径每次收敛都在全局锁内，内容没变就重写一遍
// （读全部投影 + 密封 + 两次 fsync）是纯粹的写放大。
func TestSealedProjectionSnapshot_writesOnlyAfterRAMDiskChanged(t *testing.T) {
	setupIsolatedDB(t)
	useLazySoftContentKeyForTest(t)
	clearSealedIPListDirForTest(t)
	if err := os.MkdirAll(sealedIPListDir(), 0o755); err != nil {
		t.Fatal(err)
	}
	sealedProjectionsDirty.Store(true)
	before := sealedSnapshotWritesForTest()
	persistSealedProjectionSnapshot()
	if got := sealedSnapshotWritesForTest(); got != before+1 {
		t.Fatalf("内存盘投影变过：应写一次快照（before=%d after=%d）", before, got)
	}
	persistSealedProjectionSnapshot()
	if got := sealedSnapshotWritesForTest(); got != before+1 {
		t.Fatalf("内存盘投影没变：不得重写快照（before=%d after=%d）", before, got)
	}
}

// 投影热路径的事务视图（未提交）不得进入启动快照：提交成功后才刷新；回滚后按已提交
// 视图重渲染时刷新。
func TestRefreshIPListProjections_transactionViewDefersBootSnapshot(t *testing.T) {
	stubSecurityLibsAvailable(t)
	newClusterTestService(t)
	restore := OverrideThreatWafDirForTest(t.TempDir())
	defer restore()
	useLazySoftContentKeyForTest(t)
	clearSealedIPListDirForTest(t)
	feed := sampleIPFeed()
	if _, err := applyCommercialIPFeed(&feed); err != nil {
		t.Fatal(err)
	}
	var listID int64
	if err := db.DB.QueryRow(`SELECT id FROM security_ip_lists WHERE name=?`, db.CommercialSystemLists()[0].Name).Scan(&listID); err != nil {
		t.Fatal(err)
	}
	admin := newHotPathTestAdmin(t)
	s := NewCaddyService(admin.srv.URL)
	s.SetLastGoodPath(filepath.Join(db.DataDir(), "last_good_caddy_config.json"))
	policyID := seedHotPathPolicy(t, listID)
	if err := s.GenerateAndApplyConfig(); err != nil {
		t.Fatalf("首次应用: %v", err)
	}
	snapshot := sealedProjectionSnapshotPath(db.DataDir())
	if _, err := os.Stat(snapshot); err != nil {
		t.Fatalf("已提交配置落盘后应有启动快照: %v", err)
	}

	// When 事务视图改了名单 → 热路径收敛（未提交）。
	tx, err := db.DB.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE security_policies SET ip_acl_list=? WHERE id=?`, `["10.9.0.0/16"]`, policyID); err != nil {
		t.Fatal(err)
	}
	before := sealedSnapshotWritesForTest()
	if hot, err := s.RefreshIPListProjectionsFromTxInLock(tx); err != nil || hot != ProjectionConverged {
		t.Fatalf("热路径刷新: hot=%v err=%v", hot, err)
	}
	if got := sealedSnapshotWritesForTest(); got != before {
		t.Fatalf("未提交的事务视图不得写进启动快照（before=%d after=%d）", before, got)
	}
	if !sealedProjectionsDirty.Load() {
		t.Fatal("事务视图改了内存盘投影：应标记待刷新")
	}
	_ = tx.Rollback()

	// Then 回滚：按已提交视图重渲染并刷新快照；随后内容未变的热路径不再写。
	s.RollbackIPListProjectionsToCommittedInLock()
	if got := sealedSnapshotWritesForTest(); got != before+1 {
		t.Fatalf("回滚到已提交视图后应刷新一次快照（before=%d after=%d）", before, got)
	}
	if hot, err := s.RefreshIPListProjections(); err != nil || hot != ProjectionConverged {
		t.Fatalf("已提交视图热路径: hot=%v err=%v", hot, err)
	}
	if got := sealedSnapshotWritesForTest(); got != before+1 {
		t.Fatalf("内存盘投影没变的热路径不得再写快照（before=%d after=%d）", before, got)
	}
}
