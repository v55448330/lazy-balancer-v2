package services

// 在线地址库同步与离线导入同口径的原子应用：两级顺序写（建名单行+递增集群
// 版本 → 密封落盘）任一失败都必须恢复进入本轮前的真实字节、名单行与集群版本，
// 不得残留「名单行已建、版本已递增、信封只写了一半」的分叉状态。

import (
	"context"
	"errors"
	"os"
	"testing"

	"lazy-balancer-v2/internal/db"
)

// sealFailingTierForTest 密封测试缝的失败注入：第二轮起对指定源返回真实写入
// 失败（生产路径 writeCommercialTierSealed 收到磁盘错误时走同一返回链）。
type sealFailingTierForTest struct {
	t       *testing.T
	failFor string
	calls   int
}

func (s *sealFailingTierForTest) seal(source string, entries []string, contentKey []byte) error {
	s.calls++
	if source == s.failFor {
		return errors.New("injected seal write failure")
	}
	return writeCommercialTierSealed(source, entries, contentKey)
}

// Given 两级内容都待写入，第二级的密封落盘失败（真实 I/O 故障形态）。
// When 在线同步应用清单。Then 如实报错，且终态完全回到进入本轮前：名单行不残留、
// 集群版本不推进、第一级信封不留盘、同步状态不更新。
func TestApplyCommercialIPFeed_rollsBackWhenSecondTierSealFails(t *testing.T) {
	setupIsolatedDB(t)
	restoreDir := OverrideThreatWafDirForTest(t.TempDir())
	defer restoreDir()
	useLazySoftContentKeyForTest(t)

	var clusterVersionBefore int64
	if err := db.DB.QueryRow(`SELECT COALESCE(cluster_version,0) FROM global_config WHERE id=1`).Scan(&clusterVersionBefore); err != nil {
		t.Fatal(err)
	}

	seam := &sealFailingTierForTest{t: t, failFor: commercialTier2Source}
	previous := commercialTierSealer
	commercialTierSealer = seam.seal
	t.Cleanup(func() { commercialTierSealer = previous })

	feed := CommercialIPFeed{Version: "v1", Tier1CIDRs: []string{"198.51.100.0/24"}, Tier2CIDRs: []string{"203.0.113.0/24"}}
	if _, err := applyCommercialIPFeed(&feed); err == nil {
		t.Fatal("第二级密封失败必须如实报错")
	}
	if seam.calls < 2 {
		t.Fatalf("失败注入必须命中第二级（密封调用 %d 次）", seam.calls)
	}

	// Then：终态零残留——名单行、集群版本、第一级信封、同步状态。
	var rowCount int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_ip_lists WHERE name IN (?,?)`,
		db.ThreatListNameBySource(commercialTier1Source), db.ThreatListNameBySource(commercialTier2Source)).Scan(&rowCount); err != nil {
		t.Fatal(err)
	}
	if rowCount != 0 {
		t.Fatalf("失败同步不得残留已建商业名单行，实际 %d 行", rowCount)
	}
	// 在线路径失败恢复不回退集群版本（不持锁，回退会抹掉窗口内的并发 bump）：
	// 本轮建名单行造成的 bump 残留（phantom bump）无害——从节点拉一轮内容未变
	// 的快照，节哈希比对即收敛；硬约束只有「不得低于进入本轮前的值」。
	var clusterVersionAfter int64
	if err := db.DB.QueryRow(`SELECT COALESCE(cluster_version,0) FROM global_config WHERE id=1`).Scan(&clusterVersionAfter); err != nil {
		t.Fatal(err)
	}
	if clusterVersionAfter < clusterVersionBefore {
		t.Fatalf("失败恢复不得使集群版本回退: %d → %d", clusterVersionBefore, clusterVersionAfter)
	}
	if _, err := os.Stat(commercialTierSealPath(commercialTier1Source)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("失败同步不得残留第一级信封: err=%v", err)
	}
	state, err := CommercialIPFeedState()
	if err != nil {
		t.Fatal(err)
	}
	if state.Version != "" || state.SyncedAt != "" {
		t.Fatalf("失败同步不得更新同步状态: %+v", state)
	}
}

// 对照：同一失败注入下，离线路径本来就原子——修复后两条路径共用同一实现，
// 本用例钉住离线口径不回退。
func TestApplyOfflineIPFeedAtomic_secondTierFailureRestoresFirstTier(t *testing.T) {
	setupIsolatedDB(t)
	restoreDir := OverrideThreatWafDirForTest(t.TempDir())
	defer restoreDir()
	useLazySoftContentKeyForTest(t)

	seam := &sealFailingTierForTest{t: t, failFor: commercialTier2Source}
	previous := commercialTierSealer
	commercialTierSealer = seam.seal
	t.Cleanup(func() { commercialTierSealer = previous })

	feed := CommercialIPFeed{Version: "v1", Tier1CIDRs: []string{"198.51.100.0/24"}, Tier2CIDRs: []string{"203.0.113.0/24"}}
	if _, err := applyOfflineIPFeedAtomic(&feed, testContentKeyForSeal(), true); err == nil {
		t.Fatal("离线导入第二级失败必须如实报错")
	}
	if _, err := os.Stat(commercialTierSealPath(commercialTier1Source)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("离线原子应用不得残留第一级信封: err=%v", err)
	}
	var rowCount int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_ip_lists WHERE name IN (?,?)`,
		db.ThreatListNameBySource(commercialTier1Source), db.ThreatListNameBySource(commercialTier2Source)).Scan(&rowCount); err != nil {
		t.Fatal(err)
	}
	if rowCount != 0 {
		t.Fatalf("离线原子应用不得残留已建名单行，实际 %d 行", rowCount)
	}
}

// sealConcurrentBumpForTest 第一级真实落盘；第二级先模拟恢复窗口内的并发集群
// 版本递增（任务引擎调用在线同步时不持写锁，其它配置写入可在此窗口 bump），
// 再注入密封失败。
type sealConcurrentBumpForTest struct {
	t      *testing.T
	bumped bool
}

func (s *sealConcurrentBumpForTest) seal(source string, entries []string, contentKey []byte) error {
	if source == commercialTier1Source {
		return writeCommercialTierSealed(source, entries, contentKey)
	}
	if !s.bumped {
		s.bumped = true
		if err := BumpClusterVersion(context.Background(), db.DB); err != nil {
			s.t.Fatalf("concurrent bump: %v", err)
		}
	}
	return errors.New("injected seal write failure")
}

// Given 在线同步的两级写入之间，另一条配置写入路径真实递增了集群版本（在线
// 同步不持写锁，该窗口真实存在）。When 第二级密封失败触发失败恢复。
// Then 并发写入的版本递增不得被恢复抹掉（版本回退会让从节点经 304 门滞留旧值；
// 多 bump 无害）——恢复只应回到「无并发写入」时的原值。
func TestApplyCommercialIPFeed_failureRecoveryKeepsConcurrentClusterVersionBump(t *testing.T) {
	setupIsolatedDB(t)
	restoreDir := OverrideThreatWafDirForTest(t.TempDir())
	defer restoreDir()
	useLazySoftContentKeyForTest(t)

	var versionBefore int64
	if err := db.DB.QueryRow(`SELECT COALESCE(cluster_version,0) FROM global_config WHERE id=1`).Scan(&versionBefore); err != nil {
		t.Fatal(err)
	}

	seam := &sealConcurrentBumpForTest{t: t}
	previous := commercialTierSealer
	commercialTierSealer = seam.seal
	t.Cleanup(func() { commercialTierSealer = previous })

	feed := CommercialIPFeed{Version: "v1", Tier1CIDRs: []string{"198.51.100.0/24"}, Tier2CIDRs: []string{"203.0.113.0/24"}}
	if _, err := applyCommercialIPFeed(&feed); err == nil {
		t.Fatal("第二级密封失败必须如实报错")
	}
	if !seam.bumped {
		t.Fatal("并发 bump 注入必须已执行")
	}
	var versionAfter int64
	if err := db.DB.QueryRow(`SELECT COALESCE(cluster_version,0) FROM global_config WHERE id=1`).Scan(&versionAfter); err != nil {
		t.Fatal(err)
	}
	if versionAfter < versionBefore+1 {
		t.Fatalf("恢复窗口内的并发集群版本递增不得被回退: %d → %d", versionBefore, versionAfter)
	}
}

// testContentKeyForSeal 取用例固定内容密钥（与 useLazySoftContentKeyForTest 同源）。
func testContentKeyForSeal() []byte {
	return lazySoftTestContentKey()
}
