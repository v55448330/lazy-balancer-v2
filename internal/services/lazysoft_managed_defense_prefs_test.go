package services

// 逐源自动更新偏好（Lazy 规则库 / Lazy 地址库「自动更新」开关）是管理员持久化
// 偏好：必须随集群快照 users 节传播、随配置备份迁移——升主或迁移接管后不得
// 恢复默认开启而重新同步用户已关闭的内容源。情报版本/哈希等运行态仍留在节点
// 本地表，不随偏好一起扩散。

import (
	"context"
	"testing"
)

// Given 主节点已关闭规则库自动更新（地址库保持开启）。When 构建集群快照并在
// 从端重放。Then 快照携带两项偏好；从端被改回默认后重放忠实恢复（升主后自动轮
// 不得把已关闭的源重新打开）。
func TestClusterSnapshot_lazySoftAutoUpdatePrefsRoundTrip(t *testing.T) {
	// Given
	cluster, database := newClusterTestService(t)
	if err := SetManagedDefenseAutoUpdate("rule_packs", false); err != nil {
		t.Fatal(err)
	}

	// When
	snapshot, _, err := cluster.Snapshot(context.Background(), 0, "", "")
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}

	// Then：快照携带偏好（关/开各一项，排除整组缺省的假阳性）。
	if snapshot.BasicSettings.LazySoftRulePacksAutoUpdate == nil || *snapshot.BasicSettings.LazySoftRulePacksAutoUpdate {
		t.Fatalf("快照应携带规则库自动更新=false: %+v", snapshot.BasicSettings)
	}
	if snapshot.BasicSettings.LazySoftIPFeedAutoUpdate == nil || !*snapshot.BasicSettings.LazySoftIPFeedAutoUpdate {
		t.Fatalf("快照应携带地址库自动更新=true: %+v", snapshot.BasicSettings)
	}

	// And 从端把偏好改回默认（模拟新接管节点）后重放 → 忠实恢复。旧实现存
	// lazysoft_ip_feed、新实现存 global_config：两种存储位都按关/开复位，
	// 用例在迁移前后两种实现下都可执行。
	if _, err := database.Exec(`UPDATE global_config SET lazysoft_rule_packs_auto_update=1, lazysoft_ip_feed_auto_update=0 WHERE id=1`); err != nil {
		if _, legacyErr := database.Exec(`UPDATE lazysoft_ip_feed SET rule_packs_auto_update=1, ip_feed_auto_update=0 WHERE id=1`); legacyErr != nil {
			t.Fatalf("复位从端偏好失败: %v / %v", err, legacyErr)
		}
	}
	if err := replaceSnapshotDB(context.Background(), database, snapshot); err != nil {
		t.Fatalf("apply snapshot: %v", err)
	}
	rulePacks, ipFeed, err := managedDefenseAutoUpdateFlags()
	if err != nil {
		t.Fatal(err)
	}
	if rulePacks || !ipFeed {
		t.Fatalf("应用后偏好漂移: rule_packs=%t ip_feed=%t, want false/true（关闭的源必须保持关闭）", rulePacks, ipFeed)
	}
}

// Given 用户偏好是唯一变化。When 前后各构建一次快照。Then users 节哈希必须变化
// （偏好随节同步：哈希不变则从端经 304 门永远收不到新偏好）。
func TestClusterSnapshot_usersSectionHashTracksLazySoftAutoUpdatePrefs(t *testing.T) {
	cluster, database := newClusterTestService(t)
	first, _, err := cluster.Snapshot(context.Background(), 0, "", "")
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	if err := SetManagedDefenseAutoUpdate("ip_feed", false); err != nil {
		t.Fatal(err)
	}
	clusterSnapshotCaches.Delete(database)
	second, _, err := cluster.Snapshot(context.Background(), 0, "", "")
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	if first.SectionHashes["users"] == second.SectionHashes["users"] {
		t.Fatal("逐源自动更新偏好变化必须改变 users 节哈希")
	}
}
