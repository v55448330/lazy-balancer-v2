package services

// 本地数据在位判定：库内同步状态仍在、名单文件却不在（waf 目录未持久化、还原剥离了
// 付费内容的备份）时，不得把名单当成已有本地数据可引用。

import (
	"os"
	"testing"

	"lazy-balancer-v2/internal/db"
)

func seedIPFeedStateForTest(t *testing.T, version string, tier1, tier2 int, syncedAt string) {
	t.Helper()
	if _, err := db.DB.Exec(`UPDATE lazysoft_ip_feed SET version=?, tier1_count=?, tier2_count=?, synced_at=? WHERE id=1`, version, tier1, tier2, syncedAt); err != nil {
		t.Fatal(err)
	}
}

func writeCommercialTierFilesForTest(t *testing.T) {
	t.Helper()
	if err := os.MkdirAll(wafDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// 分级在磁盘上只有密文信封（见 lazysoft_tier.go）。
	for _, source := range []string{commercialTier1Source, commercialTier2Source} {
		sealed, err := sealCommercialTier(source, []byte("203.0.113.0/24\n"), lazySoftTestContentKey())
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(commercialTierSealPath(source), sealed, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCommercialIPFeedDataPresent_neverSyncedIsAbsent(t *testing.T) {
	setupIsolatedDB(t)
	defer OverrideThreatWafDirForTest(t.TempDir())()
	if CommercialIPFeedDataPresent() {
		t.Fatal("从未同步过不得判定为本地有数据")
	}
}

func TestCommercialIPFeedDataPresent_missingFilesAfterNonEmptySyncIsAbsent(t *testing.T) {
	setupIsolatedDB(t)
	defer OverrideThreatWafDirForTest(t.TempDir())()
	seedIPFeedStateForTest(t, "2026.12.19.test", 2, 1, "2026-12-19 03:00:00")
	if CommercialIPFeedDataPresent() {
		t.Fatal("非空同步之后名单文件丢失，不得判定为本地有数据")
	}
}

func TestCommercialIPFeedDataPresent_filesPresentIsPresent(t *testing.T) {
	setupIsolatedDB(t)
	defer OverrideThreatWafDirForTest(t.TempDir())()
	seedIPFeedStateForTest(t, "2026.12.19.test", 2, 1, "2026-12-19 03:00:00")
	writeCommercialTierFilesForTest(t)
	if !CommercialIPFeedDataPresent() {
		t.Fatal("已同步且两级名单文件在位，应判定为本地有数据")
	}
}

func TestCommercialIPFeedDataPresent_emptySyncWithoutFilesIsPresent(t *testing.T) {
	setupIsolatedDB(t)
	defer OverrideThreatWafDirForTest(t.TempDir())()
	// 空的分级会清掉旧名单并按空集读取：最近一次同步就是空集时没有文件属正常。
	seedIPFeedStateForTest(t, "2026.12.19.test", 0, 0, "2026-12-19 03:00:00")
	if !CommercialIPFeedDataPresent() {
		t.Fatal("最近一次同步为空集时没有名单文件属正常，应判定为本地有数据")
	}
}
