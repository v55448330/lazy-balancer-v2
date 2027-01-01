package services

// 行为契约（RED 阶段）：
//   - 已同步商业地址库的节点，导入不含商业 system=1 名单行的旧备份后，后续商业地址库
//     同步（即便内容哈希未变、信封仍可用）必须把缺失的内置名单行补齐，不能因哈希快路径
//     永久留下 list_id=0 的「已安装但无名单行」死态；内容未变且名单行在位时仍零重写。
//   - 策略列表摘要的存在性查询是非渲染读路径，只应返回条目存在性判定，不得把本轮全量
//     渲染的「引用了商业地址库」标记置位，否则无关渲染会弹出内存盘未挂载的假降级横幅。

import (
	"fmt"
	"testing"

	"lazy-balancer-v2/internal/db"
)

func commercialRowCount(t *testing.T, name string) int {
	t.Helper()
	var n int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_ip_lists WHERE name=? AND system=1`, name).Scan(&n); err != nil {
		t.Fatalf("查询内置名单 %q 失败: %v", name, err)
	}
	return n
}

func TestP3w3CommercialUnchangedResyncSkipsRewriteWhenRowsPresent(t *testing.T) {
	setupIsolatedDB(t)
	restoreDir := OverrideThreatWafDirForTest(t.TempDir())
	defer restoreDir()
	useLazySoftContentKeyForTest(t)

	feed := sampleIPFeed()
	if _, err := applyCommercialIPFeed(&feed); err != nil {
		t.Fatalf("首次同步商业地址库失败: %v", err)
	}
	idsBefore := commercialListIDsForTest(t)
	if len(idsBefore) != len(db.CommercialSystemLists()) {
		t.Fatalf("首次同步后应有 %d 条商业内置名单，实际 %d", len(db.CommercialSystemLists()), len(idsBefore))
	}

	again, err := applyCommercialIPFeed(&feed)
	if err != nil {
		t.Fatalf("重复同步商业地址库失败: %v", err)
	}
	if again.Tier1Changed || again.Tier2Changed {
		t.Fatalf("名单行在位且内容哈希未变时不得重写分级: %+v", again)
	}
	idsAfter := commercialListIDsForTest(t)
	for i := range idsBefore {
		if idsAfter[i] != idsBefore[i] {
			t.Fatalf("正常重复同步不得重建名单行: before=%v after=%v", idsBefore, idsAfter)
		}
	}
}

func TestP3w3CommercialSyncAfterBackupImportRebuildsMissingRows(t *testing.T) {
	setupIsolatedDB(t)
	restoreDir := OverrideThreatWafDirForTest(t.TempDir())
	defer restoreDir()
	useLazySoftContentKeyForTest(t)

	feed := sampleIPFeed()
	if _, err := applyCommercialIPFeed(&feed); err != nil {
		t.Fatalf("首次同步商业地址库失败: %v", err)
	}

	// 模拟导入在开通商业地址库前导出的备份：全表替换 security_ip_lists（备份里没有
	// 两条商业名单行），提交后重播通用内置名单种子（商业分级密文与 lazysoft_ip_feed 状态保留）。
	if _, err := db.DB.Exec(`DELETE FROM security_ip_lists`); err != nil {
		t.Fatalf("模拟备份清空名单表失败: %v", err)
	}
	if _, err := db.DB.Exec(`INSERT INTO security_ip_lists (name, description, category, entries, system) VALUES ('备份自带用户名单', '', '自定义', '["198.51.100.1"]', 0)`); err != nil {
		t.Fatalf("模拟备份插入用户名单失败: %v", err)
	}
	if err := db.SeedSystemIPLists(db.DB); err != nil {
		t.Fatalf("导入后重播内置名单种子失败: %v", err)
	}
	for _, sl := range db.CommercialSystemLists() {
		if n := commercialRowCount(t, sl.Name); n != 0 {
			t.Fatalf("前置：备份还原后商业名单行应缺席，实际 %q 有 %d 行", sl.Name, n)
		}
	}

	// 触发 Lazy 地址库「立即同步」/自动同步：云端下发的仍是同一份内容（storedHash == newHash，
	// 密文信封也在位）。同步返回成功后，受保护的商业 system=1 名单行必须全部在位。
	if _, err := applyCommercialIPFeed(&feed); err != nil {
		t.Fatalf("备份还原后商业地址库同步返回错误: %v", err)
	}
	for _, sl := range db.CommercialSystemLists() {
		if n := commercialRowCount(t, sl.Name); n != 1 {
			t.Errorf("同步后商业内置名单 %q 应有 1 条 system=1 行（当前仍缺失，接口 list_id 仍为 0），实际 %d 行", sl.Name, n)
		}
	}
}

func TestP3w3RenderLoadCommercialRefStillReportsStorageDegradation(t *testing.T) {
	setupIsolatedDB(t)
	restoreDir := OverrideThreatWafDirForTest(t.TempDir())
	defer restoreDir()
	useLazySoftContentKeyForTest(t)
	clearSealedIPListDirForTest(t)
	t.Cleanup(func() { ResetCommercialRenderStateForRender() })

	feed := sampleIPFeed()
	if _, err := applyCommercialIPFeed(&feed); err != nil {
		t.Fatalf("首次同步商业地址库失败: %v", err)
	}
	useDiskBackedRAMForTest(t)
	ids := commercialListIDsForTest(t)

	ResetCommercialRenderStateForRender()
	if got := commercialStorageDegradation(); got != "" {
		t.Fatalf("前置：尚未装载任何名单时不应有降级说明，实际 %q", got)
	}
	if _, failed, err := loadIPListEntriesVia(nil, ids); err != nil || len(failed) != 0 {
		t.Fatalf("渲染装载引用名单失败: failed=%v err=%v", failed, err)
	}
	if got := commercialStorageDegradation(); got == "" {
		t.Fatal("渲染路径实际引用了商业地址库且内存盘未挂载时，应给出降级说明")
	}
}

func TestP3w3SummaryRefPresenceDoesNotPolluteRenderDegradation(t *testing.T) {
	setupIsolatedDB(t)
	restoreDir := OverrideThreatWafDirForTest(t.TempDir())
	defer restoreDir()
	useLazySoftContentKeyForTest(t)
	clearSealedIPListDirForTest(t)
	t.Cleanup(func() { ResetCommercialRenderStateForRender() })

	feed := sampleIPFeed()
	if _, err := applyCommercialIPFeed(&feed); err != nil {
		t.Fatalf("首次同步商业地址库失败: %v", err)
	}
	// 内存盘未挂载；本轮全量渲染刚开始，本身完全没有引用商业名单。
	useDiskBackedRAMForTest(t)
	ids := commercialListIDsForTest(t)
	ResetCommercialRenderStateForRender()

	presence, failed := loadIPListRefPresenceVia(db.DB, ids)
	if len(failed) != 0 {
		t.Fatalf("存储未就绪时商业引用按无条目处理而非装载失败，实际 failed=%v", failed)
	}
	for _, id := range ids {
		if presence[id] {
			t.Errorf("存储未就绪时摘要判定名单 %d 应为无生效条目", id)
		}
	}
	if got := commercialStorageDegradation(); got != "" {
		t.Errorf("摘要只读查询不得改写本轮渲染降级标记：未引用商业名单的渲染不应出现降级横幅，实际 %q", fmt.Sprint(got))
	}
}
