package notify

import "testing"

// 订阅下限读侧 fail-closed：非法 min_level（历史遗留/备份导入）不得退化为
// info 全放行。写侧两道门（PUT / 组规则 POST）已在，本测试钉读侧对存量脏值
// 的行为：按最严格合法级别（critical）处理，而非整体停投或全放行。
func TestAtLeast_unknownMinLevelIsStrictest(t *testing.T) {
	// Given 非法下限（如 "urgent"）
	const bad = Level("urgent")
	// Then info/warn 事件不得放行
	for _, evt := range []Level{LevelInfo, LevelWarn} {
		if AtLeast(evt, bad) {
			t.Errorf("非法下限 %q 下 %q 不得放行", bad, evt)
		}
	}
	// Then critical（最高级）仍放行——按最严格合法级别处理
	if !AtLeast(LevelCritical, bad) {
		t.Errorf("非法下限 %q 下 critical 应放行", bad)
	}
	// 回归形状：合法下限行为不变
	if !AtLeast(LevelWarn, LevelInfo) || AtLeast(LevelInfo, LevelWarn) || !AtLeast(LevelCritical, LevelCritical) {
		t.Error("合法下限行为不得改变")
	}
}
