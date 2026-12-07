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

// 空串下限=未设门槛，不是未知脏值：停用行的级别就是空串（disableSubscriptionRow），
// 组开关重新打开时这些行会被原样启用——按 info 评估（warn/info 照常放行）。
// 其它未知值（如 "urgent"）仍按最严格处理（上方钉测不变）。
func TestAtLeast_emptyMinLevelMeansNoThreshold(t *testing.T) {
	// Given 启用行带空级别
	const unset = Level("")
	// Then 三个级别的事件都放行
	for _, evt := range []Level{LevelInfo, LevelWarn, LevelCritical} {
		if !AtLeast(evt, unset) {
			t.Errorf("空下限下 %q 不得被过滤（空串=未设门槛）", evt)
		}
	}
	// 回归形状：非法下限仍按最严格
	if AtLeast(LevelInfo, Level("urgent")) || AtLeast(LevelWarn, Level("urgent")) {
		t.Error("非法下限仍不得放行 info/warn")
	}
}
