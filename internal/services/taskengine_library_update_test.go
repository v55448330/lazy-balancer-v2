package services

// 四个规则 / 情报库更新任务（CRS、IP2Region、威胁情报、爬虫地址）合并为一个排程任务
// （2026-12-22 用户裁定「任务聚合全部采纳」）。合并只改变引擎层的排程行数（4 → 1），
// 不改变任何一个库的行为：
//
//   - 每个库的自动更新开关互相独立：关掉一个库不影响其余三个库的调度；
//   - 合并任务的排程槽 = 开启中的库里最早的下一个槽；全部关闭 = 无槽；
//   - 到期的库才执行；某个到期库执行后槽没有推进，本轮不得以 success 收尾
//     （否则引擎把本槽记入消费水位，那个库的自动更新会静默停摆）。

import (
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
)

func TestSecurityLibraryUpdateTask_familyRegistryCoversAllFourLibraries(t *testing.T) {
	wireSecurityLibraryFamilies()
	want := []string{"threat", "crs", "ip2region", "crawlerbot-update"}
	if len(securityLibraryFamilies) != len(want) {
		t.Fatalf("合并任务必须恰好覆盖四个库，实有 %d: %+v", len(securityLibraryFamilies), familyIDs(securityLibraryFamilies))
	}
	for _, id := range want {
		if _, ok := securityLibraryFamilyByID[id]; !ok {
			t.Errorf("库 %s 不在合并任务登记表里", id)
		}
	}
	if _, ok := securityLibraryFamilyByID["auto-backup"]; ok {
		t.Error("自动备份不属于库更新族，不得并入")
	}
}

// 排程槽 = 开启中的库里最早的槽；关闭的库不参与；全部关闭 = 无槽。
// 开关经真实 setter 写入（走用户路径），槽直接写库（测试需要确定的时刻）。
func TestSecurityLibraryNextSlot_isEarliestAmongEnabledLibrariesOnly(t *testing.T) {
	wireSecurityLibraryFamilies()
	t0 := time.Date(2026, 12, 22, 4, 0, 0, 0, time.UTC)
	cases := []struct {
		name    string
		enabled []string             // 开启自动更新的库；其余关闭
		slots   map[string]time.Time // 各库的 next_update
		want    time.Time
		wantOff bool
	}{
		{name: "全部关闭 → 无槽", enabled: nil, slots: map[string]time.Time{"crs": t0.Add(time.Hour)}, wantOff: true},
		{name: "只有一个库开启 → 取它的槽", enabled: []string{"crs"}, slots: map[string]time.Time{"crs": t0.Add(2 * time.Hour)}, want: t0.Add(2 * time.Hour)},
		{
			name:    "多个库开启 → 取最早的",
			enabled: []string{"crs", "threat", "ip2region"},
			slots:   map[string]time.Time{"crs": t0.Add(3 * time.Hour), "threat": t0.Add(1 * time.Hour), "ip2region": t0.Add(2 * time.Hour)},
			want:    t0.Add(1 * time.Hour),
		},
		{
			// 关掉一个库不影响其余库：关闭的库即使槽更早也不参与排程。
			name:    "关闭的库即使槽更早也不参与",
			enabled: []string{"crs", "threat"},
			slots: map[string]time.Time{
				"crs": t0.Add(5 * time.Hour), "threat": t0.Add(5 * time.Hour),
				"ip2region": t0.Add(1 * time.Hour), "crawlerbot-update": t0.Add(1 * time.Hour),
			},
			want: t0.Add(5 * time.Hour),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			setupIsolatedDB(t)
			seedSecurityLibrarySwitches(t, tc.enabled)
			writeSecurityLibrarySlots(t, tc.slots)
			got := securityLibraryNextSlot()
			if tc.wantOff {
				if !got.IsZero() {
					t.Fatalf("全部关闭时不得有排程槽，得到 %s", got)
				}
				return
			}
			if !got.Equal(tc.want) {
				t.Fatalf("排程槽 = %s, want %s", got, tc.want)
			}
		})
	}
}

// 到期的库才执行：未到期的库本轮不跑，关闭的库不跑。
func TestSecurityLibraryDueFamilies_onlyEnabledAndDue(t *testing.T) {
	wireSecurityLibraryFamilies()
	setupIsolatedDB(t)
	t0 := time.Date(2026, 12, 22, 4, 0, 0, 0, time.UTC)
	seedSecurityLibrarySwitches(t, []string{"crs", "threat", "ip2region", "crawlerbot-update"})
	// crawler 关闭：它已到期也不得执行。
	if err := SetCrawlerAutoUpdate(false); err != nil {
		t.Fatal(err)
	}
	writeSecurityLibrarySlots(t, map[string]time.Time{
		"crs":               t0.Add(-1 * time.Hour), // 已到期
		"threat":            t0.Add(2 * time.Hour),  // 未到期
		"ip2region":         t0.Add(-3 * time.Hour), // 已到期
		"crawlerbot-update": t0.Add(-3 * time.Hour), // 已到期但已关闭
	})
	due := familyIDs(securityLibraryDueFamilies(t0))
	if len(due) != 2 || due[0] != "crs" && due[1] != "crs" || due[0] != "ip2region" && due[1] != "ip2region" {
		t.Fatalf("到期库 = %v, want crs + ip2region", due)
	}
}

// 本轮结束时的收敛门：仍有到期库的槽没推进 → 必须报告未收敛（调用方据此不以 success 收尾）。
func TestSecurityLibraryRoundConverged_refusesWhenADueLibraryDidNotAdvance(t *testing.T) {
	wireSecurityLibraryFamilies()
	setupIsolatedDB(t)
	t0 := time.Date(2026, 12, 22, 4, 0, 0, 0, time.UTC)
	seedSecurityLibrarySwitches(t, []string{"crs", "ip2region"})
	// 本轮开始时两个库都到期；结束后 crs 已推进到未来，ip2region 仍停在过去的槽上。
	writeSecurityLibrarySlots(t, map[string]time.Time{"crs": t0.Add(-2 * time.Hour), "ip2region": t0.Add(-3 * time.Hour)})
	due := securityLibraryDueFamilies(t0)
	if len(due) != 2 {
		t.Fatalf("夹具：两个库本轮都应到期，得到 %v", familyIDs(due))
	}
	writeSecurityLibrarySlots(t, map[string]time.Time{"crs": t0.Add(24 * time.Hour), "ip2region": t0.Add(-3 * time.Hour)})
	if converged, pending := securityLibraryRoundConverged(due, t0); converged || pending != "ip2region" {
		t.Fatalf("ip2region 的槽没有推进，本轮不得算收敛: converged=%v pending=%q", converged, pending)
	}
	// 本轮开始后才关闭的库不再参与收敛判定（用户已明确关掉它，不该再被重投）。
	if err := SetIP2RegionAutoUpdate(false); err != nil {
		t.Fatal(err)
	}
	if converged, pending := securityLibraryRoundConverged(due, t0); !converged || pending != "" {
		t.Fatalf("关闭的库不参与收敛判定: converged=%v pending=%q", converged, pending)
	}
	// 本轮开始前就未到期的库不参与判定：新一轮只把 crs 算作到期，ip2region 的槽
	// 即便停在 past 也不该拖住这一轮——否则一个还没轮到的库会让整轮永远重投。
	if err := SetIP2RegionAutoUpdate(true); err != nil {
		t.Fatal(err)
	}
	writeSecurityLibrarySlots(t, map[string]time.Time{"crs": t0.Add(24 * time.Hour), "ip2region": t0.Add(-3 * time.Hour)})
	later := t0.Add(25 * time.Hour)
	round := securityLibraryDueFamilies(later)
	if len(round) != 2 {
		t.Fatalf("夹具：t0+25h 时 crs 与 ip2region 都已到期，得到 %v", familyIDs(round))
	}
	// 把 ip2region 的槽挪到更远的未来，让它在本轮开始时就未到期；只执行 crs 并推进。
	writeSecurityLibrarySlots(t, map[string]time.Time{"crs": t0.Add(24 * time.Hour), "ip2region": later.Add(48 * time.Hour)})
	round = securityLibraryDueFamilies(later)
	if len(round) != 1 || round[0].id != "crs" {
		t.Fatalf("夹具：本轮只应 crs 到期，得到 %v", familyIDs(round))
	}
	writeSecurityLibrarySlots(t, map[string]time.Time{"crs": t0.Add(72 * time.Hour), "ip2region": later.Add(48 * time.Hour)})
	if converged, pending := securityLibraryRoundConverged(round, later); !converged || pending != "" {
		t.Fatalf("本轮未到期的库不参与收敛判定: converged=%v pending=%q", converged, pending)
	}
	// 对照：同一个轮次里 ip2region 本来到期却没推进 → 不收敛，点名 ip2region。
	writeSecurityLibrarySlots(t, map[string]time.Time{"crs": t0.Add(24 * time.Hour), "ip2region": t0.Add(-3 * time.Hour)})
	round = securityLibraryDueFamilies(later)
	writeSecurityLibrarySlots(t, map[string]time.Time{"crs": t0.Add(72 * time.Hour), "ip2region": t0.Add(-3 * time.Hour)})
	if converged, pending := securityLibraryRoundConverged(round, later); converged || pending != "ip2region" {
		t.Fatalf("到期却没推进的库必须被点名: converged=%v pending=%q", converged, pending)
	}
	// 全部到期库都推进 → 收敛。
	writeSecurityLibrarySlots(t, map[string]time.Time{"crs": t0.Add(24 * time.Hour), "ip2region": t0.Add(25 * time.Hour)})
	if converged, pending := securityLibraryRoundConverged(due, t0); !converged || pending != "" {
		t.Fatalf("全部到期库都推进后应算收敛: converged=%v pending=%q", converged, pending)
	}
}

// seedSecurityLibrarySwitches 经真实 setter 开关四个库的自动更新（走用户路径）。
func seedSecurityLibrarySwitches(t *testing.T, enabled []string) {
	t.Helper()
	on := map[string]bool{}
	for _, id := range enabled {
		on[id] = true
	}
	for _, s := range []struct {
		id  string
		set func(bool) error
	}{
		{"crs", SetCRSAutoUpdate},
		{"ip2region", SetIP2RegionAutoUpdate},
		{"threat", SetThreatAutoUpdate},
		{"crawlerbot-update", SetCrawlerAutoUpdate},
	} {
		if err := s.set(on[s.id]); err != nil {
			t.Fatalf("%s 自动更新开关: %v", s.id, err)
		}
	}
}

// writeSecurityLibrarySlots 直接写各库的 next_update（测试需要确定的时刻，setter 只会写「现在算出来的槽」）。
func writeSecurityLibrarySlots(t *testing.T, slots map[string]time.Time) {
	t.Helper()
	text := func(id string) string {
		if v, ok := slots[id]; ok {
			return v.Format(time.RFC3339)
		}
		return ""
	}
	database := db.GetDB()
	statements := []struct {
		query string
		args  []any
	}{
		{"UPDATE security_crs_version SET next_update=? WHERE id=1", []any{text("crs")}},
		{"UPDATE security_ip2region_version SET next_update=? WHERE id=1", []any{text("ip2region")}},
	}
	for _, s := range statements {
		if _, err := database.Exec(s.query, s.args...); err != nil {
			t.Fatalf("写排程槽 %s: %v", s.query, err)
		}
	}
	// threat / crawler 的槽按源表逐行存（earliestThreatNextUpdate / earliestCrawlerNextUpdate 读源表）。
	for _, table := range []struct {
		name string
		id   string
	}{{"security_threat_sources", "threat"}, {"security_crawler_sources", "crawlerbot-update"}} {
		if _, err := database.Exec("UPDATE "+table.name+" SET next_update=?", text(table.id)); err != nil {
			t.Fatalf("写 %s 排程槽: %v", table.name, err)
		}
	}
}

func familyIDs(fs []securityLibraryFamily) []string {
	out := make([]string, 0, len(fs))
	for _, f := range fs {
		out = append(out, f.id)
	}
	return out
}
