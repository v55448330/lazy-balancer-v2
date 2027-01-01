package taskengine

// 24 小时分小时桶在夏令时回拨（重复墙面小时）窗口下的桶标签契约：
// 返回序列的 Hour 标签不得出现同名桶（尤其不得出现一根无由来的同名 0 柱），
// 且落入该墙面小时的计数不因去重而丢失。

import (
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
)

// writeFallbackZoneinfo 构造一份临时 IANA TZif v1 文件并返回加载后的 Location：
// 在 transitionUnix 时刻由 UTC+2 回拨到 UTC+1，使墙面小时 [transitionUnix-1h, transitionUnix)
// 与 [transitionUnix, transitionUnix+1h) 映射到同一个墙面小时串。
func writeFallbackZoneinfo(t *testing.T, transitionUnix int64) *time.Location {
	t.Helper()
	const zoneName = "P3W3Zone/Fallback"
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "P3W3Zone"), 0o755); err != nil {
		t.Fatal(err)
	}
	abbr := "P2\x00P1\x00"
	buf := make([]byte, 0, 64)
	buf = append(buf, 'T', 'Z', 'i', 'f', 0) // TZif v1
	buf = append(buf, make([]byte, 15)...)
	for _, n := range []uint32{0, 0, 0, 2, 2, uint32(len(abbr))} {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], n)
		buf = append(buf, b[:]...)
	}
	// 两次转换：先从 +1 进到 +2（确保回拨前一小时处于明确的 +2 区间），再从 +2 回拨到 +1。
	startUnix := transitionUnix - 2*3600
	for _, ts := range []int64{startUnix, transitionUnix} {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(uint64(ts)))
		buf = append(buf, b[:]...)
	}
	buf = append(buf, 1, 0) // 第一次转换后用 type 1 (+2)，第二次后用 type 0 (+1)
	for _, tt := range []struct {
		off  uint32
		isds byte
		desg byte
	}{
		{3600, 0, 3},
		{7200, 0, 0},
	} {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], tt.off)
		buf = append(buf, b[:]...)
		buf = append(buf, tt.isds, tt.desg)
	}
	buf = append(buf, abbr...)
	if err := os.WriteFile(filepath.Join(root, zoneName), buf, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ZONEINFO", root)
	loc, err := time.LoadLocation(zoneName)
	if err != nil {
		t.Fatalf("加载临时回拨时区失败: %v", err)
	}
	return loc
}

// 正常对照：非回拨窗口时 24 个桶标签唯一且均为整墙面小时。
func TestP3W3HourlySeriesNormalZoneHasUniqueLabels(t *testing.T) {
	e := newTestEngine(t)
	old := engineLocPtr()
	SetLocation(time.FixedZone("CST", 8*3600))
	t.Cleanup(func() { SetLocation(old) })

	series := e.Stats24hHourlySeries()
	if len(series) != 24 {
		t.Fatalf("桶数=%d, want 24", len(series))
	}
	seen := map[string]int{}
	for i, b := range series {
		if prev, ok := seen[b.Hour]; ok {
			t.Fatalf("桶 %d 与桶 %d 标签重复: %s", prev, i, b.Hour)
		}
		seen[b.Hour] = i
	}
}

// Given 配置时区在约 1.5~2.5 小时前发生夏令时回拨（当前绝对时刻落在回拨后的 23 小时窗口内），
// 且重复墙面小时内有 3 条成功执行记录。
// When 生成近 24 小时分小时序列。
// Then 序列中所有 Hour 标签互不重复，不出现同名左邻 0 柱，且该墙面小时 3 次成功计数不丢。
func TestP3W3HourlySeriesFallbackHasNoDuplicateLabel(t *testing.T) {
	// time.LoadLocation 的 zoneinfoOnce 只在进程内读取一次 ZONEINFO：
	// 同包其它用例若先加载过 Location，本进程再 t.Setenv("ZONEINFO") 不会生效，
	// 故用独立子进程跑真实断言（子进程内首次 LoadLocation 必读到临时 zoneinfo）。
	const childEnv = "TASKENGINE_HOURLY_FALLBACK_CHILD"
	if os.Getenv(childEnv) != "1" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestP3W3HourlySeriesFallbackHasNoDuplicateLabel$", "-test.v")
		cmd.Env = append(os.Environ(), childEnv+"=1")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("子进程回拨用例失败: %v\n%s", err, out)
		}
		return
	}

	nowAbs := time.Now()
	t0 := nowAbs.UTC().Add(-90 * time.Minute).Truncate(time.Hour)
	loc := writeFallbackZoneinfo(t, t0.Unix())

	// 夹具自检：t0 前后各取一小时起点，墙面标签必须相同（确为回拨重复小时）。
	wFirst := time.Unix(t0.Unix()-3600, 0).In(loc).Format("2006-01-02 15:04:05")
	wSecond := time.Unix(t0.Unix(), 0).In(loc).Format("2006-01-02 15:04:05")
	if wFirst != wSecond {
		t.Fatalf("回拨夹具未形成重复墙面小时: %s != %s", wFirst, wSecond)
	}

	e := newTestEngine(t)
	old := engineLocPtr()
	SetLocation(loc)
	t.Cleanup(func() { SetLocation(old) })

	for range 3 {
		if _, err := db.DB.Exec(`INSERT INTO task_runs (task_id, family, trigger, operator, status, started_at) VALUES ('t-dst','t','auto','','success',?)`, wSecond); err != nil {
			t.Fatal(err)
		}
	}

	series := e.Stats24hHourlySeries()
	seen := map[string]int{}
	dupFound := false
	for i, b := range series {
		if prev, ok := seen[b.Hour]; ok {
			dupFound = true
			t.Errorf("回拨窗口出现同名小时桶：桶 %d 与桶 %d 均为 %s（其中桶 %d 计数=%d/%d）",
				prev, i, b.Hour, minInt(prev, i), series[minInt(prev, i)].Success, series[minInt(prev, i)].Failed)
			continue
		}
		seen[b.Hour] = i
	}
	totalSuccess := 0
	for _, b := range series {
		totalSuccess += b.Success
	}
	if totalSuccess != 3 {
		t.Errorf("重复墙面小时成功计数丢失：序列总成功=%d, want 3（桶=%+v）", totalSuccess, series)
	}
	if !dupFound {
		// 若生产侧改成区分绝对小时标签（如带偏移后缀），同样满足无同名桶契约；
		// 这里只记录序列形状便于核对，不强制某种展示格式。
		t.Logf("序列标签已互不重复（长度 %d）", len(series))
	}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
