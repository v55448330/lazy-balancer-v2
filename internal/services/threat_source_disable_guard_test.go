package services

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"lazy-balancer-v2/internal/db"
)

// 更新途中关闭单源开关后：未开始的已关闭源不再下载/置 running；在途已关闭源下载返回后
// 既不写 .iplist 名单也不回写 success/failed 终态或重填 next_update；未关闭源仍正常完成。
func TestThreatSourceDisableDuringRunKeepsClosedStateAndSkipsWrites(t *testing.T) {
	modes := []struct {
		name        string
		sourceAFail bool
	}{
		{name: "inflight_success_discarded", sourceAFail: false},
		{name: "inflight_failure_not_overwritten", sourceAFail: true},
	}
	for _, mode := range modes {
		t.Run(mode.name, func(t *testing.T) {
			overrideWafDirForTest(t)
			newClusterTestService(t)
			setupThreatTest(t, nil, nil, nil)

			rows, err := db.DB.Query(`SELECT id, name FROM security_threat_sources WHERE update_enabled=1 ORDER BY id`)
			if err != nil {
				t.Fatal(err)
			}
			var ids []int
			var names []string
			for rows.Next() {
				var id int
				var name string
				if err := rows.Scan(&id, &name); err != nil {
					rows.Close()
					t.Fatal(err)
				}
				ids = append(ids, id)
				names = append(names, name)
			}
			rows.Close()
			if len(ids) < 3 {
				t.Fatalf("内置威胁源不足 3 个: %d", len(ids))
			}
			idA, nameA := ids[0], names[0]
			idB, nameB := ids[1], names[1]
			idC, nameC := ids[2], names[2]

			var bHits, cHits atomic.Int32
			closeBoth := func() {
				if _, err := db.DB.Exec(`UPDATE security_threat_sources SET update_enabled=0, update_status='idle', message='已关闭自动更新', next_update=NULL, consecutive_failures=0 WHERE id IN (?,?)`, idA, idB); err != nil {
					t.Errorf("关闭源失败: %v", err)
				}
			}
			srvA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				closeBoth()
				if mode.sourceAFail {
					w.WriteHeader(http.StatusServiceUnavailable)
					_, _ = w.Write([]byte("injected upstream failure"))
					return
				}
				_, _ = w.Write([]byte("203.0.113.201\n198.51.100.77\n192.0.2.55\n"))
			}))
			defer srvA.Close()
			srvB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				bHits.Add(1)
				_, _ = w.Write([]byte("203.0.113.99\n198.51.100.99\n"))
			}))
			defer srvB.Close()
			srvC := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				cHits.Add(1)
				_, _ = w.Write([]byte("203.0.113.88\n198.51.100.88\n192.0.2.88\n"))
			}))
			defer srvC.Close()

			for id, u := range map[int]string{idA: srvA.URL, idB: srvB.URL, idC: srvC.URL} {
				if _, err := db.DB.Exec(`UPDATE security_threat_sources SET url=?, next_update='2027-06-01 00:00:00', entry_count=0 WHERE id=?`, u, id); err != nil {
					t.Fatal(err)
				}
			}

			_ = GetThreatUpdateManager().RunUpdate("manual", nil)

			if got := bHits.Load(); got != 0 {
				t.Errorf("源 %s 运行途中已关闭却仍被下载 %d 次, 期望 0", nameB, got)
			}
			if got := cHits.Load(); got != 1 {
				t.Errorf("未关闭源 %s 下载次数 = %d, 期望 1（关闭单源不应中止其它启用源）", nameC, got)
			}

			for _, pair := range []struct {
				id   int
				name string
			}{{idA, nameA}, {idB, nameB}} {
				var status, msg, next string
				var enabled, failures int
				if err := db.DB.QueryRow(`SELECT update_status, COALESCE(message,''), COALESCE(next_update,''), update_enabled, consecutive_failures FROM security_threat_sources WHERE id=?`, pair.id).
					Scan(&status, &msg, &next, &enabled, &failures); err != nil {
					t.Fatal(err)
				}
				if enabled != 0 || status != "idle" || msg != "已关闭自动更新" || next != "" || failures != 0 {
					t.Errorf("源 %s 关闭态被覆盖: enabled=%d status=%q msg=%q next=%q failures=%d",
						pair.name, enabled, status, msg, next, failures)
				}
				iplistPath := filepath.Join(wafDir, fmt.Sprintf("threat-%s.iplist", pair.name))
				if _, statErr := os.Stat(iplistPath); !os.IsNotExist(statErr) {
					t.Errorf("已关闭源 %s 的 .iplist 名单仍被改写/落盘: statErr=%v", pair.name, statErr)
				}
			}
			if status, _, _, _, _ := readThreatRow(t, nameC); status != "success" {
				t.Errorf("未关闭源 %s 终态 = %q, 期望 success", nameC, status)
			}
		})
	}
}
