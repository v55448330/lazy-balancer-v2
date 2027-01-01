package services

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	sqlitedriver "github.com/glebarez/go-sqlite"

	"lazy-balancer-v2/internal/db"
)

type crowdWmHookDriver struct {
	driver.Driver
}

func (d *crowdWmHookDriver) Open(name string) (driver.Conn, error) { return nil, driver.ErrSkip }

type crowdWmHookConnector struct {
	dsn        string
	beforeExec func(query string)
}

func (c *crowdWmHookConnector) Connect(ctx context.Context) (driver.Conn, error) {
	raw, err := (&sqlitedriver.Driver{}).Open(c.dsn)
	if err != nil {
		return nil, err
	}
	return &crowdWmHookConn{Conn: raw, beforeExec: c.beforeExec}, nil
}

func (c *crowdWmHookConnector) Driver() driver.Driver { return &crowdWmHookDriver{} }

type crowdWmHookConn struct {
	driver.Conn
	beforeExec func(query string)
}

func (c *crowdWmHookConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	if c.beforeExec != nil {
		c.beforeExec(query)
	}
	return c.Conn.(driver.ExecerContext).ExecContext(ctx, query, args)
}

// 威胁数据共享快速关→开期间，在途旧轮收尾写水位不得把重开锚点水位写退，
// 下一轮也不得把关闭窗口内产生的观测上报云端（覆盖 HTTP 成功批次与全过滤批次两条写水位分支）。
func TestCrowdReportStaleRunKeepsReoptInWatermark(t *testing.T) {
	cases := []struct {
		name      string
		firstIP   string
		wantRun1P bool // 第一轮是否应外发过 E1
	}{
		{name: "in flight cloud accepted batch finishes after re opt in", firstIP: "198.51.100.10", wantRun1P: true},
		{name: "all filtered batch advances watermark after re opt in", firstIP: "10.10.0.8", wantRun1P: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			setupIsolatedDBWithMetrics(t)
			useLazySoftOnlineNode(t, &lazysoftFakeProvider{token: "tok-crowd"})

			var mu sync.Mutex
			var postedIPs []string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var body struct {
					Items []LazySoftCrowdReportItem `json:"items"`
				}
				_ = json.NewDecoder(r.Body).Decode(&body)
				mu.Lock()
				for _, it := range body.Items {
					postedIPs = append(postedIPs, it.SourceIP)
				}
				mu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusAccepted)
				_, _ = w.Write([]byte(`{"accepted":1,"skipped":0,"promoted":0,"region":"cn"}`))
			}))
			defer server.Close()
			ConfigureLazySoftCloud(server.URL, "")
			t.Cleanup(func() { ConfigureLazySoftCloud("", "") })

			if err := ConsentCrowdTelemetry("zh-CN"); err != nil {
				t.Fatalf("initial consent: %v", err)
			}
			insertSecurityEventForCrowd(t, tc.firstIP, "waf", "blocked", "949110", "/e1")
			var e1ID int64
			if err := db.MetricsDB.QueryRow(`SELECT MAX(id) FROM security_events`).Scan(&e1ID); err != nil {
				t.Fatal(err)
			}

			var seq int
			var name, file string
			if err := db.DB.QueryRow("PRAGMA database_list").Scan(&seq, &name, &file); err != nil || file == "" {
				t.Fatalf("PRAGMA database_list: %v file=%q", err, file)
			}
			origDB := db.DB
			var hookFired atomic.Bool
			var wmAtReOptIn, e2ID int64
			var toggleOffErr, toggleOnErr error
			const offWindowIP = "203.0.113.99"

			wrapped := sql.OpenDB(&crowdWmHookConnector{
				dsn: file + "?_pragma=busy_timeout(30000)&_pragma=journal_mode(WAL)",
				beforeExec: func(query string) {
					if !strings.HasPrefix(query, "UPDATE lazysoft_crowd_state SET watermark=") {
						return
					}
					if !hookFired.CompareAndSwap(false, true) {
						return
					}
					doneToggle := make(chan struct{})
					go func() {
						defer close(doneToggle)
						toggleOffErr = SetCrowdTelemetryOptIn(false)
						insertSecurityEventForCrowd(t, offWindowIP, "waf", "blocked", "949110", "/off-window")
						if err := db.MetricsDB.QueryRow(`SELECT MAX(id) FROM security_events`).Scan(&e2ID); err != nil {
							t.Errorf("max id: %v", err)
						}
						toggleOnErr = ConsentCrowdTelemetry("zh-CN")
						if err := origDB.QueryRow(`SELECT COALESCE(watermark,0) FROM lazysoft_crowd_state WHERE id=1`).Scan(&wmAtReOptIn); err != nil {
							t.Errorf("read wm at re-opt-in: %v", err)
						}
					}()
					<-doneToggle
				},
			})
			defer wrapped.Close()
			db.DB = wrapped
			db.SetDB(wrapped)
			t.Cleanup(func() {
				db.DB = origDB
				db.SetDB(origDB)
			})

			err1 := runCrowdTelemetryReport(context.Background())
			wmAfterRun1 := CrowdTelemetryStatus().Watermark
			t.Logf("run1 err=%v hookFired=%v e1ID=%d e2ID=%d wmAtReOptIn=%d wmAfterRun1=%d", err1, hookFired.Load(), e1ID, e2ID, wmAtReOptIn, wmAfterRun1)

			// 重开后的新一轮上报（若旧轮把水位写退回 E1，这里会把关闭窗口的 E2 拉走外发）。
			err2 := runCrowdTelemetryReport(context.Background())
			mu.Lock()
			snapshot := append([]string(nil), postedIPs...)
			mu.Unlock()
			offWindowSent, e1Sent := 0, 0
			for _, ip := range snapshot {
				if ip == offWindowIP {
					offWindowSent++
				}
				if ip == tc.firstIP {
					e1Sent++
				}
			}
			t.Logf("run2 err=%v cloudPostedIPs=%v offWindowSent=%d e1PostedCount=%d", err2, snapshot, offWindowSent, e1Sent)

			if toggleOffErr != nil || toggleOnErr != nil {
				t.Fatalf("toggle errors: off=%v on=%v", toggleOffErr, toggleOnErr)
			}
			if !hookFired.Load() {
				t.Fatal("watermark write hook did not fire")
			}
			if wmAtReOptIn != e2ID || e2ID <= e1ID {
				t.Fatalf("fixture anchor invalid: wmAtReOptIn=%d e1ID=%d e2ID=%d", wmAtReOptIn, e1ID, e2ID)
			}
			if wmAfterRun1 != wmAtReOptIn {
				t.Errorf("watermark regressed across off->on by stale run: re-opt-in anchored %d, stale run overwrote to %d", wmAtReOptIn, wmAfterRun1)
			}
			if offWindowSent > 0 {
				t.Errorf("privacy leak: %d off-window observations POSTed to cloud after re-opt-in (postedIPs=%v)", offWindowSent, snapshot)
			}
			if tc.wantRun1P && e1Sent > 1 {
				t.Errorf("duplicate upload of E1: posted %d times", e1Sent)
			}
		})
	}
}
