package services

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"lazy-balancer-v2/internal/taskengine"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
)

func overrideWafDirForTest(t *testing.T) {
	t.Helper()
	restoreWaf := OverrideThreatWafDirForTest(t.TempDir())
	t.Cleanup(restoreWaf)
}

// 威胁情报库名单化（v2.3.2 重构）测试基座：三源指向 httptest 桩；
// 内容与行状态分离——条目写 security_ip_lists 的 system=1 内置名单行，
// 状态/计数/版本写 security_threat_sources。
func setupThreatTest(t *testing.T, bodies map[string][]string, failSources map[string]bool, rawBodies map[string]string) {
	t.Helper()
	ResetThreatUpdateManagerForTest()
	for _, seed := range db.ThreatSourceSeeds() {
		name := seed.Name
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if failSources[name] {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "text/plain")
			if raw, ok := rawBodies[name]; ok {
				_, _ = w.Write([]byte(raw))
				return
			}
			list := bodies[name]
			if list == nil {
				list = []string{"203.0.113.1", "10.9.0.0/24"} // 缺省合法两条目
			}
			_, _ = w.Write([]byte(strings.Join(list, "\n") + "\n"))
		}))
		t.Cleanup(server.Close)
		if _, err := db.DB.Exec(`UPDATE security_threat_sources SET url=? WHERE name=?`, server.URL, name); err != nil {
			t.Fatal(err)
		}
	}
}

func readThreatRow(t *testing.T, name string) (status, version, message string, count, failures int) {
	t.Helper()
	if err := db.DB.QueryRow(`SELECT update_status, version, message, entry_count, consecutive_failures FROM security_threat_sources WHERE name=?`, name).
		Scan(&status, &version, &message, &count, &failures); err != nil {
		t.Fatal(err)
	}
	return
}

// 读内置名单条目值集合（内容写面断言入口）。
func readThreatListEntries(t *testing.T, source string) []string {
	t.Helper()
	name := db.ThreatListNameBySource(source)
	if name == "" {
		t.Fatalf("未登记的源: %s", source)
	}
	var system int
	if err := db.DB.QueryRow(`SELECT system FROM security_ip_lists WHERE name=?`, name).Scan(&system); err != nil {
		t.Fatalf("内置名单缺失 %q: %v", name, err)
	}
	if system != 1 {
		t.Fatalf("名单 %q system=%d, want 1", name, system)
	}
	// RDB: 系统列表条目从 .iplist 文件读取（不存在=未更新,返回空）
	raw, ferr := os.ReadFile(filepath.Join(wafDir, "threat-"+source+".iplist"))
	if ferr != nil {
		if os.IsNotExist(ferr) {
			return nil // 禁用/未更新源无文件——等价旧 DB entries 空
		}
		t.Fatalf("读 .iplist %s: %v", source, ferr)
	}
	var out []string
	for _, line := range strings.Split(string(raw), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, line)
		}
	}
	return out
}

// 单任务按 id 升序执行全部启用源；条目聚合后写入内置名单行；
// 行状态 success、entry_count=解析条数、version=成功日期。
func TestThreatUpdate_runsEnabledSourcesInOrder(t *testing.T) {
	overrideWafDirForTest(t)
	newClusterTestService(t)
	var mu sync.Mutex
	var order []string
	setupThreatTest(t, nil, nil, nil)
	for _, seed := range db.ThreatSourceSeeds() {
		name := seed.Name
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			mu.Lock()
			order = append(order, name)
			mu.Unlock()
			_, _ = w.Write([]byte("203.0.113.1\n10.9.0.0/24\n"))
		}))
		t.Cleanup(server.Close)
		if _, err := db.DB.Exec(`UPDATE security_threat_sources SET url=? WHERE name=?`, server.URL, name); err != nil {
			t.Fatal(err)
		}
	}

	if err := GetThreatUpdateManager().RunUpdate("manual", nil); err != nil {
		t.Fatalf("run update: %v", err)
	}

	wantOrder := []string{"ustc", "firehol_l1", "et_compromised", "netapi_attackers"}
	if fmt.Sprint(order) != fmt.Sprint(wantOrder) {
		t.Fatalf("执行顺序=%v, want %v", order, wantOrder)
	}
	today := time.Now().UTC().Format("2006.01.02")
	for _, name := range wantOrder {
		entries := readThreatListEntries(t, name)
		if len(entries) != 2 || entries[0] != "10.9.0.0/24" || entries[1] != "203.0.113.1/32" {
			t.Fatalf("源 %s 名单=%v, want 聚合排序 [10.9.0.0/24 203.0.113.1/32]", name, entries)
		}
		status, version, _, count, failures := readThreatRow(t, name)
		if status != "success" || count != 2 || version != today || failures != 0 {
			t.Fatalf("源 %s 行=(%s,%d,%q,fail=%d), want (success,2,%q,0)", name, status, count, version, failures, today)
		}
	}
}

// 单源失败不中断其余源；失败源行 failed+message+consecutive_failures+1；
// 失败源名单内容保持上次成功值（不被清空）。
func TestThreatUpdate_sourceFailureKeepsOldListAndContinues(t *testing.T) {
	overrideWafDirForTest(t)
	newClusterTestService(t)
	setupThreatTest(t, nil, nil, nil)

	if err := GetThreatUpdateManager().RunUpdate("manual", nil); err != nil {
		t.Fatalf("first run: %v", err)
	}
	// 第二轮：firehol_l1 失败、ustc 换内容
	server500 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(server500.Close)
	if _, err := db.DB.Exec(`UPDATE security_threat_sources SET url=? WHERE name='firehol_l1'`, server500.URL); err != nil {
		t.Fatal(err)
	}
	ustc2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("198.51.100.9\n"))
	}))
	t.Cleanup(ustc2.Close)
	if _, err := db.DB.Exec(`UPDATE security_threat_sources SET url=? WHERE name='ustc'`, ustc2.URL); err != nil {
		t.Fatal(err)
	}

	// 任一源失败即整体失败——RunUpdate 回传
	// ErrThreatUpdateFailed（引擎 task_runs 记 failed）；单源失败仍不中断其余源。
	if err := GetThreatUpdateManager().RunUpdate("manual", nil); !errors.Is(err, ErrThreatUpdateFailed) {
		t.Fatalf("second run err=%v, want ErrThreatUpdateFailed", err)
	}

	status, _, message, _, failures := readThreatRow(t, "firehol_l1")
	if status != "failed" || message == "" || failures != 1 {
		t.Fatalf("失败源行=(%s,%q,fail=%d), want (failed,非空 message,1)", status, message, failures)
	}
	if status, _, _, _, _ := readThreatRow(t, "ustc"); status != "success" {
		t.Fatalf("ustc 应继续成功, got %s", status)
	}
	// ustc 名单更新为新内容；firehol 名单保持首轮内容
	if got := readThreatListEntries(t, "ustc"); len(got) != 1 || got[0] != "198.51.100.9/32" {
		t.Fatalf("ustc 名单=%v, want [198.51.100.9/32]", got)
	}
	if got := readThreatListEntries(t, "firehol_l1"); len(got) != 2 {
		t.Fatalf("失败源名单须保留旧内容, got=%v", got)
	}
}

// 解析守卫：可解析行比例 <50% 判失败（防错页/HTML 劫持）；条目 >200000 拒绝。
func TestThreatUpdate_parseGuards(t *testing.T) {
	overrideWafDirForTest(t)
	newClusterTestService(t)
	setupThreatTest(t, nil, nil, map[string]string{
		"ustc": "<html><body>not a list</body></html>\n203.0.113.1\n", // 1/2 可解析=50% 边界 → 通过
	})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("<html>\n<body>\n203.0.113.1\n"))
	}))
	t.Cleanup(srv.Close)
	if _, err := db.DB.Exec(`UPDATE security_threat_sources SET url=? WHERE name='firehol_l1'`, srv.URL); err != nil {
		t.Fatal(err)
	}
	huge := strings.Repeat("203.0.113.1\n", 200001)
	srvHuge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(huge))
	}))
	t.Cleanup(srvHuge.Close)
	if _, err := db.DB.Exec(`UPDATE security_threat_sources SET url=? WHERE name='et_compromised'`, srvHuge.URL); err != nil {
		t.Fatal(err)
	}

	// 两源失败（解析守卫拒绝）→ 整体失败回传。
	if err := GetThreatUpdateManager().RunUpdate("manual", nil); !errors.Is(err, ErrThreatUpdateFailed) {
		t.Fatalf("run err=%v, want ErrThreatUpdateFailed（两源被守卫拒绝）", err)
	}
	if status, _, _, _, _ := readThreatRow(t, "ustc"); status != "success" {
		t.Fatalf("50%% 边界应通过, got %s", status)
	}
	if status, _, _, _, _ := readThreatRow(t, "firehol_l1"); status != "failed" {
		t.Fatalf("可解析比例 <50%% 必须失败, got %s", status)
	}
	if status, _, _, _, _ := readThreatRow(t, "et_compromised"); status != "failed" {
		t.Fatalf("超 200000 条目必须拒绝, got %s", status)
	}
}

// update_enabled=0 的源被跳过（不下载、不动行、不写名单）。
func TestThreatUpdate_updateDisabledSourceSkipped(t *testing.T) {
	overrideWafDirForTest(t)
	newClusterTestService(t)
	setupThreatTest(t, nil, nil, nil)
	if _, err := db.DB.Exec(`UPDATE security_threat_sources SET update_enabled=0 WHERE name='firehol_l1'`); err != nil {
		t.Fatal(err)
	}
	if err := GetThreatUpdateManager().RunUpdate("manual", nil); err != nil {
		t.Fatalf("run: %v", err)
	}
	if status, _, _, _, _ := readThreatRow(t, "firehol_l1"); status != "idle" {
		t.Fatalf("禁用更新的源不得被触碰, got status=%s", status)
	}
	if got := readThreatListEntries(t, "firehol_l1"); len(got) != 0 {
		t.Fatalf("禁用更新的源不得写名单: %v", got)
	}
}

// 名单内容变化即渲染刷新走投影热路径（2026-10-15 裁定：threatReloader 重载门
// 退役；引用方=启用策略投影 ∪ 受信代理网段 tp.txt，引用面预筛退役）——投影
// 文件重写收敛、零 Caddy 重载；内容未变化不刷新。
func TestThreatUpdate_listChangeHotPathZeroReload(t *testing.T) {
	overrideWafDirForTest(t)
	newClusterTestService(t)
	setupThreatTest(t, nil, nil, nil)
	var reloads, refreshes int
	SetThreatReloader(func() error { reloads++; return nil })
	SetThreatProjectionRefresher(func() (IPListProjectionOutcome, error) { refreshes++; return ProjectionConverged, nil })
	t.Cleanup(func() { SetThreatReloader(nil); SetThreatProjectionRefresher(nil) })

	if err := GetThreatUpdateManager().RunUpdate("manual", nil); err != nil {
		t.Fatalf("run: %v", err)
	}
	// 内容新增即渲染刷新（此时引用面为空=零发射面），零重载
	if refreshes != 1 || reloads != 0 {
		t.Fatalf("内容新增须刷新且零重载: refreshes=%d reloads=%d", refreshes, reloads)
	}
	// 引用 ustc 名单后，同内容仍不刷新（内容未变化）
	seedThreatPolicyRefForSource(t, 900, "ustc")
	if err := GetThreatUpdateManager().RunUpdate("manual", nil); err != nil {
		t.Fatalf("run2: %v", err)
	}
	if refreshes != 1 || reloads != 0 {
		t.Fatalf("内容未变化不应刷新/重载: refreshes=%d reloads=%d", refreshes, reloads)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("192.0.2.99\n"))
	}))
	t.Cleanup(srv.Close)
	if _, err := db.DB.Exec(`UPDATE security_threat_sources SET url=? WHERE name='ustc'`, srv.URL); err != nil {
		t.Fatal(err)
	}
	if err := GetThreatUpdateManager().RunUpdate("manual", nil); err != nil {
		t.Fatalf("run3: %v", err)
	}
	// Then：热路径再刷新一次，零重载（threatReloader 重载门退役）
	if refreshes != 2 {
		t.Fatalf("名单内容变化须走投影热路径: refreshes=%d, want 2", refreshes)
	}
	if reloads != 0 {
		t.Fatalf("热路径架构下名单变化零重载: reloads=%d, want 0", reloads)
	}
}

// seedThreatPolicyRefForSource 建一条启用策略并引用指定源的内置名单
// （重载门/归因类测试的引用方夹具）。
func seedThreatPolicyRefForSource(t *testing.T, policyID int, source string) {
	t.Helper()
	var listID int
	if err := db.DB.QueryRow(`SELECT id FROM security_ip_lists WHERE name=?`, db.ThreatListNameBySource(source)).Scan(&listID); err != nil {
		t.Fatalf("内置名单缺失 %s: %v", source, err)
	}
	if _, err := db.DB.Exec(`INSERT INTO security_policies (id, name, mode, ip_acl_enabled, ip_acl_mode, ip_acl_list_refs, policy_type, enabled)
		VALUES (?, ?, 'blocking', 1, 'deny', ?, 'stage1', 1)`, policyID, "引用夹具-"+source, fmt.Sprintf("[%d]", listID)); err != nil {
		t.Fatal(err)
	}
}

// 收敛（热路径架构，2026-10-15 再述）：名单内容变化即全量渲染刷新投影（引用
// 方=启用策略投影 ∪ 受信代理网段 tp.txt，引用面预筛随受信代理热路径化退役
// ——引用面判据只会再犯同类漏判）；结构级比对证实零发射面变化 → 零重载
// （未被引用的变化同样收敛为「无发射面 → 零重载」）；刷新失败/未证实收敛才
// 回退 /load（fail-safe）。
func TestThreatUpdate_refreshesOnAnyContentChange_zeroReload(t *testing.T) {
	overrideWafDirForTest(t)
	newClusterTestService(t)
	setupThreatTest(t, nil, nil, nil)
	var reloads, refreshes int
	SetThreatReloader(func() error { reloads++; return nil })
	SetThreatProjectionRefresher(func() (IPListProjectionOutcome, error) { refreshes++; return ProjectionConverged, nil })
	t.Cleanup(func() { SetThreatReloader(nil); SetThreatProjectionRefresher(nil) })

	// When 首轮写入全部名单（无任何策略引用）
	if err := GetThreatUpdateManager().RunUpdate("manual", nil); err != nil {
		t.Fatalf("run1: %v", err)
	}
	// Then 内容新增 → 渲染刷新一次（引用面为空=零发射面），零重载
	if refreshes != 1 || reloads != 0 {
		t.Fatalf("内容变化须渲染刷新且零重载: refreshes=%d reloads=%d", refreshes, reloads)
	}

	// Given 启用策略引用 ustc 内置名单（firehol_l1 不被引用）
	var ustcListID int
	if err := db.DB.QueryRow(`SELECT id FROM security_ip_lists WHERE name=?`, db.ThreatListNameBySource("ustc")).Scan(&ustcListID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`INSERT INTO security_policies (id, name, mode, ip_acl_enabled, ip_acl_mode, ip_acl_list_refs, policy_type, enabled)
		VALUES (900, '引用ustc的ACL策略', 'blocking', 1, 'deny', ?, 'stage1', 1)`, fmt.Sprintf("[%d]", ustcListID)); err != nil {
		t.Fatal(err)
	}
	// And 只有 firehol_l1 的内容变化
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("192.0.2.55\n"))
	}))
	t.Cleanup(srv.Close)
	if _, err := db.DB.Exec(`UPDATE security_threat_sources SET url=? WHERE name='firehol_l1'`, srv.URL); err != nil {
		t.Fatal(err)
	}

	// When 仅未被引用的源变化
	if err := GetThreatUpdateManager().RunUpdate("manual", nil); err != nil {
		t.Fatalf("run2: %v", err)
	}
	// Then 渲染刷新（引用面不变=零发射面），零重载
	if refreshes != 2 || reloads != 0 {
		t.Fatalf("未被引用的源变化照常渲染刷新且零重载: refreshes=%d reloads=%d", refreshes, reloads)
	}

	// When 被引用的 ustc 内容变化
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("192.0.2.77\n"))
	}))
	t.Cleanup(srv2.Close)
	if _, err := db.DB.Exec(`UPDATE security_threat_sources SET url=? WHERE name='ustc'`, srv2.URL); err != nil {
		t.Fatal(err)
	}
	if err := GetThreatUpdateManager().RunUpdate("manual", nil); err != nil {
		t.Fatalf("run3: %v", err)
	}
	// Then 热路径刷新（被引用的名单变了），零重载
	if refreshes != 3 {
		t.Fatalf("被引用的名单变化须刷新投影: refreshes=%d, want 3", refreshes)
	}
	if reloads != 0 {
		t.Fatalf("热路径架构下零重载: reloads=%d, want 0", reloads)
	}
}

// 受信代理网段引用（trusted_proxy_range_refs）已热路径化（合并网段投影
// tp.txt，lb_file 文件源 ≤1s stat 热感知）——被引用名单变化同样走投影
// 热路径，零重载。
func TestThreatUpdate_trustedProxyReferencedHotPath(t *testing.T) {
	overrideWafDirForTest(t)
	newClusterTestService(t)
	setupThreatTest(t, nil, nil, nil)
	var reloads, refreshes int
	SetThreatReloader(func() error { reloads++; return nil })
	SetThreatProjectionRefresher(func() (IPListProjectionOutcome, error) { refreshes++; return ProjectionConverged, nil })
	t.Cleanup(func() { SetThreatReloader(nil); SetThreatProjectionRefresher(nil) })

	if err := GetThreatUpdateManager().RunUpdate("manual", nil); err != nil {
		t.Fatalf("run1: %v", err)
	}
	var ustcListID int
	if err := db.DB.QueryRow(`SELECT id FROM security_ip_lists WHERE name=?`, db.ThreatListNameBySource("ustc")).Scan(&ustcListID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`UPDATE global_config SET trusted_proxy_enabled=1, trusted_proxy_range_refs=? WHERE id=1`,
		fmt.Sprintf("[%d]", ustcListID)); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("192.0.2.88\n"))
	}))
	t.Cleanup(srv.Close)
	if _, err := db.DB.Exec(`UPDATE security_threat_sources SET url=? WHERE name='ustc'`, srv.URL); err != nil {
		t.Fatal(err)
	}
	if err := GetThreatUpdateManager().RunUpdate("manual", nil); err != nil {
		t.Fatalf("run2: %v", err)
	}
	if reloads != 0 {
		t.Fatalf("受信代理引用名单变化应走热路径零重载: reloads=%d, want 0", reloads)
	}
	// run1（初始落盘，内容变化即渲染）+ run2（受信代理引用名单变化）各一次
	if refreshes != 2 {
		t.Fatalf("受信代理引用面经投影热路径收敛, refreshes=%d, want 2", refreshes)
	}
}

// fail-safe：投影刷新器报错/未证实收敛（hot=false）→ 回退 /load 收敛——
// 宁可一次重载，不欠引用方渲染收敛。
func TestThreatUpdate_refresherFailureFallsBackToReload(t *testing.T) {
	overrideWafDirForTest(t)
	newClusterTestService(t)
	setupThreatTest(t, nil, nil, nil)
	seedThreatPolicyRefForSource(t, 902, "ustc")
	if err := GetThreatUpdateManager().RunUpdate("manual", nil); err != nil {
		t.Fatalf("run1: %v", err)
	}

	for i, tc := range []struct {
		name      string
		refresher func() (IPListProjectionOutcome, error)
	}{
		{"刷新器报错", func() (IPListProjectionOutcome, error) { return ProjectionFallback, errors.New("boom") }},
		{"未证实收敛", func() (IPListProjectionOutcome, error) { return ProjectionFallback, nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var reloads int
			SetThreatReloader(func() error { reloads++; return nil })
			SetThreatProjectionRefresher(tc.refresher)
			t.Cleanup(func() { SetThreatReloader(nil); SetThreatProjectionRefresher(nil) })
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(fmt.Sprintf("192.0.2.%d\n", 100+i*10)))
			}))
			t.Cleanup(srv.Close)
			if _, err := db.DB.Exec(`UPDATE security_threat_sources SET url=? WHERE name='ustc'`, srv.URL); err != nil {
				t.Fatal(err)
			}
			if err := GetThreatUpdateManager().RunUpdate("manual", nil); err != nil {
				t.Fatalf("run: %v", err)
			}
			if reloads != 1 {
				t.Fatalf("%s: 须回退 /load 收敛: reloads=%d, want 1", tc.name, reloads)
			}
		})
	}
}

// 重复触发返回 ErrThreatUpdateRunning（409 语义由 handler 映射）。
func TestThreatUpdate_duplicateStartRejected(t *testing.T) {
	overrideWafDirForTest(t)
	newClusterTestService(t)
	setupThreatTest(t, nil, nil, nil)
	block := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		<-block
	}))
	t.Cleanup(srv.Close)
	if _, err := db.DB.Exec(`UPDATE security_threat_sources SET url=?`, srv.URL); err != nil {
		t.Fatal(err)
	}

	done1, err := GetThreatUpdateManager().StartUpdate("manual", nil)
	if err != nil {
		t.Fatalf("first start: %v", err)
	}
	if _, err := GetThreatUpdateManager().StartUpdate("manual", nil); err == nil {
		t.Fatal("重复启动必须拒绝")
	}
	close(block)
	<-done1
}

// 名单为空视为到期（升级窗口：旧版写文件新版写名单——next_update 未到期但
// 名单空的源必须进 auto 任务；名单有内容且未到期才跳过）。
func TestThreatDueSources_emptyListIsDue(t *testing.T) {
	overrideWafDirForTest(t)
	newClusterTestService(t)
	// Given：三源 next_update 全在未来
	future := time.Now().UTC().Add(24 * time.Hour).Format(crsTimeLayout)
	if _, err := db.DB.Exec(`UPDATE security_threat_sources SET next_update=?`, future); err != nil {
		t.Fatal(err)
	}

	// 名单全空 → 全部到期
	due, err := threatDueSources("auto")
	if err != nil {
		t.Fatal(err)
	}
	if len(due) != len(db.ThreatSourceSeeds()) {
		t.Fatalf("名单为空时应全部到期, got %d", len(due))
	}

	// ustc 名单填内容 + 落地 .iplist 文件（RDB 文件化：文件缺失=升级引导
	// 到期语义）→ 仅剩 2 个到期
	if _, err := db.DB.Exec(`UPDATE security_ip_lists SET entries='[{"value":"203.0.113.1/32","remark":""}]' WHERE name=?`, db.ThreatListNameBySource("ustc")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wafDir, "threat-ustc.iplist"), []byte("203.0.113.1/32\n"), 0644); err != nil {
		t.Fatal(err)
	}
	// fast 同样必须在场，否则仍视为未装载。判据含可读性
	// 校验——夹具用真实编译产物（伪「LBF1」头在可读性口径下即损坏文件）。
	if err := CompileFromIplistFile(filepath.Join(wafDir, "threat-ustc.iplist")); err != nil {
		t.Fatalf("编译 .fast 夹具: %v", err)
	}
	due, err = threatDueSources("auto")
	if err != nil {
		t.Fatal(err)
	}
	if len(due) != len(db.ThreatSourceSeeds())-1 {
		t.Fatalf("ustc 名单有内容后应剩 %d 个到期, got %d", len(db.ThreatSourceSeeds())-1, len(due))
	}
	for _, s := range due {
		if s.name == "ustc" {
			t.Fatal("ustc 名单有内容且未到期, 不应进 auto 任务")
		}
	}
}

// 内容哈希比对（2026-09-24 用户裁定）：聚合规范字节的 sha256 落
// security_threat_sources.content_hash；同集乱序（USTC 源实测每次请求乱序
// 返回同一集合）不得判变化；热路径收敛零重载零「重载」审计（审计真实性）。
func TestThreatUpdate_contentHashCompare_andReloadAudit(t *testing.T) {
	overrideWafDirForTest(t)
	newClusterTestService(t)
	// 任务日志目录自隔离（certjoblog_test.go:23-27 同型）——本测试断言
	// TaskLogPath("threat") 内容，不得依赖包级全局泄漏（A 域新 wire 测试
	// 文件改变全局链后曾读空路径）。
	taskengine.SetLogDir(t.TempDir())
	t.Cleanup(func() { taskengine.SetLogDir("") })
	setupThreatTest(t, nil, nil, nil)
	var refreshes int
	SetThreatReloader(func() error {
		t.Error("热路径架构下被引用名单变化不得触发 /load（重载门已退役）")
		return nil
	})
	SetThreatProjectionRefresher(func() (IPListProjectionOutcome, error) { refreshes++; return ProjectionConverged, nil })
	t.Cleanup(func() { SetThreatReloader(nil); SetThreatProjectionRefresher(nil) })

	readHash := func() string {
		var h string
		if err := db.DB.QueryRow(`SELECT COALESCE(content_hash,'') FROM security_threat_sources WHERE name='ustc'`).Scan(&h); err != nil {
			t.Fatal(err)
		}
		return h
	}
	// run1：写入 + 哈希落库（内容变化即渲染刷新；引用面为空=零发射面零重载）
	if err := GetThreatUpdateManager().RunUpdate("manual", nil); err != nil {
		t.Fatalf("run1: %v", err)
	}
	h1 := readHash()
	if len(h1) != 64 {
		t.Fatalf("run1 后 content_hash 应为 64 位 hex, got %q", h1)
	}

	if refreshes != 1 {
		t.Fatalf("run1 内容新增须渲染刷新: refreshes=%d", refreshes)
	}
	seedThreatPolicyRefForSource(t, 901, "ustc")
	// 被引用的 ustc 内容变化 → 投影热路径收敛（零重载、零「重载」审计——
	// 审计真实性：未发生的重载不得落记录）
	srvNew := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("198.51.100.9\n10.9.0.0/24\n"))
	}))
	t.Cleanup(srvNew.Close)
	if _, err := db.DB.Exec(`UPDATE security_threat_sources SET url=? WHERE name='ustc'`, srvNew.URL); err != nil {
		t.Fatal(err)
	}
	if err := GetThreatUpdateManager().RunUpdate("manual", nil); err != nil {
		t.Fatalf("run1b: %v", err)
	}
	if refreshes != 2 {
		t.Fatalf("名单内容变化须热路径刷新: refreshes=%d", refreshes)
	}
	h1 = readHash() // 内容已换一轮——后续「同内容不变」断言以新哈希为基线
	var auditCount int
	if err := db.AuditDB.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action='重载' AND detail LIKE '%威胁情报库%'`).Scan(&auditCount); err != nil {
		t.Fatalf("读审计库: %v", err)
	}
	if auditCount != 0 {
		t.Fatal("热路径收敛未发生重载，不得落“重载”审计（审计真实性）")
	}

	// run2：同内容（同序）→ 不刷新、哈希不变、更新日志留痕「未变化」
	if err := GetThreatUpdateManager().RunUpdate("manual", nil); err != nil {
		t.Fatalf("run2: %v", err)
	}
	if refreshes != 2 {
		t.Fatalf("同内容不应刷新: refreshes=%d", refreshes)
	}
	logRaw, lerr := os.ReadFile(taskengine.TaskLogPath("threat"))
	if lerr != nil {
		t.Fatalf("读更新日志: %v", lerr)
	}
	if !strings.Contains(string(logRaw), "名单内容未变化") {
		t.Fatalf("无变化须留更新日志痕迹:\n%s", logRaw)
	}
	// 两层哈希（2026-09-24 用户裁定）：原始字节哈希一致 → 快速路径跳过
	// 解析/聚合/写库（日志口径可辨）；原始不同才聚合规范哈希终判。
	if !strings.Contains(string(logRaw), "原始内容哈希一致") {
		t.Fatalf("同内容再跑须命中原始哈希快速路径:\n%s", logRaw)
	}
	if readHash() != h1 {
		t.Fatal("同内容哈希不应变化")
	}

	// run3：同集乱序（USTC 实测形态）→ 哈希不变、不刷新
	ustcBody := []string{"10.9.0.0/24", "198.51.100.9"} // 与 run1b 同集、顺序颠倒
	shuffled := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(strings.Join(ustcBody, "\n") + "\n"))
	}))
	t.Cleanup(shuffled.Close)
	if _, err := db.DB.Exec(`UPDATE security_threat_sources SET url=? WHERE name='ustc'`, shuffled.URL); err != nil {
		t.Fatal(err)
	}
	if err := GetThreatUpdateManager().RunUpdate("manual", nil); err != nil {
		t.Fatalf("run3: %v", err)
	}
	if refreshes != 2 {
		t.Fatalf("乱序同集不应刷新: refreshes=%d", refreshes)
	}
	if readHash() != h1 {
		t.Fatal("乱序同集哈希应不变（聚合规范字节口径）")
	}
}

// 原始哈希快速路径中的名单存在性 COUNT 查询失败时，不得按「存在」
// 走跳过分支标 success——必须记错并继续完整聚合/写库路径（本测试用 DROP
// TABLE 使 COUNT 与后续写库一并失败，可观察终态=failed 而非 success）。
func TestThreatUpdate_listExistenceQueryErrorNotFastPathSuccess(t *testing.T) {
	overrideWafDirForTest(t)
	newClusterTestService(t)
	setupThreatTest(t, nil, nil, nil)

	// Given：run1 成功（raw_hash 落库，名单行存在）
	if err := GetThreatUpdateManager().RunUpdate("manual", nil); err != nil {
		t.Fatalf("run1: %v", err)
	}
	if status, _, _, _, _ := readThreatRow(t, "ustc"); status != "success" {
		t.Fatalf("run1 ustc status=%s, want success", status)
	}
	// 存在性 COUNT 必失败的环境；聚焦 ustc 单源
	if _, err := db.DB.Exec(`DROP TABLE security_ip_lists`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`UPDATE security_threat_sources SET update_enabled=0 WHERE name!='ustc'`); err != nil {
		t.Fatal(err)
	}

	// When：同内容 run2 —— 原始哈希一致进入快速路径，COUNT 失败。
	// 后失败回传引擎：源失败必须返回错误（旧契约
	// 断言返回 nil 已随迁）；行级 failed 落库仍是本测试真契约。
	if err := GetThreatUpdateManager().RunUpdate("manual", nil); err == nil {
		t.Fatal("run2: 源写库失败必须返回错误（失败回传契约）")
	}

	// Then：不得标 success 快速返回——完整路径写库失败落 failed
	status, _, message, _, _ := readThreatRow(t, "ustc")
	if status != "failed" {
		t.Fatalf("COUNT 失败时被按“存在”跳过并标 success: status=%s message=%q, want failed", status, message)
	}
	if message == "" {
		t.Fatal("failed 行必须携带失败原因")
	}
}

// 策略 refs JSON 解析失败按「可能被引用」处理——与
// 同函数查询失败口径一致（宁可多一次重载，不欠引用方的渲染收敛）。
func TestThreatListsReferenced_invalidRefsTreatedAsReferenced(t *testing.T) {
	overrideWafDirForTest(t)
	newClusterTestService(t)
	// Given：启用策略持有不可解析的 refs JSON
	if _, err := db.DB.Exec(`INSERT INTO security_policies (id, name, mode, ip_acl_enabled, ip_acl_mode, ip_acl_list_refs, policy_type, enabled)
		VALUES (901, '坏引用策略', 'blocking', 1, 'deny', 'not-json', 'stage1', 1)`); err != nil {
		t.Fatal(err)
	}

	// When/Then：按被引用处理（true）
	if !IPListsReferencedByEnabledPolicy([]int{424242}) {
		t.Fatal("refs JSON 解析失败须按可能被引用处理（true）——与查询失败口径一致")
	}
}

// 回归形状：可解析且不含目标 id 的 refs 不受影响（false）。
func TestThreatListsReferenced_parseableRefsMiss(t *testing.T) {
	overrideWafDirForTest(t)
	newClusterTestService(t)
	if _, err := db.DB.Exec(`INSERT INTO security_policies (id, name, mode, ip_acl_enabled, ip_acl_mode, ip_acl_list_refs, policy_type, enabled)
		VALUES (902, '正常引用策略', 'blocking', 1, 'deny', '[7,8]', 'stage1', 1)`); err != nil {
		t.Fatal(err)
	}

	if IPListsReferencedByEnabledPolicy([]int{424242}) {
		t.Fatal("可解析 refs 不含目标 id 时应为 false")
	}
	if !IPListsReferencedByEnabledPolicy([]int{8}) {
		t.Fatal("可解析 refs 含目标 id 时应为 true")
	}
}

// 自愈标记退役（2026-10-15 热路径架构裁定）：被引用名单变化走投影
// 热路径（零重载、无失败态）；热路径未证实收敛回退的 /load 失败不再置
// pending——下一轮内容未变不再强制重载，残留分叉由配置一致性看门狗漂移
// 横幅 + 下次任意配置变更收敛兜底。
func TestThreatUpdate_reloadPendingMarkerRetired(t *testing.T) {
	overrideWafDirForTest(t)
	newClusterTestService(t)
	setupThreatTest(t, nil, nil, nil)
	var reloads, refreshes int
	SetThreatReloader(func() error {
		reloads++
		return errors.New("reload boom")
	})
	SetThreatProjectionRefresher(func() (IPListProjectionOutcome, error) {
		refreshes++
		return ProjectionFallback, nil // 未证实收敛 → 回退 /load（且 /load 失败）
	})
	t.Cleanup(func() { SetThreatReloader(nil); SetThreatProjectionRefresher(nil) })

	mgr := GetThreatUpdateManager()
	// 轮 1：建名单（内容变化即渲染刷新；刷新器未证实 → 回退重载#1，失败无 pending）
	if err := mgr.RunUpdate("manual", nil); err != nil {
		t.Fatalf("run1: %v", err)
	}
	if reloads != 1 || refreshes != 1 {
		t.Fatalf("run1 应刷新一次并回退重载一次: reloads=%d refreshes=%d", reloads, refreshes)
	}
	seedThreatPolicyRefForSource(t, 900, "ustc")
	// 轮 2：内容变化 → 热路径未证实 → 回退重载#2（失败，无 pending）
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("192.0.2.99\n"))
	}))
	t.Cleanup(srv.Close)
	if _, err := db.DB.Exec(`UPDATE security_threat_sources SET url=? WHERE name='ustc'`, srv.URL); err != nil {
		t.Fatal(err)
	}
	if err := mgr.RunUpdate("manual", nil); err != nil {
		t.Fatalf("run2: %v", err)
	}
	if reloads != 2 || refreshes != 2 {
		t.Fatalf("run2 应热路径刷新一次并回退重载一次: reloads=%d refreshes=%d", reloads, refreshes)
	}
	// 轮 3：内容未变——pending 已退役，不再强制重载
	if err := mgr.RunUpdate("manual", nil); err != nil {
		t.Fatalf("run3: %v", err)
	}
	if reloads != 2 || refreshes != 2 {
		t.Fatalf("run3 内容未变不再收敛（pending 标记已退役）: reloads=%d refreshes=%d", reloads, refreshes)
	}
}

// run() 起点 is_master 复查（家族收敛——
// crsupdate/ip2regionupdate 均有，威胁库为漏点）：tick 守卫与任务发出之间的
// demote 竞态窗口内，从节点继续执行会写 security_ip_lists 并触发重载，
// 打破从节点只读不变量。
func TestThreatUpdate_runRejectedOnSlave(t *testing.T) {
	wafDir := t.TempDir()
	restoreWaf := OverrideThreatWafDirForTest(wafDir)
	t.Cleanup(restoreWaf)
	newClusterTestService(t)
	setupThreatTest(t, nil, nil, nil)
	if _, err := db.DB.Exec(`UPDATE global_config SET is_master=0 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	if err := GetThreatUpdateManager().RunUpdate("manual", nil); err != nil {
		t.Fatalf("从节点 RunUpdate 应静默返回而非报错: %v", err)
	}
	// 从节点不得写文本或编译名单；直接检查本次隔离 WAF 目录，而非以 DB
	// 条目代理文件写入行为。
	for _, name := range []string{"threat-ustc.iplist", "threat-ustc.iplist.fast"} {
		if _, err := os.Stat(filepath.Join(wafDir, name)); !os.IsNotExist(err) {
			t.Fatalf("从节点不得写入 %s（stat err=%v）", name, err)
		}
	}
	var touched int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_threat_sources WHERE last_checked IS NOT NULL`).Scan(&touched); err != nil {
		t.Fatal(err)
	}
	if touched != 0 {
		t.Fatalf("从节点不得改写源状态: touched=%d", touched)
	}
}

// RunUpdate 恒返 nil——源失败仅内部落行，引擎
// task_runs 把失败轮记成 success（终态失真）。修复：失败终态回传
// ErrThreatUpdateFailed（「任一源失败即失败」，与 run 内 anyFailed/
// failSourceRow 口径对齐）；skipped/cancelled 各有终态通道，不算失败。
func TestThreatRunUpdate_returnsErrorOnSourceFailure(t *testing.T) {
	overrideWafDirForTest(t)
	newClusterTestService(t)
	setupThreatTest(t, nil, map[string]bool{"firehol_l1": true}, nil)

	err := GetThreatUpdateManager().RunUpdate("manual", nil)
	if !errors.Is(err, ErrThreatUpdateFailed) {
		t.Fatalf("源失败时 RunUpdate err=%v, want ErrThreatUpdateFailed（引擎据此把 task_runs 记 failed）", err)
	}
	if got := GetThreatUpdateManager().StatusSnapshot().Outcome; got != "failed" {
		t.Fatalf("outcome=%q, want failed", got)
	}
	// 行级语义回归：失败源落 failed+message+consecutive_failures+1，健康源不受影响
	if status, _, message, _, failures := readThreatRow(t, "firehol_l1"); status != "failed" || message == "" || failures != 1 {
		t.Fatalf("失败源行=(%s,%q,fail=%d), want (failed,非空 message,1)", status, message, failures)
	}
	if status, _, _, _, _ := readThreatRow(t, "ustc"); status != "success" {
		t.Fatalf("健康源应继续成功, got %s", status)
	}
}

// 引擎侧契约钉：经 wire Run 体透传——源失败轮 task_runs 必须落
// failed（曾恒 success）。Given 一源必败；When 引擎手动触发 threat；
// Then Trigger 回传 ErrThreatUpdateFailed 且 task_runs 终态 failed。
func TestWireThreatRun_failureLandsTaskRunsFailed(t *testing.T) {
	overrideWafDirForTest(t)
	stubUpdateRetrySleep(t)    // 任务内重试等待即时化（失败源 3 次重试真睡 90s）
	te := newWireTestEngine(t) // 先于 seed——newWireTestEngine 重初始化库
	setupThreatTest(t, nil, map[string]bool{"firehol_l1": true}, nil)
	// 四库合并为一个排程任务：经合并任务的 Run 体透传威胁库的失败。
	closeOtherLibraries(t, "threat")
	if err := te.Trigger(SecurityLibraryUpdateTaskID, "manual", ""); !errors.Is(err, ErrThreatUpdateFailed) {
		t.Fatalf("Trigger err=%v, want ErrThreatUpdateFailed", err)
	}
	var status string
	if err := db.DB.QueryRow(`SELECT status FROM task_runs WHERE task_id=? ORDER BY id DESC LIMIT 1`, SecurityLibraryUpdateTaskID).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "failed" {
		t.Fatalf("task_runs status=%q, want failed（失败轮曾记 success——终态失真）", status)
	}
}

// CancelRunning 补 running 门——runCancel 一次运行后
// 不清空，无运行中任务时（running=false）仍返回 true、与注释「无运行中任务
// 返回 false」不符；对齐 CRS/IP2Region 同形（cancel!=nil && running）。
func TestThreatCancelRunning_falseWhenIdleAfterRun(t *testing.T) {
	overrideWafDirForTest(t)
	newClusterTestService(t)
	setupThreatTest(t, nil, nil, nil)

	m := GetThreatUpdateManager()
	if err := m.RunUpdate("manual", nil); err != nil {
		t.Fatalf("run update: %v", err)
	}
	// 运行已结束：CancelRunning 必须返回 false（无运行中任务）
	if m.CancelRunning() {
		t.Fatal("CancelRunning()=true after run finished, want false（runCancel 残留致 idle 返 true）")
	}
}

// ⑪：IPListsReferencedByEnabledPolicy（原 threatListsReferencedByEnabledPolicy）的引用查询
// 迭代失败（rows.Err）须按「被引用」处理（fail-closed）——与查询失败/解析
// 失败同口径；漏查会跳过名单重载，引用该名单的启用策略渲染不收敛。
type refsFailingConnector struct{}

func (refsFailingConnector) Connect(context.Context) (driver.Conn, error) {
	return refsFailingConn{}, nil
}

func (refsFailingConnector) Driver() driver.Driver { return refsFailingDriver{} }

type refsFailingDriver struct{}

func (refsFailingDriver) Open(string) (driver.Conn, error) { return refsFailingConn{}, nil }

type refsFailingConn struct{}

func (refsFailingConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("unexpected prepare")
}

func (refsFailingConn) Close() error { return nil }

func (refsFailingConn) Begin() (driver.Tx, error) { return nil, errors.New("no tx") }

func (refsFailingConn) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	// 仅对策略引用查询注入「语句成功、迭代第一步即失败」——该失败只有检查
	// rows.Err() 才能被发现。其余查询（受信代理门）按零行成功返回：让本用例
	// 的红/绿只由 rows.Err 检查承载，不被后续查询失败的兜底 return true 掩盖。
	if strings.Contains(query, "FROM security_policies") {
		return refsFailingRows{}, nil
	}
	return refsEmptyRows{}, nil
}

type refsFailingRows struct{}

// Columns 与生产查询（ipListsReferencedByEnabledPolicyLabeled 的 SELECT 三列）
// 逐列一致：语句执行成功、迭代第一步即失败——只有检查 rows.Err() 才能被发现。
func (refsFailingRows) Columns() []string {
	return []string{"ip_acl_list_refs", "ip_whitelist_refs", "crs_excluded_rules"}
}

func (refsFailingRows) Close() error { return nil }

func (refsFailingRows) Next([]driver.Value) error { return errors.New("注入的引用迭代失败") }

// refsEmptyRows 是其余查询的零行成功形态（受信代理门按空引用处理）。
type refsEmptyRows struct{}

func (refsEmptyRows) Columns() []string {
	return []string{"trusted_proxy_enabled", "trusted_proxy_range_refs"}
}

func (refsEmptyRows) Close() error { return nil }

func (refsEmptyRows) Next([]driver.Value) error { return io.EOF }

func TestThreatListsReferenced_iterationErrorTreatedAsReferenced(t *testing.T) {
	overrideWafDirForTest(t)
	newClusterTestService(t)
	broken := sql.OpenDB(refsFailingConnector{})
	t.Cleanup(func() { _ = broken.Close() })
	orig := db.DB
	db.DB = broken
	t.Cleanup(func() { db.DB = orig })

	if !IPListsReferencedByEnabledPolicy([]int{424242}) {
		t.Fatal("迭代错误须按被引用处理（true）——与查询失败/解析失败同口径（fail-closed）")
	}
}

// threat 通道 NeedForce→回退 /load 钉测——刷新返回
// NeedForce（本轮渲染物化了证书文件）时必须回退强制重载
// 收敛（宁可一次重载，不欠引用方渲染收敛）；重载失败仅留痕，
// 不中断任务、不计任务失败。
func TestThreatUpdate_needForceFallsBackToReload(t *testing.T) {
	overrideWafDirForTest(t)
	newClusterTestService(t)
	setupThreatTest(t, nil, nil, nil)
	var reloads, refreshes, reloadErrs int
	SetThreatReloader(func() error { reloads++; return nil })
	SetThreatProjectionRefresher(func() (IPListProjectionOutcome, error) { refreshes++; return ProjectionNeedForce, nil })
	t.Cleanup(func() { SetThreatReloader(nil); SetThreatProjectionRefresher(nil) })

	if err := GetThreatUpdateManager().RunUpdate("manual", nil); err != nil {
		t.Fatalf("run: %v", err)
	}
	if refreshes != 1 || reloads != 1 {
		t.Fatalf("NeedForce 必须回退强制重载: refreshes=%d reloads=%d", refreshes, reloads)
	}

	// 重载失败形态：内容再变（NeedForce 同形）、重载失败——同样回退、失败
	// 留痕、任务不失败。
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("192.0.2.99\n"))
	}))
	t.Cleanup(srv.Close)
	if _, err := db.DB.Exec(`UPDATE security_threat_sources SET url=? WHERE name='ustc'`, srv.URL); err != nil {
		t.Fatal(err)
	}
	SetThreatReloader(func() error { reloads++; reloadErrs++; return errors.New("admin down") })
	if err := GetThreatUpdateManager().RunUpdate("manual", nil); err != nil {
		t.Fatalf("重载失败不得否决任务: %v", err)
	}
	if reloadErrs != 1 || reloads != 2 {
		t.Fatalf("重载失败须留痕: reloads=%d reloadErrs=%d", reloads, reloadErrs)
	}
}

func TestThreatDueSources_ignoresCrawlerAddressSources(t *testing.T) {
	// Given：历史合并形态在威胁源表残留一个启用的爬虫地址库源
	newClusterTestService(t)
	if _, err := db.DB.Exec(`INSERT INTO security_threat_sources (id,name,display_name,url,update_enabled,next_update)
		VALUES (1039,'googlebot','Google 官方爬虫 IP','https://example.com/google.json',1,'2000-01-01 00:00:00')`); err != nil {
		t.Fatal(err)
	}

	// When
	sources, err := threatDueSources("manual")
	if err != nil {
		t.Fatal(err)
	}

	// Then：威胁任务只处理内置威胁源（按种子数），爬虫地址库由 crawlerbot-update 独立处理
	if len(sources) != len(db.ThreatSourceSeeds()) {
		t.Fatalf("sources=%d, want %d: %+v", len(sources), len(db.ThreatSourceSeeds()), sources)
	}
	for _, source := range sources {
		if source.name == "googlebot" {
			t.Fatalf("威胁任务混入爬虫地址库源: %+v", sources)
		}
	}
}

func TestThreatDueSources_usesThreatSystemListRegistry(t *testing.T) {
	// Given 模拟未来新增的第四个内置源：名单注册表与真实源表均扩展；
	// 同表另有一个未注册的历史爬虫源。
	original := db.ThreatSystemLists()
	extended := append([]db.ThreatSystemList{}, original...)
	extended = append(extended, db.ThreatSystemList{Source: "future_source", Name: "未来威胁名单"})
	restore := db.SetThreatSystemListsForTest(extended)
	t.Cleanup(restore)
	newClusterTestService(t)
	if _, err := db.DB.Exec(`INSERT INTO security_threat_sources
		(id,name,display_name,url,update_enabled,next_update) VALUES
		(1040,'future_source','未来威胁源','https://example.com/future.txt',1,'2000-01-01 00:00:00'),
		(1041,'googlebot','Google 官方爬虫 IP','https://example.com/google.json',1,'2000-01-01 00:00:00')`); err != nil {
		t.Fatalf("seed future and crawler sources: %v", err)
	}

	// When
	sources, err := threatDueSources("manual")
	if err != nil {
		t.Fatal(err)
	}

	// Then 已注册的未来源自动纳入，未注册爬虫源仍排除。
	if len(sources) != len(db.ThreatSourceSeeds())+1 {
		t.Fatalf("sources=%d, want current seeds plus future_source: %+v", len(sources), sources)
	}
	futureFound := false
	for _, source := range sources {
		if source.name == "future_source" {
			futureFound = true
		}
		if source.name == "googlebot" {
			t.Fatalf("unregistered crawler source entered threat update: %+v", sources)
		}
	}
	if !futureFound {
		t.Fatalf("registered future source was not selected: %+v", sources)
	}

	// And update_enabled 仍是独立门控。
	if _, err := db.DB.Exec(`UPDATE security_threat_sources SET update_enabled=0 WHERE name='future_source'`); err != nil {
		t.Fatal(err)
	}
	sources, err = threatDueSources("manual")
	if err != nil {
		t.Fatal(err)
	}
	for _, source := range sources {
		if source.name == "future_source" {
			t.Fatalf("disabled future source remained due: %+v", sources)
		}
	}
}

func TestThreatUpdateRun_usesTaskRunStartedAt(t *testing.T) {
	// Given：三个成功源与 task_runs 预插开始时刻。
	newClusterTestService(t)
	overrideWafDirForTest(t)
	setupThreatTest(t, nil, nil, nil)
	runID, wantUTC := seedTaskRunForTime(t, "threat", "2026-10-17 14:09:17")

	// When：经生产 RunUpdate 入口运行。
	if err := GetThreatUpdateManager().RunUpdate("manual", &taskengine.RunContext{Ctx: context.Background(), RunID: runID, Trigger: "manual"}); err != nil {
		t.Fatal(err)
	}

	// Then：每个源的 started_at/last_checked 均与 task_runs 同源。
	rows, err := db.DB.Query(`SELECT name, COALESCE(started_at,''), COALESCE(last_checked,'') FROM security_threat_sources ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	seen := 0
	for rows.Next() {
		var name, startedAt, lastChecked string
		if err := rows.Scan(&name, &startedAt, &lastChecked); err != nil {
			t.Fatal(err)
		}
		if startedAt != wantUTC || lastChecked != wantUTC {
			t.Errorf("%s started_at=%q last_checked=%q, want %q", name, startedAt, lastChecked, wantUTC)
		}
		seen++
	}
	if seen != len(db.ThreatSourceSeeds()) {
		t.Fatalf("源行数=%d, want %d", seen, len(db.ThreatSourceSeeds()))
	}
}

func TestHealThreatFastFromText_skipsComments(t *testing.T) {
	overrideWafDirForTest(t)
	raw := "# header\n; note\n1.2.3.4\n\n"
	if err := os.WriteFile(filepath.Join(wafDir, "threat-ustc.iplist"), []byte(raw), 0o644); err != nil {
		t.Fatal(err)
	}

	entries, ok := healThreatFastFromText("ustc")
	if !ok {
		t.Fatal("heal .fast from valid text failed")
	}
	if len(entries) != 1 || entries[0] != "1.2.3.4" {
		t.Fatalf("healed entries=%v, comments must not become entries", entries)
	}
	if _, err := os.Stat(filepath.Join(wafDir, "threat-ustc.iplist.fast")); err != nil {
		t.Fatalf("healed .fast missing: %v", err)
	}
}

func TestHealThreatFastFromText_rejectsEmptyList(t *testing.T) {
	overrideWafDirForTest(t)
	if err := os.WriteFile(filepath.Join(wafDir, "threat-ustc.iplist"), []byte("# only comments\n\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, ok := healThreatFastFromText("ustc"); ok {
		t.Fatal("empty .iplist must not heal into an empty active list")
	}
	if _, err := os.Stat(filepath.Join(wafDir, "threat-ustc.iplist.fast")); !os.IsNotExist(err) {
		t.Fatal("rejected heal must not create .fast")
	}
}

func TestUpdateOneSource_healPreservesRawHash(t *testing.T) {
	newClusterTestService(t)
	overrideWafDirForTest(t)
	if err := os.WriteFile(filepath.Join(wafDir, "threat-ustc.iplist"), []byte("1.2.3.4\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`UPDATE security_threat_sources SET raw_hash='legacy-raw-hash' WHERE name='ustc'`); err != nil {
		t.Fatal(err)
	}
	var id int
	if err := db.DB.QueryRow(`SELECT id FROM security_threat_sources WHERE name='ustc'`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	m := &ThreatUpdateManager{}
	if _, failed, _ := m.updateOneSource(context.Background(), threatSourceRow{id: id, name: "ustc"}, "manual", time.Now().UTC().Format(crsTimeLayout)); failed {
		t.Fatal("heal update failed")
	}
	var raw string
	if err := db.DB.QueryRow(`SELECT COALESCE(raw_hash,'') FROM security_threat_sources WHERE name='ustc'`).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if raw != "legacy-raw-hash" {
		t.Fatalf("raw_hash=%q, want preserved upstream raw hash (heal text hash is not upstream bytes)", raw)
	}
}

// 变化面判定不再依赖名单 id 查询 ——

// 内容变化 → 收敛；内容未变 → 零收敛。钉住 changedIDs→changed bool 重构后的
// 判定面无行为漂移（旧的逐源 id 查询只被 len() 消费，已删除）。
func TestThreatUpdate_changeDetectionDrivesConvergence(t *testing.T) {
	overrideWafDirForTest(t)
	newClusterTestService(t)
	setupThreatTest(t, nil, nil, nil)
	var refreshes int
	SetThreatReloader(func() error { return nil })
	SetThreatProjectionRefresher(func() (IPListProjectionOutcome, error) {
		refreshes++
		return ProjectionConverged, nil
	})
	t.Cleanup(func() { SetThreatReloader(nil); SetThreatProjectionRefresher(nil) })

	if err := GetThreatUpdateManager().RunUpdate("manual", nil); err != nil {
		t.Fatalf("run1: %v", err)
	}
	if refreshes != 1 {
		t.Fatalf("首轮建名单须收敛一次: refreshes=%d", refreshes)
	}
	// 内容未变：不再次收敛。
	if err := GetThreatUpdateManager().RunUpdate("manual", nil); err != nil {
		t.Fatalf("run2: %v", err)
	}
	if refreshes != 1 {
		t.Fatalf("内容未变不得收敛: refreshes=%d", refreshes)
	}
	// 内容变化：收敛一次。
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("192.0.2.99\n"))
	}))
	t.Cleanup(srv.Close)
	if _, err := db.DB.Exec(`UPDATE security_threat_sources SET url=? WHERE name='ustc'`, srv.URL); err != nil {
		t.Fatal(err)
	}
	if err := GetThreatUpdateManager().RunUpdate("manual", nil); err != nil {
		t.Fatalf("run3: %v", err)
	}
	if refreshes != 2 {
		t.Fatalf("内容变化须收敛: refreshes=%d, want 2", refreshes)
	}
}

// StartUpdate 返回即 CancelRunning 必真 ——

// 旧实现把 runCancel 登记放在 run goroutine 内：StartUpdate 返回后立刻取消
// （任务引擎 CancelHook／前端连点）会读到 nil（首次）或上一轮陈旧 cancel，
// 取消静默失效/取消错轮。单 P 调度使该窗口确定可复现。
func TestThreatStartUpdate_registersCancelBeforeReturn(t *testing.T) {
	oldProcs := runtime.GOMAXPROCS(1)
	t.Cleanup(func() { runtime.GOMAXPROCS(oldProcs) })
	overrideWafDirForTest(t)
	newClusterTestService(t)
	setupThreatTest(t, nil, nil, nil)
	blocked := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done() // 下载在途：只有取消能结束
	}))
	t.Cleanup(blocked.Close)
	for _, name := range []string{"ustc", "firehol_l1", "et_compromised"} {
		if _, err := db.DB.Exec(`UPDATE security_threat_sources SET url=? WHERE name=?`, blocked.URL, name); err != nil {
			t.Fatal(err)
		}
	}

	m := GetThreatUpdateManager()
	done, err := m.StartUpdate("manual", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !m.CancelRunning() {
		// 旧实现：run goroutine 尚未登记取消函数。推进 goroutine 后自行取消，
		// 避免测试挂起（失败断言即 RED 证据）。
		for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); {
			if m.CancelRunning() {
				break
			}
			time.Sleep(time.Millisecond)
		}
		<-done
		t.Fatal("StartUpdate 返回后立刻 CancelRunning=false（取消函数尚未登记，取消静默失效）")
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("取消后运行未退出")
	}
	if got := m.StatusSnapshot().Outcome; got != "cancelled" {
		t.Fatalf("终态=%q, want cancelled", got)
	}
}

// RunUpdate（生产同步入口）同样必须在进入管线前登记可取消 ctx：任务引擎的
// CancelHook 读到 running+runCancel 组合，缺一即「取消不可用/取消错轮」。
func TestThreatRunUpdate_registersCancelBeforePipeline(t *testing.T) {
	overrideWafDirForTest(t)
	newClusterTestService(t)
	setupThreatTest(t, nil, nil, nil)
	started := make(chan struct{}, 1)
	blocked := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case started <- struct{}{}:
		default:
		}
		<-r.Context().Done() // 下载在途：只有取消能结束
	}))
	t.Cleanup(blocked.Close)
	for _, name := range []string{"ustc", "firehol_l1", "et_compromised"} {
		if _, err := db.DB.Exec(`UPDATE security_threat_sources SET url=? WHERE name=?`, blocked.URL, name); err != nil {
			t.Fatal(err)
		}
	}

	m := GetThreatUpdateManager()
	errCh := make(chan error, 1)
	go func() { errCh <- m.RunUpdate("manual", nil) }()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("下载未在 5s 内启动")
	}
	m.mu.Lock()
	cancelRegistered := m.runCancel != nil
	m.mu.Unlock()
	if !cancelRegistered {
		t.Fatal("RunUpdate 进入管线时 runCancel 未登记（取消将静默失效）")
	}
	if !m.CancelRunning() {
		t.Fatal("RunUpdate 在途时 CancelRunning 必须命中本轮")
	}
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("取消后 RunUpdate 应正常返回（参与方取消非错误），err=%v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("取消后运行未退出")
	}
	if got := m.StatusSnapshot().Outcome; got != "cancelled" {
		t.Fatalf("终态=%q, want cancelled", got)
	}
}

// 快速路径（raw_hash 一致）的内置名单存在性判定必须限定 system=1：
// 同名用户自建列表（system=0）不得抑制内置行穿透补建——否则引用旧 id 的
// 策略漏拦且无任何告警，直到上游内容变化才自愈。
func TestThreatUpdate_fastPathRebuildsSystemListDespiteSameNameUserList(t *testing.T) {
	overrideWafDirForTest(t)
	newClusterTestService(t)
	setupThreatTest(t, nil, nil, nil)

	// Given：run1 成功（raw_hash 落库 + system=1 名单行存在）
	if err := GetThreatUpdateManager().RunUpdate("manual", nil); err != nil {
		t.Fatalf("run1: %v", err)
	}
	if status, _, _, _, _ := readThreatRow(t, "ustc"); status != "success" {
		t.Fatalf("run1 ustc status=%s, want success", status)
	}
	listName := db.ThreatListNameBySource("ustc")
	// 内置行被删（备份还原/异常清理形态），同时存在同名用户自建列表
	if _, err := db.DB.Exec(`DELETE FROM security_ip_lists WHERE name=? AND system=1`, listName); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`INSERT INTO security_ip_lists (name, entries, system) VALUES (?, '[]', 0)`, listName); err != nil {
		t.Fatal(err)
	}
	// 聚焦 ustc 单源
	if _, err := db.DB.Exec(`UPDATE security_threat_sources SET update_enabled=0 WHERE name!='ustc'`); err != nil {
		t.Fatal(err)
	}

	// When：同内容 run2——原始哈希一致进入快速路径
	if err := GetThreatUpdateManager().RunUpdate("manual", nil); err != nil {
		t.Fatalf("run2: %v", err)
	}

	// Then：内置行必须被穿透补建（system=1 与同名用户行并存）
	var system int
	if err := db.DB.QueryRow(`SELECT system FROM security_ip_lists WHERE name=? AND system=1`, listName).Scan(&system); err != nil {
		t.Fatalf("内置名单行未被穿透补建: %v", err)
	}
	// 条目经 .iplist 文件落盘（RDB 文件化形态），直读验证非空。
	raw, err := os.ReadFile(filepath.Join(wafDir, "threat-ustc.iplist"))
	if err != nil {
		t.Fatalf("内置名单文件未重建: %v", err)
	}
	entryCount := 0
	iterIPListTextLines(raw, func(string) bool { entryCount++; return true })
	if entryCount == 0 {
		t.Fatal("补建的内置名单条目不得为空")
	}
	if status, _, _, _, _ := readThreatRow(t, "ustc"); status != "success" {
		t.Fatalf("run2 ustc status=%s, want success", status)
	}
}

// entry_count 单源=markSourceSuccess（聚合后条数）：writeThreatSystemList 只写
// content_hash——同轮 writeThreatSystemList 与 markSourceSuccess 各写一次
// entry_count 是双份事实源，后写者胜掩盖了口径漂移。
func TestWriteThreatSystemList_leavesEntryCountToMarkSourceSuccess(t *testing.T) {
	overrideWafDirForTest(t)
	newClusterTestService(t)
	setupThreatTest(t, nil, nil, nil)

	changed, err := writeThreatSystemList("ustc", []string{"203.0.113.1", "10.9.0.0/24"})
	if err != nil {
		t.Fatalf("writeThreatSystemList: %v", err)
	}
	if !changed {
		t.Fatal("首写应判定内容变化")
	}
	var count int
	if err := db.DB.QueryRow(`SELECT COALESCE(entry_count,0) FROM security_threat_sources WHERE name='ustc'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("writeThreatSystemList 不得写 entry_count（单源=markSourceSuccess）, got %d", count)
	}
	// 哈希列照常落库：条数口径收敛不影响变更判定。
	var hash string
	if err := db.DB.QueryRow(`SELECT COALESCE(content_hash,'') FROM security_threat_sources WHERE name='ustc'`).Scan(&hash); err != nil {
		t.Fatal(err)
	}
	if len(hash) != 64 {
		t.Fatalf("content_hash 未落库: %q", hash)
	}
}
