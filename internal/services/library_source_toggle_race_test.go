package services

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"lazy-balancer-v2/internal/taskengine"
)

func sortedCopy(values []string) []string {
	out := append([]string(nil), values...)
	slices.Sort(out)
	return out
}

// crawlerListBodyFixture 返回基线与抓取响应名单：抓取名单比基线多一个网段，
// 既不同于基线又不会触发条数收缩门。
func crawlerListBodyFixture() (baseline, fetched []string, body string) {
	baseline = []string{"198.51.100.0/24", "203.0.113.0/24"}
	fetched = []string{"198.51.100.0/24", "203.0.113.0/24", "192.0.2.0/24"}
	return baseline, fetched, strings.Join(fetched, "\n")
}

func TestLibraryUpdate_SourceDisabledMidRunDoesNotOverwriteDisabledState(t *testing.T) {
	// Given：googlebot（抓取阻塞）与 bingbot（正常启用源）均已启用且槽位到期；
	// 两源库内已有基线名单，排程已配置以便成功落推进 next_update。
	_, database := newClusterTestService(t)
	newTaskLogDir(t)
	oldFile := crawlerIPListFile
	crawlerIPListFile = filepath.Join(t.TempDir(), "crawler-ip-lists.json")
	t.Cleanup(func() { crawlerIPListFile = oldFile })

	if err := ensureCrawlerSources(); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Exec(`UPDATE security_crawler_sources SET update_enabled=0, next_update=NULL`); err != nil {
		t.Fatal(err)
	}
	if err := SetCrawlerSchedule([]int{0, 1, 2, 3, 4, 5, 6}, "03:30"); err != nil {
		t.Fatalf("SetCrawlerSchedule: %v", err)
	}

	aBaseline, aFetched, aBody := crawlerListBodyFixture()
	_, bFetchedList, bBody := crawlerListBodyFixture()
	if err := upsertCrawlerIPList("googlebot", aBaseline); err != nil {
		t.Fatal(err)
	}
	if err := upsertCrawlerIPList("bingbot", bFetchedList[:1]); err != nil {
		t.Fatal(err)
	}

	aStarted := make(chan struct{})
	aRelease := make(chan struct{})
	var aStartOnce sync.Once
	var bHits atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/a":
			aStartOnce.Do(func() { close(aStarted) })
			<-aRelease
			_, _ = w.Write([]byte(aBody))
		case "/b":
			bHits.Add(1)
			_, _ = w.Write([]byte(bBody))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	var aReleaseOnce sync.Once
	closeARelease := func() { aReleaseOnce.Do(func() { close(aRelease) }) }
	t.Cleanup(ts.Close)
	t.Cleanup(closeARelease)

	if _, err := database.Exec(`UPDATE security_crawler_sources SET update_enabled=1, url=?, format='html', next_update=NULL WHERE name='googlebot'`, ts.URL+"/a"); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Exec(`UPDATE security_crawler_sources SET update_enabled=1, url=?, format='html', next_update=NULL WHERE name='bingbot'`, ts.URL+"/b"); err != nil {
		t.Fatal(err)
	}

	// When：批次在 googlebot 下载途中运行时，管理员关闭 googlebot 开关，随后放行抓取。
	runDone := make(chan error, 1)
	go func() {
		runDone <- GetCrawlerUpdateManager().RunUpdate(t.Context(), taskengine.RunContext{
			Ctx: t.Context(), Trigger: "auto",
		})
	}()
	<-aStarted
	if _, err := database.Exec(`UPDATE security_crawler_sources
		SET update_enabled=0, update_status='idle', message='已关闭自动更新', next_update=NULL, consecutive_failures=0, updated_at=datetime('now')
		WHERE name='googlebot'`); err != nil {
		t.Fatal(err)
	}
	closeARelease()
	runErr := <-runDone
	if runErr != nil {
		t.Fatalf("RunUpdate 返回错误: %v", runErr)
	}

	// Then：已关闭源不被在途旧任务污染（名单保持基线、enabled=0、状态/文案/下次更新时间保持关闭态），
	// 未关闭的正常源照常写入名单与下次更新时间。
	var enabled int
	var status, message, nextUpdate string
	if err := database.QueryRow(`SELECT update_enabled, update_status, COALESCE(message,''), COALESCE(next_update,'')
		FROM security_crawler_sources WHERE name='googlebot'`).Scan(&enabled, &status, &message, &nextUpdate); err != nil {
		t.Fatal(err)
	}
	if enabled != 0 {
		t.Errorf("关闭后 update_enabled 被改写为 %d，期望 0", enabled)
	}
	if status != "idle" || message != "已关闭自动更新" {
		t.Errorf("关闭后状态被在途任务覆盖: status=%q message=%q，期望 idle / 已关闭自动更新", status, message)
	}
	if nextUpdate != "" {
		t.Errorf("关闭时清空的 next_update 被重新写回: %q，期望保持空", nextUpdate)
	}
	lists, err := loadCrawlerIPListsFromDB()
	if err != nil {
		t.Fatal(err)
	}
	if got := sortedCopy(lists["googlebot"]); !slices.Equal(got, sortedCopy(aBaseline)) {
		t.Errorf("关闭后来源名单被在途抓取结果覆盖: 条目数 got=%d wantBaseline=%d fetched=%d", len(got), len(aBaseline), len(aFetched))
	}
	if bHits.Load() != 1 {
		t.Errorf("正常启用源应被下载 1 次，实际 %d 次", bHits.Load())
	}
	var bStatus, bNext string
	if err := database.QueryRow(`SELECT update_status, COALESCE(next_update,'') FROM security_crawler_sources WHERE name='bingbot'`).Scan(&bStatus, &bNext); err != nil {
		t.Fatal(err)
	}
	if bStatus != "success" || bNext == "" {
		t.Errorf("未关闭的正常源更新状态异常: status=%q next_update=%q", bStatus, bNext)
	}
	if got := sortedCopy(lists["bingbot"]); !slices.Equal(got, sortedCopy(bFetchedList)) {
		t.Errorf("正常源名单未按抓取结果更新: got=%d 条 want=%d 条", len(got), len(bFetchedList))
	}
}

func TestLibraryUpdate_SourceDisabledMidRunFetchErrorKeepsDisabledState(t *testing.T) {
	// Given：唯一启用的源 googlebot 下载挂起，管理员在其下载期间关闭开关。
	_, database := newClusterTestService(t)
	newTaskLogDir(t)
	oldFile := crawlerIPListFile
	crawlerIPListFile = filepath.Join(t.TempDir(), "crawler-ip-lists.json")
	t.Cleanup(func() { crawlerIPListFile = oldFile })

	if err := ensureCrawlerSources(); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Exec(`UPDATE security_crawler_sources SET update_enabled=0, next_update=NULL`); err != nil {
		t.Fatal(err)
	}
	if err := SetCrawlerSchedule([]int{0, 1, 2, 3, 4, 5, 6}, "03:30"); err != nil {
		t.Fatalf("SetCrawlerSchedule: %v", err)
	}

	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		once.Do(func() { close(started) })
		<-release
		w.WriteHeader(http.StatusInternalServerError)
	}))
	var releaseOnce sync.Once
	closeRelease := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(ts.Close)
	t.Cleanup(closeRelease)
	if _, err := database.Exec(`UPDATE security_crawler_sources SET update_enabled=1, url=?, format='html', next_update=NULL WHERE name='googlebot'`, ts.URL); err != nil {
		t.Fatal(err)
	}

	// When：下载挂起时关闭开关，放行后服务端持续 500，批次失败收尾。
	runDone := make(chan error, 1)
	go func() {
		runDone <- GetCrawlerUpdateManager().RunUpdate(t.Context(), taskengine.RunContext{
			Ctx: t.Context(), Trigger: "auto",
		})
	}()
	<-started
	if _, err := database.Exec(`UPDATE security_crawler_sources
		SET update_enabled=0, update_status='idle', message='已关闭自动更新', next_update=NULL, consecutive_failures=0, updated_at=datetime('now')
		WHERE name='googlebot'`); err != nil {
		t.Fatal(err)
	}
	closeRelease()
	runErr := <-runDone

	// Then：批次因抓取失败返回错误，但已关闭源行保持关闭态、不被写成 failed 或重新武装排程。
	if runErr == nil {
		t.Fatal("抓取失败应使本轮返回错误")
	}
	var enabled, failures int
	var status, message, nextUpdate string
	if err := database.QueryRow(`SELECT update_enabled, COALESCE(consecutive_failures,0), update_status, COALESCE(message,''), COALESCE(next_update,'')
		FROM security_crawler_sources WHERE name='googlebot'`).Scan(&enabled, &failures, &status, &message, &nextUpdate); err != nil {
		t.Fatal(err)
	}
	if enabled != 0 || status != "idle" || nextUpdate != "" || message != "已关闭自动更新" || failures != 0 {
		t.Errorf("抓取失败覆盖了关闭态: enabled=%d status=%q message=%q next=%q failures=%d",
			enabled, status, message, nextUpdate, failures)
	}
}
