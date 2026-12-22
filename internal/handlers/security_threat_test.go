package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/services"
	"lazy-balancer-v2/internal/taskengine"
)

// 威胁情报库管理面（v2.3.2 名单化重构）：列表+开关+手动更新+状态/日志端点。
func newThreatTestRouter(t *testing.T) *gin.Engine {
	t.Helper()
	initTaskEngineForTest(t) // V2：手动更新统一经引擎（端点内体改 te.Trigger）
	testHandlers := newBackupTestHandlers(t)
	services.ResetThreatUpdateManagerForTest()
	// 更新日志目录默认 /app/logs（容器路径）——测试指向临时目录；
	// 任务日志目录同址（单一数据源：更新日志端点读 tasks/threat.log，
	// tee 与端点须落在同一目录才能端到端可见——生产由 InitTaskEngine 注入）。
	threatLogDir := t.TempDir()
	taskengine.SetLogDir(threatLogDir)
	t.Cleanup(func() { taskengine.SetLogDir("") })
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.GET("/security/threat-lib", testHandlers.GetThreatLib)
	router.PUT("/security/threat-lib/:id/flags", testHandlers.UpdateThreatSourceFlags)
	router.POST("/security/threat-lib/update", testHandlers.StartThreatLibUpdate)
	router.PUT("/security/threat-lib/auto-update", testHandlers.UpdateThreatAutoUpdate)
	router.GET("/security/threat-lib/update/status", testHandlers.GetThreatLibUpdateStatus)
	router.GET("/security/threat-lib/update/logs", testHandlers.GetThreatLibUpdateLogs)
	return router
}

func TestThreatLib_getListsSourcesWithTotal(t *testing.T) {
	// Given
	router := newThreatTestRouter(t)
	if _, err := db.DB.Exec(`UPDATE security_threat_sources SET entry_count=100 WHERE name='ustc'`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`UPDATE security_threat_sources SET entry_count=25 WHERE name='et_compromised'`); err != nil {
		t.Fatal(err)
	}

	// When
	resp := httptest.NewRecorder()
	router.ServeHTTP(resp, httptest.NewRequest(http.MethodGet, "/security/threat-lib", nil))

	// Then
	if resp.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Data struct {
			Sources []struct {
				Name          string `json:"name"`
				DisplayName   string `json:"display_name"`
				NameKey       string `json:"name_key"`
				URL           string `json:"url"`
				UpdateEnabled bool   `json:"update_enabled"`
				EntryCount    int    `json:"entry_count"`
				Version       string `json:"version"`
				UpdateStatus  string `json:"update_status"`
				ListID        int    `json:"list_id"`
			} `json:"sources"`
			TotalEntries int `json:"total_entries"`
		} `json:"data"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if len(payload.Data.Sources) != len(db.ThreatSourceSeeds()) {
		t.Fatalf("sources=%d, want %d", len(payload.Data.Sources), len(db.ThreatSourceSeeds()))
	}
	if payload.Data.TotalEntries != 125 {
		t.Fatalf("total_entries=%d, want 125", payload.Data.TotalEntries)
	}
	wantKeys := map[string]string{
		"ustc":             "default_preset.sourceUstc",
		"firehol_l1":       "default_preset.sourceFirehol",
		"et_compromised":   "default_preset.sourceEt",
		"netapi_attackers": "default_preset.sourceNetapi",
	}
	for _, s := range payload.Data.Sources {
		if s.ListID == 0 {
			t.Fatalf("源 %s 的 list_id=0, want 内置名单行 id", s.Name)
		}
		if s.NameKey != wantKeys[s.Name] {
			t.Errorf("源 %s 的 name_key=%q, want %q（英文界面按码渲染展示名）", s.Name, s.NameKey, wantKeys[s.Name])
		}
	}
}

func TestThreatLib_listLookupFailureReturns500(t *testing.T) {
	// Given 源主表可读但内置名单表故障。
	router := newThreatTestRouter(t)
	if _, err := db.DB.Exec(`DROP TABLE security_ip_lists`); err != nil {
		t.Fatal(err)
	}

	// When/Then 名单 ID 解析必须 fail-visible，不得退化为 list_id=0 的 200。
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/security/threat-lib", nil))
	if response.Code != http.StatusInternalServerError || !strings.Contains(response.Body.String(), "读取内置名单失败") {
		t.Fatalf("status=%d body=%s, want list lookup 500", response.Code, response.Body.String())
	}
}

func TestThreatLib_excludesCrawlerAddressSources(t *testing.T) {
	// Given：历史合并形态在威胁源表残留爬虫地址库源行
	router := newThreatTestRouter(t)
	if _, err := db.DB.Exec(`INSERT INTO security_threat_sources (id,name,display_name,url,update_enabled,entry_count)
		VALUES (1039,'googlebot','Google 官方爬虫 IP','https://example.com/google.json',1,170)`); err != nil {
		t.Fatal(err)
	}

	// When
	resp := httptest.NewRecorder()
	router.ServeHTTP(resp, httptest.NewRequest(http.MethodGet, "/security/threat-lib", nil))

	// Then：威胁情报库管理面只暴露三个威胁源，爬虫地址库走独立端点
	if resp.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", resp.Code, resp.Body.String())
	}
	body := resp.Body.String()
	if strings.Contains(body, `"name":"googlebot"`) {
		t.Fatalf("威胁情报库响应混入爬虫地址库源: %s", body)
	}
	var payload struct {
		Data struct {
			Sources []struct {
				Name string `json:"name"`
			} `json:"sources"`
			TotalEntries int `json:"total_entries"`
		} `json:"data"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if len(payload.Data.Sources) != len(db.ThreatSourceSeeds()) || payload.Data.TotalEntries != 0 {
		t.Fatalf("威胁源数量/合计被爬虫源污染: sources=%d total=%d", len(payload.Data.Sources), payload.Data.TotalEntries)
	}
}

func TestThreatLib_usesThreatSystemListRegistry(t *testing.T) {
	original := db.ThreatSystemLists()
	extended := append([]db.ThreatSystemList{}, original...)
	extended = append(extended, db.ThreatSystemList{Source: "future_source", Name: "未来威胁名单"})
	restore := db.SetThreatSystemListsForTest(extended)
	t.Cleanup(restore)
	router := newThreatTestRouter(t)
	if _, err := db.DB.Exec(`INSERT INTO security_threat_sources (id,name,display_name,url,update_enabled,entry_count)
		VALUES (1040,'future_source','未来威胁源','https://example.com/future.txt',1,7)`); err != nil {
		t.Fatal(err)
	}
	resp := httptest.NewRecorder()
	router.ServeHTTP(resp, httptest.NewRequest(http.MethodGet, "/security/threat-lib", nil))
	if resp.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Data struct {
			Sources []struct {
				Name   string `json:"name"`
				ListID int    `json:"list_id"`
			} `json:"sources"`
			TotalEntries int `json:"total_entries"`
		} `json:"data"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if len(payload.Data.Sources) != len(extended) || payload.Data.TotalEntries != 7 {
		t.Fatalf("registry-driven sources=%d total=%d, want %d/7: %s", len(payload.Data.Sources), payload.Data.TotalEntries, len(extended), resp.Body.String())
	}
	last := payload.Data.Sources[len(payload.Data.Sources)-1]
	if last.Name != "future_source" || last.ListID == 0 {
		t.Fatalf("future registry source missing list link: %+v", last)
	}
}

func TestThreatLib_flagsOnlyToggleUpdateEnabled(t *testing.T) {
	// Given
	router := newThreatTestRouter(t)
	var id int
	var origURL string
	if err := db.DB.QueryRow(`SELECT id, url FROM security_threat_sources WHERE name='ustc'`).Scan(&id, &origURL); err != nil {
		t.Fatal(err)
	}
	// 关闭前留下失败态与未来排程槽：关闭必须清掉瞬时失败态与过期槽，
	// 否则列表继续显示「更新失败」，重新启用也无法武装首槽。
	if _, err := db.DB.Exec(`UPDATE security_threat_sources
		SET update_status='failed', message='下载或解析失败', next_update='2099-01-01 00:00:00', consecutive_failures=3
		WHERE id=?`, id); err != nil {
		t.Fatal(err)
	}

	// When：携带伪造 url/name（必须被忽略）
	body := `{"update_enabled":false,"url":"https://evil.example/x","name":"forged"}`
	req := httptest.NewRequest(http.MethodPut, "/security/threat-lib/"+strconv.Itoa(id)+"/flags", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp := httptest.NewRecorder()
	router.ServeHTTP(resp, req)

	// Then
	if resp.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", resp.Code, resp.Body.String())
	}
	var updateEnabled bool
	var url, name, status, message, nextUpdate string
	var failures int
	if err := db.DB.QueryRow(`SELECT update_enabled, url, name, update_status, message, COALESCE(next_update,''), consecutive_failures FROM security_threat_sources WHERE id=?`, id).
		Scan(&updateEnabled, &url, &name, &status, &message, &nextUpdate, &failures); err != nil {
		t.Fatal(err)
	}
	if updateEnabled {
		t.Fatal("开关未生效")
	}
	if url != origURL || name != "ustc" {
		t.Fatalf("伪造字段被写入: url=%q name=%q", url, name)
	}
	if status != "idle" {
		t.Errorf("关闭后 update_status=%q want idle（残留失败态会继续显示更新失败）", status)
	}
	if message != "已关闭自动更新" {
		t.Errorf("关闭后 message=%q want 已关闭自动更新", message)
	}
	if nextUpdate != "" {
		t.Errorf("关闭后 next_update=%q want 空（重新启用才能武装首槽）", nextUpdate)
	}
	if failures != 0 {
		t.Errorf("关闭后 consecutive_failures=%d want 0", failures)
	}

	// When：重新启用 → 关闭提示清除，开关恢复
	req = httptest.NewRequest(http.MethodPut, "/security/threat-lib/"+strconv.Itoa(id)+"/flags", strings.NewReader(`{"update_enabled":true}`))
	req.Header.Set("Content-Type", "application/json")
	resp = httptest.NewRecorder()
	router.ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("re-enable status=%d body=%s", resp.Code, resp.Body.String())
	}
	if err := db.DB.QueryRow(`SELECT update_enabled, message FROM security_threat_sources WHERE id=?`, id).
		Scan(&updateEnabled, &message); err != nil {
		t.Fatal(err)
	}
	if !updateEnabled || message != "" {
		t.Errorf("重新启用后 update_enabled=%v message=%q want true/空", updateEnabled, message)
	}
}

func TestThreatLib_updateAcceptedWithStatusAndLogs(t *testing.T) {
	restoreWaf := services.OverrideThreatWafDirForTest(t.TempDir())
	t.Cleanup(restoreWaf)
	// Given：源指向快速本地桩（避免真网下载）
	router := newThreatTestRouter(t)
	stub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("203.0.113.1\n"))
	}))
	t.Cleanup(stub.Close)
	if _, err := db.DB.Exec(`UPDATE security_threat_sources SET url=?`, stub.URL); err != nil {
		t.Fatal(err)
	}

	// When
	resp := httptest.NewRecorder()
	router.ServeHTTP(resp, httptest.NewRequest(http.MethodPost, "/security/threat-lib/update", nil))

	// Then：受理
	if resp.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s, want 200 受理", resp.Code, resp.Body.String())
	}
	// 等待任务收尾后断言三源行 success + 名单行有内容 + 状态/日志端点可读。
	// 四库合并为一个排程任务：运行行落在合并任务上（task_runs.task_id = security-library-update）。
	// V2 引擎化后为异步触发——等 task_runs 终态（而非 manager IsRunning，
	// 引擎未开跑时 IsRunning=false 会假放行）。
	deadline := time.Now().Add(10 * time.Second)
	var runStatus string
	for time.Now().Before(deadline) {
		_ = db.DB.QueryRow(`SELECT status FROM task_runs WHERE task_id=? ORDER BY id DESC LIMIT 1`, services.SecurityLibraryUpdateTaskID).Scan(&runStatus)
		if runStatus == "success" || runStatus == "failed" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if runStatus != "success" {
		t.Fatalf("引擎任务 10s 未成功收尾（task_runs.status=%q）", runStatus)
	}
	for _, name := range []string{"ustc", "firehol_l1", "et_compromised", "netapi_attackers"} {
		var status string
		var count int
		if err := db.DB.QueryRow(`SELECT update_status, entry_count FROM security_threat_sources WHERE name=?`, name).Scan(&status, &count); err != nil {
			t.Fatal(err)
		}
		if status != "success" || count != 1 {
			t.Fatalf("源 %s=(%s,%d), want (success,1)", name, status, count)
		}
	}
	// 状态端点
	statusResp := httptest.NewRecorder()
	router.ServeHTTP(statusResp, httptest.NewRequest(http.MethodGet, "/security/threat-lib/update/status", nil))
	if statusResp.Code != http.StatusOK || !strings.Contains(statusResp.Body.String(), `"outcome":"success"`) {
		t.Fatalf("status 端点: %d %s", statusResp.Code, statusResp.Body.String())
	}
	// 日志端点
	logsResp := httptest.NewRecorder()
	router.ServeHTTP(logsResp, httptest.NewRequest(http.MethodGet, "/security/threat-lib/update/logs", nil))
	body := logsResp.Body.String()
	if logsResp.Code != http.StatusOK || !strings.Contains(body, "ustc") {
		t.Fatalf("logs 端点: %d %s", logsResp.Code, body)
	}
}

func TestThreatLib_updateSlaveRejected403(t *testing.T) {
	// Given 从节点
	router := newThreatTestRouter(t)
	if _, err := db.DB.Exec(`UPDATE global_config SET is_master=0 WHERE id=1`); err != nil {
		t.Fatal(err)
	}

	// When
	resp := httptest.NewRecorder()
	router.ServeHTTP(resp, httptest.NewRequest(http.MethodPost, "/security/threat-lib/update", nil))

	// Then
	if resp.Code != http.StatusForbidden {
		t.Fatalf("status=%d, want 403", resp.Code)
	}
}

// 任务级总开关端点：写入 global_config.threat_auto_update 并经 GET 回读。
func TestThreatLib_autoUpdateMasterSwitch(t *testing.T) {
	router := newThreatTestRouter(t)

	// 默认开（迁移默认值）
	resp := httptest.NewRecorder()
	router.ServeHTTP(resp, httptest.NewRequest(http.MethodGet, "/security/threat-lib", nil))
	if !strings.Contains(resp.Body.String(), `"auto_update":true`) {
		t.Fatalf("默认应 auto_update=true: %s", resp.Body.String()[:200])
	}

	// 关闭 → 写库 + 回读 false
	req := httptest.NewRequest(http.MethodPut, "/security/threat-lib/auto-update", strings.NewReader(`{"auto_update":false}`))
	req.Header.Set("Content-Type", "application/json")
	resp = httptest.NewRecorder()
	router.ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", resp.Code, resp.Body.String())
	}
	resp = httptest.NewRecorder()
	router.ServeHTTP(resp, httptest.NewRequest(http.MethodGet, "/security/threat-lib", nil))
	if !strings.Contains(resp.Body.String(), `"auto_update":false`) {
		t.Fatalf("关闭后回读应 false: %s", resp.Body.String()[:200])
	}
}

// 威胁库自动更新总开关与逐源开关端点从节点一律 403（与
// UpdateCRSAutoUpdate 同口径 ——从节点状态行在集群同步段内，
// 本地写会被下次快照覆盖），且不得产生任何写。
func TestThreatLib_slaveGatesRejected403(t *testing.T) {
	// Given 从节点
	router := newThreatTestRouter(t)
	if _, err := db.DB.Exec(`UPDATE global_config SET is_master=0, threat_auto_update=1 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	put := func(path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPut, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		resp := httptest.NewRecorder()
		router.ServeHTTP(resp, req)
		return resp
	}

	// When/Then：任务级总开关 403 且文案为主节点专属
	resp := put("/security/threat-lib/auto-update", `{"auto_update":false}`)
	if resp.Code != http.StatusForbidden || !strings.Contains(resp.Body.String(), "该操作仅允许在主节点执行") {
		t.Fatalf("auto-update slave status=%d body=%s, want 403 主节点专属", resp.Code, resp.Body.String())
	}
	// 逐源开关 403
	resp = put("/security/threat-lib/1/flags", `{"update_enabled":false}`)
	if resp.Code != http.StatusForbidden || !strings.Contains(resp.Body.String(), "该操作仅允许在主节点执行") {
		t.Fatalf("flags slave status=%d body=%s, want 403 主节点专属", resp.Code, resp.Body.String())
	}
	// 从节点请求不得落任何写
	var autoUpdate bool
	if err := db.DB.QueryRow(`SELECT threat_auto_update FROM global_config WHERE id=1`).Scan(&autoUpdate); err != nil {
		t.Fatal(err)
	}
	if !autoUpdate {
		t.Fatal("从节点请求不得写入 threat_auto_update")
	}
}
