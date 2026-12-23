package handlers

// 节点上报端点的证据合并应答契约：
//   - 同一 (节点, 批次号) 的重发只并入一次（主端已合并但响应丢失后从节点重发，
//     不得把同一增量计两次——节点状态更新照常成功）；
//   - 主端合并前的瞬时失败（如自动封禁配置读取失败）不得以 200 假确认：
//     从节点见 200 即清缓冲，整批未合并证据会被静默丢弃；应以可重试的 503
//     应答让从节点保留本批，恢复后重发恰好计一次；
//   - 不同节点的同批次号互相独立（批次幂等按节点隔离）。

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/services"
)

func autobanAckTestReportBody(identity, batchID string, confirmed int) string {
	return `{"applied_version":3,"service_status":"ok","last_sync_at":"","last_sync_error":"","autoban_evidence":[{"identity":"` + identity + `","confirmed":` + itoaForHandlerTest(confirmed) + `,"suspicion":0,"earliest":"2026-12-20T11:59:30Z","batch_id":"` + batchID + `"}]}`
}

func itoaForHandlerTest(v int) string {
	if v == 0 {
		return "0"
	}
	digits := ""
	for v > 0 {
		digits = string(rune('0'+v%10)) + digits
		v /= 10
	}
	return digits
}

// newAutobanAckReportRouter 起一条只挂节点上报端点的路由：先建 handlers
// （装配 db.DB），再由用例种自动封禁状态与节点行（与既有夹具同序）。
// nodeID 经指针读取：同一 handlers 装配（同一库句柄）下可按请求切换认证节点。
func newAutobanAckReportRouter(t *testing.T, nodeID *int) func(string) *httptest.ResponseRecorder {
	t.Helper()
	h := newBackupTestHandlers(t)
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.POST("/cluster/nodes/report", func(c *gin.Context) {
		c.Set("cluster_node_id", *nodeID)
		h.ReportClusterNode(c)
	})
	return func(body string) *httptest.ResponseRecorder {
		t.Helper()
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/cluster/nodes/report", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		router.ServeHTTP(rec, req)
		return rec
	}
}

// Given 阈值 3，从节点上报 2 条确证（批次号 b-dup-1），主节点已合并但应答
// 丢失；从节点重发同一批（同批次号）。
// When 主节点第二次收到该批。
// Then 两次都应答 200（节点状态照常更新），但证据只并入一次（Count=2）；
// 同节点的新批次号照常并入。
func TestReportClusterNode_duplicateBatchMergedOnce(t *testing.T) {
	nodeID := 23
	post := newAutobanAckReportRouter(t, &nodeID)
	restore := services.AutobanInstallStateForTest("2026-12-20 12:00:00")
	t.Cleanup(restore)
	if err := services.AutobanSetConfigRawForTest(true, 3, 10, "1h", "blocked,logged", false); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`INSERT INTO nodes (id,name,ip_address,port,is_approved,cluster_token_hash) VALUES (23,'slave-dup','10.0.0.23',8000,1,'hash-dup')`); err != nil {
		t.Fatal(err)
	}
	body := autobanAckTestReportBody("45.33.32.63", "b-dup-1", 2)

	if rec := post(body); rec.Code != http.StatusOK {
		t.Fatalf("首次上报应 200, got %d body=%s", rec.Code, rec.Body.String())
	}
	if rec := post(body); rec.Code != http.StatusOK {
		t.Fatalf("重发同批的节点状态更新仍应 200, got %d body=%s", rec.Code, rec.Body.String())
	}
	if w := services.AutobanBucketForTest("45.33.32.63"); w == nil || w.Count != 2 {
		t.Fatalf("重发同批不得重复计数（应 Count=2）, got %+v", w)
	}

	if rec := post(autobanAckTestReportBody("45.33.32.63", "b-dup-2", 1)); rec.Code != http.StatusOK {
		t.Fatalf("新批次上报应 200, got %d", rec.Code)
	}
	if w := services.AutobanBucketForTest("45.33.32.63"); w == nil || w.Count != 3 {
		t.Fatalf("新批次必须照常并入（应 Count=3）, got %+v", w)
	}
}

// Given 主节点自动封禁配置读取出现瞬时失败（列值损坏 → Scan 失败），从节点
// 上报携带 3 条确证（批次号 b-cfgfail-1）。
// When 第一次上报（配置读失败）→ 恢复后重发同一批。
// Then 第一次应答可重试的 503（不得 200 假确认丢证据）且证据未入桶；恢复后
// 重发应答 200 且恰好计一次（Count=3）。
func TestReportClusterNode_configReadFailureRejectsAckThenRetryMergesOnce(t *testing.T) {
	nodeID := 25
	post := newAutobanAckReportRouter(t, &nodeID)
	restore := services.AutobanInstallStateForTest("2026-12-20 12:00:00")
	t.Cleanup(restore)
	if err := services.AutobanSetConfigRawForTest(true, 3, 10, "1h", "blocked,logged", false); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`INSERT INTO nodes (id,name,ip_address,port,is_approved,cluster_token_hash) VALUES (25,'slave-cfg','10.0.0.25',8000,1,'hash-cfg')`); err != nil {
		t.Fatal(err)
	}
	body := autobanAckTestReportBody("45.33.32.65", "b-cfgfail-1", 3)

	// 注入真实失败机制：autoban_threshold 列损坏为非数字文本 → 配置 SELECT
	// Scan 进 int 失败（GetAutobanConfig 返回错误）。节点上报路径（nodes 表）
	// 不受影响——正是「节点状态写入成功、合并前读配置失败」的形状。
	if _, err := db.DB.Exec(`UPDATE global_config SET autoban_threshold='boom' WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := db.DB.Exec(`UPDATE global_config SET autoban_threshold=3 WHERE id=1`); err != nil {
			t.Fatalf("restore autoban_threshold: %v", err)
		}
	})

	rec := post(body)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("配置读失败不得以 200 假确认丢弃整批证据（应 503 让从端保留重发）, got %d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		MessageKey string `json:"message_key"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode envelope: %v", err)
	}
	if envelope.MessageKey != "cluster.autobanEvidenceMergeUnavailable" {
		t.Fatalf("可重试拒绝必须携带稳定键, got %q", envelope.MessageKey)
	}
	if w := services.AutobanBucketForTest("45.33.32.65"); w != nil {
		t.Fatalf("配置读失败时证据不得入桶, got %+v", w)
	}

	// 故障恢复（复位注入的列值；cleanup 为兜底二次复位）。
	if _, err := db.DB.Exec(`UPDATE global_config SET autoban_threshold=3 WHERE id=1`); err != nil {
		t.Fatal(err)
	}

	// 恢复后从节点重发同一批：恰好计一次。
	if rec := post(body); rec.Code != http.StatusOK {
		t.Fatalf("恢复后重发应 200, got %d body=%s", rec.Code, rec.Body.String())
	}
	if w := services.AutobanBucketForTest("45.33.32.65"); w == nil || w.Count != 3 {
		t.Fatalf("恢复后重发必须恰好计一次（应 Count=3）, got %+v", w)
	}
}

// Given 两个不同从节点用同一批次号各上报 2 条同身份确证。
// When 主节点分别收到两份上报。
// Then 批次幂等按节点隔离：两批都并入（Count=4），不得互相误判为重发。
func TestReportClusterNode_sameBatchIdFromDifferentNodesMergesIndependently(t *testing.T) {
	nodeID := 26
	post := newAutobanAckReportRouter(t, &nodeID)
	restore := services.AutobanInstallStateForTest("2026-12-20 12:00:00")
	t.Cleanup(restore)
	if err := services.AutobanSetConfigRawForTest(true, 100000, 10, "1h", "blocked,logged", false); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`INSERT INTO nodes (id,name,ip_address,port,is_approved,cluster_token_hash) VALUES (26,'slave-a2','10.0.0.26',8000,1,'hash-a2')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`INSERT INTO nodes (id,name,ip_address,port,is_approved,cluster_token_hash) VALUES (27,'slave-b2','10.0.0.27',8000,1,'hash-b2')`); err != nil {
		t.Fatal(err)
	}
	body := autobanAckTestReportBody("45.33.32.66", "b-cross-node", 2)
	if rec := post(body); rec.Code != http.StatusOK {
		t.Fatalf("节点 26 上报应 200, got %d", rec.Code)
	}
	nodeID = 27
	if rec := post(body); rec.Code != http.StatusOK {
		t.Fatalf("节点 27 上报应 200, got %d", rec.Code)
	}
	if w := services.AutobanBucketForTest("45.33.32.66"); w == nil || w.Count != 4 {
		t.Fatalf("不同节点的同批次号必须独立并入（应 Count=4）, got %+v", w)
	}
}
