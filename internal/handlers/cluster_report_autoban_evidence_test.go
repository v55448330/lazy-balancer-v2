package handlers

// 节点上报端点的自动封禁证据合并钉测（2026-12-20 用户裁定：从节点不判定，
// 把本地事件作为证据随节点上报上送，主节点合并主从两侧证据后判定）。
//
// 两条契约：
//   - 带 autoban_evidence 的上报走通成功分支：应答 200，且证据并入主节点计数桶；
//   - 证据是上报的附带动作：即使条目全部畸形（被合并函数逐条丢弃），节点状态
//     上报本身仍须 200——否则从节点会被误判离线。

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/services"
)

// reportNodeRouter 起一条只挂节点上报端点的路由，cluster_node_id 由测试钉扎
// （已认证从节点的身份；令牌校验由 clusterTokenAuth 承担，不在本测试范围）。
func reportNodeRouter(t *testing.T, nodeID int) func(body string) *httptest.ResponseRecorder {
	t.Helper()
	h := newBackupTestHandlers(t)
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.POST("/cluster/nodes/report", func(c *gin.Context) {
		c.Set("cluster_node_id", nodeID)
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

// Given 主节点自动封禁已启用（阈值 3），库里有一个已登记的从节点。
// When 从节点上报携带 3 条确证证据。
// Then 应答 200（节点状态照常更新），且主节点对应身份的桶 Count=3、Reached=true。
func TestReportClusterNode_mergesAutobanEvidenceIntoMasterBuckets(t *testing.T) {
	post := reportNodeRouter(t, 21) // 先建 handlers（装配 db.DB），再种自动封禁状态
	restore := services.AutobanInstallStateForTest("2026-12-20 12:00:00")
	t.Cleanup(restore)
	if err := services.AutobanSetConfigRawForTest(true, 3, 10, "1h", "blocked,logged", false); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`INSERT INTO nodes (id,name,ip_address,port,is_approved,cluster_token_hash) VALUES (21,'slave-a','10.0.0.21',8000,1,'hash-a')`); err != nil {
		t.Fatal(err)
	}
	// 主节点时钟钉在 12:00:00；证据时间落在它的 10 分钟窗口内。
	earliest := "2026-12-20T11:59:30Z"

	rec := post(`{"applied_version":3,"service_status":"ok","last_sync_at":"","last_sync_error":"","autoban_evidence":[{"identity":"45.33.32.60","confirmed":3,"suspicion":0,"earliest":"` + earliest + `"}]}`)

	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s, want 200", rec.Code, rec.Body.String())
	}
	if w := services.AutobanBucketForTest("45.33.32.60"); w == nil || w.Count != 3 || !w.Reached {
		t.Fatalf("上报成功后主节点桶应 Count=3 Reached=true, got %+v", w)
	}
}

// Given 同上。
// When 从节点上报里的证据全部畸形（负数 / 空身份 / 非法时间）。
// Then 应答仍为 200：证据条目级问题不得让节点状态上报失败。
func TestReportClusterNode_malformedEvidenceDoesNotFailTheReport(t *testing.T) {
	post := reportNodeRouter(t, 22) // 先建 handlers（装配 db.DB），再种自动封禁状态
	restore := services.AutobanInstallStateForTest("2026-12-20 12:00:00")
	t.Cleanup(restore)
	if err := services.AutobanSetConfigRawForTest(true, 3, 10, "1h", "blocked,logged", false); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`INSERT INTO nodes (id,name,ip_address,port,is_approved,cluster_token_hash) VALUES (22,'slave-b','10.0.0.22',8000,1,'hash-b')`); err != nil {
		t.Fatal(err)
	}

	rec := post(`{"applied_version":3,"service_status":"ok","last_sync_at":"","last_sync_error":"","autoban_evidence":[{"identity":"45.33.32.61","confirmed":-3,"suspicion":0,"earliest":"2026-12-20T12:00:00Z"},{"identity":"","confirmed":1,"suspicion":0,"earliest":"2026-12-20T12:00:00Z"},{"identity":"45.33.32.62","confirmed":1,"suspicion":0,"earliest":"not-a-time"}]}`)

	if rec.Code != http.StatusOK {
		t.Fatalf("畸形证据不得让节点上报失败：status=%d body=%s, want 200", rec.Code, rec.Body.String())
	}
	for _, ip := range []string{"45.33.32.61", "45.33.32.62"} {
		if w := services.AutobanBucketForTest(ip); w != nil {
			t.Fatalf("畸形证据不得入桶 %s, got %+v", ip, w)
		}
	}
}
