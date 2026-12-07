package handlers

// 批量签发循环中途队列被并发暂停（配置导入/还原的暂停排空、停止签发任务、角色
// 翻转）时两个暂停出口的归因口径：暂停前已经失败的目标，其失败计数与明细不得
// 随「队列暂停」出口丢失——未暂停的部分成功出口带「N 个失败: 明细」，暂停出口
// 此前 409 不带 data、200 的 message 不带失败明细，审计都没有失败计数。

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/services"
)

// startIssueQueueWithoutDispatch 启动签发队列但不派发（入队任务停在 pending，
// 行为确定性）。
func startIssueQueueWithoutDispatch(t *testing.T) *services.CAQueueManager {
	t.Helper()
	services.ResetCAQueueManagerForTest()
	services.InitCAQueueManager(func() error { return nil }, t.TempDir())
	qm := services.GetCAQueueManager()
	qm.Start()
	t.Cleanup(services.ResetCAQueueManagerForTest)
	return qm
}

// waitIssueAuditDetail 等最近一条「触发签发 / 证书」审计明细落库。
func waitIssueAuditDetail(t *testing.T) string {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		var detail string
		err := db.AuditDB.QueryRow(`SELECT detail FROM audit_log WHERE action='触发签发' AND resource='证书' ORDER BY id DESC LIMIT 1`).Scan(&detail)
		if err == nil {
			return detail
		}
		if time.Now().After(deadline) {
			t.Fatalf("read issue audit detail: %v", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

type issueBatchOutcome struct {
	status  int
	body    string
	message string
	data    map[string]any
	audit   string
	order   []string
}

// runIssueBatch：三条目标 A（域名归一失败）/ B / C。
//   - deleteBeforeLock：快照后、取锁前删除该规则（正常路径的入队冲突：ErrCertRuleStateConflict）。
//   - pauseAfter：该规则走完入队接缝后把队列暂停（模拟并发的暂停排空），空串=不暂停（对照组）。
func runIssueBatch(t *testing.T, deleteBeforeLock, pauseAfter string) issueBatchOutcome {
	t.Helper()
	withIsolatedGlobal(t)
	h := newBackupTestHandlers(t)
	startIssueQueueWithoutDispatch(t)
	seedIssueRule(t, "lb_pause_a", "a.example,b.example,c.example") // >2 域名 → 域名归一失败
	seedIssueRule(t, "lb_pause_b", "b.example")
	seedIssueRule(t, "lb_pause_c", "c.example")

	var order []string
	rows, err := db.DB.Query("SELECT caddy_id, COALESCE(domain,'') FROM lb_rules WHERE enabled=1 AND " + enableTLSEnabledSQLPredicate + " AND tls_source='acme_dns' AND protocol='http' AND COALESCE(domain,'') != ''")
	if err != nil {
		t.Fatalf("snapshot query: %v", err)
	}
	for rows.Next() {
		var id, domain string
		if err := rows.Scan(&id, &domain); err != nil {
			t.Fatalf("scan snapshot: %v", err)
		}
		order = append(order, id)
	}
	rows.Close()

	if deleteBeforeLock != "" {
		oldHook := issueCertificateBatchSnapshotHook
		issueCertificateBatchSnapshotHook = func() {
			if _, err := db.DB.Exec("DELETE FROM lb_rules WHERE caddy_id=?", deleteBeforeLock); err != nil {
				t.Errorf("delete rule before lock: %v", err)
			}
		}
		t.Cleanup(func() { issueCertificateBatchSnapshotHook = oldHook })
	}
	oldSeam := createOrRequeueCertJob
	createOrRequeueCertJob = func(ruleID, domains string, caProviderID int, qm *services.CAQueueManager) (int, bool, error) {
		id, changed, err := oldSeam(ruleID, domains, caProviderID, qm)
		if ruleID == pauseAfter {
			qm.PauseAndDrain()
		}
		return id, changed, err
	}
	t.Cleanup(func() { createOrRequeueCertJob = oldSeam })

	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.POST("/certificates/issue", h.IssueCertificate)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/certificates/issue", strings.NewReader(`{"all":true}`))
	req.Header.Set("Content-Type", "application/json")
	done := make(chan struct{})
	go func() {
		router.ServeHTTP(rec, req)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(60 * time.Second):
		t.Fatal("批量签发请求 60s 未返回")
	}

	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode body %s: %v", rec.Body.String(), err)
	}
	message, _ := out["message"].(string)
	data, _ := out["data"].(map[string]any)
	return issueBatchOutcome{
		status: rec.Code, body: rec.Body.String(), message: message, data: data,
		audit: waitIssueAuditDetail(t), order: order,
	}
}

// failedDetailText 拼接响应 data.failed_detail（每个失败目标一条归因）。
func (o issueBatchOutcome) failedDetailText() string {
	raw, _ := o.data["failed_detail"].([]any)
	out := make([]string, 0, len(raw))
	for _, it := range raw {
		s, _ := it.(string)
		out = append(out, s)
	}
	return strings.Join(out, "\n")
}

func TestIssueCertificate_batchPausedMidBatchDisclosesFailedTargets(t *testing.T) {
	wantOrder := []string{"lb_pause_a", "lb_pause_b", "lb_pause_c"}

	t.Run("全部未入队_409 出口带失败计数与明细", func(t *testing.T) {
		// A 域名归一失败、B 入队冲突（规则被并发删除），随后队列暂停、C 未处理。
		r := runIssueBatch(t, "lb_pause_b", "lb_pause_b")
		if strings.Join(r.order, ",") != strings.Join(wantOrder, ",") {
			t.Fatalf("快照顺序前提不成立: %v, want %v", r.order, wantOrder)
		}
		if r.status != http.StatusConflict {
			t.Fatalf("status=%d, want 409（全部未入队的暂停出口）body=%s", r.status, r.body)
		}
		if !strings.Contains(r.message, "证书签发队列已暂停") {
			t.Fatalf("message=%q, want 队列暂停归因", r.message)
		}
		// Then 响应 data 带失败计数与明细（与部分成功出口的明细同口径）
		if r.data["failed"] != float64(2) {
			t.Fatalf("data.failed=%v, want 2（暂停前已失败的两个目标）data=%v", r.data["failed"], r.data)
		}
		details := r.failedDetailText()
		for _, want := range []string{"a.example,b.example,c.example(", "b.example("} {
			if !strings.Contains(details, want) {
				t.Fatalf("data.failed_detail=%q 缺 %q", details, want)
			}
		}
		// Then 审计带暂停归因与失败计数
		if !strings.Contains(r.audit, "证书签发队列已暂停") || !strings.Contains(r.audit, "失败 2 个") {
			t.Fatalf("audit=%q, want 队列暂停归因 + 失败 2 个", r.audit)
		}
	})

	t.Run("部分入队_200 出口 message 带失败明细", func(t *testing.T) {
		// A 域名归一失败、B 入队后队列暂停、C 未处理。
		r := runIssueBatch(t, "", "lb_pause_b")
		if strings.Join(r.order, ",") != strings.Join(wantOrder, ",") {
			t.Fatalf("快照顺序前提不成立: %v, want %v", r.order, wantOrder)
		}
		if r.status != http.StatusOK {
			t.Fatalf("status=%d, want 200（部分入队的暂停出口）body=%s", r.status, r.body)
		}
		if r.data["paused_mid_batch"] != true || r.data["failed"] != float64(1) || r.data["queued"] != float64(1) {
			t.Fatalf("data=%v, want paused_mid_batch=true failed=1 queued=1", r.data)
		}
		// Then 响应 message 带失败明细（与未暂停的部分成功出口同口径）
		if !strings.Contains(r.message, "证书签发队列被暂停，剩余目标未处理") {
			t.Fatalf("message=%q, want 暂停归因", r.message)
		}
		if !strings.Contains(r.message, "1 个失败: a.example,b.example,c.example(") {
			t.Fatalf("message=%q, want 「1 个失败: <明细>」", r.message)
		}
		// 响应 data 同样带明细（机器可读，与 409 出口对称）
		if details := r.failedDetailText(); !strings.Contains(details, "a.example,b.example,c.example(") {
			t.Fatalf("data.failed_detail=%q 缺失败明细", details)
		}
		// Then 审计带失败计数
		if !strings.Contains(r.audit, "证书签发队列被暂停") || !strings.Contains(r.audit, "失败 1 个") {
			t.Fatalf("audit=%q, want 暂停归因 + 失败 1 个", r.audit)
		}
	})

	t.Run("对照_未暂停的部分成功出口维持既有口径", func(t *testing.T) {
		r := runIssueBatch(t, "", "")
		if strings.Join(r.order, ",") != strings.Join(wantOrder, ",") {
			t.Fatalf("快照顺序前提不成立: %v, want %v", r.order, wantOrder)
		}
		if r.status != http.StatusOK {
			t.Fatalf("status=%d, want 200 body=%s", r.status, r.body)
		}
		if r.data["queued"] != float64(2) || r.data["failed"] != float64(1) {
			t.Fatalf("data=%v, want queued=2 failed=1", r.data)
		}
		if !strings.Contains(r.message, "个失败") || !strings.Contains(r.message, "a.example,b.example,c.example(") {
			t.Fatalf("对照组 message=%q 应带「N 个失败: 明细」", r.message)
		}
		if !strings.Contains(r.audit, "失败 1 个") {
			t.Fatalf("对照组 audit=%q 应带失败计数", r.audit)
		}
	})
}
