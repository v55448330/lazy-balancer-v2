package services

// 从节点审批并发配额契约：上限取自授权能力提供方（例如高上限授权到期降回社区版
// MaxSlaveNodes=1 后，库内遗留 0 台已批准 + 多台 pending 节点）。并发审批不同
// 待审批节点时，名额检查与批准写入必须不可分割：至多一台获批，其余因超上限拒绝；
// 串行边界同样保持「第 1 台成功、第 2 台返回 ErrClusterSlaveLimitReached」。

import (
	"context"
	"errors"
	"testing"
	"time"
)

func insertPendingSlaveForQuotaTest(t *testing.T, service *ClusterService, ip string, port int) int {
	t.Helper()
	res, err := service.db.Exec(`INSERT INTO nodes (name, mode, ip_address, port, protocol, status, is_approved, registration_secret) VALUES (?, 'slave', ?, ?, 'http', 'pending', 0, ?)`,
		"n-"+ip, ip, port, "reg-secret-"+ip)
	if err != nil {
		t.Fatalf("插入待审批从节点 %s: %v", ip, err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		t.Fatalf("读取新节点 ID: %v", err)
	}
	return int(id)
}

func approvedSlaveCountForQuotaTest(t *testing.T, service *ClusterService) int {
	t.Helper()
	var n int
	if err := service.db.QueryRow(`SELECT COUNT(*) FROM nodes WHERE COALESCE(mode,'slave')='slave' AND COALESCE(is_approved,0)=1`).Scan(&n); err != nil {
		t.Fatalf("统计已批准从节点: %v", err)
	}
	return n
}

// Given 授权提供方报告 MaxSlaveNodes=1（Pro 形态授权但上限 1），库内 0 台已批准、3 台 pending 从节点
// When 10 个并发审批请求同时批准不同 pending 节点（重复 3 次独立布置以放大交错窗口）
// Then 每次至多 1 台审批成功，库内已批准从节点数不超过 1，失败请求返回配额或状态域错误
func TestApproveNode_concurrentApprovalsRespectSlaveLimit(t *testing.T) {
	service, _ := newClusterTestService(t)
	useEntitlementSlaveLimit(t, 1)
	ctx := context.Background()
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)

	if got := ClusterSlaveNodeLimit(); got != 1 {
		t.Fatalf("授权提供方报告的从节点上限=%d，期望 1", got)
	}

	for trial := 1; trial <= 3; trial++ {
		if _, err := service.db.Exec(`DELETE FROM nodes`); err != nil {
			t.Fatalf("清理节点表: %v", err)
		}
		ids := []int{
			insertPendingSlaveForQuotaTest(t, service, "10.1.0.11", 8000),
			insertPendingSlaveForQuotaTest(t, service, "10.1.0.12", 8000),
			insertPendingSlaveForQuotaTest(t, service, "10.1.0.13", 8000),
		}

		const requests = 10
		start := make(chan struct{})
		errs := make([]error, requests)
		done := make(chan struct{}, requests)
		for i := range requests {
			go func(i int) {
				<-start
				errs[i] = service.ApproveNode(ctx, ids[i%len(ids)], now)
				done <- struct{}{}
			}(i)
		}
		close(start)
		for range requests {
			<-done
		}

		okCount := 0
		for _, err := range errs {
			if err == nil {
				okCount++
				continue
			}
			if !errors.Is(err, ErrClusterSlaveLimitReached) && !errors.Is(err, ErrNodeNotPending) {
				t.Fatalf("并发审批失败原因应为配额或节点状态域错误，实际 err=%v", err)
			}
		}
		dbApproved := approvedSlaveCountForQuotaTest(t, service)
		if okCount > 1 || dbApproved > 1 {
			t.Fatalf("第 %d 次并发布置：上限为 1，却有 %d 个审批返回成功、库内已批准从节点 %d 台（期望至多 1 台，其余因 ErrClusterSlaveLimitReached 拒绝）", trial, okCount, dbApproved)
		}
		if dbApproved != okCount {
			t.Fatalf("第 %d 次并发布置：成功返回数 %d 与库内已批准数 %d 不一致", trial, okCount, dbApproved)
		}
	}

	// 串行边界契约与并发结果一致：第 1 台成功，第 2 台明确因超上限拒绝且不落库。
	if _, err := service.db.Exec(`DELETE FROM nodes`); err != nil {
		t.Fatalf("清理节点表: %v", err)
	}
	firstID := insertPendingSlaveForQuotaTest(t, service, "10.1.0.21", 8000)
	secondID := insertPendingSlaveForQuotaTest(t, service, "10.1.0.22", 8000)
	if err := service.ApproveNode(ctx, firstID, now); err != nil {
		t.Fatalf("串行第 1 台审批应成功: %v", err)
	}
	if err := service.ApproveNode(ctx, secondID, now); !errors.Is(err, ErrClusterSlaveLimitReached) {
		t.Fatalf("串行第 2 台审批应返回 ErrClusterSlaveLimitReached，实际 %v", err)
	}
	var secondApproved int
	if err := service.db.QueryRow(`SELECT COALESCE(is_approved,0) FROM nodes WHERE id=?`, secondID).Scan(&secondApproved); err != nil || secondApproved != 0 {
		t.Fatalf("串行被拒绝的第 2 台不得落库批准: approved=%d err=%v", secondApproved, err)
	}
}
