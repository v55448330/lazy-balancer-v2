package services

// 集群从节点数量上限：主节点恒为 1 不受限，从节点（nodes 表的行，含待审批）
// 达到上限后不能再新增——生成注册令牌、带令牌注册、审批三个环节同一计数。
// 既有节点重新注册（同 ip:port）不受限；移除节点后名额释放。

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"lazy-balancer-v2/internal/models"
)

// seedSlaveNode 直插一条节点行（status / is_approved 按参数）。
func seedSlaveNode(t *testing.T, database *sql.DB, ip string, port int, approved bool) {
	t.Helper()
	status := "pending"
	if approved {
		status = "approved"
	}
	if _, err := database.Exec(`INSERT INTO nodes (name, mode, ip_address, port, protocol, status, is_approved, registration_secret) VALUES (?, 'slave', ?, ?, 'http', ?, ?, 'secret-'+?)`, "n-"+ip, ip, port, status, approved, ip); err != nil {
		t.Fatalf("seed node %s: %v", ip, err)
	}
}

func TestClusterSlaveLimit_communityEditionAllowsOneSlave(t *testing.T) {
	if Edition != "community" {
		t.Fatalf("Edition=%q", Edition)
	}
	if got := ClusterSlaveNodeLimit(); got != 1 {
		t.Fatalf("从节点上限=%d，应为 1", got)
	}
}

func TestGenerateRegisterToken_rejectsWhenSlaveLimitReached(t *testing.T) {
	service, database := newClusterTestService(t)
	// 夹具放开上限后显式设回默认取值
	t.Cleanup(SetClusterSlaveNodeLimitForTest(1))
	if _, _, err := service.GenerateRegisterToken(context.Background(), 1, time.Now()); err != nil {
		t.Fatalf("没有从节点时应可生成令牌: %v", err)
	}
	seedSlaveNode(t, database, "10.1.0.11", 8000, false)
	if _, _, err := service.GenerateRegisterToken(context.Background(), 1, time.Now()); !errors.Is(err, ErrClusterSlaveLimitReached) {
		t.Fatalf("到上限（含待审批）应拒绝生成令牌，实际 err=%v", err)
	}
	// 移除节点后名额释放
	if _, err := database.Exec(`DELETE FROM nodes`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := service.GenerateRegisterToken(context.Background(), 1, time.Now()); err != nil {
		t.Fatalf("移除节点后应可生成令牌: %v", err)
	}
}

func TestRegisterNode_rejectsNewNodeAtLimitAndKeepsToken(t *testing.T) {
	service, database := newClusterTestService(t)
	// 夹具放开上限后显式设回默认取值
	t.Cleanup(SetClusterSlaveNodeLimitForTest(1))
	ctx := context.Background()
	now := time.Now()
	// 令牌在上限之前签出：消费端也必须拦
	t.Cleanup(SetClusterSlaveNodeLimitForTest(10))
	token, _, err := service.GenerateRegisterToken(ctx, 1, now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(SetClusterSlaveNodeLimitForTest(1))
	seedSlaveNode(t, database, "10.1.0.11", 8000, true)

	_, err = service.RegisterNode(ctx, models.ClusterRegisterRequest{Token: token, Name: "second", IPAddress: "10.1.0.12", Port: 8000}, "10.1.0.12", now)
	if !errors.Is(err, ErrClusterSlaveLimitReached) {
		t.Fatalf("到上限应拒绝新节点注册，实际 err=%v", err)
	}
	if _, err := service.RegisterNode(ctx, models.ClusterRegisterRequest{Token: token, Name: "second", IPAddress: "10.1.0.12", Port: 8000}, "10.1.0.12", now); errors.Is(err, ErrInvalidRegisterToken) {
		t.Fatalf("被上限拒绝的注册不得消费令牌: %v", err)
	}

	// 既有节点重新注册（同 ip:port）不受上限影响
	re, err := service.RegisterNode(ctx, models.ClusterRegisterRequest{Token: token, Name: "again", IPAddress: "10.1.0.11", Port: 8000}, "10.1.0.11", now)
	if err != nil {
		t.Fatalf("既有节点重新注册应放行: %v", err)
	}
	if re.OverwrittenNodeID == 0 {
		t.Fatalf("覆盖已批准节点应在响应里点名: %+v", re)
	}
}

func TestApproveNode_rejectsWhenApprovedSlavesAtLimit(t *testing.T) {
	service, database := newClusterTestService(t)
	// 夹具放开上限后显式设回默认取值
	t.Cleanup(SetClusterSlaveNodeLimitForTest(1))
	ctx := context.Background()
	// 老部署遗留：一个已批准 + 一个待审批
	seedSlaveNode(t, database, "10.1.0.11", 8000, true)
	seedSlaveNode(t, database, "10.1.0.12", 8000, false)
	var pendingID int
	if err := database.QueryRow(`SELECT id FROM nodes WHERE ip_address='10.1.0.12'`).Scan(&pendingID); err != nil {
		t.Fatal(err)
	}
	if err := service.ApproveNode(ctx, pendingID, time.Now()); !errors.Is(err, ErrClusterSlaveLimitReached) {
		t.Fatalf("已批准的从节点数到上限时不得再审批，实际 err=%v", err)
	}
	var approved int
	if err := database.QueryRow(`SELECT COALESCE(is_approved,0) FROM nodes WHERE id=?`, pendingID).Scan(&approved); err != nil || approved != 0 {
		t.Fatalf("被拒绝的审批不得落库: approved=%d err=%v", approved, err)
	}
	if _, err := database.Exec(`DELETE FROM nodes WHERE ip_address='10.1.0.11'`); err != nil {
		t.Fatal(err)
	}
	if err := service.ApproveNode(ctx, pendingID, time.Now()); err != nil {
		t.Fatalf("移除旧节点后应可审批: %v", err)
	}
}
