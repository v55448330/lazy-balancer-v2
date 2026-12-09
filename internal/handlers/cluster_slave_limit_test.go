package handlers

// 集群从节点上限的接口层：三个入口到上限统一回 409 + 稳定键（带上限参数），
// 集群状态下发上限供前端禁用入口。

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/services"
)

type slaveLimitResponse struct {
	Code       int    `json:"code"`
	MessageKey string `json:"message_key"`
	Message    string `json:"message"`
	Data       struct {
		Token      string `json:"token"`
		SlaveLimit int    `json:"slave_limit"`
	} `json:"data"`
}

func callSlaveLimit(t *testing.T, h *Handlers, method, path, body string, handler gin.HandlerFunc, params map[string]string) slaveLimitResponse {
	t.Helper()
	rec := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(rec)
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	ctx.Request = req
	for k, v := range params {
		ctx.Params = append(ctx.Params, gin.Param{Key: k, Value: v})
	}
	handler(ctx)
	var out slaveLimitResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	out.Code = rec.Code
	return out
}

func seedSlaveLimitNode(t *testing.T, ip string, approved bool) int {
	t.Helper()
	status := "pending"
	if approved {
		status = "approved"
	}
	res, err := db.DB.Exec(`INSERT INTO nodes (name, mode, ip_address, port, protocol, status, is_approved, registration_secret) VALUES (?, 'slave', ?, 8000, 'http', ?, ?, 'secret')`, "n-"+ip, ip, status, approved)
	if err != nil {
		t.Fatalf("seed node: %v", err)
	}
	id, _ := res.LastInsertId()
	return int(id)
}

func TestClusterSlaveLimit_generateTokenReturns409WithKey(t *testing.T) {
	h := newBackupTestHandlers(t)
	t.Cleanup(services.SetClusterSlaveNodeLimitForTest(1))
	seedSlaveLimitNode(t, "10.1.0.11", false)
	out := callSlaveLimit(t, h, http.MethodPost, "/cluster/register-tokens", "", h.GenerateClusterRegisterToken, nil)
	if out.Code != http.StatusConflict || out.MessageKey != "cluster.slaveLimitReached" || !strings.Contains(out.Message, "1") {
		t.Fatalf("到上限应 409 稳定键: status=%d key=%q msg=%q", out.Code, out.MessageKey, out.Message)
	}
}

func TestClusterSlaveLimit_registerAndApproveReturn409(t *testing.T) {
	h := newBackupTestHandlers(t)
	// 令牌在上限之前签出
	t.Cleanup(services.SetClusterSlaveNodeLimitForTest(10))
	token := callSlaveLimit(t, h, http.MethodPost, "/cluster/register-tokens", "", h.GenerateClusterRegisterToken, nil)
	if token.Code != http.StatusOK || token.Data.Token == "" {
		t.Fatalf("生成令牌: status=%d body-token=%q", token.Code, token.Data.Token)
	}
	t.Cleanup(services.SetClusterSlaveNodeLimitForTest(1))
	seedSlaveLimitNode(t, "10.1.0.11", true)

	body := `{"token":"` + token.Data.Token + `","name":"second","ip_address":"10.1.0.12","port":8000}`
	out := callSlaveLimit(t, h, http.MethodPost, "/cluster/register", body, h.RegisterClusterNode, nil)
	if out.Code != http.StatusConflict || out.MessageKey != "cluster.slaveLimitReached" {
		t.Fatalf("新节点注册到上限应 409 稳定键: status=%d key=%q msg=%q", out.Code, out.MessageKey, out.Message)
	}
	var count int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM nodes`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("被拒绝的注册不得落库: count=%d err=%v", count, err)
	}

	pending := seedSlaveLimitNode(t, "10.1.0.13", false)
	out = callSlaveLimit(t, h, http.MethodPost, "/cluster/nodes/999999/approve", "", h.ApproveClusterNode, map[string]string{"id": strconv.Itoa(pending)})
	if out.Code != http.StatusConflict || out.MessageKey != "cluster.slaveLimitReached" {
		t.Fatalf("审批到上限应 409 稳定键: status=%d key=%q msg=%q", out.Code, out.MessageKey, out.Message)
	}
}

func TestClusterSlaveLimit_statusExposesLimit(t *testing.T) {
	h := newBackupTestHandlers(t)
	t.Cleanup(services.SetClusterSlaveNodeLimitForTest(1))
	out := callSlaveLimit(t, h, http.MethodGet, "/cluster/status", "", h.GetClusterStatus, nil)
	if out.Code != http.StatusOK || out.Data.SlaveLimit != 1 {
		t.Fatalf("集群状态应下发 slave_limit: status=%d limit=%d", out.Code, out.Data.SlaveLimit)
	}
}
