package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

// TestGetCurrentUserIncludesClientIP 钉死：GET /users/me 返回 data.client_ip（请求来源 IP），
// 供后台保护「允许地址」防自锁确认比对当前会话来源。
func TestGetCurrentUserIncludesClientIP(t *testing.T) {
	database := setupAuthTestDB(t)
	if _, err := database.Exec(`INSERT INTO users (username,password_hash,role,is_enabled) VALUES ('admin','x','admin',1)`); err != nil {
		t.Fatal(err)
	}
	gin.SetMode(gin.TestMode)
	h := &Handlers{}
	router := gin.New()
	router.GET("/users/me", func(c *gin.Context) {
		c.Set("user_id", 1)
		c.Next()
	}, h.GetCurrentUser)

	req := httptest.NewRequest(http.MethodGet, "/users/me", nil)
	req.RemoteAddr = "203.0.113.77:54321"
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
	}
	var body struct {
		Code int `json:"code"`
		Data struct {
			ClientIP string `json:"client_ip"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if body.Data.ClientIP != "203.0.113.77" {
		t.Fatalf("client_ip = %q, want 203.0.113.77", body.Data.ClientIP)
	}
}
