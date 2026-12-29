package handlers

import (
	"bytes"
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

func newCloudChannelTestRouter(h *Handlers, uid int64, role string) *gin.Engine {
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Set("user_id", uid)
		c.Set("role", role)
		c.Set("username", "tester")
		c.Next()
	})
	r.POST("/notification/channels", h.CreateNotificationChannel)
	r.PUT("/notification/channels/:id", h.UpdateNotificationChannel)
	r.GET("/notification/channels", h.ListNotificationChannels)
	return r
}

func cloudChannelCall(r http.Handler, method, path, body string) (int, map[string]any) {
	req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	res := httptest.NewRecorder()
	r.ServeHTTP(res, req)
	var m map[string]any
	_ = json.Unmarshal(res.Body.Bytes(), &m)
	return res.Code, m
}

func TestNotificationCloudChannel_ServiceGateTargetAndTemplates(t *testing.T) {
	// 启用云服务并写入 AgentToken（复用 setupLicenseTest 的 entitlement provider）。
	_, h, rec := setupLicenseTest(t)
	_, _ = db.DB.Exec(`INSERT INTO users (id,username,password_hash,role,is_enabled) VALUES (7,'u7','hash','user',1) ON CONFLICT(id) DO UPDATE SET role='user'`)

	// 未启用云服务 / 无凭据时创建 cloud 通道 -> 400 notify.cloudChannelRequiresService
	rNoCloud := newCloudChannelTestRouter(h, 7, "user")
	code, resp := cloudChannelCall(rNoCloud, http.MethodPost, "/notification/channels",
		`{"type":"cloud","name":"云端通知","target":"{\"scope\":\"tenant\"}"}`)
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 when cloud service off, got %d body=%v", code, resp)
	}
	bodyBytes, _ := json.Marshal(resp)
	if !strings.Contains(string(bodyBytes), "notify.cloudChannelRequiresService") {
		t.Fatalf("expected notify.cloudChannelRequiresService key: %s", bodyBytes)
	}

	rec.token = "tok-cloud-chan"
	if err := services.ConsentCloudOptIn(services.CloudConsentTextVersion, "zh-CN"); err != nil {
		t.Fatal(err)
	}

	rUser := newCloudChannelTestRouter(h, 7, "user")
	// 非管理员提交 url/token 键必须拒绝（防 SSRF 与凭据伪造）。
	code, _ = cloudChannelCall(rUser, http.MethodPost, "/notification/channels",
		`{"type":"cloud","name":"恶意","target":"{\"scope\":\"tenant\",\"url\":\"https://evil.example\"}"}`)
	if code != http.StatusBadRequest {
		t.Fatalf("cloud channel must reject extra url key, got %d", code)
	}
	code, _ = cloudChannelCall(rUser, http.MethodPost, "/notification/channels",
		`{"type":"cloud","name":"恶意","target":"{\"scope\":\"other\"}"}`)
	if code != http.StatusBadRequest {
		t.Fatalf("cloud channel must reject scope!=tenant, got %d", code)
	}

	// 合法创建：target 为空字符串或 {"scope":"tenant"} 均落库为规范 {"scope":"tenant"}。
	code, created := cloudChannelCall(rUser, http.MethodPost, "/notification/channels",
		`{"type":"cloud","name":"云端通知","target":"{\"scope\":\"tenant\"}","style_config":{}}`)
	if code != http.StatusOK {
		t.Fatalf("create cloud channel failed: %d %v", code, created)
	}
	id1 := int64(created["data"].(map[string]any)["id"].(float64))

	var storedTarget, storedStyle string
	if err := db.DB.QueryRow(`SELECT target, COALESCE(style_config,'{}') FROM notification_channels WHERE id=?`, id1).Scan(&storedTarget, &storedStyle); err != nil {
		t.Fatal(err)
	}
	var tm map[string]any
	if json.Unmarshal([]byte(storedTarget), &tm) != nil || tm["scope"] != "tenant" || len(tm) != 1 {
		t.Fatalf("stored target must be canonical {\"scope\":\"tenant\"}, got %s", storedTarget)
	}

	// 同一用户重复创建同 target：幂等复用返回 reused=true 同一 id。
	code, reused := cloudChannelCall(rUser, http.MethodPost, "/notification/channels",
		`{"type":"cloud","name":"云端通知2","target":"{\"scope\":\"tenant\"}"}`)
	if code != http.StatusOK || reused["data"].(map[string]any)["reused"] != true || int64(reused["data"].(map[string]any)["id"].(float64)) != id1 {
		t.Fatalf("expected idempotent reuse for same user cloud target: %d %v", code, reused)
	}

	// 另一个用户也可建自己的 cloud 通道（身份不跨用户排他）。
	_, _ = db.DB.Exec(`INSERT INTO users (id,username,password_hash,role,is_enabled) VALUES (8,'u8','hash','user',1)`)
	rUser2 := newCloudChannelTestRouter(h, 8, "user")
	code, second := cloudChannelCall(rUser2, http.MethodPost, "/notification/channels",
		`{"type":"cloud","name":"用户8云端","target":"{\"scope\":\"tenant\"}"}`)
	if code != http.StatusOK {
		t.Fatalf("second user cloud channel failed: %d %v", code, second)
	}

	// 非属主列表 target 不泄露脏内容且为合法 JSON。
	if got := maskChannelTarget("cloud", storedTarget); got != `{"scope":"tenant"}` {
		t.Fatalf("maskChannelTarget cloud = %q", got)
	}

	// style_config 空对象合法，content_template 若经 style_config 传入对 cloud 也不报类型错。
	if _, err := validateChannelStyle("cloud", json.RawMessage(`{}`)); err != nil {
		t.Fatalf("cloud empty style must pass: %v", err)
	}

	// 规则级模板校验：cloud ≤4000 字节允许，超出报 ruleTemplateTooLong。
	tpls := map[string]string{strconv.FormatInt(id1, 10): strings.Repeat("a", 4000)}
	if err := validateRuleChannelTemplates(db.DB, 7, tpls); err != nil {
		t.Fatalf("4000-byte cloud rule template should pass: %v", err)
	}
	tpls[strconv.FormatInt(id1, 10)] = strings.Repeat("a", 4001)
	if err := validateRuleChannelTemplates(db.DB, 7, tpls); err == nil || err.Error() != "notify.ruleTemplateTooLong" {
		t.Fatalf("4001-byte cloud rule template must fail with ruleTemplateTooLong, got %v", err)
	}
}
