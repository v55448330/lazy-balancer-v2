package services

// /config/validate 的 CLI 校验器不可用回退路径（真实 /load）：候选载荷是用户
// 原始 JSON——渲染器私有通道键（__lazy_balancer_ 前缀）不得进入生成错误/
// 证书快照消费面，也不得随校验载荷下发 Caddy；admin 4xx=配置被拒
// （ConfigRejectedError，handlers 据此稳定回 400），5xx=系统故障（保持 500
// 口径），传输失败同样不得伪装成「配置无效」。

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func newValidateFallbackService(t *testing.T, loadStatus int, loadBody string) (*CaddyService, func() string) {
	t.Helper()
	newClusterTestService(t)
	var mu sync.Mutex
	loads := ""
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/load" {
			body, _ := io.ReadAll(r.Body)
			mu.Lock()
			loads = string(body)
			mu.Unlock()
			w.WriteHeader(loadStatus)
			_, _ = w.Write([]byte(loadBody))
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)
	service := NewCaddyService(server.URL)
	return service, func() string {
		mu.Lock()
		defer mu.Unlock()
		return loads
	}
}

// 用户载荷携带渲染器私有通道键时不得短路校验（生成错误消费面只认渲染器
// 自产的候选），也不得把内部键 POST 给 Caddy。
func TestValidateConfig_stripsInternalKeysBeforeLoad(t *testing.T) {
	service, lastLoad := newValidateFallbackService(t, http.StatusOK, "")
	config := map[string]interface{}{
		"apps":                        map[string]interface{}{"http": map[string]interface{}{}},
		caddyConfigGenerationErrorKey: "注入的生成错误",
	}
	if err := service.ValidateConfig(config); err != nil {
		t.Fatalf("用户载荷携带内部键不得短路校验: %v", err)
	}
	load := lastLoad()
	if load == "" {
		t.Fatal("候选载荷必须真实 POST /load")
	}
	if strings.Contains(load, caddyInternalKeyPrefix) {
		t.Fatalf("/load 载荷泄漏内部键: %s", load)
	}
	if !strings.Contains(load, `"apps"`) {
		t.Fatalf("/load 载荷缺业务键: %s", load)
	}
}

func TestValidateConfig_admin400IsConfigRejected(t *testing.T) {
	service, _ := newValidateFallbackService(t, http.StatusBadRequest, "rejected by caddy")
	err := service.ValidateConfig(map[string]interface{}{"apps": map[string]interface{}{}})
	if !IsConfigRejected(err) {
		t.Fatalf("admin 400 必须包装为配置拒绝错误（handlers 据此回 400）: %v", err)
	}
}

func TestValidateConfig_admin500StaysSystemFailure(t *testing.T) {
	service, _ := newValidateFallbackService(t, http.StatusInternalServerError, "boom")
	err := service.ValidateConfig(map[string]interface{}{"apps": map[string]interface{}{}})
	if err == nil || IsConfigRejected(err) {
		t.Fatalf("admin 500 是系统故障不是配置拒绝: %v", err)
	}
}
