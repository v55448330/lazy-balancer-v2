package handlers

// OIDC 设置保存的读改写互斥：并发保存（两个管理员会话、直连 REST 客户端，或
// 同一页面里「表单保存」与「启停开关」）不得让后提交者以自己读到的旧基线整体
// 覆盖、把对方刚保存的字段静默回退。与同域 UpdateAdminTLS 同口径：读当前值 →
// 合并 → 写回 全程持 caddyOpMu。

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/entitlement"
)

// oidcGoroutineBlockedIn 报告当前是否有 goroutine 栈停在 marker 处。
func oidcGoroutineBlockedIn(marker string) bool {
	buf := make([]byte, 1<<20)
	n := runtime.Stack(buf, true)
	return strings.Contains(string(buf[:n]), marker)
}

func putOIDCConfigAsync(router *gin.Engine, body string) (*httptest.ResponseRecorder, <-chan struct{}) {
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		req := httptest.NewRequest(http.MethodPut, "/api/v1/settings/oidc", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		router.ServeHTTP(rec, req)
	}()
	return rec, done
}

func storedOIDCRaw(t *testing.T) string {
	t.Helper()
	var raw string
	if err := db.DB.QueryRow(`SELECT COALESCE(oidc_config,'') FROM global_config WHERE id=1`).Scan(&raw); err != nil {
		t.Fatalf("read oidc_config: %v", err)
	}
	return raw
}

// Given 请求 A 已读出基线、尚未写回（确定性停在写前必经的 provider 缓存锁上）。
// When 请求 B 并发保存另一个字段。Then B 必须等 A 的读改写完成后才提交（B 读到
// 的基线含 A 的修改），终态两处修改都在、双方均 200。
func TestOIDCSettingsUpdate_concurrentSavesSerializeReadWrite(t *testing.T) {
	router, _ := setupOIDCTest(t, nil)
	// 启用 + 显式不允许全体 + 一个允许组：未启用的保存会清空配置（约定），且
	// 「允许全体 + 限制」不能并存——基线必须是启用且带限制的合法形态。
	putOIDCConfig(t, router, `{"issuer":"https://sso.example.com","client_id":"c1","client_secret":"s","display_name":"old","enabled":true,"allow_all_users":false,"allowed_groups":["g1"]}`)

	oidcProvMu.Lock()
	locked := true
	defer func() {
		if locked {
			oidcProvMu.Unlock()
		}
	}()

	aResp, aDone := putOIDCConfigAsync(router, `{"issuer":"https://sso2.example.com"}`)
	blocked := false
	for i := 0; i < 800 && !blocked; i++ {
		if oidcGoroutineBlockedIn("handlers.oidcProviderInvalidate(") {
			blocked = true
			break
		}
		select {
		case <-aDone:
			t.Fatalf("A 在放行前已完成（seam 无效）: %s", aResp.Body.String())
		default:
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !blocked {
		t.Fatal("A 未停在「已读基线、未写回」处")
	}

	bResp, bDone := putOIDCConfigAsync(router, `{"display_name":"new-name"}`)
	select {
	case <-bDone:
		t.Fatalf("B 在 A 的读改写完成前就提交了（status=%d）——后提交者会以旧基线回退 A 的修改", bResp.Code)
	case <-time.After(300 * time.Millisecond):
	}

	oidcProvMu.Unlock()
	locked = false
	for _, w := range []struct {
		name string
		done <-chan struct{}
	}{{"A", aDone}, {"B", bDone}} {
		select {
		case <-w.done:
		case <-time.After(5 * time.Second):
			t.Fatalf("%s 放行后 5s 内未完成", w.name)
		}
	}
	if aResp.Code != http.StatusOK || bResp.Code != http.StatusOK {
		t.Fatalf("want both 200, got A=%d (%s) B=%d (%s)", aResp.Code, aResp.Body.String(), bResp.Code, bResp.Body.String())
	}
	final := storedOIDCRaw(t)
	if !strings.Contains(final, `"issuer":"https://sso2.example.com"`) || !strings.Contains(final, `"display_name":"new-name"`) {
		t.Fatalf("并发保存丢失更新：终态=%s（应同时含新 issuer 与新 display_name）", final)
	}
}

// Given 两个并发保存各改一个不同字段（无 seam 的自然并发）。When 同时提交多轮。
// Then 每轮终态都同时保留两处修改。
func TestOIDCSettingsUpdate_naturalConcurrentSavesNeverLoseUpdate(t *testing.T) {
	router, _ := setupOIDCTest(t, nil)
	// 本用例测并发合并而非权限门控：固定全功能测试 provider 并在结束时恢复原值，避免前序用例状态影响。
	oldEntitlement := entitlement.Current()
	entitlement.SetProvider(entitledEntitlementForTests{})
	t.Cleanup(func() { entitlement.SetProvider(oldEntitlement) })
	putOIDCConfig(t, router, `{"issuer":"https://sso.example.com","client_id":"c1","client_secret":"s","display_name":"base","enabled":true,"allow_all_users":false,"allowed_groups":["g1"]}`)
	baseline := storedOIDCRaw(t)
	const rounds = 40
	bodies := [2]string{`{"display_name":"A-wrote"}`, `{"allowed_groups":["g2"]}`}
	for i := range rounds {
		if _, err := db.DB.Exec(`UPDATE global_config SET oidc_config=? WHERE id=1`, baseline); err != nil {
			t.Fatalf("reset baseline: %v", err)
		}
		start := make(chan struct{})
		var wg sync.WaitGroup
		codes := make([]int, 2)
		for k := range 2 {
			wg.Add(1)
			go func(k int) {
				defer wg.Done()
				<-start
				req := httptest.NewRequest(http.MethodPut, "/api/v1/settings/oidc", strings.NewReader(bodies[k]))
				req.Header.Set("Content-Type", "application/json")
				rec := httptest.NewRecorder()
				router.ServeHTTP(rec, req)
				codes[k] = rec.Code
			}(k)
		}
		close(start)
		wg.Wait()
		var cfg struct {
			DisplayName   string   `json:"display_name"`
			AllowedGroups []string `json:"allowed_groups"`
		}
		if err := json.Unmarshal([]byte(storedOIDCRaw(t)), &cfg); err != nil {
			t.Fatalf("decode: %v", err)
		}
		if cfg.DisplayName != "A-wrote" || len(cfg.AllowedGroups) != 1 || cfg.AllowedGroups[0] != "g2" {
			t.Fatalf("第 %d 轮丢失更新：display_name=%q allowed_groups=%v codes=%v", i, cfg.DisplayName, cfg.AllowedGroups, codes)
		}
	}
}

// Given 另一个写者正持有配置写锁（在途的 PUT 读改写）。When DELETE /settings/oidc。
// Then 必须等锁释放后才执行——与 PUT 同一把锁；否则「PUT 读基线 → DELETE 清空 →
// PUT 写回合并值」会让删除被静默回退。放锁后正常完成。
func TestOIDCSettingsDelete_takesCaddyOpMu(t *testing.T) {
	router, h := setupOIDCTest(t, nil)
	putOIDCConfig(t, router, `{"issuer":"https://sso.example.com","client_id":"c1","client_secret":"s"}`)

	h.caddyOpMu.Lock()
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "/api/v1/settings/oidc", nil))
	}()
	select {
	case <-done:
		h.caddyOpMu.Unlock()
		t.Fatalf("DELETE 未取 caddyOpMu 就执行完（status=%d）——会与在途的 PUT 读改写交错", rec.Code)
	case <-time.After(150 * time.Millisecond):
	}
	h.caddyOpMu.Unlock()
	select {
	case <-done:
		if rec.Code != http.StatusOK {
			t.Fatalf("放锁后 status=%d body=%s, want 200", rec.Code, rec.Body.String())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("放锁后 DELETE 仍未完成")
	}
}
