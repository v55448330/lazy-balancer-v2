package handlers

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 目标：空 allow 生效集在渲染层是 fail-closed 全拒（403），守卫说明与测试提示不得再写成 fail-open/放行全部。
func TestP3W3_09_AllowGuardWordingMatchesFailClosed(t *testing.T) {
	raw, err := os.ReadFile("securityiplists_test.go")
	if err != nil {
		t.Fatalf("read securityiplists_test.go: %v", err)
	}
	text := string(raw)
	for _, stale := range []string{"fail-open 无兜底", "空（fail-open）", "生效集合为空=放行全部"} {
		if strings.Contains(text, stale) {
			t.Errorf("securityiplists_test.go 仍把空 allow 生效集描述为放行方向，含过期表述 %q（应为 fail-closed 全拒/403 拒绝）", stale)
		}
	}

	vuePath := filepath.Join("..", "..", "web", "src", "views", "security", "SecurityRules.vue")
	vueRaw, err := os.ReadFile(vuePath)
	if err != nil {
		t.Fatalf("read SecurityRules.vue: %v", err)
	}
	foundComment := false
	for _, line := range strings.Split(string(vueRaw), "\n") {
		if strings.Contains(line, "allow 模式策略引用的清空由后端守卫") {
			foundComment = true
			if strings.Contains(line, "fail-open") {
				t.Errorf("SecurityRules.vue allow 清空守卫注释误标方向为 fail-open：%s", strings.TrimSpace(line))
			}
		}
	}
	if !foundComment {
		t.Fatal("未找到 SecurityRules.vue 中 allow 清空守卫注释，锚点需同步维护")
	}
}

// 正常对照：既有 409 清空守卫行为本身保持生效（当前与修正后均应 PASS）。
func TestP3W3_09_AllowGuardStillBlocksClearing(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	router := newIPListRouter(t)
	id := seedIPListRow(t, "办公allow名单", `[{"value":"10.0.0.1","remark":""}]`)
	rec := postJSON(t, router, "/security/policies", policyPayloadAllow("allow策略", "[]", id))
	if rec.Code != http.StatusOK {
		t.Fatalf("seed policy status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = putJSON(t, router, fmt.Sprintf("/security/ip-lists/%d", id), map[string]any{"entries": "[]"})
	if rec.Code != http.StatusConflict {
		t.Fatalf("清空被 allow 策略引用的名单 status=%d, want 409", rec.Code)
	}
}
