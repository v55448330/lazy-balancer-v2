package handlers

// CC 检测载体归一的写侧契约：lb_human 只在 human_verify_mode 非 off 时发射
//（buildHumanHandler 对 off 返 nil），cc_detect_enabled=true 而 human_verify_mode=off
// 的组合（仅 API/MCP/导入可造；UI 表单恒成对归一）在渲染层静默失效——
// 「宣称防护、零强制」。写侧与 UI 同口径收敛为一致形态：终态 human off 的
// 策略不得落 cc_detect_enabled=1。真值表（终态 CC × 终态 human）：
//
//	cc=T human=off → 归一为 cc=F（本批修复；旧码恒落 cc=T=静默失效）
//	cc=T human=on  → cc=T 保留（回归形状）
//	cc=F human=off → cc=F（回归形状）
//	cc=F human=on  → cc=F（回归形状）

import (
	"net/http"
	"testing"

	"lazy-balancer-v2/internal/db"
)

func ccCarrierRow(t *testing.T, id int64) (humanMode string, ccEnabled int) {
	t.Helper()
	if err := db.DB.QueryRow(`SELECT COALESCE(human_verify_mode,''), cc_detect_enabled FROM security_policies WHERE id=?`, id).
		Scan(&humanMode, &ccEnabled); err != nil {
		t.Fatalf("read policy row: %v", err)
	}
	return humanMode, ccEnabled
}

func TestCreateSecurityPolicy_ccWithoutHumanCarrierNormalizesOff(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	router := newResponseHeadersPolicyRouter(t)

	// 终态 cc=T + human=off（创建即矛盾形态）→ 归一 cc=F
	id := createPolicyID(t, router, map[string]any{
		"name": "cc-no-carrier", "policy_type": "stage2", "enabled": true,
		"human_verify_mode": "off", "cc_detect_enabled": true, "cc_trigger_action": "challenge",
	})
	if humanMode, ccEnabled := ccCarrierRow(t, id); humanMode != "off" || ccEnabled != 0 {
		t.Fatalf("human=%s cc=%d, want off/0（human off 无 lb_human 载体，不得落 cc=T）", humanMode, ccEnabled)
	}

	// 回归形状：cc=T + human=force → 保留 cc=T
	keptID := createPolicyID(t, router, map[string]any{
		"name": "cc-with-carrier", "policy_type": "stage2", "enabled": true,
		"human_verify_mode": "force", "cc_detect_enabled": true, "cc_trigger_action": "challenge",
	})
	if humanMode, ccEnabled := ccCarrierRow(t, keptID); humanMode != "force" || ccEnabled != 1 {
		t.Fatalf("human=%s cc=%d, want force/1（有载体的 CC 检测不得被误归一）", humanMode, ccEnabled)
	}
}

func TestUpdateSecurityPolicy_ccWithoutHumanCarrierNormalizesOff(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	router := newResponseHeadersPolicyRouter(t)
	id := createPolicyID(t, router, map[string]any{
		"name": "cc-update-base", "policy_type": "stage2", "enabled": true,
		"human_verify_mode": "force", "cc_detect_enabled": true, "cc_trigger_action": "challenge",
	})

	// 关键形态：cc 指针缺省（=保留现值 1）+ human 改 off → 载体消失，cc 必须随写归一
	updated := putJSON(t, router, policyPath(id), map[string]any{"human_verify_mode": "off"})
	if updated.Code != http.StatusOK {
		t.Fatalf("update status=%d body=%s", updated.Code, updated.Body.String())
	}
	if humanMode, ccEnabled := ccCarrierRow(t, id); humanMode != "off" || ccEnabled != 0 {
		t.Fatalf("human=%s cc=%d, want off/0（终态载体消失时保留 cc 指针不得让 CC 静默失效落库）", humanMode, ccEnabled)
	}

	// 回归形状：human 保持 on + 显式 cc=T → cc=T 落库
	reEnable := putJSON(t, router, policyPath(id), map[string]any{"human_verify_mode": "auto", "cc_detect_enabled": true})
	if reEnable.Code != http.StatusOK {
		t.Fatalf("re-enable status=%d body=%s", reEnable.Code, reEnable.Body.String())
	}
	if humanMode, ccEnabled := ccCarrierRow(t, id); humanMode != "auto" || ccEnabled != 1 {
		t.Fatalf("human=%s cc=%d, want auto/1（有载体的 CC 检测不得被误归一）", humanMode, ccEnabled)
	}
}
