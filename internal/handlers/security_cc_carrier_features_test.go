package handlers

// CC 检测载体判据单源（models.CCDetectCarrierOn）的三面真值表：G2 特征、
// 类型推断与策略测试选项摘要位必须与渲染载体同门——lb_human 只在
// human_verify_mode 非 off 时发射，cc_detect_enabled=true 而 human_verify_mode=off
// 的矛盾形态（仅 API/导入/带外可造）不得再宣称「CC 防护」。
// 真值表（cc_detect_enabled × human_verify_mode）：
//
//	cc=T human=off  → 三面均 false（本批修复；旧码宣称 CC）
//	cc=T human=auto → 三面均 true
//	cc=F human=force → G2/摘要 true（人机验证本身即阶段 2 能力），推断含阶段 2
//	cc=F human=off   → 三面均 false

import (
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
)

func carrierRow(cc bool, humanMode string) *models.SecurityPolicy {
	return &models.SecurityPolicy{CCDetectEnabled: cc, HumanVerifyMode: humanMode}
}

func TestPolicyTypeFeatures_g2RequiresHumanCarrier(t *testing.T) {
	cases := []struct {
		cc    bool
		human string
		want  bool
	}{
		{true, "off", false},
		{true, "auto", true},
		{true, "force", true},
		{false, "force", true},
		{false, "off", false},
	}
	for _, c := range cases {
		if got := models.PolicyTypeFeatures(carrierRow(c.cc, c.human)).G2; got != c.want {
			t.Fatalf("cc=%v human=%s: G2=%v, want %v（无 lb_human 载体的 CC 检测不得构成阶段 2 能力）", c.cc, c.human, got, c.want)
		}
	}
}

func TestInferPolicyType_ccStageRequiresHumanCarrier(t *testing.T) {
	if got := models.InferPolicyType(carrierRow(true, "off")); got == models.PolicyTypeStage2 {
		t.Fatalf("cc=T human=off 推断不得落阶段 2（无载体，got %s）", got)
	}
	if got := models.InferPolicyType(carrierRow(true, "auto")); got != models.PolicyTypeStage2 {
		t.Fatalf("cc=T human=auto 推断应落阶段 2, got %s", got)
	}
	if got := models.InferPolicyType(carrierRow(false, "force")); got != models.PolicyTypeStage2 {
		t.Fatalf("cc=F human=force 推断应落阶段 2（人机验证即阶段 2 能力）, got %s", got)
	}
}

func TestPolicyForSiteTestOptions_ccSummaryRequiresHumanCarrier(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.DB.Exec(q, args...); err != nil {
			t.Fatalf("seed %s: %v", q[:40], err)
		}
	}
	exec(`INSERT INTO security_policies (id,name,mode,policy_type,enabled,cc_detect_enabled,human_verify_mode) VALUES (21,'矛盾形态','off','stage2',1,1,'off')`)
	exec(`INSERT INTO security_policies (id,name,mode,policy_type,enabled,cc_detect_enabled,human_verify_mode) VALUES (22,'带载体','off','stage2',1,1,'auto')`)
	exec(`INSERT INTO security_policies (id,name,mode,policy_type,enabled,cc_detect_enabled,human_verify_mode) VALUES (23,'仅人机','off','stage2',1,0,'force')`)

	if p := policyForSiteTestOptions(21); p == nil || p.CC {
		t.Fatalf("矛盾形态（cc=1 human=off）摘要位不得点 CC: %+v", p)
	}
	if p := policyForSiteTestOptions(22); p == nil || !p.CC {
		t.Fatalf("带载体（cc=1 human=auto）摘要位应点 CC: %+v", p)
	}
	if p := policyForSiteTestOptions(23); p == nil || !p.CC {
		t.Fatalf("仅人机验证（human=force）摘要位应点 CC: %+v", p)
	}
}
