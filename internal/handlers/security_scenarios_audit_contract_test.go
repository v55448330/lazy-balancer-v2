package handlers

import (
	"strings"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/services"
)

func TestScenarioApplyWritesReloadAuditAndRichDiffDetail(t *testing.T) {
	if err := db.InitializeAuditDB(t.TempDir()); err != nil {
		t.Fatalf("init audit db: %v", err)
	}
	env := newScenarioEndpointsEnv(t)

	// 第一次建立基线意图（Web 攻击防护默认关 -> 开，档位 standard）
	baseBody := `{"intent":{"enabled":{"webAttack":true},"level_overrides":{"webAttack":"standard"},"mode":"blocking"}}`
	rec1 := env.do(t, "PUT", "/security/scenarios/apply", baseBody)
	if rec1.Code != 200 {
		t.Fatalf("first apply status=%d body=%s", rec1.Code, rec1.Body.String())
	}

	// 第二次真实修改：强度档 standard -> strict（偏严）且打开敏感文件防护
	changeBody := `{"intent":{"enabled":{"webAttack":true,"sensitiveFiles":true},"level_overrides":{"webAttack":"strict"},"mode":"blocking"}}`
	rec2 := env.do(t, "PUT", "/security/scenarios/apply", changeBody)
	if rec2.Code != 200 {
		t.Fatalf("second apply status=%d body=%s", rec2.Code, rec2.Body.String())
	}
	if env.reloadCount() == 0 {
		t.Fatalf("expected caddy reload to be triggered on real apply")
	}

	// 断言 1：操作日志中有 Caddy 重载记录（resource = Caddy服务）
	var reloadRows int
	if err := envDBQueryRowScan(`SELECT COUNT(*) FROM audit_log WHERE action='重载' AND resource='Caddy服务'`, &reloadRows); err != nil {
		t.Fatalf("query reload audit: %v", err)
	}
	if reloadRows == 0 {
		t.Fatal("scenario apply triggered Caddy reload but wrote no '重载 / Caddy服务' audit record")
	}

	// 断言 2：最新一条「更新 / 场景防护」审计详情体现具体场景名与具体变更内容（不只是 op 计数）
	var detail, detailKey string
	if err := envDBQueryRowScan(`SELECT detail, COALESCE(detail_key,'') FROM audit_log WHERE action='更新' AND resource='场景防护' ORDER BY id DESC LIMIT 1`, &detail, &detailKey); err != nil {
		t.Fatalf("query scenario audit detail: %v", err)
	}
	if strings.Contains(detail, "策略更新") && !strings.Contains(detail, "Web") {
		t.Fatalf("audit detail still only has op counts: %s", detail)
	}
	if !strings.Contains(detail, "Web 攻击防护") {
		t.Fatalf("audit detail missing scenario Chinese name 'Web 攻击防护': %s", detail)
	}
	if detailKey == "" {
		t.Fatalf("audit detail_key must be non-empty for language-aware rendering")
	}
}

func envDBQueryRowScan(query string, dest ...any) error {
	return db.AuditDB.QueryRow(query).Scan(dest...)
}

func TestMaxBindingsPerRuleMatchesServicesConst(t *testing.T) {
	if maxBindingsPerRule != services.MaxSecurityBindingsPerRule {
		t.Fatalf("maxBindingsPerRule=%d != services.MaxSecurityBindingsPerRule=%d", maxBindingsPerRule, services.MaxSecurityBindingsPerRule)
	}
}
