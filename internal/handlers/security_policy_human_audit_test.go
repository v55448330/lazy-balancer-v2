package handlers

// 存量策略行 human_verify_ttl=0（阶段归零写入的旧值）在审计 delta 收集时
// 就地归一为 schema 默认——归一值必须取 db.DefaultHumanVerifyTTL 单源，
// 私抄字面量与常量漂移时会产生「人机验证有效期：15→30」类幽灵 delta
// （存量行从未有过那个旧值）。

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/db"
)

func TestUpdateSecurityPolicy_legacyZeroTTLDeltaUsesSchemaDefault(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	router := newSecurityLengthRouter(t)
	res, err := db.DB.Exec(`INSERT INTO security_policies (name, mode, policy_type, enabled, human_verify_ttl)
		VALUES ('遗留零值', 'blocking', 'stage1', 1, 0)`)
	if err != nil {
		t.Fatalf("seed legacy policy: %v", err)
	}
	id, _ := res.LastInsertId()

	// 请求携带 schema 默认值：存量 0 归一后与请求值相同 → 不得产生 delta。
	rec := putJSON(t, router, fmt.Sprintf("/security/policies/%d", id),
		map[string]any{"human_verify_ttl": db.DefaultHumanVerifyTTL})
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s, want 200", rec.Code, rec.Body.String())
	}

	var detail string
	if err := db.AuditDB.QueryRow(`SELECT detail FROM audit_log WHERE action='更新' AND resource='安全策略' ORDER BY id DESC LIMIT 1`).Scan(&detail); err != nil {
		t.Fatalf("read audit: %v", err)
	}
	if strings.Contains(detail, "人机验证有效期") {
		t.Fatalf("存量 0 值按 db.DefaultHumanVerifyTTL 归一后不得产生幽灵 delta: %s", detail)
	}
}
