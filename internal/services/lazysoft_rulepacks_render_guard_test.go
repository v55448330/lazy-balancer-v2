package services

// 规则包渲染钩子的「库未装配则返回」守卫：db.GetDB() 的 *sql.DB 装进接口后
// 接口恒非 nil（typed nil），守卫必须以具体类型判空——否则授权已激活而库句柄
// 未装配的极早窗口会对 nil 句柄 QueryRow 直接 panic。

import (
	"testing"

	"lazy-balancer-v2/internal/db"
)

// Given 离线授权节点（已激活、无云端凭据：云服务可用性经「无凭据」分支成立，
// 不依赖任何库读），而库句柄尚未装配（极早窗口）。
// When 渲染钩子以 nil store 进入。Then 按注释返回空选择，不得 panic。
func TestPolicyRulePackIncludeLines_withoutAssembledStoreReturnsNoLines(t *testing.T) {
	setupIsolatedDB(t)
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{})

	previous := db.GetDB()
	db.SetDB(nil)
	t.Cleanup(func() { db.SetDB(previous) })

	lines, err := policyRulePackIncludeLines(1, "early-policy", nil)
	if err != nil {
		t.Fatalf("库未装配时应按注释返回空选择: lines=%v err=%v", lines, err)
	}
	if len(lines) != 0 {
		t.Fatalf("库未装配时不得发射任何规则包指令: %v", lines)
	}
}
