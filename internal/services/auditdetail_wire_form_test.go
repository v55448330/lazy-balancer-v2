package services

import "testing"

// 嵌套段 / 段列表的落库形态契约：Params() 把它们编成 JSON **字符串**（不是对象 /
// 数组）——前端 auditDetail.ts 的 renderParam 与两侧对等夹具的 wire 形态用例都以此
// 为准。此前夹具把嵌套写成对象，两侧测试都不过真实 wire 形态而恒绿。
func TestAuditPart_Params_encodesNestedAsJSONString(t *testing.T) {
	// Given 嵌套段
	nested := AuditTextPart("audit.oidcLogin", AuditUserPart(12, "zhang"))
	// Then wire 形态=JSON 字符串
	got := nested.Params()
	if len(got) != 1 || got[0] != `{"k":"audit.userNamedPart","a":["12","zhang"]}` {
		t.Fatalf("嵌套段 wire 形态=%q", got)
	}

	// Given 段列表
	list := AuditTextPart("audit.oidcChangedFields", []AuditPart{AuditTextPart("audit.oidcClientSecretCleared")})
	// Then wire 形态=JSON 数组字符串
	got = list.Params()
	if len(got) != 1 || got[0] != `[{"k":"audit.oidcClientSecretCleared","a":[]}]` {
		t.Fatalf("段列表 wire 形态=%q", got)
	}

	// 回归形状：普通参数照常字符串化（不经 JSON）
	if got := AuditTextPart("audit.enabledBool", "true").Params(); len(got) != 1 || got[0] != "true" {
		t.Fatalf("普通参数 wire 形态=%q", got)
	}
}
