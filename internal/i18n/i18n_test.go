package i18n

import (
	"strings"
	"testing"
)

// 目录查词——命中返回中文母本；未登记的键原样返回（fail-visible，便于定位漏登记）。
// 后端没有语言参数：响应文案恒为中文母本，前端按 message_key 用自己的词条渲染。
func TestCatalogLookup(t *testing.T) {
	const key = "t.hello"
	Register(key, "你好")
	t.Cleanup(func() {
		mu.Lock()
		defer mu.Unlock()
		delete(catalog, key)
	})
	if got := T(key); got != "你好" {
		t.Errorf("T(%q)=%q, want 中文母本", key, got)
	}
	if got := T("t.missing"); got != "t.missing" {
		t.Errorf("未登记的键应回落 key 本身, got %q", got)
	}
}

// 重复 Register(同键)为 map 覆盖语义，单边编辑副本会静默分叉——该缺陷类由
// semantic_keys_test.go 的 TestCatalogKeys_areSemantic 以 AST 解析全部
// catalog_*.go（含 catalog_gen.go 与 catalog_manual.go）后按 seen map 计数钉住，
// 扫描面与解析强度均强于旧的「单文件前缀文本匹配」守卫，旧守卫属弱化冗余已删。

// 生成管线的转义回归:含双引号的词条在用户侧必须是裸引号,
// 不得出现反斜杠(双重转义会让用户看到 {\"all\": true})。
func TestCatalogQuotedEntriesRenderWithoutBackslashes(t *testing.T) {
	for _, key := range []string{"cert.batchIssuanceExplicitConfirmRequired", "cert.acmeEmailNotConfigured"} {
		got := T(key)
		if got == key {
			t.Errorf("%s 未登记", key)
		}
		if strings.Contains(got, `\`) {
			t.Errorf("T(%q)=%q 含反斜杠——词条被双重转义", key, got)
		}
	}
	if got := T("cert.batchIssuanceExplicitConfirmRequired"); !strings.Contains(got, `{"all": true}`) {
		t.Errorf("zh 词条应含裸引号 JSON 示例, got %q", got)
	}
}
