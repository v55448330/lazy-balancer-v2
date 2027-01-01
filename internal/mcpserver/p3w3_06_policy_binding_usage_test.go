package mcpserver

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

func p3w306BackendMaxBindings(t *testing.T) int {
	t.Helper()
	src, err := os.ReadFile("../handlers/security.go")
	if err != nil {
		t.Fatalf("read security.go: %v", err)
	}
	m := regexp.MustCompile(`maxBindingsPerRule\s*=\s*(\d+)`).FindSubmatch(src)
	if m == nil {
		t.Fatal("未找到 maxBindingsPerRule 声明")
	}
	n, err := strconv.Atoi(string(m[1]))
	if err != nil {
		t.Fatalf("maxBindingsPerRule 非整数: %v", err)
	}
	return n
}

// TestP3W306BindingLimitBackendSchemaControl 对照：后端常量与 MCP schema maxItems
// 当前一致为 16 条（>10），钉住真实上限来源。
func TestP3W306BindingLimitBackendSchemaControl(t *testing.T) {
	backend := p3w306BackendMaxBindings(t)
	if backend != 16 {
		t.Fatalf("后端 maxBindingsPerRule=%d, 当前真实契约为 16", backend)
	}
	m := regexp.MustCompile(`"maxItems":(\d+)`).FindStringSubmatch(setRuleSecurityPoliciesSchema)
	if m == nil {
		t.Fatal("setRuleSecurityPoliciesSchema 缺少 maxItems")
	}
	maxItems, _ := strconv.Atoi(m[1])
	if maxItems != backend {
		t.Fatalf("schema maxItems=%d 与后端上限 %d 不一致", maxItems, backend)
	}

	specs := ListToolSpecs()
	found := false
	for _, s := range specs {
		if s.Name != "set_rule_security_policies" {
			continue
		}
		found = true
		var shape struct {
			Properties map[string]struct {
				MaxItems *int `json:"maxItems"`
			} `json:"properties"`
		}
		if err := json.Unmarshal(s.InputSchema, &shape); err != nil {
			t.Fatalf("unmarshal schema: %v", err)
		}
		p := shape.Properties["policy_ids"]
		if p.MaxItems == nil || *p.MaxItems != backend {
			t.Fatalf("set_rule_security_policies policy_ids.maxItems 与后端 %d 不一致: %+v", backend, p.MaxItems)
		}
	}
	if !found {
		t.Fatal("ListToolSpecs 缺少 set_rule_security_policies")
	}
}

// TestP3W306BindingUsageStatesActualLimit 目标：两个绑定工具下发给 Agent 的 Usage 与组合描述
// 声明实际上限 16 条，且不残留「最多 10 条」与「超限改用同样限 16 工具」的死路指引。
func TestP3W306BindingUsageStatesActualLimit(t *testing.T) {
	backend := p3w306BackendMaxBindings(t)
	limitText := fmt.Sprintf("最多 %d 条", backend)

	specsByName := make(map[string]ToolSpec)
	for _, s := range ListToolSpecs() {
		specsByName[s.Name] = s
	}
	combinedByName := make(map[string]string)
	for _, sp := range tools {
		combinedByName[sp.name] = toolDescription(sp)
	}

	for _, name := range []string{"bind_security_policy", "set_rule_security_policies"} {
		spec, ok := specsByName[name]
		if !ok {
			t.Fatalf("ListToolSpecs 缺少工具 %s", name)
		}
		for _, pair := range []struct{ label, text string }{
			{"Usage", spec.Usage},
			{"Description", combinedByName[name]},
		} {
			if strings.Contains(pair.text, "最多 10 条") {
				t.Errorf("工具 %s 的 %s 仍宣称旧上限「最多 10 条」（实际上限 %d 条）：%s", name, pair.label, backend, pair.text)
			}
			if !strings.Contains(pair.text, limitText) {
				t.Errorf("工具 %s 的 %s 未声明实际上限「%s」：%s", name, pair.label, limitText, pair.text)
			}
			if strings.Contains(pair.text, "超限时请使用 set_rule_security_policies") {
				t.Errorf("工具 %s 的 %s 仍指引超限改用同样限 %d 条的 set_rule_security_policies：%s", name, pair.label, backend, pair.text)
			}
		}
	}
}
