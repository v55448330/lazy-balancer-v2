package mcpserver

// 自定义规则工具 schema 与后端条件校验同契约：conditions.items 的 target / operator 枚举、
// 来源 IP 条件的 ip_list_ids 字段、各类 target 允许的算子，都按 services 的校验映射对账。
// 此前 schema 是手抄的，后端加上「请求方法 / 来源 IP」条件后没同步——Agent 按 schema 建不出
// IP 条件规则，也不知道有这个能力。

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/services"
)

// schemaConditionItems 取工具 schema 里 conditions.items 的对象。
func schemaConditionItems(t *testing.T, schema string) map[string]any {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal([]byte(schema), &doc); err != nil {
		t.Fatalf("工具 schema 不是合法 JSON: %v", err)
	}
	node, ok := digSchema(doc, "properties", "conditions", "items")
	if !ok {
		t.Fatalf("工具 schema 里没有 properties.conditions.items")
	}
	return node
}

// digSchema 沿路径逐层取对象，任一层不是对象即认为不存在。
func digSchema(node map[string]any, path ...string) (map[string]any, bool) {
	for _, key := range path {
		next, ok := node[key].(map[string]any)
		if !ok {
			return nil, false
		}
		node = next
	}
	return node, true
}

// schemaEnum 取 schema 节点上的字符串枚举（路径的最后一段是 enum 字段名）。
func schemaEnum(node map[string]any, path ...string) []string {
	var current any = node
	for _, key := range path {
		obj, ok := current.(map[string]any)
		if !ok {
			return nil
		}
		current = obj[key]
	}
	raw, _ := current.([]any)
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		text, _ := item.(string)
		out = append(out, text)
	}
	return out
}

// operatorsAllowedFor 某个 target 在 schema 里允许的算子：命中 allOf 的 if 分支取 then，
// 否则取 else；没有分支约束时取基础 operator 枚举。
func operatorsAllowedFor(items map[string]any, target string) []string {
	rules, _ := items["allOf"].([]any)
	for _, rule := range rules {
		cond, _ := rule.(map[string]any)
		if branch, ok := digSchema(cond, "if", "properties", "target"); ok && slices.Contains(schemaEnum(branch, "enum"), target) {
			if then, ok := digSchema(cond, "then", "properties", "operator"); ok {
				return schemaEnum(then, "enum")
			}
			return nil
		}
		if _, ok := digSchema(cond, "if", "properties", "target"); ok {
			if elseBranch, ok := digSchema(cond, "else", "properties", "operator"); ok {
				return schemaEnum(elseBranch, "enum")
			}
			return nil
		}
	}
	return schemaEnum(items, "properties", "operator", "enum")
}

func TestCustomRuleSchema_matchesBackendConditionContract(t *testing.T) {
	enums := services.CustomRuleConditionOptions()
	allOperators := slices.Concat(enums.TextOperators, enums.SetOperators)
	slices.Sort(allOperators)
	for name, schema := range map[string]string{"create_custom_rule": createCustomRuleSchema, "update_custom_rule": updateCustomRuleSchema} {
		items := schemaConditionItems(t, schema)
		if got := schemaEnum(items, "properties", "target", "enum"); !slices.Equal(got, enums.Targets) {
			t.Errorf("%s：target 枚举=%v，后端校验允许=%v", name, got, enums.Targets)
		}
		if got := schemaEnum(items, "properties", "operator", "enum"); !slices.Equal(got, allOperators) {
			t.Errorf("%s：operator 枚举=%v，后端校验允许=%v", name, got, allOperators)
		}
		// 来源 IP 条件引用名单的字段
		listIDs, ok := digSchema(items, "properties", "ip_list_ids")
		if !ok || listIDs["type"] != "array" {
			t.Errorf("%s：缺 ip_list_ids（来源 IP 条件引用 IP 名单的 id 数组）: %v", name, items["properties"])
		} else if item, _ := digSchema(listIDs, "items"); item["type"] != "integer" {
			t.Errorf("%s：ip_list_ids 的元素应是整数 id: %v", name, listIDs)
		}
		// 各类 target 允许的算子与后端校验逐个对账
		for _, target := range enums.Targets {
			want := slices.Clone(enums.TextOperators)
			if slices.Contains(enums.SetTargets, target) {
				want = slices.Clone(enums.SetOperators)
			}
			slices.Sort(want)
			if got := operatorsAllowedFor(items, target); !slices.Equal(got, want) {
				t.Errorf("%s：target=%s 允许的算子=%v，后端校验允许=%v", name, target, got, want)
			}
		}
		// 直接填写不再是必填：来源 IP 条件可以只给名单引用
		for _, field := range []string{"pattern", "header_name", "negate"} {
			if _, ok := digSchema(items, "properties", field); !ok {
				t.Errorf("%s：缺 %s", name, field)
			}
		}
		// negate 取反开关：布尔、可选（缺省 false=存量规则行为不变）
		if negate, ok := digSchema(items, "properties", "negate"); !ok || negate["type"] != "boolean" {
			t.Errorf("%s：negate 应登记为 boolean（条件取反开关）: %v", name, items["properties"])
		}
		if required, _ := items["required"].([]any); slices.Contains(required, "pattern") {
			t.Errorf("%s：pattern 仍在 required 里——只给 ip_list_ids 的来源 IP 条件会被 schema 挡住", name)
		}
	}
}

// 工具描述同步点名两类新条件：面板的 MCP 文档读的就是这份描述。
func TestCustomRuleToolUsage_mentionsNewConditions(t *testing.T) {
	for _, name := range []string{"create_custom_rule", "update_custom_rule"} {
		usage := toolUsage[name]
		for _, want := range []string{"请求方法", "来源 IP"} {
			if !strings.Contains(usage, want) {
				t.Errorf("%s 的工具描述没有点名「%s」: %q", name, want, usage)
			}
		}
	}
}
