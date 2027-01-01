package mcpserver

import (
	"testing"
)

func upstreamWeightSchema(t *testing.T, tool, schema string, path bool) map[string]any {
	t.Helper()
	props := decodeRuleSchema(t, tool, schema)
	key := "upstreams"
	if path {
		pathRules, ok := props["path_rules"].(map[string]any)
		if !ok {
			t.Fatalf("%s schema 缺少 path_rules", tool)
		}
		prItems, ok := pathRules["items"].(map[string]any)
		if !ok {
			t.Fatalf("%s path_rules 缺少 items", tool)
		}
		prProps, ok := prItems["properties"].(map[string]any)
		if !ok {
			t.Fatalf("%s path_rules.items 缺少 properties", tool)
		}
		arr, ok := prProps["upstreams"].(map[string]any)
		if !ok {
			t.Fatalf("%s path_rules.upstreams 不是对象", tool)
		}
		items, ok := arr["items"].(map[string]any)
		if !ok {
			t.Fatalf("%s path_rules.upstreams.items 不是对象", tool)
		}
		upProps, ok := items["properties"].(map[string]any)
		if !ok {
			t.Fatalf("%s path_rules.upstreams.items 缺少 properties", tool)
		}
		weight, ok := upProps["weight"].(map[string]any)
		if !ok {
			t.Fatalf("%s path_rules.upstreams 缺少 weight 定义", tool)
		}
		return weight
	}
	arr, ok := props[key].(map[string]any)
	if !ok {
		t.Fatalf("%s schema 的 upstreams 不是对象", tool)
	}
	items, ok := arr["items"].(map[string]any)
	if !ok {
		t.Fatalf("%s upstreams 缺少 items", tool)
	}
	upProps, ok := items["properties"].(map[string]any)
	if !ok {
		t.Fatalf("%s upstreams.items 缺少 properties", tool)
	}
	weight, ok := upProps["weight"].(map[string]any)
	if !ok {
		t.Fatalf("%s upstreams.items.properties 缺少 weight", tool)
	}
	return weight
}

func TestUpstreamWeightSchema_MinimumAndTypeIntact(t *testing.T) {
	for _, toolSchema := range []struct {
		tool   string
		schema string
	}{{"create_rule", createRuleSchema}, {"update_rule", updateRuleSchema}} {
		for _, isPath := range []bool{false, true} {
			weight := upstreamWeightSchema(t, toolSchema.tool, toolSchema.schema, isPath)
			if weight["type"] != "integer" {
				t.Fatalf("%s weight.type=%v, want integer", toolSchema.tool, weight["type"])
			}
			if minVal, ok := weight["minimum"].(float64); !ok || minVal != 1 {
				t.Fatalf("%s weight.minimum=%v, want 1", toolSchema.tool, weight["minimum"])
			}
		}
	}
}

func TestUpstreamWeightSchema_DeclaresReasonableMaximum(t *testing.T) {
	for _, toolSchema := range []struct {
		tool   string
		schema string
	}{{"create_rule", createRuleSchema}, {"update_rule", updateRuleSchema}} {
		for _, isPath := range []bool{false, true} {
			weight := upstreamWeightSchema(t, toolSchema.tool, toolSchema.schema, isPath)
			rawMax, exists := weight["maximum"]
			if !exists {
				t.Errorf("%s (path=%v) weight 缺少 maximum 上限，超大整数会穿透到引擎溢出", toolSchema.tool, isPath)
				continue
			}
			maxVal, ok := rawMax.(float64)
			if !ok || maxVal < 100 || maxVal > 100_000_000 {
				t.Errorf("%s (path=%v) weight.maximum=%v 不在合理区间 [100, 100000000] 内", toolSchema.tool, isPath, rawMax)
			}
		}
	}
}
