package services

// 自定义规则「请求方法 / 来源 IP」条件的校验错误键化：键与参数随错误上抛（接口响应按
// 「键 + 参数」下发，界面按语言渲染），中文母本与键化之前逐字相同（日志、导入校验报告
// 按文本消费不受影响），渲染后不留占位符。

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/models"
)

func TestValidateConditions_setConditionErrorsAreKeyed(t *testing.T) {
	cond := func(target, operator, pattern string, ids ...int64) models.CustomRuleCondition {
		return models.CustomRuleCondition{Target: target, Operator: operator, Pattern: pattern, IPListIDs: ids}
	}
	cases := []struct {
		name string
		cond models.CustomRuleCondition
		key  string
		args []any
		want string
	}{
		{"target 不在可选范围", cond("bodyx", "contains", "x"), "security.customRuleCondTargetInvalid", []any{2, "bodyx"},
			`条件 2 的 target 无效："bodyx"（可选：uri、args、body、headers、user_agent、method、client_ip）`},
		{"来源 IP 用了文本算子", cond("client_ip", "contains", "192.0.2.1"), "security.customRuleCondOperatorInvalidSet", []any{2, "contains"},
			`条件 2 的 operator 无效："contains"（请求方法 / 来源 IP 仅支持 in（属于）、not_in（不属于））`},
		{"非来源 IP 条件带名单引用", cond("uri", "contains", "/x", 7), "security.customRuleCondIpListIdsNotClientIp", []any{2},
			"条件 2：ip_list_ids 仅 target=client_ip 时支持"},
		{"请求方法一个都没选", cond("method", "in", " , "), "security.customRuleCondMethodRequired", []any{2},
			"条件 2：请至少选择一个请求方法"},
		{"请求方法不在可选范围", cond("method", "in", "get,TELEPORT"), "security.customRuleCondMethodNotAllowed", []any{2, "TELEPORT"},
			`条件 2：请求方法 "TELEPORT" 不在可选范围内`},
		{"名单 id 非正数", cond("client_ip", "in", "", 0), "security.customRuleCondIpListIdInvalid", []any{2},
			"条件 2：IP 名单 id 无效"},
		{"直接填写的地址非法", cond("client_ip", "in", "192.0.2.1,not-an-ip"), "security.customRuleCondIpInvalid", []any{2, "not-an-ip"},
			`条件 2：IP 地址 "not-an-ip" 不是合法的 IP 或网段`},
		{"网段非法", cond("client_ip", "not_in", "10.0.0.0/99"), "security.customRuleCondIpInvalid", []any{2, "10.0.0.0/99"},
			`条件 2：IP 地址 "10.0.0.0/99" 不是合法的 IP 或网段`},
		{"既没选名单也没填地址", cond("client_ip", "in", " "), "security.customRuleCondIpRequired", []any{2},
			"条件 2：请选择 IP 名单或直接填写 IP 地址"},
	}
	for _, c := range cases {
		err := validateConditions([]models.CustomRuleCondition{{Target: "method", Operator: "in", Pattern: "GET"}, c.cond}, 0)
		var keyed *ValidationError
		if !errors.As(err, &keyed) {
			t.Errorf("%s：校验错误应带稳定键，得 %T %v", c.name, err, err)
			continue
		}
		if keyed.Key != c.key || fmt.Sprint(keyed.Args...) != fmt.Sprint(c.args...) {
			t.Errorf("%s：键/参数=%s %v，应为 %s %v", c.name, keyed.Key, keyed.Args, c.key, c.args)
		}
		if err.Error() != c.want {
			t.Errorf("%s：中文母本变了:\n 得 %q\n 应 %q", c.name, err.Error(), c.want)
		}
		for _, slot := range []string{"%s", "%d", "%q", "%v"} {
			if strings.Contains(err.Error(), slot) {
				t.Errorf("%s：渲染后留有占位符 %q: %q", c.name, slot, err.Error())
			}
		}
	}

	// 外层按文本包裹（%w）时键仍可取出，文本带外层前缀——日志、导入校验报告按文本消费。
	wrapped := fmt.Errorf("自定义规则%w", validateConditions([]models.CustomRuleCondition{cond("method", "in", "")}, 0))
	var keyed *ValidationError
	if !errors.As(wrapped, &keyed) || keyed.Key != "security.customRuleCondMethodRequired" {
		t.Fatalf("外层包裹后仍应能取出键: %v", wrapped)
	}
	if wrapped.Error() != "自定义规则条件 1：请至少选择一个请求方法" {
		t.Fatalf("外层包裹的中文母本变了: %q", wrapped.Error())
	}
	// 合法条件不报错
	if err := validateConditions([]models.CustomRuleCondition{cond("method", "not_in", "get,POST"), cond("client_ip", "in", "192.0.2.0/24,2001:db8::1", 7)}, 0); err != nil {
		t.Fatalf("合法条件不应报错: %v", err)
	}
}
