package handlers

// 认证网关写侧形状门（身份头名 token 字符集 + 显式端口 1-65535）：两门都给
// 稳定键 + 参数（前端按界面语言渲染，2026-11-25 约定口径）；渲染门与写门共用
// services 同一判据——保存门 400 与渲染显性失败对同一畸形值同结论。
// 文案母本登记于语义词条目录（internal/i18n），英文归前端 apiMessages 词条。

import (
	"errors"
	"testing"
)

func TestValidateRuleFeatures_forwardAuthHeaderNameMustBeToken(t *testing.T) {
	err := validateRuleFeatures(ruleFeatureInput{
		Protocol: "http", ForwardAuthEnabled: 1,
		ForwardAuthUpstream: "http://gw.internal:7000", ForwardAuthURI: "/authz",
		ForwardAuthCopyHeaders: "Remote-User,Remote/User",
	})
	var validationErr *configValidationError
	if !errors.As(err, &validationErr) || validationErr.key != "rule.forwardAuthHeaderNameInvalid" {
		t.Fatalf("非 token 身份头名必须给稳定键 rule.forwardAuthHeaderNameInvalid，got %v", err)
	}
	if len(validationErr.params) != 1 || validationErr.params[0] != "Remote/User" {
		t.Fatalf("稳定键必须携带头名参数: %+v", validationErr)
	}
	if !errors.As(err, &validationErr) || validationErr.message == "" {
		t.Fatal("校验错误必须携带中文母本消息")
	}
}

func TestValidateRuleFeatures_forwardAuthHeaderNameLegalTokensPass(t *testing.T) {
	for _, legal := range []string{"Remote-User", "X.User+Info", "X_Auth~Name"} {
		if err := validateRuleFeatures(ruleFeatureInput{
			Protocol: "http", ForwardAuthEnabled: 1,
			ForwardAuthUpstream: "http://gw.internal:7000", ForwardAuthURI: "/authz",
			ForwardAuthCopyHeaders: legal,
		}); err != nil {
			t.Fatalf("合法 token 头名 %q 不得拒绝: %v", legal, err)
		}
	}
}

func TestValidateRuleFeatures_forwardAuthGatewayPortRangeKeyed(t *testing.T) {
	for _, address := range []string{"http://gw.internal:0", "http://gw.internal:65536"} {
		err := validateRuleFeatures(ruleFeatureInput{
			Protocol: "http", ForwardAuthEnabled: 1,
			ForwardAuthUpstream: address, ForwardAuthURI: "/authz",
			ForwardAuthCopyHeaders: "Remote-User",
		})
		var validationErr *configValidationError
		if !errors.As(err, &validationErr) || validationErr.key != "rule.forwardAuthGatewayPortInvalid" {
			t.Fatalf("越界端口地址 %s 必须给稳定键 rule.forwardAuthGatewayPortInvalid，got %v", address, err)
		}
		if len(validationErr.params) != 1 || validationErr.params[0] == "" {
			t.Fatalf("稳定键必须携带端口参数: %+v", validationErr)
		}
	}
}

func TestValidateRuleFeatures_forwardAuthGatewayPortBoundsPass(t *testing.T) {
	for _, address := range []string{"http://gw.internal:1", "http://gw.internal:65535", "https://gw.internal:7000"} {
		if err := validateRuleFeatures(ruleFeatureInput{
			Protocol: "http", ForwardAuthEnabled: 1,
			ForwardAuthUpstream: address, ForwardAuthURI: "/authz",
			ForwardAuthCopyHeaders: "Remote-User",
		}); err != nil {
			t.Fatalf("合法端口地址 %s 不得拒绝: %v", address, err)
		}
	}
}
