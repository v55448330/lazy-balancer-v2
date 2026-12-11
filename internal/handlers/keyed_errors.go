package handlers

// 键化的错误装配器：把「固定文案 + 服务端留痕」的既有装配点（internalError / serverErrMsg /
// clusterError / failAutoBackupAccess）迁到「稳定键 + 中文母本 + 模板参数」，日志与审计口径
// 逐字保留——迁移不得以丢失留痕为代价。
//
// 5xx 固定文案不随请求语言变化（与 internalError 同口径）：message 取键的中文母本，前端据
// message_key + message_params 按界面语言渲染。参数经变参传入，实参只求值一次。

import (
	"errors"
	"fmt"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/apimsg"
	"lazy-balancer-v2/internal/i18n"
	"lazy-balancer-v2/internal/models"
	"lazy-balancer-v2/internal/services"
)

// internalErrorKeyed 是 internalError 的键化形态：tag 非空时日志带域标签；cause 非空才写日志
// （err==nil 表示调用方已就地留痕，不重复写）。
func internalErrorKeyed(tag string, status int, key string, cause error, args ...any) models.APIResponse {
	if cause != nil {
		message := i18n.T(key)
		if tag != "" {
			services.Logf("error", "%s: %s: %v", tag, message, cause)
		} else {
			services.Logf("error", "%s: %v", message, cause)
		}
	}
	return apimsg.Envelope(status, key, args...)
}

// securityErrLogTag 是安全处理器 5xx 的日志域标签：只进运行日志，不是界面文案，
// 以包级常量承载（日志标签属内容层，不参与响应键化）。
const securityErrLogTag = "安全处理器"

// securityErrKeyed 是 serverErrMsg 的键化形态（域标签「安全处理器」，与 internalError 同源）。
func securityErrKeyed(status int, key string, cause error, args ...any) models.APIResponse {
	return internalErrorKeyed(securityErrLogTag, status, key, cause, args...)
}

// serviceErrResponse 服务层校验错误进响应：带稳定键的按键 + 参数下发（前端按界面语言
// 渲染）；没有键的是键化裁定之前的遗留文案，仍按中文母本直出——这类写点只减不增
// （TestServiceErrMsgSites_ratchet）。
func serviceErrResponse(status int, err error) models.APIResponse {
	var keyed *services.ValidationError
	if errors.As(err, &keyed) {
		params := make([]string, len(keyed.Args))
		for index, arg := range keyed.Args {
			params[index] = fmt.Sprint(arg)
		}
		return apimsg.EnvelopeKeyed(status, keyed.Key, params)
	}
	return models.APIResponse{Code: status, Message: apimsg.ErrMsg(err)}
}

// clusterErrorKeyedResponse 是 clusterError 的键化形态：日志口径保持
// "cluster request failed: <err>"（只有 cause 非空才写）。
func clusterErrorKeyedResponse(status int, key string, cause error, args ...any) models.APIResponse {
	if cause != nil {
		services.Logf("error", "cluster request failed: %v", cause)
	}
	return apimsg.Envelope(status, key, args...)
}

// failAutoBackupAccessKeyed 是 failAutoBackupAccess 的键化形态：审计明细（动作 + 对象 + 中文
// 母本）、日志级别与日志正文口径逐字保留。
func failAutoBackupAccessKeyed(c *gin.Context, verb, subject, key string, status int, cause error, args ...any) {
	resp := apimsg.Envelope(status, key, args...)
	// 审计明细与运行日志沿用中文母本文案（不随请求语言变）：带槽词条必须在此按 args
	// 填充，键化前的明细才逐字不变（如「读取备份文件失败: <err>」不得退化成剩下 %s 的模板）。
	auditAutoBackupAccessFailure(c, verb, subject, resp.Message, status, cause)
	c.JSON(status, resp)
}
