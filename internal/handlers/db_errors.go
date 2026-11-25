package handlers

import (
	"database/sql"
	"errors"
	"fmt"
	"lazy-balancer-v2/internal/services"
	"net/http"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/apimsg"
	"lazy-balancer-v2/internal/models"
)

// dbQueryNotFoundKey 是 404 查询缺行的统一写点：响应带稳定语义键
// （如 rule.ruleNotFound），前端按界面语言渲染；operation 只作运行日志归因
// （英文标识，不进响应）。
//
// 2026-11-26：无键形态（notFoundMessage 直接回中文原文）的 dbQueryNotFound 已随
// 全部调用点迁移删除——中文原文会让英文界面残留中文，且 404 与 5xx 的日志归因
// 口径曾经分叉。
func dbQueryNotFoundKey(c *gin.Context, err error, notFoundKey, operation string) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusNotFound, apimsg.Envelope(http.StatusNotFound, notFoundKey))
		return true
	}
	writeInternalErrorKey(c, http.StatusInternalServerError, "common.databaseError", fmt.Errorf("%s: %w", operation, err))
	return true
}

// writeInternalError 是 5xx 响应的统一写点：响应只回固定文案，底层错误
// （SQL 文本/表列名、文件路径与 errno、Caddy admin 地址）只进运行日志。
// 本文件两个直接写 5xx 的入口都经它：dbQueryNotFound 的 500 分支直接委托；
// internalError 是「返回 APIResponse」形态的装配器（供就地 c.JSON 的调用方），
// 日志与文案策略与本函数保持一致，二者不得演化出第二套口径。
// business 组任意登录用户可读——与 crawler-lib 域同政策（error_body_leak_test）。
// cause 为 nil 表示调用方已就地记录过该错误详情（避免重复日志）。
// 4xx 配置拒绝类不得走本函数：cli_validation_gate 等门禁依赖 400 内的
// CLI/字段细节，二者边界不得「顺手统一文案」。
func writeInternalError(c *gin.Context, status int, message string, cause error) {
	if cause != nil {
		services.Logf("error", "%s: %v", message, cause)
	}
	c.JSON(status, models.APIResponse{Code: status, Message: message})
}

// writeInternalErrorKey 是 writeInternalError 的键化形态：文案经 i18n 词条
// 翻译并回传 message_key（前端按稳定键判定），底层原因同样只进运行日志。
// 供已键化的 5xx 出口迁移到统一写点时保持响应契约不降级（不得为了统一写点
// 丢掉 message_key）。
func writeInternalErrorKey(c *gin.Context, status int, key string, cause error) {
	message := apimsg.T(key)
	if cause != nil {
		services.Logf("error", "%s: %v", message, cause)
	}
	c.JSON(status, models.APIResponse{Code: status, Message: message, MessageKey: key})
}

// internalError 是「固定文案 + 服务端留痕」5xx 响应的唯一装配实现（返回形态）：日志标签
// （域）+ 公开文案 + 底层错误。system.go/crawlerlib.go/security.go 三个同语义
// 装配器一律委托本函数——文案策略（trace id/日志级别/统一脱敏）只改一处。
// err==nil 表示调用方已就地留痕，不再重复日志。
func internalError(tag, publicMsg string, err error) models.APIResponse {
	if err != nil {
		if tag != "" {
			services.Logf("error", "%s: %s: %v", tag, publicMsg, err)
		} else {
			services.Logf("error", "%s: %v", publicMsg, err)
		}
	}
	return models.APIResponse{Code: http.StatusInternalServerError, Message: publicMsg}
}
