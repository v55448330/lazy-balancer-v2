package main

import (
	"fmt"

	"lazy-balancer-v2/internal/services/appupgrade"
)

// 失败的构造一律走这里，键才可被机器提取。
//
// 守护循环把 apply 的失败写回 job 状态时，经 errors.As 取 *appupgrade.Error.Key；
// 面板把 Key 交给前端按语言渲染。此前这里用 fmt.Errorf("%s: %w", key, err) 拼
// 字符串前缀、upgradeFailure 用 errors.New(key)——文本以键开头，但都不是类型，
// 守护循环取不到键，一个坏掉的升级请求在面板上永远显示成「更新器不可用」。

// failureWithCause 返回带原因的失败：Key 稳定、可回给管理员并写进 job 状态；
// Cause 只给一次性执行器的运维输出（见 describeFailure）。
func failureWithCause(key string, cause error) error {
	if cause == nil {
		return upgradeFailure(key)
	}
	return &appupgrade.Error{Key: key, Cause: fmt.Errorf("%s: %w", key, cause)}
}

// upgradeFailure 返回只带稳定键、不带原因的失败。
func upgradeFailure(key string) error {
	return &appupgrade.Error{Key: key}
}

// describeFailure 是一次性执行器（apply）打到 stderr 的运维文本：类型化失败
// 展开成「键: 原因」，其余原样。守护容器不走这里——它只把键写回 job 状态。
// 原因文本是文件/JSON/签名校验/Docker 状态码一类信息，面向运维，不含清单签名、
// 备份内容、仓库凭据或 Docker 响应体。
func describeFailure(err error) string {
	if uerr, ok := err.(*appupgrade.Error); ok && uerr.Cause != nil {
		return uerr.Cause.Error()
	}
	return err.Error()
}
