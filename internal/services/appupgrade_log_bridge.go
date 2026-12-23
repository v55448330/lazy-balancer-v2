package services

import "lazy-balancer-v2/internal/services/appupgrade"

// appupgrade 包位于 services 之下且不可反向导入 services（包边界），其目录解析
// 告警默认落标准库 log；本文件在 services 初始化时注入分级 Logf，使该告警与
// 全局日志级别过滤/JSON 输出形态一致（同 dnsproviders 接线）。services 是日志
// 分级的所有者，注入点放在这里避免 handlers/main 各自重复接线。
func init() {
	appupgrade.SetWarnLogger(func(format string, args ...any) {
		Logf("warn", format, args...)
	})
}
