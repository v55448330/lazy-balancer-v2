package notify

// 受限属主（属主不是管理员）的机器人通道：属主能读到的错误原文里不得带出凭据键。
// 微信发送器的端点来自凭据键 baseurl，失败时经 url.Error 原样回显（主机与拨号地址
// 都在里面）——列表对这类属主隐藏了凭据键，错误原文不能成为旁路（独立安全复审 D6）。
// QQ 端点固定、webhook 的 URL 是属主自己填的（2026-12-07 裁定属主可见），都不动。

import "regexp"

var (
	// urlHostPattern 「协议://主机[:端口]」的主机部分；路径与查询串保留（排障要看）。
	urlHostPattern = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)[^/\s"'<>?#]+`)
	// dialAddrPattern 「dial tcp」后的地址（IPv4 / 域名 / 方括号 IPv6 + 端口）。
	dialAddrPattern = regexp.MustCompile(`(dial tcp )(?:\[[^\]]*\]|[^:\s]+):\d+`)
)

// redactBotEndpoint 把文本里 URL 的主机（含端口）与「dial tcp」后的地址打码。
func redactBotEndpoint(text string) string {
	text = urlHostPattern.ReplaceAllString(text, `${1}***`)
	return dialAddrPattern.ReplaceAllString(text, `${1}***`)
}

// restrictedBotSendError 属主不是管理员的微信通道：错误原文里的端点打码；其余原样。
func restrictedBotSendError(restricted bool, typ, errMsg string) string {
	if !restricted || typ != "wx_clawbot" || errMsg == "" {
		return errMsg
	}
	return redactBotEndpoint(errMsg)
}
