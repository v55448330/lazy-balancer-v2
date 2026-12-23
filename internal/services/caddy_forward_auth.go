package services

// 认证网关（forward_auth）渲染：Caddy 官方 forward_auth 指令的 JSON 展开形态
// （与 Caddy 官方 forward_auth 指令的 adapt 输出逐块对齐）。规则链首插入网关子请求处理器：全部请求
// 先经网关校验——2xx 把网关响应头逐个拷进原请求后继续本规则处理链（未认证
// 请求到此为止，不进指标/安全链）；非 2xx 无匹配 handle_response 条目，
// 网关响应（通常跳登录页的 302/401）原样回拷客户端。认证子请求是独立
// reverse_proxy 实例，不经过本规则的 WAF/审计/CC 防护处理链。

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"golang.org/x/net/http/httpguts"

	"lazy-balancer-v2/internal/i18n"
)

// ValidateForwardAuthGatewayAddress 解析认证网关 upstream（http(s)://host:port）
// 为 Caddy dial 地址；端口缺省按 scheme 补全（80/443）。保存门（handlers）与
// 渲染层共用同一白名单——保存门 400 与渲染显性失败对同一畸形值同结论
// （零兜底，与值型列「库值唯一真相」同族）。
func ValidateForwardAuthGatewayAddress(upstream string) (string, bool, error) {
	trimmed := strings.TrimSpace(upstream)
	if trimmed == "" {
		return "", false, fmt.Errorf("认证网关地址缺失")
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return "", false, fmt.Errorf("认证网关地址 %q 无法解析: %v", trimmed, err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return "", false, fmt.Errorf("认证网关地址 %q 必须以 http:// 或 https:// 开头", trimmed)
	}
	host := parsed.Hostname()
	if host == "" {
		return "", false, fmt.Errorf("认证网关地址 %q 缺少主机名", trimmed)
	}
	port := parsed.Port()
	if port == "" {
		if parsed.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	// 显式端口越界的拒绝在写门（ValidateForwardAuthGatewayAddressForWrite）；
	// 本函数被渲染门共用——渲染层对存量越界行保持宽容（渲染警告留痕），避免
	// 旧数据在配置生成期整份失败（文件头注释口径）。
	return net.JoinHostPort(host, port), parsed.Scheme == "https", nil
}

// forwardAuthExplicitPortOutOfRange 报告显式端口越界（1-65535 外）；缺省端口
// （空）不经此判。写门据此 400，渲染门据此 warn 留痕。
func forwardAuthExplicitPortOutOfRange(port string) bool {
	if port == "" {
		return false
	}
	n, err := strconv.Atoi(port)
	return err != nil || n < 1 || n > 65535
}

// ForwardAuthGatewayPortError 标记「认证网关地址的显式端口越界」（合法 1-65535）。
// 写门按稳定键重建文案（handlers/rule_features.go 同一键）——越界配置 Caddy 加载
// 接受、到运行期每个认证子请求才 502（invalid start port），症状呈现为「认证网关
// 不可用」，保存期前置拒绝。渲染门对存量越界行宽容（警告留痕），见
// buildForwardAuthHandler。
type ForwardAuthGatewayPortError struct{ Port string }

// Error 文案取自语义词条目录（与写门稳定键同一母本；未登记键原样回退——
// fail-visible 定位漏登记）。
func (e *ForwardAuthGatewayPortError) Error() string {
	text, _ := i18n.Text("rule.forwardAuthGatewayPortInvalid", e.Port)
	return text
}

// ValidForwardAuthIdentityHeader 判定身份头名是否为 RFC 9110 token（HTTP 字段
// 名字符集）：字母/数字与 !#$%&'*+-.^_`|~，空白、冒号、/、@、反斜杠、控制
// 字节、非 ASCII 一律非法——非法名不是合法 HTTP 头字段，合规网关无法按该名
// 回传，占位符注入静默落空。写门（handlers）与渲染门共用本判据（x/net
// httpguts 标准实现，不维护第二份排除清单）。
func ValidForwardAuthIdentityHeader(header string) bool {
	return httpguts.ValidHeaderFieldName(header)
}

// ErrForwardAuthGatewayCredentials 标记「认证网关地址携带用户名/密码凭据」。
// 渲染只消费 host:port，凭据会被静默丢弃（网关子请求一律无认证信息）。
// 哨兵置于错误串前缀：handler 经 errors.Is 判别，i18n 按前缀锚定模板翻译，
// 两者都不依赖对整句错误文本做匹配。
var ErrForwardAuthGatewayCredentials = errors.New("认证网关地址不能包含用户名/密码凭据")

// ValidateForwardAuthGatewayAddressForWrite 在保存/导入/启用门额外拒绝地址中
// 的 path/query/fragment：渲染层只消费 host:port，路径由 ForwardAuthURI 单独
// 配置；静默丢弃会让用户以为网关走 /auth 而实际走 /。渲染层保留宽容，避免
// 旧数据在配置生成期整份失败。
func ValidateForwardAuthGatewayAddressForWrite(upstream string) error {
	dial, _, baseErr := ValidateForwardAuthGatewayAddress(upstream)
	if baseErr != nil {
		return baseErr
	}
	parsed, err := url.Parse(strings.TrimSpace(upstream))
	if err != nil {
		return fmt.Errorf("认证网关地址 %q 无法解析: %v", upstream, err)
	}
	// 显式端口越界（1-65535 外）保存期前置拒绝：越界配置 Caddy 加载接受、
	// 运行期每个认证子请求才 502（invalid start port），症状呈现为「认证网关
	// 不可用」。存量越界行由渲染门宽容 + 警告留痕，不拖垮整份配置生成。
	if _, port, _ := net.SplitHostPort(dial); forwardAuthExplicitPortOutOfRange(port) && parsed.Port() != "" {
		return &ForwardAuthGatewayPortError{Port: port}
	}
	// 凭据与 path/query 同族：渲染只消费 host:port，userinfo 被静默丢弃会让
	// 所有网关子请求都不带认证信息（网关一律 401/302），而配置看起来合法。
	// 同仓集群节点地址对 userinfo 已判非法——本字段补上同一条门。
	if parsed.User != nil {
		return fmt.Errorf("%w（地址只承载 host:port；网关鉴权请在网关侧配置）: %q", ErrForwardAuthGatewayCredentials, upstream)
	}
	if parsed.Path != "" && parsed.Path != "/" {
		return fmt.Errorf("认证网关地址 %q 不能包含路径（请在同规则的认证路径字段配置）", upstream)
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return fmt.Errorf("认证网关地址 %q 不能包含查询参数或片段", upstream)
	}
	return nil
}

// CanonicalForwardAuthCopyHeaders 身份头清单的规范名单源：逐项 TrimSpace 后
// http.CanonicalHeaderKey（Go 标准库——各连字符段首字母大写），剔除空项后
// join。分隔空格形态（「remote-user, remote-email」）是用户常见输入：前导
// 空格是非法 token 字节，不先剥离 CanonicalHeaderKey 会原样返回，非规范名/
// 带空白键拼出的占位符 vars 查表恒 miss → 条件 set 永不执行（认证照常放行、
// 身份头静默失注入、无报错）。项内空白等非法 token 字节仍原样保留，畸形仍由
// 保存门/渲染门拒绝，归一不洗白。规范化后仍同头并存（不去重）：写侧重复由
// 保存门 400（同一头的两种写法判重复，fail-loud 契约），渲染侧重复由
// buildForwardAuthHandler 消费前收敛。与 Caddy 官方 forward_auth adapt 对
// to/占位符名的处理一致（Caddy forwardauth/caddyfile 适配器逐字规范化，跨版本语义稳定）——
// Caddy 运行期响应头占位符注册键恒为规范形（Go http.Header）。写侧落库前
// 归一（handlers.normalizeForwardAuthValues），渲染侧消费前再归一（防御
// 带外/旧数据）。
func CanonicalForwardAuthCopyHeaders(list string) string {
	if list == "" {
		return ""
	}
	parts := strings.Split(list, ",")
	normalized := make([]string, 0, len(parts))
	for _, part := range parts {
		header := http.CanonicalHeaderKey(strings.TrimSpace(part))
		if header == "" {
			continue
		}
		normalized = append(normalized, header)
	}
	return strings.Join(normalized, ",")
}

// buildForwardAuthHandler 构造链首认证网关子请求处理器。字段齐备性由保存门
// 与启动迁移强制，本函数对缺失/畸形显性报错（错误经 generationFailure 使
// 配置生成失败、旧配置保留）。
func buildForwardAuthHandler(rule SingleRuleConfig) (map[string]interface{}, error) {
	dial, gatewayHTTPS, err := ValidateForwardAuthGatewayAddress(rule.ForwardAuthUpstream)
	if err != nil {
		return nil, fmt.Errorf("规则 %s 认证网关配置无效: %w", rule.CaddyID, err)
	}
	uri := rule.ForwardAuthURI
	if uri == "" || !strings.HasPrefix(uri, "/") || strings.ContainsAny(uri, "\r\n") {
		return nil, fmt.Errorf("规则 %s 认证路径无效（须以 / 开头且不含换行）: %q", rule.CaddyID, uri)
	}
	copyHeaders := splitAndTrim(CanonicalForwardAuthCopyHeaders(rule.ForwardAuthCopyHeaders))
	// 规范化后去重（首现序保留）：带外/旧数据行的重复写法（同一头大小写/
	// 空白变体）在消费前收敛，重复 delete/set 路由不再发射。写侧同形态输入
	// 由保存门 400 判重——渲染去重是旧数据自愈，不豁免保存校验。
	deduped := make([]string, 0, len(copyHeaders))
	seenCopyHeaders := make(map[string]struct{}, len(copyHeaders))
	for _, header := range copyHeaders {
		if _, duplicated := seenCopyHeaders[header]; duplicated {
			continue
		}
		seenCopyHeaders[header] = struct{}{}
		deduped = append(deduped, header)
	}
	copyHeaders = deduped
	if len(copyHeaders) == 0 {
		return nil, fmt.Errorf("规则 %s 认证网关身份头清单为空", rule.CaddyID)
	}
	for _, header := range copyHeaders {
		if !ValidForwardAuthIdentityHeader(header) {
			return nil, fmt.Errorf("规则 %s 认证网关身份头 %q 含非法字符", rule.CaddyID, header)
		}
	}

	// 存量越界端口行（写门前置于本批之前落库）：渲染宽容——警告留痕后仍按
	// 原值发射，运行期拨号失败由网关响应承载（单规则 502），不拖垮整份配置。
	if _, port, splitErr := net.SplitHostPort(dial); splitErr == nil && forwardAuthExplicitPortOutOfRange(port) {
		if msg := fmt.Sprintf("认证网关：规则 %s 的网关地址端口越界（须为 1-65535），认证子请求将失败（存量行，请在保存时修正）", rule.CaddyID); auditFailureShouldLog(msg) {
			Logf("warn", "%s", msg)
		}
	}
	handler := map[string]interface{}{
		"handler": "reverse_proxy",
		"rewrite": map[string]interface{}{
			// 恒 GET：网关子请求不携带/不消费原始请求体。
			"method": "GET",
			"uri":    uri,
		},
		// 原始方法与 URI 在改写前捕获回传网关（网关按原始资源判定）；
		// 其余 X-Forwarded-* 由 reverse_proxy 自带。delete 剥离引擎内部控制头
		// （单源清单 lbInternalControlHeaders）：子请求先于链首 X-LB-* set
		// 执行，原始请求头会被复制进子请求，客户端伪造的内部控制头必须在此
		// 剥离，不得直达认证网关（与上游反向代理 delete 面同源）。
		"headers": map[string]interface{}{
			"request": map[string]interface{}{
				"delete": lbInternalControlHeaders,
				"set": map[string]interface{}{
					"X-Forwarded-Method": []string{"{http.request.method}"},
					"X-Forwarded-Uri":    []string{"{http.request.uri}"},
				},
			},
		},
		"upstreams": []interface{}{map[string]interface{}{"dial": dial}},
	}
	if gatewayHTTPS {
		// https 网关：项目标准 insecure_skip_verify（与上游 https 渲染同口径）。
		handler["transport"] = map[string]interface{}{
			"protocol": "http",
			"tls":      map[string]interface{}{"insecure_skip_verify": true},
		}
	}

	// 2xx 条目：逐头拷贝网关响应头进原请求（与 caddy adapt 展开形态逐块一致
	// ——delete 清掉客户端伪造的同名头，条件 set 保证网关未回传的头不注入
	// 空值）。非 2xx 无匹配条目：网关响应原样回拷客户端（Caddy 缺省行为）。
	copyRoutes := make([]interface{}, 0, 1+2*len(copyHeaders))
	copyRoutes = append(copyRoutes, map[string]interface{}{
		"handle": []interface{}{map[string]interface{}{"handler": "vars"}},
	})
	for _, header := range copyHeaders {
		placeholder := "{http.reverse_proxy.header." + header + "}"
		copyRoutes = append(copyRoutes, map[string]interface{}{
			"handle": []interface{}{map[string]interface{}{
				"handler": "headers",
				"request": map[string]interface{}{"delete": []string{header}},
			}},
		})
		copyRoutes = append(copyRoutes, map[string]interface{}{
			"match": []interface{}{map[string]interface{}{
				"not": []interface{}{map[string]interface{}{
					"vars": map[string]interface{}{placeholder: []string{""}},
				}},
			}},
			"handle": []interface{}{map[string]interface{}{
				"handler": "headers",
				"request": map[string]interface{}{
					"set": map[string]interface{}{header: []string{placeholder}},
				},
			}},
		})
	}
	handler["handle_response"] = []interface{}{map[string]interface{}{
		"match":  map[string]interface{}{"status_code": []int{2}},
		"routes": copyRoutes,
	}}
	return handler, nil
}
