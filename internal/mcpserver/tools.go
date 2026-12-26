package mcpserver

import (
	"encoding/json"

	"lazy-balancer-v2/internal/apipath"
)

const restAPIPathPrefix = "/api/v1"

type ToolSpec struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Method      string `json:"method"`
	Path        string `json:"path"`
	// ReadOnly 表示该工具对只读 API Key「只读可用」——GET 且非隐藏工具，或读
	// 探测 POST 白名单（见 isReadOnlyTool）。修正：此前恒为
	// method==HTTP GET，与真实只读能力集漂移（读语义探测 POST 误标 false、
	// export_config 误标 true——外部契约变更，发布时向 MCP 使用者披露）。
	// 隐藏 GET 集（readOnlyHiddenTools）当前两项：export_config（导出含用户/密钥
	// 哈希）与 get_caddy_config（原始 Caddy 配置可能含内联私钥）——handler 首行
	// 对只读 Key 恒 403，故 read_only=false 且不出现在其 tools/list。
	// test_certificate_config 移出探测集（写 DNS TXT），
	// 当前探测集 3 项（parse_certificate/validate_import/preview_config，
	// 单一事实源 ReadOnlyProbeTools）。
	ReadOnly    bool            `json:"read_only"`
	InputSchema json.RawMessage `json:"input_schema,omitempty"`
	Usage       string          `json:"usage,omitempty"`
}

func ListToolSpecs() []ToolSpec {
	result := make([]ToolSpec, len(tools))
	for index, spec := range tools {
		item := ToolSpec{
			Name:        spec.name,
			Description: spec.description,
			Method:      spec.method,
			Path:        restAPIPathPrefix + spec.path,
			ReadOnly:    isReadOnlyTool(spec),
			Usage:       toolUsage[spec.name],
		}
		if spec.schema != "" && spec.schema != emptySchema {
			item.InputSchema = json.RawMessage(spec.schema)
		}
		result[index] = item
	}
	return result
}

// ToolTransportForTest 是一个工具的参数传输面事实：schema 属性落在 path /
// query / body 哪一侧，由 forward 的取值面（pathArgs/queryArgs）唯一决定，
// body 是「其余全部参数」。handlers 侧的契约对账测试用它把「schema 属性 ↔
// REST query 参数」做反向核对——属性同名于 REST query 参数却未登记为
// queryArg 时，转发会把选项写进请求体改写业务数据（import_config 的
// sections 即该形态：落进 body 会改动备份自身的分类记录，使 v3 校验和不匹配
// 而被判「已篡改」）。
type ToolTransportForTest struct {
	Name      string
	Method    string
	GinPath   string
	PathArgs  []string
	QueryArgs []string
	Schema    string
}

// ToolTransportsForTest 返回全部工具的传输面事实（路径还原为 Gin 形态
// :param，与 handlers 侧 apiDocContracts 的键同形）。
func ToolTransportsForTest() []ToolTransportForTest {
	result := make([]ToolTransportForTest, 0, len(tools))
	for _, spec := range tools {
		result = append(result, ToolTransportForTest{
			Name:      spec.name,
			Method:    spec.method,
			GinPath:   apipath.ToGin(spec.path),
			PathArgs:  append([]string(nil), spec.pathArgs...),
			QueryArgs: append([]string(nil), spec.queryArgs...),
			Schema:    spec.schema,
		})
	}
	return result
}

var toolUsage = map[string]string{
	"list_rules":                   "先了解当前规则全貌（域名/端口/上游/启用状态），所有变更前的现状盘点入口",
	"get_rule":                     "在修改某条规则前获取其完整配置（上游/证书/路径路由/超时）",
	"create_rule":                  "新建 HTTP/TCP 代理规则。必填 name/protocol/listen_port/upstreams[{host,port}]；创建即重载生效，失败自动回滚。上游级 dynamic_dns 已废弃（不参与渲染），动态上游用规则级 dynamic_dns",
	"update_rule":                  "修改现有规则的任意字段（部分更新）。协议切换会自动迁移上游协议并清理对侧字段。upstreams 为全量替换，须携带完整字段（含 enabled）。上游级 dynamic_dns 已废弃（不参与渲染），动态上游用规则级 dynamic_dns",
	"delete_rule":                  "删除规则并清理关联上游/证书任务/证书文件。不可恢复，先 get_rule 确认。有 worker 正在执行签发时秒回 409（queued/冷却中不拦，稍后重试即可）",
	"enable_rule":                  "恢复被禁用规则的流量；ACME 规则会按需恢复/重排证书任务",
	"disable_rule":                 "临时下线规则但保留配置与证书；非终态证书任务置为 disabled。有 worker 正在执行签发时秒回 409（queued/冷却中不拦，稍后重试即可）",
	"duplicate_rule":               "以现有规则为模板快速克隆（新副本默认禁用，需再 enable）",
	"list_cert_jobs":               "查看 ACME 签发/续签任务进度与失败原因，可按 rule_id 过滤",
	"retry_cert_job":               "手动重试失败的签发任务；CA 退避窗口（failed/waiting_ca 行携带）未到期且已确认越过时传 force=true（省略/false 不越过）",
	"delete_cert_job":              "删除证书任务记录（已签发证书文件不受影响）",
	"issue_certificate":            `触发 ACME 证书签发：传 caddy_id 定向签发单条规则；批量全量重签（含已签发任务，消耗 CA 配额）须显式 {"all":true}，单次最多 500 个 ACME 规则（超出 400，请分批）；目标任务处于 CA 冷却且已确认越过时传 force=true`,
	"list_certificates":            "列出证书任务清单（每规则每域名最新签发任务：状态/到期时间）。可按 rule_id（规则 Caddy ID）精确过滤；支持 page/page_size 分页（默认 1/1000，上限均 1000），响应 data.total 为匹配总数；超过 1000 行时按 page 续取",
	"get_config":                   "读取全局配置（时区/日志级别/超时/续签策略等）",
	"update_config":                "修改全局配置并即时应用（如时区、日志级别、代理超时）",
	"reload_caddy":                 "从数据库重新生成并加载 Caddy 配置，用于配置异常时强制收敛",
	"export_config":                "导出完整配置备份（lbbak tar.gz 二进制包，MCP 通道不支持二进制下载——调用返回错误指引，请经管理面板或 REST /config/export 下载）。需管理员权限且仅主节点可用；只读 API Key 被拒绝（403）。",
	"get_metrics_dashboard":        "一次获取全局+全部规则的聚合监控指标（请求数/状态码/流量/健康），Dashboard 数据源",
	"get_metrics_overview":         "获取轻量级指标总览（累计请求/字节/延迟分位数）",
	"get_realtime_traffic":         "获取实时出入站速率（网卡计数器差分）",
	"get_upstream_health":          "查看全部上游的三态健康（正常/异常/不健康），故障排查入口",
	"list_audit_logs":              "分页查询操作审计（谁/何时/对什么/做了什么），支持 page/page_size/username/action/resource/ip/keyword/start_time/end_time；page≤500（超过 REST 返回 400），更大历史请用时间/用户/动作筛选",
	"get_system_info":              "查看版本/运行时间/主机/系统信息",
	"list_users":                   "列出用户（角色/启用状态），判断操作者权限",
	"list_api_keys":                "列出 API 密钥（不含明文），核对 MCP 启用与只读属性",
	"get_cluster_status":           "查看本节点主/从角色、主节点地址、最近同步状态与错误",
	"get_security_overview":        "安全总览：拦截/检测/正常请求三组 KPI（今日/昨日，各含 HTTP/TCP 拆分；正常请求为指标域累计差分，非事件表逐一对账）、攻击类型 TOP10 与五阶段分布、源 IP TOP10（含近 10 分钟/1 小时/24 小时计数）、7 天趋势，附规则库可用性与事件采集健康位",
	"list_security_policies":       "列出全部安全策略及其 WAF/CRS/IP ACL/GeoIP/CC 防护配置",
	"get_security_policy":          "获取指定策略完整配置（含自定义规则和绑定关系）",
	"list_security_events":         "分页查询安全事件（HTTP/WAF 与 TCP(L4) 同表）：触发阶段覆盖 WAF·CRS、WAF·自定义、IP 访问控制、地域拦截、信任名单（含 id:12 保留检测记录）、请求体异常、爬虫Bot；action=blocked 拦截 / logged 检测放行；支持 page/page_size/action/ip/rule_caddy_id/rule_name/policy_name/rule_triggered/rule_triggered_exclude/uri/start_time/end_time",
	"list_security_bindings":       "查看策略-规则绑定映射（规则可绑定多条安全策略），了解哪些规则启用了安全防护",
	"get_rule_security_policy":     "查看指定规则绑定的安全策略列表（数组按绑定顺序即执行序排列，顺序由提交序或绑定链顺序编辑确定；仅含 enabled=1 的策略）",
	"list_custom_rules":            "列出全部自定义安全规则（多条件链式匹配）",
	"list_block_pages":             "列出全部拦截页面（含默认页和自定义页）",
	"get_crs_info":                 "查看 CRS 规则库版本、更新状态、自动更新开关",
	"get_crs_update_status":        "查看 CRS 正在进行的更新进度（检查/下载/安装/重载）",
	"get_crs_update_logs":          "查看 CRS 最近一次更新的详细日志",
	"list_crs_rules":               "分页浏览 CRS 规则文件列表，支持搜索",
	"get_crs_rule":                 "查看指定 CRS 规则文件的完整内容",
	"get_crs_rule_index":           "查看 CRS 全部规则的结构化索引（6 位规则 ID/消息/文件/分类），配置排除规则与规则组校验的数据源",
	"get_ip2region_info":           "查看 IP2Region 版本、更新状态、自动更新开关",
	"get_ip2region_regions":        "获取可选的区域列表（中国省份+海外）",
	"get_ip2region_update_status":  "查看 IP2Region 正在进行的更新进度",
	"get_ip2region_update_logs":    "查看 IP2Region 最近一次更新的详细日志",
	"get_rule_stage_stats":         "查看单规则阶段安全统计（IP 访问控制+地域拦截 / WAF 近 24h 拦截数，含预检/WAF 分段耗时）",
	"create_security_policy":       "创建安全策略：配置 WAF 模式/异常阈值/CRS 规则组/IP ACL/GeoIP 区域控制/CC 防护/拦截页面/响应安全头（十个 response_headers_* 字段；csp_value 是唯一渲染文本，csp_template/csp_config 仅保存向导状态）；custom_rules 为 JSON 数组字符串；policy_type 取值 stage0/1/2/3/response_headers（缺省按内容自动推断；显式提交 mixed 会被 400 拒绝，跨阶段内容推断为 mixed 同样 400，请按阶段类型分别创建）；类型确定后阶段外字段归零；IP 访问控制为允许模式且名单为空时须显式提交 policy_type=stage1，否则 400；trust_detection 仅 stage0 信任策略消费（其余阶段写入无效）",
	"update_security_policy":       "更新策略任意字段（如调整 WAF 模式、增减区域、修改阈值或十个 response_headers_* 响应安全头字段）；policy_type 缺省=按内容重推断（显式 mixed 拒绝——存量混合策略请用 POST /security/policies/:id/split 拆分迁移）；显式提交类型时阶段外字段归零，请求里出现与库内现值不同的阶段外字段会 400；trust_detection 仅 stage0 策略消费",
	"delete_security_policy":       "删除策略（绑定关系自动解除）",
	"duplicate_security_policy":    "复制策略为自建副本：scenario_key/managed_hash 清空、不带绑定、可编辑可删除；场景托管策略本体删除/解绑恒 400、未开允许自定义时改/启停 400（security.scenarioPolicyLocked），要定制托管配置先复制再改副本",
	"bind_security_policy":         "将策略绑定到规则（rule_caddy_id）；规则可绑定多条安全策略（按绑定顺序即执行序评估，新绑定追加到链末，最多 10 条；超限时请使用 set_rule_security_policies 整体替换）",
	"unbind_security_policy":       "解除策略与规则的绑定（仅解除该策略，同规则的其他策略绑定保留）",
	"set_rule_security_policies":   "原子设置规则的安全策略集合（最多 10 条，policy_ids 提交序即绑定执行序，整体替换现有绑定；policy_ids 为空数组 [] = 解除该规则全部绑定）",
	"create_custom_rule":           "创建自定义安全规则（URI/参数/请求头/User-Agent/请求体/请求方法/来源 IP 多条件匹配；请求方法与来源 IP 用 in/not_in，来源 IP 可引用 IP 名单 ip_list_ids）",
	"update_custom_rule":           "更新自定义规则的条件或动作（条件与创建同契约：含请求方法与来源 IP）",
	"delete_custom_rule":           "删除自定义规则",
	"create_block_page":            "创建自定义拦截页面 HTML",
	"update_block_page":            "更新拦截页面内容",
	"delete_block_page":            "删除拦截页面（默认页面不可删除）",
	"list_ip_lists":                "列出全部 IP 地址列表（名称/分类/条目数/引用该列表的安全策略）",
	"get_ip_list":                  "读取指定 IP 地址列表的完整条目（list_ip_lists 仅含条目数不内联 entries）；安全修改路径=本工具读→改 entries→update_ip_list 全量写回；处置单条追加用 add_ip_to_list（幂等，无需读全表）",
	"create_ip_list":               "创建 IP 地址列表：entries 为 {value, remark} 对象数组的 JSON 文本（IP/CIDR+备注）；名称全局唯一（忽略大小写）",
	"update_ip_list":               "更新 IP 地址列表（entries 为 {value, remark} 对象数组的 JSON 文本，全量替换；名称全局唯一）；省略的字段保持现值",
	"delete_ip_list":               "删除 IP 地址列表；被安全策略引用时返回 409，需先解除引用",
	"add_ip_to_list":               "向 IP 地址列表追加单条 IP/CIDR（安全事件处置用）：幂等——value 已存在（生效中）时返回 added=false，已到期条目原位覆盖。remark 按名单语义固定：自定义名单“事件处置”、自动封禁预置名单“手动封禁”；威胁情报内置名单只读（400）",
	"remove_ip_from_list":          "从 IP 地址列表移除单条 IP/CIDR（解封/误封处置）：幂等——value 不在名单时返回 removed=false；自动封禁名单删除条目即解封（IP 重新达标会被再次封禁），误报处置建议配合信任名单豁免；威胁情报内置名单只读（400）。不要用 get_ip_list+update_ip_list 全量写回替代——自动封禁并发写入会被覆盖丢失",
	"toggle_crs_auto_update":       "开启/关闭 CRS 每日自动更新",
	"trigger_crs_update":           "手动触发 CRS 规则库在线更新（检查→下载→安装→重载）",
	"toggle_ip2region_auto_update": "开启/关闭 IP2Region 每日自动更新",
	"trigger_ip2region_update":     "手动触发 IP2Region 数据库在线更新",
	"list_cluster_nodes":           "列出全部集群节点（主/从/待审批）及其同步状态",
	"create_register_token":        "生成一次性集群注册令牌（30 分钟有效），用于新从节点注册",
	"approve_cluster_node":         "审批通过从节点注册申请",
	"reject_cluster_node":          "拒绝从节点注册申请",
	"create_login_ticket":          "为已审批的从节点生成登录票据",
	"update_node_access_url":       "更新从节点的访问地址",
	"delete_cluster_node":          "删除集群节点记录",
	"control_cluster_node_service": "主节点遥控从节点服务（action：start_caddy/stop_caddy/restart_caddy/restart_app），仅主节点管理员 Key 可用；遇证书指纹不匹配先 forget_cluster_node_pin",
	"forget_cluster_node_pin":      "清除主节点对指定从节点的证书指纹钉（服务控制持续 PinMismatch 时的单节点重钉），无钉时幂等成功",
	"forget_cluster_pins":          "从节点清除对主节点的全部证书指纹钉（PinMismatch 自救后下次同步重新钉扎）；主节点调用返回 400",
	"set_cluster_mode":             "将本节点注册到主节点并切换为从节点，等待审批后开始同步；提升为主节点请使用 promote_cluster",
	"get_system_task_logs":         "查看指定任务的文本运行日志（分阶段流水/生命周期行,尾部 256KB）；超预算截断时正文只保留最近 256KB 纯日志并携带 truncated=true（提示行由面板按语言渲染，正文不含提示行）",
	"get_system_task_history":      "查看指定任务的最近 50 次真实运行（开始/耗时/触发/结果）",
	"list_system_tasks":            "查看系统全部定时/后台任务的运行状态、最近执行与下次排程（任务监控聚合视图）",
	"trigger_system_task":          "手动触发指定任务（定时/循环/触发类）——仅主节点管理员；cert-job 行通用冷却仅挡非 failed 行（failed 行冷却中放行并留越冷审计），CA 退避窗口（failed/waiting_ca 行携带 ca_available_after）未到期返回 429（REST 端点可 ?force=true 越过并留越权审计；MCP 越过冷却改用 retry_cert_job 的 force）",
	"toggle_system_task":           "停止/恢复指定任务的自动调度（enabled 布尔）",
	"control_system_task":          "action=restart 重启常驻任务；action=start/stop 用于排障时单独启停常驻循环（日常启停优先用 toggle_system_task 的 enabled）；仅常驻（daemon）族可用（Kind=daemon 恒可控，以 list_system_tasks 的 controllable 字段为准），ID 取自 list_system_tasks",
	"cancel_system_task":           "取消运行中的下载类任务（威胁库/CRS/IP2Region/爬虫库更新等，以 list_system_tasks 的 cancellable 字段为准；已完成部分保留）",
	"promote_cluster":              "将从节点提升为独立主节点（脱离集群）",
	"pull_sync":                    "手动触发从节点立即拉取主节点快照",
	"update_cluster_settings":      "更新集群同步间隔等设置",
	"list_certificate_configs":     "列出全部 DNS 证书配置（DNS 提供商/域名/凭证）",
	"create_certificate_config":    "创建 DNS 证书配置（选择 DNS 提供商+填写 API 凭证）",
	"update_certificate_config":    "更新 DNS 证书配置的凭证或域名",
	"delete_certificate_config":    "删除 DNS 证书配置",
	"test_certificate_config":      "测试 DNS 证书配置的凭证是否有效",
	"list_dns_providers":           "列出支持的 DNS 提供商类型（DNSPod/腾讯云、阿里云、Cloudflare，含各提供商的凭证字段定义与 description 字段说明；列表 DNSPod(腾讯云) 恒首位，其余按 code 升序）",
	"list_ca_providers":            "列出全部 CA 提供商（Let's Encrypt/ZeroSSL/自定义）",
	"get_ca_provider":              "获取指定 CA 提供商详情（含 EAB 凭证）",
	"update_ca_provider":           "更新 CA 提供商配置（名称/Provider/EAB 凭证/并发与限流/启用开关）；目录 URL 不在本工具契约内（请求字段无 directory_url，传入会被忽略）",
	"test_ca_provider":             "测试 CA 提供商连接是否正常",
	"get_cert_job":                 "获取指定证书签发任务的详细状态",
	"get_cert_job_logs":            "查看指定证书任务的签发/续签日志（尾部 256KB）；超预算截断时正文只保留最近 256KB 纯日志并携带 truncated=true（提示行由面板按语言渲染，正文不含提示行）",
	"parse_certificate":            "解析上传的证书内容（域名/有效期/颁发者）",
	"create_user":                  "创建用户（管理员/只读）",
	"update_user":                  "更新用户信息（显示名/角色）；初始化管理员（is_setup_admin=true）不可降级为普通用户（400）",
	"toggle_user_status":           "启用或禁用用户；初始化管理员（is_setup_admin=true）不可禁用（400）",
	"reset_user_password":          "重置用户密码为随机值",
	"delete_user":                  "删除用户；初始化管理员（is_setup_admin=true）不可删除（400）",
	"reset_user_mfa":               "重置用户 MFA（仅管理员）：操作者已启用 MFA 时须提交本人 6 位动态验证码（未启用传空串）；MCP/API Key 路径不走 428 step-up，直接在本接口验码",
	"create_api_key":               "创建 API 密钥（可配置 MCP/只读/IP 白名单）",
	"update_api_key_status":        "更新密钥状态（启用/MCP 开关/只读开关/IP 白名单/有效期）",
	"delete_api_key":               "删除 API 密钥",
	"preview_config":               "预览配置变更效果（不实际应用）",
	"validate_config":              "验证配置文件是否有效",
	"import_config":                "导入 v2 配置备份（覆盖式，先验证后写入）。备份超过 1 MiB 时 MCP 通道不可用（网关体积上限），请改用管理面板或 REST 导入",
	"validate_import":              "验证导入文件是否有效（不写入）。备份超过 1 MiB 时 MCP 通道不可用（网关体积上限），请改用管理面板或 REST 导入",
	"import_v1_config":             "导入 v1（nginx 版）配置，自动转换为 v2 规则。备份超过 1 MiB 时 MCP 通道不可用（网关体积上限），请改用管理面板或 REST 导入",
	"get_rule_caddy_config":        "查看指定规则生成的 Caddy JSON 配置片段",
	"get_rule_metrics_history":     "查看指定规则的历史请求数/状态码/流量趋势（range 参数选窗：1h/6h/24h/7d，默认 24h；跨规则全局趋势用 get_metrics_history）",
	"get_rule_logs":                "查看指定规则最近的访问日志（返回最近 1000 行尾读，无 offset 续读——增量续读请走 REST log-stream 端点）",
	"get_rule_cert_info":           "查看指定规则的证书信息（域名/到期/来源）",
	"get_caddy_status":             "查看 Caddy 进程运行状态",
	"get_caddy_config":             "查看 Caddy 当前加载的完整 JSON 配置",
	"get_caddy_logs":               "查看 Caddy 运行日志（runtime/server/proxy/tls，按类型过滤）",
	"update_caddy_config":          "直接更新 Caddy 配置：content 传完整 Caddy 配置的 JSON 文本（字符串形式；与 REST PUT /caddy/config 同形，高级操作慎用）",
	"start_caddy":                  "启动 Caddy 进程",
	"stop_caddy":                   "停止 Caddy 进程",
	"restart_caddy":                "重启 Caddy 进程",
	"get_admin_tls":                "查看管理面板 HTTPS 配置（启用状态/模式/证书信息）",
	"update_admin_tls":             "更新管理面板 HTTPS 配置",
	"inspect_admin_tls":            "检查管理面板 HTTPS 证书有效性",
	"get_system_metrics":           "查看系统资源使用（CPU/内存/磁盘/网络）",
	"get_system_logs":              "查看应用运行日志",
	"restart_system":               "重启应用服务（更新配置后生效）",
	"get_rule_metrics":             "查看指定规则的实时指标（请求数/状态码/连接数）",
	"get_metrics_history":          "查看历史指标趋势（按小时/天聚合，interval 参数选窗，可按 rule_id 过滤单规则；单规则固定窗口趋势用 get_rule_metrics_history 的 range）",
	"get_connections":              "查看全局 TCP 连接状态分布（established/time_wait 等计数）",
}
