package mcpserver_test

import (
	"strings"
	"testing"

	"lazy-balancer-v2/internal/mcpserver"
)

// TestMCPToolSpecs_cover_registeredGinRoutes MCP 工具↔路由对照绊线
// 每个工具的 (method, path) 必须命中 SetupRouter 注册的真实路由——工具指向已
// 改名/删除的路由只会在 Agent 调用时 404，编译期与既有测试均不可见（OpenAPI
// 侧有同款绊线，MCP 侧此前为空白）。{param} 形态经 apipath.ToGin 反向
// 归一为 Gin 的 :param 后比对。
func TestMCPToolSpecs_cover_registeredGinRoutes(t *testing.T) {
	router := newAPIDocTestRouter(t)
	registered := make(map[string]struct{}, len(router.Routes()))
	for _, route := range router.Routes() {
		registered[route.Method+" "+route.Path] = struct{}{}
	}
	missing := 0
	specs := mcpserver.ListToolSpecs()
	for _, spec := range specs {
		ginPath := mcpserver.GinPathForTest(spec.Path)
		if _, ok := registered[spec.Method+" "+ginPath]; !ok {
			t.Errorf("工具 %s 指向未注册路由 %s %s——REST 路由已改名/删除而工具规格未同步", spec.Name, spec.Method, spec.Path)
			missing++
		}
	}
	if missing == 0 && len(specs) == 0 {
		t.Fatal("工具清单为空——ListToolSpecs 可能已重构，请同步更新本绊线")
	}
}

// mcpUncoveredRoutes：注册但无 MCP 工具覆盖的路由的显式豁免清单
// 2026-09 审计）。此前 parity 绊线只验「工具→路由」单向，新 REST 路由落地时
// 无机制迫使决策者考虑 MCP 暴露——本清单 + 双向断言补上：新增无工具路由必须
// 在此登记豁免理由（或补工具）；清单项不再注册时测试同样报错，防清单腐化。
var mcpUncoveredRoutes = map[string]string{
	// —— 授权与云端（专业版）：激活/离线导入/清除/同步/众包自愿开关是节点级的
	//    授权管理动作（改变本节点能力面与对外上报行为），只应由管理员在面板完成；
	//    Agent 不应远程改变节点授权或隐私选择。规则包选择随策略编辑端点族
	//    （/security/policies）由 update_security_policy 工具承载的通用载荷之外的
	//    独立端点，同样不暴露。
	"GET /api/v1/license":                             "授权与云端概况：节点授权状态与云端同步状态，Agent 无消费场景",
	"PUT /api/v1/license/cloud-opt-in":                "逐节点云端服务隐私选择，Agent 不应远程改变",
	"POST /api/v1/license/activate":                   "在线激活授权：改变本节点能力面，仅限管理员面板操作",
	"POST /api/v1/license/offline":                    "导入离线授权包：改变本节点能力面，仅限管理员面板操作",
	"POST /api/v1/license/deactivate":                 "清除授权：专业版能力立即停用，仅限管理员面板操作",
	"POST /api/v1/license/sync":                       "手动同步云端内容：与规则包/情报库定时任务同体，Agent 可等待任务周期",
	"PUT /api/v1/license/managed-defense/auto-update": "托管内容（规则包/地址库）逐源自动更新开关：与 /security/threat-lib/:id/flags 同口径的低频管理面板操作",
	"PUT /api/v1/license/managed-defense/schedule":    "Lazy 威胁库定时更新排程：与 /security/threat-lib/schedule 同口径的低频管理面板操作",
	// —— 众包隐私授权与云备份（2026-12-15）：同意/撤回是节点所有者的隐私选择，
	//    恢复密钥与云端备份还原是只此一次的高敏动作，均只应由管理员在面板完成。
	"GET /api/v1/license/cloud-consent":                     "云服务隐私确认状态：节点所有者的隐私选择，Agent 无消费场景",
	"GET /api/v1/license/crowd-consent":                     "众包隐私授权状态：节点所有者的隐私选择，Agent 无消费场景",
	"GET /api/v1/settings/cloud-backup":                     "云备份设置与列表：含恢复所需的高敏元数据，Agent 无消费场景",
	"PUT /api/v1/settings/cloud-backup":                     "更新云备份设置：改变本节点对外上传行为，仅限管理员面板操作",
	"POST /api/v1/settings/cloud-backup/run":                "立即云备份：触发对外上传，仅限管理员面板操作",
	"GET /api/v1/settings/cloud-backup/recovery-key":        "恢复密钥只显示一次：高敏动作，仅限管理员面板操作",
	"POST /api/v1/settings/cloud-backup/recovery-key/reset": "重置云备份恢复密钥：高敏且只显示一次，仅限管理员面板操作",
	"POST /api/v1/settings/cloud-backup/restore/preview":    "云备份还原预览：解密在本节点完成，Agent 不应触发",
	"POST /api/v1/settings/cloud-backup/restore":            "从云备份还原：整库覆盖，仅限管理员面板操作",
	"POST /api/v1/settings/cloud-backup/download":           "下载云备份：解密在本节点完成并落为含凭据的备份文件，Agent 不应触发",
	"DELETE /api/v1/settings/cloud-backup/:id":              "删除云备份：面板历史表的删除动作，Agent 无消费场景",
	"POST /api/v1/security/events/:id/false-positive":       "标记误报：只累计到规则号的质量反馈，随心跳上报，Agent 无消费场景",
	"PUT /api/v1/license/crowd-telemetry":                   "众包情报上报自愿开关：节点隐私选择，Agent 不应远程改变",
	"PUT /api/v1/security/policies/:id/rule-packs":          "策略的规则包选择：专业版策略编辑附属端点，随策略编辑在面板完成",
	// —— 集群内部机器接口（2026-11-22 集中汇聚）：仅从节点持集群令牌调用，
	//    MCP 认证为 API Key（用户身份）且目标为同一节点自身——Agent 无场景。
	"POST /api/v1/cluster/events/report":     "从节点事件上报：集群令牌认证的机器接口，MCP 以 API Key 认证且无集群令牌来源",
	"POST /api/v1/cluster/node-stats/report": "从节点日报统计上报：同上，集群令牌认证机器接口",
	// —— 威胁大屏（前端全屏可视化专用；Agent 侧 get_security_overview +
	//    list_security_events 已覆盖同等数据面，专用工具冗余）——
	"GET /api/v1/security/overview/threat-screen":              "威胁大屏聚合（24h 总量/拦截率/限流/活跃源/国家计数 Top5）：前端全屏可视化数据源；Agent 可用 get_security_overview/list_security_events 等价获取",
	"GET /api/v1/security/events/feed":                         "威胁大屏增量事件流（since_id 游标）：大屏 3 秒轮询专用形态；Agent 可用 list_security_events 按时间倒序等价查询",
	"GET /api/v1/security/events/toast-summary":                "威胁大屏攻击弹框精确聚合：按游标扫描全部新安全事件并 aggregate，前端弹框专用；Agent 可用 list_security_events 自行聚合",
	"GET /api/v1/security/overview/threat-screen/attack-flow":  "威胁大屏攻击光流内存环形缓冲：采样态势可视化专用；安全事件日志仍可用 list_security_events 查询",
	"GET /api/v1/security/overview/threat-screen/traffic":      "大屏实时流量快照代理（Caddy admin 计数器）：光流可视化专用 1-2s 轮询数据源；Agent 无消费场景",
	"POST /api/v1/security/overview/threat-screen/collector":   "大屏流量采集租约申请/续租：浏览器生命周期内部动作，Agent 无 UI 会话场景且不应远程控制采集开关",
	"GET /api/v1/security/overview/threat-screen/events":       "大屏逐请求正常流量增量事件流：前端光流可视化专用，Agent 无消费场景",
	"DELETE /api/v1/security/overview/threat-screen/collector": "大屏流量采集租约释放：浏览器生命周期内部动作，Agent 无 UI 会话场景",
	// —— IP 快捷弹框处置：remove-ip 已有 remove_ip_from_list 工具覆盖——
	// —— 认证 / 会话 / MFA（JWT 会话专属；MCP 仅 API Key，无用户会话概念）——
	"GET /api/v1/auth/setup":               "首次初始化探测：用户表为空时返回 needs_setup=true，前端引导创建首个管理员",
	"POST /api/v1/auth/setup":              "首次初始化：创建首个管理员账号，用户表非空后 403",
	"POST /api/v1/auth/login":              "JWT 会话专属：密码+MFA 登录签发会话令牌，MCP 仅 API Key 认证",
	"POST /api/v1/auth/logout":             "JWT 会话专属：吊销当前会话 jti；API Key 无会话可吊销（直接 404）",
	"POST /api/v1/auth/ticket-login":       "一次性票据登录：SSO/跨节点票据换 JWT，Agent 无票据来源",
	"GET /api/v1/auth/mfa/status":          "JWT 会话专属：当前会话用户的 MFA 绑定状态",
	"POST /api/v1/auth/mfa/setup":          "JWT 会话专属：生成 MFA 绑定密钥（pending），绑定当前会话用户",
	"POST /api/v1/auth/mfa/activate":       "JWT 会话专属：激活 pending MFA 绑定并一次性返回恢复码",
	"POST /api/v1/auth/mfa/disable":        "JWT 会话专属：禁用当前会话用户的 MFA（双重确认）",
	"POST /api/v1/auth/mfa/verify":         "JWT 会话专属：登录流程第二步 MFA 动态码验证",
	"POST /api/v1/auth/mfa/verify-step":    "JWT 会话专属：写操作 428 step-up 换发刷新 mfa_ts 的新 JWT；MCP/API Key 路径不走 428",
	"POST /api/v1/auth/mfa/recovery-codes": "JWT 会话专属：重生成当前会话用户的恢复码",
	// —— 用户自助端点（JWT 会话专属：me 系列操作的是当前会话用户）——
	"GET /api/v1/users/me":                 "JWT 会话专属：当前会话用户档案自助查询",
	"PATCH /api/v1/users/me":               "JWT 会话专属：当前会话用户自助更新档案",
	"GET /api/v1/users/me/api-keys":        "JWT 会话专属：当前会话用户名下 API Key 列表",
	"POST /api/v1/users/me/api-keys":       "JWT 会话专属：为当前会话用户创建 API Key",
	"PATCH /api/v1/users/me/api-keys/:id":  "JWT 会话专属：当前会话用户自助变更自己的 API Key 状态",
	"DELETE /api/v1/users/me/api-keys/:id": "JWT 会话专属：当前会话用户自助删除自己的 API Key",
	// —— 集群机器接口（注册密钥 / 集群令牌 / HMAC 票据认证，非 API Key 路径）——
	"POST /api/v1/cluster/register":             "集群机器接口：从节点发起注册（注册密钥随请求体提交，公开路由）",
	"GET /api/v1/cluster/register/:id/status":   "集群机器接口：从节点轮询自身注册审批状态（注册密钥认证）",
	"POST /api/v1/cluster/registration/confirm": "集群机器接口：主节点钉扎从节点证书指纹后确认注册（集群令牌认证）",
	"GET /api/v1/cluster/sync/snapshot":         "集群机器接口：从节点拉取全量同步快照（集群令牌认证；MB 级批量数据，支持 since_version/304）",
	"GET /api/v1/cluster/sync/waf-files":        "集群机器接口：从节点按哈希差量拉取完整 CRS 规则树与 GeoIP 数据库（集群令牌认证；MB 级 tar/xdb）",
	"POST /api/v1/cluster/nodes/report":         "集群机器接口：从节点上报健康状态（集群令牌认证；定时上报非人工操作）",
	"POST /api/v1/cluster/service-control":      "集群机器接口：主节点签发的一次性 HMAC 票据在从节点侧的服务控制入口（control_cluster_node_service 工具是主节点侧遥控入口，二者为同一条控制链的两端）",
	// —— MCP 会话可见性与调用统计（前端管理页专用；无 Agent 消费场景）——
	"GET /api/v1/security/mcp-sessions":                 "前端“MCP 会话”管理页数据源（在线会话可见/属主/来源展示）；Agent 不需要观察其他会话",
	"POST /api/v1/security/mcp-sessions/:id/disconnect": "前端会话管理动作（管理员强制断开）；不暴露为 MCP 工具——Agent 经自身会话接入，无远程终止他人会话场景",
	"GET /api/v1/notification/mcp/stats":                "通知中心统计卡片数据源（今日调用/错误率/TOP 工具/趋势聚合）；前端可视化专用，Agent 无消费场景",
	// —— 流式端点（MCP 无流式语义）——
	"GET /api/v1/rules/:caddy_id/log-stream": "offset 增量续读规则访问日志（单次请求-响应、无长连接）；MCP 工具 get_rule_logs 为最近 1000 行尾读（无 offset 续读），Agent 查近期日志用 get_rule_logs，需增量续读时走本 REST 端点",
	// —— 批量便捷端点（面向面板列表轮询的批量形态；Agent 用单条工具）——
	"POST /api/v1/rules/cert-info":                     "批量便捷端点：一次查最多 200 个 caddy_id 的证书信息，供面板规则列表轮询；Agent 用 get_rule_cert_info 按单条查",
	"POST /api/v1/certificates/jobs/current":           "批量便捷端点：一次查最多 200 个 rule_id 的当前任务，供面板规则列表轮询任务状态；Agent 用 list_cert_jobs 按 rule_id 过滤",
	"POST /api/v1/security/policies/batch-bind":        "UI 批量便利端点：规则列表多选批量绑定（单事务单渲染）；绑定原语已被 set_rule_security_policies（PUT /security/rules/:caddy_id/policies）覆盖，Agent 逐规则调用即可",
	"POST /api/v1/security/policies/:id/bindings/bulk": "UI 批量便利端点：策略保存/绑定弹框的 bind+unbind 批量形态（单事务单渲染）；Agent 用 set_rule_security_policies 逐规则设置完整绑定集即可达成同等结果",
	"POST /api/v1/rules/batch-block-pages":             "API 批量便利端点（面板未消费，保留供外部自动化；R4 历史裁定：已发布稳定版公开 API 面不删）：规则列表多选批量设置阶段拦截页（2026-11 裁定停写：零写入零渲染零版本推进，no-op 受理）；阶段页字段属规则载荷，原语已被 update_rule（PUT /rules/:caddy_id 的 4 个阶段页字段）覆盖，Agent 逐规则调用即可",
	"POST /api/v1/security/policies/:id/split":         "UI 批量便利端点：混合策略一键拆分迁移（复合操作）；原语已被 create_security_policy / set_rule_security_policies / delete_security_policy 覆盖，Agent 可逐步完成同等迁移",
	// —— 场景防护（计划第 4 节）：页面驱动的主从向导动作与页面视图 ——
	"GET /api/v1/security/scenarios":                "场景防护页视图（目录/意图/强度/规模/站点适配/冲突）：前端页面专用聚合面；策略实态经 list_security_policies/get_security_policy 已可读，托管身份两列（scenario_key/managed_hash）随实态下发",
	"GET /api/v1/security/scenarios/scale-preview":  "页面设置弹框的即时阈值试算（纯内存预览，结果与 list/get_security_policies 的策略字段口径同源）；Agent 读策略实态走 get_security_policy 即可",
	"GET /api/v1/security/scenarios/autotune":       "场景页内嵌的净业务流量预估与档位分布派生面板（含近 7 天小时曲线与本地回退历史快照），属 UI 场景页专用聚合视图；Agent 读策略实态走 list/get_security_policies",
	"PUT /api/v1/security/scenarios/autotune":       "UI 场景页内嵌的预估模式切换入口（联动场景统一应用通道下发与留痕），只应由管理员在页面确认；Agent 调整防护阈值走既有策略编辑接口",
	"PUT /api/v1/security/scenarios/autotune/apply": "UI 场景页预估建议应用/解锁/快照回退复合动作（整批场景重应用+重载），只应由管理员在页面确认执行；Agent 不应触发整批托管面切换",
	"PUT /api/v1/security/scenarios/apply":          "UI 场景页向导动作：整批托管策略/名单/绑定/自动封禁复合写入（单事务+强制重载），只应由管理员在页面预览后确认执行；Agent 无意图会话且不应整批改写托管面",
	"POST /api/v1/security/scenarios/:key/reset":    "UI 场景页动作：单场景托管策略恢复标准（回模板、清自定义标记）；Agent 定制托管配置应走 duplicate_security_policy 复制后编辑副本",
	"GET /api/v1/security/threat-lists/builtin":     "策略编辑器引用选择器数据源：Lazy 地址库两级的稳定引用名、条数、版本与授权/安装态（面板可用性提示）；Agent 引用系统名单走 list_ip_lists（含 system=1 行的 name/id）并以 sys:<名> 写入 ip_acl_list_refs",
	// —— OIDC 认证集成(v2.3.0):浏览器跳转/回调链路,Agent 无消费场景;
	// 配置管理属低频管理面板操作(测试连接为发现探测,面板专用) ——
	"GET /api/v1/security/human/stats": "总览卡人机验证统计（挑战发放/通过/失败/封禁计数）：admin 代理的瞬时遥测计数，无持久化语义、无写操作；Agent 判断拦截效果时消费 get_security_overview（WAF/事件口径）即可",
	"GET /api/v1/security/human/live":  "总览卡实时挑战运行态（lbhuman 内存会话：等待/通过/失败/过期 + TTL 倒计时）：2s 轮询的面板可视化遥测，无持久化语义、无写操作；Agent 判断拦截效果消费 get_security_overview 即可",
	"GET /api/v1/auth/oidc/status":     "登录页按钮显隐(浏览器会话探测),无 Agent 场景",
	"GET /api/v1/auth/oidc/login":      "浏览器 302 跳转 IdP 授权页(交互式登录链路)",
	"GET /api/v1/auth/oidc/callback":   "IdP 授权码回调(浏览器重定向链路)",
	"GET /api/v1/settings/oidc":        "OIDC 配置管理(低频管理面板操作)",
	"PUT /api/v1/settings/oidc":        "OIDC 配置管理(低频管理面板操作)",
	"POST /api/v1/settings/oidc/test":  "OIDC 发现探测(配置向导专用,面板交互)",
	"DELETE /api/v1/settings/oidc":     "OIDC 配置管理(低频管理面板操作)",
	// —— 自动备份(v2.3.x):备份/还原链路为低频管理面板操作,且备份文件含
	//    私钥与凭证明文(下载为二进制流,MCP 通道不支持);还原覆盖全量配置,
	//    面板有二次确认交互 ——
	"GET /api/v1/settings/auto-backup":     "自动备份设置与备份列表(低频管理面板操作)",
	"PUT /api/v1/settings/auto-backup":     "自动备份设置保存(低频管理面板操作)",
	"POST /api/v1/auto-backup/run":         "手动触发一次完整备份(低频管理面板操作;备份含凭证材料)",
	"DELETE /api/v1/auto-backup/:id":       "备份删除(低频管理面板操作;面板有二次确认)",
	"POST /api/v1/auto-backup/:id/restore": "备份还原——覆盖全量配置(低频管理面板操作;面板有二次确认)",
	"GET /api/v1/auto-backup/:id/download": "备份文件下载(lbbak 二进制流含私钥与凭证明文,MCP 通道不支持二进制下载)",
	// —— 面板表单流程专属 ——
	"POST /api/v1/certificate-configs/test": "面板“先测后存”表单流程：测试尚未保存的 DNS 配置（凭证随请求体内联提交）；Agent 流程中配置已落库，用 test_certificate_config（/certificate-configs/:id/test）",
	// —— 面板展示 / 监控抓取（REST 专用只读数据）——
	"GET /api/v1/branding":                      "面板前端品牌文案渲染（app_name/页脚/版本），公开只读；运维对象是 Caddy 而非面板 UI，Agent 无消费场景",
	"GET /api/v1/caddy/metrics":                 "Caddy 原始指标（请求总量/在途计数），供 Prometheus 抓取与面板展示；Agent 监控走 get_metrics_dashboard/get_metrics_overview 聚合工具",
	"GET /api/v1/caddy/host-metrics":            "Caddy 按域名粒度的指标统计，面板主机视图数据源；Agent 监控走 get_metrics_dashboard 聚合工具",
	"GET /api/v1/audit-logs/options":            "审计日志页筛选下拉选项（操作人/操作/对象去重值+频次），面板 UI 辅助数据；Agent 直接用 list_audit_logs 的筛选参数查询",
	"GET /api/v1/logs/stats":                    "9 类日志的存储大小/轮转/保留策略状态，面板日志页展示用；不涉及 Agent 的排障操作路径",
	"GET /api/v1/security/crs/setup":            "CRS setup.conf 配置文件原文查看，面板 CRS 配置展示用；Agent 排查规则走 get_crs_rule/get_crs_rule_index",
	"GET /api/v1/security/crs/msg-zh":           "CRS 规则标题中文映射缓存，仅供面板标题展示；Agent 查规则原文走 get_crs_rule / get_crs_rule_index",
	"GET /api/v1/security/events/count":         "IP 弹框上下文查询(近 N 天单 IP 事件计数),轻量专用端点;MCP 场景用 list_security_events 的 ip 过滤+total 覆盖同等信息",
	"GET /api/v1/system/tasks/stats-24h-series": "面板“近 24 小时执行”时间序列图专用聚合（task_runs 分小时桶）；Agent 查任务状态用 list_system_tasks/get_system_task_history 覆盖同等信息",
	// 签名主机升级不是 MCP 主机控制面：状态是面板轮询投影；预检/提交仅管理员
	// 面板 + MFA 操作（检查/提交），MCP/API Key 不走 428，且容器变更由主机 updater 独立执行。
	"GET /api/v1/system/app-upgrade":        "升级阶段是面板轮询投影，Agent 无消费场景",
	"POST /api/v1/system/app-upgrade/check": "签名主机升级检查仅管理员面板 + MFA（节点自取官网目录并验签）；MCP 不承担检查令牌的签发面",
	"POST /api/v1/system/app-upgrade":       "签名主机升级仅管理员面板 + MFA 提交，由主机 updater 执行；不开放 Agent 主机控制",
	// 主节点面板替从节点升级应用同理：签名清单经集群服务控制通道下发给从节点的主机
	// updater 执行，不开放 Agent 主机控制。
	"POST /api/v1/cluster/nodes/:id/app-upgrade/check": "主节点替从节点检查升级仅管理员面板 + MFA（清单由主节点取自官网目录并验签）；MCP 不承担检查面",
	"POST /api/v1/cluster/nodes/:id/app-upgrade":       "主节点替从节点提交签名升级仅管理员面板 + MFA，由从节点主机 updater 执行；不开放 Agent 主机控制",
	// —— 威胁情报库（v2.3.x）：内置只读源的面板管理面。CRS/IP2Region 同族端点
	//    已有 toggle/trigger 工具覆盖，威胁库按面板低频操作口径未补工具（能力面
	//    不一致为已知状态，如需 Agent 侧管理再按需补） ——
	"GET /api/v1/security/threat-lib":             "威胁库源列表与条目合计数（面板规则集卡片数据源）",
	"PUT /api/v1/security/threat-lib/auto-update": "威胁库自动更新总闸（低频管理面板操作）",
	"PUT /api/v1/security/threat-lib/:id/flags":   "威胁库逐源更新开关（低频管理面板操作）",
	"POST /api/v1/security/threat-lib/update":     "手动更新威胁库（低频管理面板操作；CRS/IP2Region 同族端点已有工具，本族按面板低频口径未补）",
	// 自动封禁：面板状态卡/配置弹框专用面 ——
	"GET /api/v1/security/autoban":                         "自动封禁六项配置读（面板配置弹框数据源）",
	"PUT /api/v1/security/autoban":                         "自动封禁配置写（低频管理面板操作；保存联动调度启停）",
	"GET /api/v1/security/autoban/status":                  "自动封禁运行态/今日封禁/观察建议聚合（面板状态卡轮询数据源）",
	"GET /api/v1/security/autoban/recidivism":              "累犯历史下钻（面板“累犯升级”弹框数据源）；Agent 判断拦截效果消费 get_security_overview 即可",
	"DELETE /api/v1/security/autoban/recidivism":           "累犯历史重置（低频管理面板操作；面板有二次确认）",
	"DELETE /api/v1/security/autoban/recidivism/:identity": "单条累犯身份移除（低频管理面板操作；面板弹框操作列有移除按钮，封禁中禁用须先取消封禁）",
	"GET /api/v1/security/ip-lists/:id/export":             "名单 TXT 导出下载（文本附件下载，面板地址列表页操作）",
	"POST /api/v1/security/ip-lists/:id/ips/batch":         "名单批量导入条目（面板地址列表页 CSV 导入单次提交，与名单管理同域由面板操作）",
	// —— 规则库定时调度（v2.3.x）：三库排程设置为低频管理面板操作 ——
	"PUT /api/v1/security/crs/schedule":             "CRS 定时更新排程（低频管理面板操作）",
	"GET /api/v1/security/reconcile/stale":          "规则库/地址库更新后失效引用的汇总对账读取，规则集页横幅与面板排查用",
	"PUT /api/v1/security/ip2region/schedule":       "IP2Region 定时更新排程（低频管理面板操作）",
	"PUT /api/v1/security/threat-lib/schedule":      "威胁库定时更新排程（低频管理面板操作）",
	"GET /api/v1/security/threat-lib/update/status": "威胁库更新任务状态（面板更新弹框轮询数据源）",
	"GET /api/v1/security/threat-lib/update/logs":   "威胁库更新日志（面板更新弹框日志流）",
	// —— 爬虫地址库（v2.3.8）：内置只读源的面板管理面。CRS/IP2Region 同族端点
	//    已有 toggle/trigger 工具而本族未补——能力面不一致为已知状态，按「面板
	//    低频操作」口径维持豁免；如需 Agent 侧管理爬虫库再按需补工具 ——
	"GET /api/v1/security/crawler-lib":               "爬虫地址库源列表与条目合计数（面板规则库卡片数据源）",
	"PUT /api/v1/security/crawler-lib/auto-update":   "爬虫地址库自动更新总闸（低频管理面板操作；CRS/IP2Region 同族已有工具，本族按低频口径未补）",
	"PUT /api/v1/security/crawler-lib/schedule":      "爬虫地址库定时更新排程（低频管理面板操作）",
	"PUT /api/v1/security/crawler-lib/:id/flags":     "爬虫地址库逐源更新开关（低频管理面板操作）",
	"POST /api/v1/security/crawler-lib/update":       "手动更新爬虫地址库（低频管理面板操作；CRS/IP2Region 同族已有工具，本族按低频口径未补）",
	"GET /api/v1/security/crawler-lib/update/status": "爬虫地址库更新任务状态（面板更新弹框轮询数据源）",
	"GET /api/v1/security/crawler-lib/update/logs":   "爬虫地址库更新任务日志（面板更新弹框日志流）",
	// —— 集群节点站点坐标：主节点节点列表专用，不走 MCP ——
	"PUT /api/v1/cluster/nodes/:id/site": "主节点为指定从节点配置大屏站点坐标（集群节点管理 UI 专用；MCP 集群工具不承载节点本地展示配置）",
	// —— MCP 自身镜像端点 ——
	"POST /api/v1/mcp":             "MCP Streamable HTTP JSON-RPC 端点本身：工具调用的入口即 MCP 协议，不是可经 MCP 转发的 REST 操作",
	"GET /api/v1/mcp/tools":        "MCP 自身镜像端点：OpenAPI 形态的工具清单，供外部集成方发现工具",
	"GET /api/v1/mcp/ops-playbook": "MCP 自身镜像端点：注入 MCP system prompt 的运维手册文本",

	"PUT /api/v1/security/ip2region/v6-enabled": "IP 地理库 IPv6 开关为面板 UI 专用运维操作（数据源配置态，非告警/巡检面板 UI）",
	"GET /api/v1/metrics/connections/list":      "连接明细（活跃/待关闭/已关闭四分类+归属地+WAF 叠加，面板连接监控弹框数据源；audit140）",
	// —— 通知中心（订阅/投递/通道为「当前会话用户」自助语义；设置与日报触发
	//    为管理员 Web 控制台低频操作；通知消费在用户侧通道完成，Agent 无收件场景）——
	"GET /api/v1/notification/catalog":                "事件目录只读参考（订阅矩阵 UI 数据源；无 Agent 消费场景）",
	"GET /api/v1/notification/subscriptions":          "JWT 会话专属：当前会话用户订阅矩阵自助读取（三态：启用行=订阅、停用行=显式 opt-out、无行=目录默认兜底）",
	"PUT /api/v1/notification/subscriptions":          "JWT 会话专属：当前会话用户订阅自助批量设置（启用行 UPSERT；min_level 空串=停用，无行用户补建 opt-out 行使默认兜底不再投递）",
	"GET /api/v1/notification/deliveries":             "JWT 会话专属：当前用户投递流水（?all=1 管理员排障视角为 Web 控制台语义）",
	"POST /api/v1/notification/deliveries/:id/resend": "投递重发：属主本人自助重试动作；Agent 无通知收件场景",
	"GET /api/v1/notification/channels":               "JWT 会话专属：当前用户通知通道列表（管理员全平台元数据为 Web 控制台语义）",
	"POST /api/v1/notification/channels":              "JWT 会话专属：当前用户创建自己的通知通道（自助凭据面，MCP 不承载）",
	"PUT /api/v1/notification/channels/:id":           "JWT 会话专属：属主/管理员更新通知通道（自助凭据面，MCP 不承载）",
	"DELETE /api/v1/notification/channels/:id":        "JWT 会话专属：属主/管理员删除通知通道（自助凭据面，MCP 不承载）",
	"POST /api/v1/notification/channels/:id/test":     "通道测试发送：属主/管理员自助验证动作（真实外发一条测试消息，Agent 不管理通道）",
	"GET /api/v1/notification/settings":               "管理员凭据/开关/阈值读取（secret 只回“已配置”布尔，Web 控制台低频管理操作）",
	"PUT /api/v1/notification/settings":               "管理员凭据/开关/阈值写入（部分更新，Web 控制台低频管理操作）",
	"GET /api/v1/notification/daily":                  "JWT 会话专属：当前用户日报配置读取（自助 UI，MCP 不承载）",
	"PUT /api/v1/notification/daily":                  "JWT 会话专属：当前用户日报配置保存（自助 UI，MCP 不承载）",
	"POST /api/v1/notification/daily/preview":         "日报预览：按请求配置渲染昨日真实数据不落库（Web 控制台预览语义）",
	"POST /api/v1/notification/daily/test":            "日报测试发送：本人或管理员代管目标用户的即时投递动作（Web 控制台低频操作，Agent 无消费场景）",
	"GET /api/v1/security/test/options":               "安全策略测试的下拉数据：面板交互专用（Agent 无消费场景）",
	"POST /api/v1/security/test/simulate":             "安全策略测试（模拟）：面板交互的即时求值，不落库不改配置（Agent 无消费场景）",
	"POST /api/v1/security/test/real":                 "安全策略测试（真实请求）：面板交互发起的真实请求（Agent 无消费场景）",
	"POST /api/v1/notification/settings/smtp-test":    "SMTP 连通性测试：管理员诊断动作（真实握手/发信，Agent 无凭据管理场景）",
	"GET /api/v1/api-keys/access-overview":            "管理员接入统计读取：REST 内存环形采集+MCP 专属统计并存（Agent 无消费场景）",
	"POST /api/v1/notification/daily/trigger":         "手动触发全员日报：管理员即时投递动作（与 Scheduled 任务体同源，Web 控制台低频操作）",
	"POST /api/v1/notification/qq/bind-code":          "QQ 扫码绑定产码：手机 QQ 扫码授权闭环的浏览器侧行为（Agent 无扫码场景）",
	"GET /api/v1/notification/qq/bind-code":           "QQ 扫码绑定轮询：绑定完成时凭据落库+openid 通道绑定（浏览器侧轮询）",
	"POST /api/v1/notification/feishu/pair":           "飞书配对码发起：用户在飞书里向机器人发「绑定 <码>」完成绑定（Agent 无飞书场景）",
	"GET /api/v1/notification/feishu/pair":            "飞书配对结果轮询：bound 时回填接收者（浏览器侧轮询，Agent 无飞书场景）",
	"DELETE /api/v1/notification/feishu/pair":         "飞书配对取消：弹框关闭/切类型时清理（浏览器侧绑定流程，Agent 无飞书场景）",
	"POST /api/v1/notification/bind-session":          "绑定会话注册：弹框扫码确认后注册（浏览器侧绑定流程，Agent 无扫码场景）",
	"GET /api/v1/notification/bind-session":           "绑定会话轮询：phase/连接态（浏览器侧轮询）",
	"DELETE /api/v1/notification/bind-session":        "绑定会话取消：弹框取消清理（浏览器侧绑定流程，Agent 无扫码场景）",
	"GET /api/v1/notification/delivery-trend":         "投递趋势：per-user 7天统计（Agent 无消费场景）",
	"GET /api/v1/notification/delivery-stats":         "投递分布统计：7天三维分布（Agent 无消费场景）",
	"GET /api/v1/notification/admin/overview":         "管理员通知概览：全平台统计+用户列表（Agent 无消费场景）",
	"GET /api/v1/notification/rules":                  "通知规则聚合视图：per-user 配置管理（Agent 无消费场景）",
	"POST /api/v1/notification/rules/:id":             "通知规则更新：per-user 配置管理（Agent 无消费场景）",
	"POST /api/v1/notification/rules/:id/test":        "通知规则测试发送：per-user 诊断动作（Agent 无消费场景）",
	"GET /api/v1/notification/daily/targets":          "日报投递目标查询：per-user 透明化（Agent 无消费场景）",
}

func TestMCPUncoveredRoutes_areExplicitlyExempted(t *testing.T) {
	router := newAPIDocTestRouter(t)
	covered := make(map[string]struct{})
	for _, spec := range mcpserver.ListToolSpecs() {
		covered[spec.Method+" "+mcpserver.GinPathForTest(spec.Path)] = struct{}{}
	}
	registered := make(map[string]struct{}, len(router.Routes()))
	for _, route := range router.Routes() {
		if !strings.HasPrefix(route.Path, "/api/v1/") ||
			route.Path == "/api/v1/docs" || route.Path == "/api/v1/openapi.yaml" {
			continue
		}
		key := route.Method + " " + route.Path
		registered[key] = struct{}{}
		if _, hasTool := covered[key]; hasTool {
			continue
		}
		if _, exempted := mcpUncoveredRoutes[key]; !exempted {
			t.Errorf("路由 %s 无 MCP 工具覆盖且未登记豁免——请补工具或在 mcpUncoveredRoutes 登记理由", key)
		}
	}
	for key := range mcpUncoveredRoutes {
		if _, ok := registered[key]; !ok {
			t.Errorf("豁免清单项 %s 不是已注册路由——路由已删除/改名，清单需同步", key)
		}
		if _, ok := covered[key]; ok {
			t.Errorf("豁免清单项 %s 已被 MCP 工具覆盖——豁免已失效，请从 mcpUncoveredRoutes 移除（清单只许登记未覆盖路由）", key)
		}
	}
}
