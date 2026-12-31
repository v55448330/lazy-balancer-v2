package services

// 审计路由分类：AuditPolicyExplicit 由 handler 亲自记录、
// AuditPolicyGeneric 由 auditMiddleware 生成通用行、AuditPolicySkip 不要求 handler
// 留痕（登记为 Skip 的路由不在绊线扫描面内；handler 仍可自行留痕）。
//
// 通用审计不覆盖 4xx（auditMiddleware 在 400≤status<500 时直接返回）：
//   - 401/403/428 由各守卫经 recordAuthenticationRejection 留痕；429 分两类：
//     handler/守卫级限流经 recordAuthenticationRejection 留痕（含去重），
//     中间件级限流（登录/注册/MCP/集群机器接口桶）在身份判定前拒绝、有意
//     不记操作审计（无操作者可归因，权威痕迹在访问日志；见 middleware.go
//     各 abort 站点注释），不是留白缺口；
//   - 400/409（参数错误、导入与集群写冲突）在 handler 未显式记录时**没有**
//     通用审计行——权威痕迹在访问日志与具体 handler 的显式事件里。
//
// 这是有意口径：4xx 是「请求未生效」，逐条入操作审计会淹没真实业务拒绝面；
// 若某个 409 代表真实业务拒绝且需要操作审计，应由该 handler 显式记录。
type AuditPolicy int

const (
	AuditPolicySkip AuditPolicy = iota
	AuditPolicyGeneric
	AuditPolicyExplicit
)

// 集群注册链终结点（从节点持久化集群令牌后清除一次性注册密钥）登记为
// AuditPolicyExplicit：与 register/approve 对称，handler 显式记录「确认/确认
// 失败」——事后可证明某节点何时消费了注册密钥。
var auditRoutePolicies = map[string]AuditPolicy{
	"POST /api/v1/auth/login":        AuditPolicyExplicit,
	"POST /api/v1/auth/ticket-login": AuditPolicyExplicit,
	// v2.1.8 MFA：公开 verify 与登录同语义（挑战令牌即凭据，handler 已细分记录
	// 认证拒绝/登录成功）；自助端点 handler 显式记录启用/禁用（用户认证对象）；
	// recovery-codes 重生成成功由 handler 显式记录「生成/恢复码」（2026-09-05
	// 约定——纯会话门下旧码全作废+明文下发登录可用凭证，须留痕）；setup
	// 已升 Explicit（重绑时 handler 记录「重新绑定/用户认证」的 pending 密钥
	// 轮换，首绑不记——由 activate 记「启用」）；verify-step 为内部动作，显式
	// 登记 Skip 以固定契约；admin reset handler 记录「重置/用户认证」。读端点
	//（如 GET /auth/mfa/status）走默认 Skip，不登记——本表只承载写路由的显式
	// 分类。
	"POST /api/v1/auth/mfa/verify":         AuditPolicyExplicit,
	"POST /api/v1/auth/mfa/setup":          AuditPolicyExplicit,
	"POST /api/v1/auth/mfa/activate":       AuditPolicyExplicit,
	"POST /api/v1/auth/mfa/disable":        AuditPolicyExplicit,
	"POST /api/v1/auth/mfa/recovery-codes": AuditPolicyExplicit,
	"POST /api/v1/auth/mfa/verify-step":    AuditPolicySkip,
	"POST /api/v1/users/:id/mfa/reset":     AuditPolicyExplicit,
	"POST /api/v1/auth/logout":             AuditPolicyExplicit,
	"POST /api/v1/auth/setup":              AuditPolicyExplicit,
	// /mcp 条目运行时冗余——auditMiddleware 为根级中间件（先于
	// v1 组注册）会对 /mcp 分类，但缺省返回同为 AuditPolicySkip；保留本条目作
	// 「有意跳过」显式登记——契约测试 TestSetupRouter_writeRoutesHaveExplicit-
	// AuditClassification 要求每条写路由显式分类（intentionalSkip 断言
	// IsAuditedWriteRoute 命中本表），删除将落入「默认分类」漂移告警。MCP 写
	// 操作审计由内部转发重入的 REST 层各自显式记录承担。
	"POST /api/v1/mcp": AuditPolicySkip,
	// 集群事件/统计上报（2026-11-22 集中汇聚）：从节点机器接口（集群令牌
	// 认证），不属运维用户写操作；投递/统计落库的可见性由通知中心与日报承担。
	"POST /api/v1/cluster/events/report":     AuditPolicySkip,
	"POST /api/v1/cluster/node-stats/report": AuditPolicySkip,
	"POST /api/v1/users":                     AuditPolicyExplicit,
	"PUT /api/v1/users/:id":                  AuditPolicyExplicit,
	"PUT /api/v1/users/:id/status":           AuditPolicyExplicit,
	"POST /api/v1/users/:id/reset-password":  AuditPolicyExplicit,
	"DELETE /api/v1/users/:id":               AuditPolicyExplicit,
	"PATCH /api/v1/users/me":                 AuditPolicyExplicit,
	"POST /api/v1/users/me/api-keys":         AuditPolicyExplicit,
	"PATCH /api/v1/users/me/api-keys/:id":    AuditPolicyExplicit,
	"DELETE /api/v1/users/me/api-keys/:id":   AuditPolicyExplicit,
	// 通知中心订阅/投递/设置（handler 显式留痕，中间件不复记）。
	"PUT /api/v1/notification/subscriptions":          AuditPolicyExplicit,
	"POST /api/v1/notification/deliveries/:id/resend": AuditPolicyExplicit,
	"PUT /api/v1/notification/settings":               AuditPolicyExplicit,
	// 日报配置/预览/触发：配置保存与触发 handler 记审计；预览是只读渲染
	// 不落库（显式 skip 防「默认分类」告警）。扫码绑定/扫码登录产码端点 skip：
	// 绑定完成时 handler 记一次「绑定」审计（一次绑定一条，产码不复记）。
	"PUT /api/v1/notification/daily":          AuditPolicyExplicit,
	"POST /api/v1/notification/daily/preview": AuditPolicySkip,
	"POST /api/v1/notification/daily/test":    AuditPolicyGeneric,
	"POST /api/v1/notification/daily/trigger": AuditPolicyExplicit,
	"POST /api/v1/notification/qq/bind-code":  AuditPolicySkip,
	// 飞书配对发起：handler 留痕「发起飞书配对」（与 bind-session 注册同口径），
	// 登记 Explicit 让绊线扫描覆盖这条留痕——此前登记成 Skip（明确不留痕），与
	// handler 实际行为相反。
	"POST /api/v1/notification/feishu/pair":   AuditPolicyExplicit,
	"DELETE /api/v1/notification/feishu/pair": AuditPolicyExplicit,
	// 通知通道 CRUD/测试：创建由中间件通用留痕；更新/删除/测试 handler 显式
	// 留痕（通道名+结果；显式分类防双记；删除对属主与跨属主均记录）。
	"POST /api/v1/notification/channels": AuditPolicyGeneric,
	// 通知规则更新/测试：handler 显式留痕（规则名+结果；显式分类防双记）。
	"POST /api/v1/notification/rules/:id":         AuditPolicyExplicit,
	"POST /api/v1/notification/rules/:id/test":    AuditPolicyExplicit,
	"POST /api/v1/notification/channels/:id/test": AuditPolicyExplicit,
	"POST /api/v1/notification/bind-session":      AuditPolicyExplicit,
	"DELETE /api/v1/notification/bind-session":    AuditPolicyExplicit,
	// SMTP 连通性测试（诊断动作，中间件通用留痕）。
	"POST /api/v1/notification/settings/smtp-test": AuditPolicyGeneric,
	"PUT /api/v1/notification/channels/:id":        AuditPolicyExplicit,
	"DELETE /api/v1/notification/channels/:id":     AuditPolicyExplicit,
	"POST /api/v1/api-keys":                        AuditPolicyExplicit,
	"PATCH /api/v1/api-keys/:id/status":            AuditPolicyExplicit,
	"DELETE /api/v1/api-keys/:id":                  AuditPolicyExplicit,
	"PUT /api/v1/ca-providers/:id":                 AuditPolicyExplicit,
	"POST /api/v1/ca-providers/:id/test":           AuditPolicyExplicit,
	"POST /api/v1/cluster/register":                AuditPolicyExplicit,
	"POST /api/v1/cluster/registration/confirm":    AuditPolicyExplicit,
	"POST /api/v1/cluster/register-tokens":         AuditPolicyExplicit,
	"POST /api/v1/cluster/nodes/:id/approve":       AuditPolicyExplicit,
	"POST /api/v1/cluster/nodes/:id/reject":        AuditPolicyExplicit,
	"POST /api/v1/cluster/nodes/:id/login-ticket":  AuditPolicyExplicit,
	"PUT /api/v1/cluster/nodes/:id/access-url":     AuditPolicyExplicit,
	"PUT /api/v1/cluster/nodes/:id/site":           AuditPolicyExplicit,
	// 主节点侧单节点 pin 重置（handler 显式记录「清除节点证书指纹」审计）。
	"POST /api/v1/cluster/nodes/:id/forget-pin": AuditPolicyExplicit,
	// 服务控制（主节点侧 handler 显式记录节点名/动作/结果；从节点机器接口由
	// handler 全路径记录含失败的「服务控制」审计，中间件不复记）。
	"POST /api/v1/cluster/nodes/:id/service": AuditPolicyExplicit,
	"POST /api/v1/cluster/service-control":   AuditPolicySkip,
	"DELETE /api/v1/cluster/nodes/:id":       AuditPolicyExplicit,
	"POST /api/v1/cluster/nodes/report":      AuditPolicySkip,
	// MCP 会话强制断开（通知中心管理动作）：handler 显式记录会话 ID/属主/Key
	// 三元组，中间件不复记。
	"POST /api/v1/security/mcp-sessions/:id/disconnect": AuditPolicyExplicit,
	"POST /api/v1/cluster/mode":                         AuditPolicyExplicit,
	"POST /api/v1/cluster/promote":                      AuditPolicyExplicit,
	"POST /api/v1/cluster/sync/pull":                    AuditPolicyExplicit,
	"POST /api/v1/cluster/forget-pins":                  AuditPolicyExplicit,
	"PUT /api/v1/cluster/settings":                      AuditPolicyExplicit,
	// OIDC 认证集成(v2.3.0):配置写操作显式审计(handler 内已留痕,分类为显式)
	"PUT /api/v1/settings/oidc":       AuditPolicyExplicit,
	"DELETE /api/v1/settings/oidc":    AuditPolicyExplicit,
	"POST /api/v1/settings/oidc/test": AuditPolicyExplicit,
	// 授权与云端（专业版）：handler 显式记录（激活/导入授权/清除授权/同步/众包开关）
	// 与策略规则包选择（更新·安全策略）。
	"POST /api/v1/license/activate":                   AuditPolicyExplicit,
	"POST /api/v1/license/offline":                    AuditPolicyExplicit,
	"POST /api/v1/license/deactivate":                 AuditPolicyExplicit,
	"POST /api/v1/license/sync":                       AuditPolicyExplicit,
	"PUT /api/v1/license/managed-defense/auto-update": AuditPolicyExplicit,
	"PUT /api/v1/license/managed-defense/schedule":    AuditPolicyExplicit,
	"PUT /api/v1/license/crowd-telemetry":             AuditPolicyExplicit,
	"PUT /api/v1/license/cloud-opt-in":                AuditPolicyExplicit,
	// 云备份与规则误报（2026-12-15）：handler 显式记审计（更新/还原/标记）；
	// 立即备份经 TriggerTaskAsync 的审计上下文归人。
	"PUT /api/v1/settings/cloud-backup":                     AuditPolicyExplicit,
	"POST /api/v1/settings/cloud-backup/run":                AuditPolicyExplicit,
	"POST /api/v1/settings/cloud-backup/recovery-key/reset": AuditPolicyExplicit,
	"POST /api/v1/settings/cloud-backup/restore":            AuditPolicyExplicit,
	"POST /api/v1/settings/cloud-backup/download":           AuditPolicyExplicit,
	"DELETE /api/v1/settings/cloud-backup/:id":              AuditPolicyExplicit,
	"POST /api/v1/security/events/:id/false-positive":       AuditPolicyExplicit,
	"PUT /api/v1/security/policies/:id/rule-packs":          AuditPolicyExplicit,
	// 大屏流量采集租约：UI 生命周期内部动作（打开申请/关闭释放），
	// 高频且无安全语义，显式跳过审计。
	"POST /api/v1/security/overview/threat-screen/collector":   AuditPolicySkip,
	"DELETE /api/v1/security/overview/threat-screen/collector": AuditPolicySkip,
	// 自动备份（v2.3.x）：设置/手动备份/删除/还原 handler 均显式留痕
	//（还原由 importConfigBackupCore 以「还原」动作记审计）。
	"PUT /api/v1/settings/auto-backup":     AuditPolicyExplicit,
	"POST /api/v1/auto-backup/run":         AuditPolicyExplicit,
	"DELETE /api/v1/auto-backup/:id":       AuditPolicyExplicit,
	"POST /api/v1/auto-backup/:id/restore": AuditPolicyExplicit,
	"POST /api/v1/config/preview":          AuditPolicySkip,
	"POST /api/v1/config/import/validate":  AuditPolicySkip,
	// 云备份还原预览：只解密与校验、不落库，明确不留痕（真正还原才记审计）。
	"POST /api/v1/settings/cloud-backup/restore/preview": AuditPolicySkip,
	"PUT /api/v1/config":             AuditPolicyExplicit,
	"PUT /api/v1/admin-tls":          AuditPolicyExplicit,
	"POST /api/v1/admin-tls/inspect": AuditPolicySkip,
	"POST /api/v1/system/restart":    AuditPolicyGeneric,
	// 检查升级只读取官网版本目录并签发短时候选令牌，不修改业务配置，显式跳过；
	// 升级提交由 TriggerTaskAsync 按操作者显式记录，中间件不复记。
	"POST /api/v1/system/app-upgrade/check": AuditPolicySkip,
	"POST /api/v1/system/app-upgrade":       AuditPolicyExplicit,
	// 主节点替从节点检查升级：只读官网目录与节点上报状态，不签发令牌、不写业务配置。
	// 升级提交由 handler 显式留痕（节点服务 / 目标版本 / 操作人），中间件不复记。
	"POST /api/v1/cluster/nodes/:id/app-upgrade/check": AuditPolicySkip,
	"POST /api/v1/cluster/nodes/:id/app-upgrade":       AuditPolicyExplicit,
	// 任务监控（v2.3.4）：toggle/cancel/control 三操作 handler 均显式留痕。
	// 任务触发：升为 Explicit——Skip 前提「任务体 defer
	// 单记」随 v2.0 可触发族扩容失效（时仅 3 自记族；现注册全集以 DescribeAll 为准，其中
	// 可手动触发族=6 自记+其余非自记，非自记族任务体零审计：
	// config-watchdog/maintenance-retention/expiry-check 等，全量分流清单见
	// audit_policy_test.go 的族对表钉测）。
	// handler 按 TaskTriggerSelfRecordsAudit 分流：非自记族显式补记「触发」，
	// 自记族跳过（保 任务体单记约定，operator 经 RunContext 归人）。
	"POST /api/v1/system/tasks/:id/trigger": AuditPolicyExplicit,
	"POST /api/v1/system/tasks/:id/toggle":  AuditPolicyExplicit,
	"POST /api/v1/system/tasks/:id/cancel":  AuditPolicyExplicit,
	"POST /api/v1/system/tasks/:id/control": AuditPolicyExplicit,
	"POST /api/v1/config/reload":            AuditPolicyGeneric,
	// validate 经 /load 真实加载候选配置（handler 成功后回弹权威
	// 配置）——不再豁免审计，handler 显式记录校验三态。
	"POST /api/v1/config/validate":           AuditPolicyExplicit,
	"POST /api/v1/rules/cert-info":           AuditPolicySkip,
	"POST /api/v1/rules":                     AuditPolicyExplicit,
	"PUT /api/v1/rules/:caddy_id":            AuditPolicyExplicit,
	"DELETE /api/v1/rules/:caddy_id":         AuditPolicyExplicit,
	"POST /api/v1/rules/:caddy_id/enable":    AuditPolicyExplicit,
	"POST /api/v1/rules/:caddy_id/disable":   AuditPolicyExplicit,
	"POST /api/v1/rules/:caddy_id/duplicate": AuditPolicyExplicit,
	// 已停用的零写入兼容端点（只读规则表拼回执）：成功路径不留痕，读失败也
	// 不构成操作审计——曾把读失败记成「更新失败」，现在底层错误只进运行日志。
	// 整条路由按「明确不留痕」登记，不再要求 handler 含审计调用。
	"POST /api/v1/rules/batch-block-pages":   AuditPolicySkip,
	"POST /api/v1/certificate-configs":       AuditPolicyExplicit,
	"PUT /api/v1/certificate-configs/:id":    AuditPolicyExplicit,
	"DELETE /api/v1/certificate-configs/:id": AuditPolicyExplicit,
	"POST /api/v1/certificate-configs/test":  AuditPolicyExplicit,
	// 安全策略测试（模拟）：按策略配置对示例请求做判定，不落库、不改运行配置——不留操作审计。
	"POST /api/v1/security/test/simulate":                 AuditPolicySkip,
	"POST /api/v1/security/test/real":                     AuditPolicyExplicit,
	"POST /api/v1/certificate-configs/:id/test":           AuditPolicyExplicit,
	"PUT /api/v1/caddy/config":                            AuditPolicyExplicit,
	"POST /api/v1/config/import":                          AuditPolicyExplicit,
	"POST /api/v1/config/import/v1":                       AuditPolicyExplicit,
	"POST /api/v1/caddy/start":                            AuditPolicyGeneric,
	"POST /api/v1/caddy/stop":                             AuditPolicyGeneric,
	"POST /api/v1/caddy/restart":                          AuditPolicyGeneric,
	"POST /api/v1/certificates/issue":                     AuditPolicyExplicit,
	"POST /api/v1/certificates/parse":                     AuditPolicySkip,
	"POST /api/v1/certificates/jobs/current":              AuditPolicySkip,
	"POST /api/v1/certificates/jobs/:id/retry":            AuditPolicyExplicit,
	"DELETE /api/v1/certificates/jobs/:id":                AuditPolicyExplicit,
	"POST /api/v1/security/policies":                      AuditPolicyExplicit,
	"PUT /api/v1/security/policies/:id":                   AuditPolicyExplicit,
	"DELETE /api/v1/security/policies/:id":                AuditPolicyExplicit,
	"POST /api/v1/security/policies/:id/bind":             AuditPolicyExplicit,
	"POST /api/v1/security/policies/:id/bindings/bulk":    AuditPolicyExplicit,
	"DELETE /api/v1/security/policies/:id/bind/:caddy_id": AuditPolicyExplicit,
	"PUT /api/v1/security/rules/:caddy_id/policies":       AuditPolicyExplicit,
	"POST /api/v1/security/policies/batch-bind":           AuditPolicyExplicit,
	"POST /api/v1/security/policies/:id/split":            AuditPolicyExplicit,
	"POST /api/v1/security/policies/:id/duplicate":        AuditPolicyExplicit,
	// 场景防护应用/恢复（计划第 4 节，handler 显式留痕「应用/恢复标准」）：
	// dry_run=true 是预览（零写入零留痕，与其它预览类接口口径一致）——分类
	// 按 PUT 路由整体登记 Explicit，预览不留痕由 handler 分流承担。
	"PUT /api/v1/security/scenarios/apply":          AuditPolicyExplicit,
	"PUT /api/v1/security/scenarios/autotune":       AuditPolicyExplicit,
	"PUT /api/v1/security/scenarios/autotune/apply": AuditPolicyExplicit,
	"POST /api/v1/security/scenarios/:key/reset":    AuditPolicyExplicit,
	"PUT /api/v1/security/crs/auto-update":          AuditPolicyExplicit,
	"PUT /api/v1/security/crs/schedule":             AuditPolicyExplicit,
	// 三库手动更新端点：审计由任务体 defer 单记（2026-09-29 约定 +
	// 收敛——handler 补记已撤，operator 经 RunContext 归人）——中间件不记。
	"POST /api/v1/security/crs/update":             AuditPolicySkip,
	"PUT /api/v1/security/ip2region/auto-update":   AuditPolicyExplicit,
	"PUT /api/v1/security/ip2region/schedule":      AuditPolicyExplicit,
	"PUT /api/v1/security/ip2region/v6-enabled":    AuditPolicyExplicit,
	"POST /api/v1/security/ip2region/update":       AuditPolicySkip,
	"POST /api/v1/security/custom-rules":           AuditPolicyExplicit,
	"PUT /api/v1/security/custom-rules/:id":        AuditPolicyExplicit,
	"DELETE /api/v1/security/custom-rules/:id":     AuditPolicyExplicit,
	"POST /api/v1/security/block-pages":            AuditPolicyExplicit,
	"PUT /api/v1/security/block-pages/:id":         AuditPolicyExplicit,
	"DELETE /api/v1/security/block-pages/:id":      AuditPolicyExplicit,
	"POST /api/v1/security/ip-lists":               AuditPolicyExplicit,
	"PUT /api/v1/security/ip-lists/:id":            AuditPolicyExplicit,
	"DELETE /api/v1/security/ip-lists/:id":         AuditPolicyExplicit,
	"POST /api/v1/security/ip-lists/:id/ips":       AuditPolicyExplicit,
	"POST /api/v1/security/ip-lists/:id/ips/batch": AuditPolicyExplicit,
	"POST /api/v1/security/ip-lists/:id/remove-ip": AuditPolicyExplicit,
	// 自动封禁：配置写 handler 显式留痕（「更新」，含调度联动）。
	"PUT /api/v1/security/autoban": AuditPolicyExplicit,
	// 累犯历史重置/单条取消：handler 显式留痕（「重置」清空升级历史；
	// 「删除」取消单条累犯身份）。
	"DELETE /api/v1/security/autoban/recidivism":           AuditPolicyExplicit,
	"DELETE /api/v1/security/autoban/recidivism/:identity": AuditPolicyExplicit,
	// 威胁情报库（v2.3.x）：handler 显式记录（开关/手动更新/导出）。
	"PUT /api/v1/security/threat-lib/auto-update": AuditPolicyExplicit,
	"PUT /api/v1/security/threat-lib/schedule":    AuditPolicyExplicit,
	"PUT /api/v1/security/threat-lib/:id/flags":   AuditPolicyExplicit,
	"POST /api/v1/security/threat-lib/update":     AuditPolicySkip,
	// 爬虫地址库（v2.3.8）：flags handler 显式记录；手动触发由任务体 defer 自记。
	"PUT /api/v1/security/crawler-lib/:id/flags":   AuditPolicyExplicit,
	"PUT /api/v1/security/crawler-lib/auto-update": AuditPolicyExplicit,
	"PUT /api/v1/security/crawler-lib/schedule":    AuditPolicyExplicit,
	"POST /api/v1/security/crawler-lib/update":     AuditPolicySkip,
}

var readOnlyWriteRoutes = map[string]struct{}{
	"POST /api/v1/certificates/jobs/current": {},
	"POST /api/v1/certificates/parse":        {},
	"POST /api/v1/config/import/validate":    {},
	// 云备份还原预览：只做解密与校验、不落库（与导入校验同口径，明确不留痕）。
	"POST /api/v1/settings/cloud-backup/restore/preview": {},
	"POST /api/v1/config/preview":                        {},
	// 2026-09-10 约定(全项目审计·权限模型执行缺口,同日用户终裁):仅移除
	// admin-tls/inspect——上传/解析管理面 TLS 证书属管理面编辑流,非管理员禁用。
	// certificate-configs 两条 test 路由已移出
	// 只读白名单——providers.Validate 会真实 Present+CleanUp DNS TXT 记录（非读
	// 探测语义），从节点/只读 API Key 不得触发；三守卫（apiKeyReadOnlyGuard/
	// mfaStepUpGuard/readOnlyGuard）对两条恢复完整写权限校验。
	// ca-providers/:id/test 同步移出——ZeroSSL 提供商
	// 缺 EAB 时 TestCAProviderWithContext 会调 AutoProvisionZeroSSLEAB 申请 EAB
	// 并 UPDATE ca_providers.credentials，原「仅探测
	// ACME 目录/账户可达性」的豁免前提不成立；三守卫同样恢复完整写权限校验。
	// POST /config/validate 已移出只读豁免——该端点实际执行真实
	// Caddy /load（?validate=true 参数被 Caddy v2.11.4 静默忽略，校验成功即
	// 调用方配置成为运行配置），只读 API key/从节点/MFA 豁免均可触发真实
	// 配置加载；移除后三守卫（apiKeyReadOnlyGuard/mfaStepUpGuard/readOnlyGuard）
	// 同步恢复完整写权限校验。
	// 移除 "POST /api/v1/mcp"——/mcp 挂载早于本组 Use(apiKeyReadOnlyGuard)
	// 等中间件（Gin 对 group 中间件链做注册期快照），该条目无任何运行时消费者；
	// MCP 写控制实际由内部转发重入跳完整重跑只读/从节点/管理员守卫承担。
	// OIDC 发现探测为读语义(完整 discovery+JWKS 可达性探测,失败
	// 仅记审计不落库配置),只读 API Key 放行。
	"POST /api/v1/settings/oidc/test": {},
	"POST /api/v1/rules/cert-info":    {},
	// 大屏流量/逐请求光流采集租约是**纯本机内存**
	// 开关（无 DB 写、无集群同步副作用），却被只读守卫按写方法拦截——只读
	// 用户/从节点的大屏流量卡片永远为空且前端静默吞 403。与 GET 同属读展示
	// 能力，三守卫（apiKeyReadOnlyGuard/mfaStepUpGuard/readOnlyGuard）放行。
	"POST /api/v1/security/overview/threat-screen/collector": {},
	// 安全策略测试（模拟）：按所选策略的配置对示例请求做判定，不落库、不改运行配置、
	// 不产生安全事件，读语义；只读节点也可用。真实请求端点（/security/test/real）
	// 不在此列——它向线上站点发真实请求并计入安全事件，保留完整写权限校验。
	"POST /api/v1/security/test/simulate":                      {},
	"DELETE /api/v1/security/overview/threat-screen/collector": {},
}

func ClassifyAuditRoute(method, path string) AuditPolicy {
	if policy, ok := auditRoutePolicies[method+" "+path]; ok {
		return policy
	}
	return AuditPolicySkip
}

// taskTriggerSelfAuditIDs 手动触发审计自记族
//   - threat/crs/ip2region：manager run 的 defer 每轮单记（2026-09-29 约定
//     收敛），operator 经 RunContext 归人；
//   - crawlerbot-update：源更新入口 defer 自记（crawler_update.go）；
//   - auto-backup：备份执行器（handlers/autobackup.go）按结果记「备份/备份失败」；
//   - startup:config-load：runConfigLoad 载入审计（启动与手动同体）。
//
// 其余可手动触发 Periodic 族（config-watchdog（已并入 runtime-config-refresh 巡检）/
// maintenance-retention/expiry-check（cert-scan/cert-manual-poll/
// notification-apikey-expiry/license-expiry-check 四项合并，任务体零审计不变）/
// autoban/notification-daily-report/（投递保留清理已并入 maintenance-retention））
// 任务体零 RecordAuditLog，由 trigger handler 显式补记。常驻（daemon）族恒不可
// 手动触发（CanTrigger=Kind!=daemon，启停语义由调度开关承担），不在本分流面。
// 新增可触发族时必须评估本集合
// （任务体自记 → 加入；否则 handler 自动补记）；清单与
// audit_policy_test.go 的可手动触发族断言同源，两处必须同步。
var taskTriggerSelfAuditIDs = map[string]struct{}{
	// 规则与情报库更新：四个库各自的管理器在任务体里自记「更新」审计（手动/自动同口径），
	// 合并任务沿用这一分流（四库合并为一个排程任务后仍是自记族）。
	SecurityLibraryUpdateTaskID: {},
	"auto-backup":               {},
	"startup:config-load":       {},
}

// TaskTriggerSelfRecordsAudit 报告任务族的任务体是否自记手动触发审计——
// trigger handler 据此分流：自记族不复记（单记约定），非自记族补记「触发」。
func TaskTriggerSelfRecordsAudit(id string) bool {
	_, ok := taskTriggerSelfAuditIDs[id]
	return ok
}

func IsAuditedWriteRoute(method, path string) bool {
	_, exists := auditRoutePolicies[method+" "+path]
	return exists
}

func IsReadOnlyWriteRoute(method, path string) bool {
	_, exists := readOnlyWriteRoutes[method+" "+path]
	return exists
}

func HasExplicitAuditEvent(method, path string) bool {
	// 从 auditRoutePolicies 派生(原 100+ 路径手抄 switch 与
	// 策略表双清单——漏改时中间件静默降级 Generic 复记语义)
	return auditRoutePolicies[method+" "+path] == AuditPolicyExplicit
}
