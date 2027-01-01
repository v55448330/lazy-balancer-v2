package notify

// 事件说明单源（订阅浮层 hover 用）：一句话说明「这个事件是什么/何时会出现」，
// 不写阈值、默认开关等规则操作细节（那些属于规则配置说明）。新增事件必须在
// 此登记（测试强制全覆盖），前端经 CatalogItem description 展示；未登记时回退
// 标题（不会出现空 tooltip）。
var catalogDescriptions = map[string]string{
	"auth.login_success":             "登录面板成功时提醒，带来源 IP。",
	"auth.login_failed":              "同一账号且同一来源 IP 在 10 分钟内登录失败满 5 次时只提醒一次；账号已锁定或已禁用时立即提醒。",
	"auth.password_changed":          "用户修改自己的登录密码时提醒。",
	"auth.mfa_changed":               "用户开启、关闭或重新绑定 MFA 时提醒。",
	"auth.mfa_verify_failed":         "同一账号且同一来源 IP 在 10 分钟内输错 MFA 验证码满 5 次时只提醒一次；账号已锁定或已禁用时立即提醒。",
	"auth.user_created":              "管理员新建用户时提醒。",
	"auth.user_deleted":              "管理员删除用户时提醒。",
	"auth.user_status_changed":       "管理员启用或禁用用户时提醒。",
	"auth.user_updated":              "管理员修改用户角色或显示名，或用户修改自己的显示名时提醒；改角色按警告，改显示名按信息。",
	"auth.oidc_user_pending":         "OIDC 新用户首次登录、账号已创建但未启用时提醒。",
	"auth.password_reset":            "管理员重置用户密码时提醒。",
	"auth.apikey_created":            "创建 API 密钥时提醒。",
	"auth.apikey_deleted":            "删除 API 密钥时提醒。",
	"auth.apikey_toggled":            "启用或禁用 API 密钥时提醒。",
	"apikey.expiry_warning":          "密钥 7 天内到期时每天提醒一次，直到续期或停用。",
	"license.expiring_soon":          "专业版授权 30 天内到期时每天提醒一次，直到续期或清除授权。",
	"license.update_service_expired": "永久授权的内容更新服务到期时提醒；功能保留，规则包与情报库不再更新。",
	"cfg.rule_created":               "新建负载均衡规则时提醒。",
	"cfg.rule_updated":               "修改负载均衡规则时提醒。",
	"cfg.rule_deleted":               "删除负载均衡规则时提醒。",
	"cfg.rule_toggled":               "启用或停用负载均衡规则时提醒。",
	"cfg.global_changed":             "保存基础设置或全局配置时提醒；证书相关配置走免费证书配置变更。",
	"cfg.caddy_apply_failed":         "Caddy 配置加载或重载失败时提醒。",
	"cfg.caddy_recovered":            "之前 Caddy 配置加载失败，修好后第一次成功加载时提醒；正常重载不提醒。",
	"cfg.import_done":                "配置导入成功时提醒。",
	"cfg.import_failed":              "配置导入失败时提醒。",
	"cfg.backup_done":                "自动或手动备份成功时提醒。",
	"cfg.backup_failed":              "自动或手动备份失败时提醒。",
	"cfg.restore_done":               "配置还原成功时提醒。",
	"cfg.restore_failed":             "配置还原失败时提醒。",
	"cfg.caddy_lifecycle":            "通过面板启动、停止或重启 Caddy 时提醒，包含操作失败。",
	"cfg.oidc_changed":               "修改 OIDC 单点登录配置时提醒。",
	"cfg.auto_backup_changed":        "修改自动备份设置时提醒。",
	"cfg.notification_changed":       "修改通知投递设置时提醒。",
	"cfg.cluster_settings_changed":   "修改集群管理设置时提醒。",
	"cert.issued":                    "证书签发或续签成功时提醒。",
	"cert.failed":                    "证书签发或续签失败时提醒。",
	"cert.expiry_warning":            "证书进入续期窗口但还没续签成功时每天提醒一次，直到续签。",
	"cert.config_changed":            "修改免费证书的 CA、DNS、ACME 邮箱、续期天数、到期提醒或重试次数时提醒。",
	"cluster.offline":                "集群节点心跳超时、失联时提醒。",
	"cluster.role_changed":           "集群节点主从角色发生切换时提醒。",
	"cluster.node_joined":            "新节点加入集群时提醒。",
	"cluster.node_removed":           "节点从集群移除时提醒。",
	"cluster.sync_drift":             "从节点发现本地数据与主节点记录不一致时提醒，只在刚发生漂移时提醒一次。",
	"cluster.service_control":        "主节点对从节点执行启停 Caddy、重启面板等服务操作时提醒。",
	"cluster.login_ticket":           "管理员为集群节点签发登录票据时提醒。",
	"cluster.node_settings_changed":  "修改集群节点设置（忘记 PIN、注册令牌、访问地址、节点站点）时提醒。",
	"cluster.manual_sync":            "手动触发从节点配置同步时提醒。",
	"sys.startup_completed":          "面板启动完成并开始监听时提醒，每次启动只提醒一次。",
	"sys.startup_abnormal":           "面板启动失败或异常退出时提醒，带失败原因。",
	"sys.restart_requested":          "通过面板请求重启、系统即将重启时提醒。",
	"sec.blocked_aggregate":          "短时间内拦截和挑战次数明显升高时汇总提醒。",
	"sec.challenge_summary":          "短时间内人机挑战发放或失败次数明显升高时汇总提醒。",
	"sec.cc_triggered":               "某个 IP 触发 CC 防护并被要求人机验证时提醒。",
	"sec.site_scale_eval_changed":    "智能流量预估自动调整站点规模档位并成功下发后提醒（同轮变动合并为一条）。",
	"sec.autoban_triggered":          "某个 IP 被自动封禁时提醒。",
	"sec.autoban_summary":            "短时间内多个 IP 被自动封禁时合并提醒。",
	"sec.autoban_expired":            "IP 的自动封禁到期解除时提醒。",
	"sec.policy_changed":             "安全策略被创建、修改、删除、绑定或解绑时提醒。",
	"sec.ip_list_changed":            "地址列表或名单条目发生变化时提醒。",
	"sec.custom_rule_changed":        "自定义安全规则被创建、修改或删除时提醒。",
	"sec.block_page_changed":         "拦截页被创建、修改或删除时提醒。",
	"sec.autoban_config_changed":     "自动封禁配置或累犯记录发生变化时提醒。",
	"sec.mcp_disconnected":           "管理员强制断开 MCP 会话时提醒。",
	"sec.lib_updated":                "安全规则库更新结束时提醒。",
	"sec.lib_settings_changed":       "安全库自动更新或数据源设置发生变化时提醒。",
	"sec.ingest_degraded":            "安全事件入库异常、可能丢失事件时提醒。",
	"sec.ingest_recovered":           "安全事件入库从异常恢复时提醒。",
	"notify.channel_down":            "QQ 等通知通道断开时提醒；断开期间事件投递会失败，恢复后可在投递记录手动重发。",
	"notify.channel_recovered":       "通知通道恢复、投递正常时提醒。",
	"notify.channel_changed":         "通知通道新建、修改或删除时提醒。",
	"notify.rule_changed":            "通知订阅规则新建、修改或删除时提醒。",
	"task.succeeded":                 "任意类型的任务执行成功时提醒，正文带任务类型与任务名；默认关闭。",
	"task.failed":                    "任意类型的任务执行失败时提醒，正文带任务类型、任务名和错误摘要。",
	"task.manual_action":             "用户手动触发、启停或取消任务时提醒。",
	"upgrade.succeeded":              "应用升级成功完成后提醒，带升级前后的版本。",
	"upgrade.failed":                 "应用升级失败或回滚时提醒，带目标版本与原因后果。",
	"upgrade.available":              "点检查升级发现比当前版本新的版本时提醒；默认不订阅。",
}

// catalogDescription 取事件说明；未登记回退标题（测试强制全覆盖）。
func catalogDescription(id string) string {
	if d := catalogDescriptions[id]; d != "" {
		return d
	}
	if e, ok := catalogByID(id); ok {
		return e.TitleFormat
	}
	return id
}
