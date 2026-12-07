package i18n

// 词条目录（后增部分）。键是语义键（域名.驼峰名）：描述"是哪条消息"、不含措辞，是
// 前后端之间的稳定契约。新增后端词条在此登记：只有键与中文母本，英文译文归前端
//（web/src/locales/apiMessages.en.json）。

func init() {
	// IPv6 地理库开关退化提交注记（200 + 重载失败详情槽）。
	Register("security.savedButCaddyReloadFailed", "已保存，但重载 Caddy 配置失败（待下次成功重载生效）: %s")
	// IPv6 地理库开关写失败 5xx 固定文案（DB 细节由服务层 error 日志留痕）。
	Register("security.ipv6ToggleSaveFailed", "保存 IPv6 开关失败")
	// 从节点服务控制执行失败 5xx 固定文案（票据凭证端点，底层错误只进审计+日志）。
	Register("cluster.serviceControlFailed", "服务控制执行失败")

	// 通知中心 REST（订阅/投递/设置）响应词条：只有键与中文母本，英文译文归前端。
	Register("notify.settingsAdminOnly", "仅管理员可管理通知设置")
	// API Key 接入统计（REST 采集）非管理员 403——与「通知设置」文案区分，
	// 此前误复用通知设置文案指向无关页面。
	Register("apikey.accessStatsAdminOnly", "仅管理员可查看接入统计")
	// 审计日志深翻页 400（i18n 化；此前 fmt.Sprintf 直写中文绕过词条表）。
	Register("audit.deepPageLimitExceeded", "结果过多（超过 %d 页），请使用时间范围/用户/动作筛选缩小范围")
	// Caddy 生命周期控制（启停/重启）嵌入式装配缺 cfg 的 503 降级文案。
	Register("caddy.serviceConfigNotInitialized", "服务配置未初始化")
	Register("notify.subscriptionEventNotInCatalog", "订阅事件不在目录中: %s")
	Register("notify.invalidSubscriptionLevel", "订阅级别必须为 info/warn/critical")
	Register("notify.unsupportedDeliveryStatusFilter", "不支持的投递状态过滤: %s")
	Register("notify.deliveryNotFound", "通知投递不存在")
	// 通道 404 稳定键：更新/删除/测试三个端点对不存在通道的 404 必须用通道域
	// 键——此前借用安全策略域 security.policyNotFound，前端按 key 映射的文案
	// 会指向「策略不存在」，与操作对象不符。
	Register("notify.channelNotFound", "通知通道不存在")
	Register("notify.canOnlyResendOwnDelivery", "仅可重发自己的通知投递")
	Register("notify.deliveryAlreadyQueued", "该投递已处于待发队列")
	Register("notify.resendAccepted", "重发已受理，等待投递")
	Register("notify.testMessageQueued", "测试消息已加入投递队列，结果见投递记录")
	Register("notify.dailyReportTestQueued", "日报测试已加入投递队列，结果见投递记录")
	Register("notify.smtpPortInvalid", "SMTP 端口必须为 1-65535 的数字")
	Register("notify.attackThresholdsInvalid", "拦截告警阈值需满足 0 < warn < critical")
	Register("notify.settingsSaved", "通知设置已保存")
	// 投递行原因（web/docs/I18N.md 第 0 节方案 C）：发送前终止原因是一组封闭集合，
	// 落库为「稳定键 + 槽位参数」+ 中文母本（notification_deliveries.error_key /
	// error_params / error），前端按键用界面语言渲染。键描述是哪条原因、不含措辞；
	// 母本与键化前的文案逐字相同（用户看到的文字不变）。
	Register("notify.deliveryAccountDisabled", "账号已停用，暂停投递")
	Register("notify.deliveryRuleNoChannels", "规则未选择接收通道（不投递）")
	Register("notify.deliveryRetryChannelsUnavailable", "重发通道均不可用（已删除或停用）")
	Register("notify.deliveryNoEnabledChannels", "无启用的通知通道")
	Register("notify.deliveryExpired", "超过 7 天未投递（已过期）")
	// 读失败三处（重发过滤 / 通道 / 订阅查询）：未达上限保持 pending，达上限转 dead
	// 并标注连续失败次数。
	Register("notify.deliveryRetryFilterLookupFailed", "重发通道过滤查询失败: %s")
	Register("notify.deliveryRetryFilterLookupExhausted", "重发通道过滤查询失败: %s（连续失败 %s 次）")
	Register("notify.deliveryChannelLookupFailed", "通道查询失败: %s")
	Register("notify.deliveryChannelLookupExhausted", "通道查询失败: %s（连续失败 %s 次）")
	Register("notify.deliverySubscriptionLookupFailed", "订阅查询失败: %s")
	Register("notify.deliverySubscriptionLookupExhausted", "订阅查询失败: %s（连续失败 %s 次）")
	// 跨属主（非属主且非管理员）查看他人投递记录时的错误占位。
	Register("notify.deliveryErrorMasked", "（错误详情仅属主可见）")
	Register("notify.webhookTargetNotAllowed", "webhook 目标不允许指向内网或回环地址")
	Register("notify.channelTargetFieldNotAllowed", "通道目标不允许包含字段: %s")
	Register("notify.channelLimitReached", "通道数量已达上限（%d 条）")
	Register("notify.testRateLimited", "测试发送过于频繁，请稍后再试")
	Register("notify.deliveryNotResendable", "该投递已送达或正在投递，无需重发")
	Register("notify.resendRateLimited", "重发过于频繁，请稍后再试")
	Register("notify.bindRateLimited", "绑定操作过于频繁，请稍后再试")
	Register("notify.bindSessionTaken", "该绑定会话正由另一个用户进行")

	// MCP 会话可见性与统计（通知中心）响应词条：只有键与中文母本，英文译文归前端。
	Register("apikey.mcpDisabled", "MCP 已停用")
	Register("apikey.mcpSessionNotFound", "MCP 会话不存在")
	Register("apikey.mcpSessionsLoadFailed", "读取 MCP 会话失败")
	Register("apikey.mcpSessionDisconnectFailed", "断开 MCP 会话失败")
	Register("apikey.mcpSessionDisconnected", "MCP 会话已断开")
	Register("apikey.mcpStatsLoadFailed", "读取 MCP 统计失败")

	// 通知通道 CRUD/测试响应词条（只有键与中文母本，英文译文归前端）。
	Register("notify.unsupportedChannelType", "不支持的通知通道类型")
	Register("notify.canOnlyManageOwnChannel", "仅可管理自己的通知通道")
	Register("notify.canOnlyTestOwnChannel", "仅可测试自己的通知通道")
	Register("notify.testMessageSendFailed", "测试消息发送失败: %s")
	Register("notify.testMessageSent", "测试消息已发送")
	// 通道测试消息已外发、但投递记录写入失败：不得静默报成功（所有外发消息
	// 含测试均须在投递记录可见），也不带原始错误。
	Register("notify.testDeliveryRecordFailed", "测试消息已发送，但投递记录写入失败")
	Register("notify.eventGroupNotFound", "未知事件组: %s")
	// 日报配置校验、日报手动触发的管理员门、QQ 扫码绑定与微信扫码登录的 5xx。
	// 这 7 条自引入起只在 handlers/notification_messages.go 定义了键、从未登记——
	// 未登记的键被 T 原样返回，用户看到的是 k_xxx 这样的原始键（2026-11-25 实测后补）。
	Register("notify.dailySendTimeInvalid", "日报发送时间无效（格式应为 HH:MM）")
	Register("notify.dailyItemUnknown", "未知的日报项目: %s")
	Register("notify.dailyTriggerForbidden", "仅管理员可手动触发日报")
	Register("notify.qqBindTaskCreateFailed", "创建 QQ 扫码绑定任务失败: %s")
	Register("notify.qqBindPollFailed", "查询 QQ 扫码绑定状态失败: %s")
	Register("notify.wxLoginStartFailed", "发起微信扫码登录失败: %s")
	Register("notify.wxLoginPollFailed", "查询微信扫码状态失败: %s")
	// 规则保存：非空通道选择经就绪门清洗后为空（全部已停用/未通过测试/微信会话待刷新）。
	Register("notify.selectedChannelsAllUnavailable", "选定的通知通道均不可用（已停用/未通过测试/微信会话待刷新）")
	Register("notify.invalidRuleId", "无效规则 ID: %s")
	// 规则级事件×通道模板保存门（与派发渲染口径同门：webhook=JSON 载荷、
	// 机器人/邮件=文本模板长度上限）。
	Register("notify.ruleTemplateInvalidJson", "规则模板不是合法 JSON（占位符替换后仍需可解析）")
	Register("notify.ruleTemplateTooLong", "规则模板过长（机器人通道 ≤2000 字节，邮件 ≤4000 字节）")
	// 任务监控：畸形 cert-job ID 的 400（此前硬编码英文 "Invalid job ID"，
	// message_key 缺失导致双语界面切换对该提示无效）。
	Register("system.taskIdInvalid", "无效的任务 ID")
	// 任务监控：不可取消任务的取消拒绝（409）。与「任务未在运行中或不支持取消」
	// 拆分——运行中的不可取消任务不得报「未在运行」（与监控页显示自相矛盾）。
	Register("system.taskCancelNotSupported", "该任务不支持手动取消")

	// 保存基础/Caddy 全局设置的成功响应（此前中文字面量直出，en 界面显示中文）。
	// base 键区分「已应用」与「仅落库」，格式清空说明用模板键接在后面。
	Register("caddy.configUpdatedAndApplied", "配置已更新并应用")
	Register("caddy.configUpdated", "配置已更新")
	Register("caddy.accessLogJsonOffFormatCleared", "%s（访问日志 JSON 已关闭，自定义格式已清空：该格式不生效）")

	// 导入/还原结果的固定告警：当前账户被替换、部分成功 + 规则库数据文件缺失的
	// 固定说明。会话吊销告警按「导入/还原」动作各登记一条（见下方告警面）。
	Register("backup.importOperatorAccountNotInBackup", "备份不含当前操作账户——系统数据已替换，请使用备份内的管理员账户登录")
	Register("backup.importCommittedCertJobRecoveryFailed", "数据库已提交，但证书任务恢复失败: %s")
	Register("backup.importRuleLibraryVersionRecordsSkippedNoDataFile", "备份不含规则库数据文件——规则库版本记录已跳过（仅 lbbak 完整备份可导入该类）")
	Register("backup.importCrsVersionRecordSkippedNoDataFile", "备份不含 CRS 数据文件——CRS 版本记录已跳过（仅含该文件的 lbbak 备份可导入）")
	Register("backup.importIp2RegionVersionRecordSkippedNoDataFile", "备份不含 IP2Region 数据文件——IP2Region 版本记录已跳过（仅含该文件的 lbbak 备份可导入）")

	// 日志存储条的治理说明（悬浮提示）：来源（config_source）与保留口径
	// （retention_note）此前为中文直出，en 界面混入中文。
	Register("system.logRetentionConfigSourceBasicSettings", "基础设置 · 日志保留（操作/运行/安全事件）")
	Register("system.logSizeConfigSourceBasicTaskLog", "基础设置 · 任务日志大小")
	Register("system.logSizeConfigSourceBasicRuntime", "基础设置 · 运行日志大小")
	Register("system.logSizeConfigSourceCaddyGlobal", "Caddy 全局配置 · 日志大小")
	Register("system.logConfigSourceUnifiedTaskLog", "统一任务日志（%s）")
	Register("system.auditLogRetentionNote", "每日清理 · 保留 %s 个月")
	Register("system.runtimeLogRetentionNote", "时间戳轮转，按保留期清理（份数随保留期）")

	// 导入/还原告警面（预览与结果弹框的 warnings、冲突明细原因）：产出点只记
	// 事实（handlers.importWarning：键 + 参数），预览/导入/还原响应按请求语言
	// 渲染，操作审计明细恒取中文母本。带「导入/还原」动作词的整句各登记一条
	// （动作词在两种语言里的句中形态不同，不做词级拼接）。
	Register("backup.importPlainJsonThreatSourcesKeptLocal", "纯 JSON 备份不携带威胁名单文件，已保留本地威胁源配置与名单")
	Register("backup.importRuleEmptyDomainSkipped", "规则 %s 的域名为空，已跳过导入")
	Register("backup.importEmptyDomainRulePolicyBindingsSkipped", "%d 条安全策略绑定随空域名规则一并跳过")
	Register("backup.importBlockPageEmptyContentSkipped", "拦截页面 %s 的内容为空，已跳过导入")
	Register("backup.importVersionSourceActiveUpdateNormalizedToFailed", "%d 条版本/源记录携带“更新中”活动态，导入节点不执行该任务，已归一为 failed")
	Register("backup.importVersionSourceUnknownUpdateStatusNormalizedToIdle", "%d 条版本/源记录的 update_status 不在词表内，已归一为 idle")
	Register("backup.importCertJobCaProviderDanglingNormalizedToDefault", "%d 条证书任务引用的 CA 提供商不存在或已禁用，已归一为跟随默认提供商（原引用会导致任务首次入队即失败）")
	Register("backup.importCertJobCaProviderDisabled", "%d 个证书任务的 CA 提供商已禁用——续签将失败（任务转 failed 终态），请补齐 CA 提供商或在证书页手工重试")
	Register("backup.importCertJobCaProviderMissing", "%d 个证书任务引用的 CA 提供商已不存在——续签时将回落首个启用提供商（自愈），如需保持原提供商请补齐")
	Register("backup.validateCertJobDanglingCheckNotCompleted", "证书任务 CA 提供商悬挂统计未完成（读取失败）：%s")
	Register("backup.importCertJobDanglingCheckNotCompleted", "证书任务 CA 提供商悬挂统计未完成（读取失败，导入本身不受影响）：%s")
	Register("backup.importAcmeRefDanglingCheckNotCompleted", "ACME 引用悬挂统计未完成（读取失败，导入本身不受影响）：%s")
	Register("backup.importExportedProductVersionMissing", "备份未记录导出产品版本，当前运行版本为 %s——跨版本还原前请确认兼容性")
	Register("backup.importExportedProductVersionDiffers", "备份导出产品版本为 %s，当前运行版本为 %s——跨版本还原可能存在兼容性差异，请确认后继续")
	Register("backup.importNoIntegrityChecksumOnlyStructurallyValidated", "备份不含完整性校验和（史前版本导出），已按结构性校验导入——文件内容未经摘要校验，建议尽快用当前版本重新导出备份")
	Register("backup.importCrsTreeReplacedPolicyRefsUnverified", "备份同时替换 CRS 规则树：安全策略中的 CRS 组号/规则 ID 未按当前规则库做存在性校验（落地基准以备份内规则树为准）——导入后请在安全策略页复核选组，避免空 Include 静默失效")
	Register("backup.validateOperatorAccountNotInBackup", "备份不包含当前操作账户——若导入时勾选“系统数据”，导入后请使用备份内的管理员账户登录")
	Register("backup.importLbbakCompleteWithRuleLibraryFiles", "lbbak 完整备份（含规则库数据文件，完整性已校验）——规则库数据库分类将随导入落盘")
	Register("backup.importLbbakHasOnlyThreatListFiles", "lbbak 含威胁库名单文件（完整性已校验）——导入“安全防护”将落盘名单文件；本包不含 CRS/IP2Region 数据文件")
	Register("backup.importThreatEntryUnregisteredLandedUnverified", "lbbak 含 manifest 未登记的威胁库条目（%s）——内容未经完整性校验，已按原样落盘；建议核实来源后重新导出备份")
	Register("backup.importThreatEntryUnregisteredNotImported", "lbbak 含 manifest 未登记的威胁库条目（%s）——内容未经完整性校验；本次分类未选择安全防护数据，条目未导入、未落盘")
	Register("backup.importBrandingFileRestoreFailed", "品牌配置文件还原失败: %s")
	Register("backup.importBrandingMirrorRefreshFailed", "品牌镜像刷新失败: %s")
	Register("backup.importNodeTokenMismatchLocalKept", "%d 个节点的备份令牌与本地不一致，已保留本地令牌与审批状态（备份仅恢复拓扑属性，从节点无需重新审批）")
	Register("backup.importRecordOwnerMismatchNotRewritten", "%d 条记录的归属用户未随备份包含或已被替换，作者显示可能为空或错配（导入未改写归属字段）")
	Register("backup.importDanglingPolicyBindingsPruned", "已按导入后的规则与策略视图清理 %d 条悬挂安全策略绑定")
	Register("backup.importWafOffPolicyNormalizedToCustomOnly", "%d 个 WAF 模式为 off 且挂启用自定义规则的策略已按旧语义归一为 custom_only（自定义规则开始生效）")
	Register("backup.importTcpRulePolicyBindingsRemoved", "已解除 %d 条 TCP 规则的安全策略绑定（TCP 不参与策略渲染）")
	Register("backup.importOidcConfigClearedToMatchBackup", "备份未携带 OIDC 配置——现有 OIDC 配置已随备份收敛清空（用户数据按备份替换，避免“OIDC 启用但零用户”不一致状态）")
	Register("backup.importCrawlerRuntimeSnapshotRebuildFailed", "爬虫运行快照重建失败（重启或下次更新后重试）: %s")
	Register("backup.importAdminTlsRestartRequired", "管理面板 HTTPS 配置已导入，需重启后生效（当前进程继续使用启动时的证书）")
	Register("backup.restoreAdminTlsRestartRequired", "管理面板 HTTPS 配置已还原，需重启后生效（当前进程继续使用启动时的证书）")
	Register("backup.importSystemDataSessionsRevoked", "系统数据已导入：全部登录会话已吊销，请重新登录")
	Register("backup.restoreSystemDataSessionsRevoked", "系统数据已还原：全部登录会话已吊销，请重新登录")
	Register("backup.importBackupRulesDnsProviderDangling", "导入后 %d 条启用规则的 DNS 提供商配置悬挂（引用未随备份导入，且现有配置中不存在或已禁用）——下一次签发/续签将失败，请及时补齐")
	Register("backup.restoreBackupRulesDnsProviderDangling", "还原后 %d 条启用规则的 DNS 提供商配置悬挂（引用未随备份导入，且现有配置中不存在或已禁用）——下一次签发/续签将失败，请及时补齐")
	Register("backup.importLocalRulesDnsProviderDangling", "导入后 %d 条启用规则的 DNS 提供商配置悬挂（引用不在导入数据中）——下一次签发/续签将失败，请及时补齐")
	Register("backup.restoreLocalRulesDnsProviderDangling", "还原后 %d 条启用规则的 DNS 提供商配置悬挂（引用不在导入数据中）——下一次签发/续签将失败，请及时补齐")
	Register("backup.importCertJobRequeueFailedQueueResumed", "证书签发队列已恢复运行，但导入后的任务恢复未完成：%s——请检查证书任务列表，必要时手动重试")
	Register("backup.importCertJobRequeueFailedQueueStillStopped", "证书签发任务保持停止，且导入后的任务恢复未完成：%s——请检查证书任务列表，恢复该任务后才会继续推进")
	Register("backup.importCertJobsNotRequeuedQueueStoppedCountUnknown", "证书签发任务已停止：导入的非终态证书任务本窗口未重排（数量统计失败，请检查任务列表）——恢复该任务后才会继续推进")
	Register("backup.importCertJobsNotRequeuedQueueStopped", "%d 个非终态证书任务因证书签发任务已停止而未重排——恢复该任务后才会继续推进")
	// 导入/还原结果的统计徽章名词（RestoreResultDialog 的 data.restored[].key）：
	// 后端只给名词键 + 计数，界面的「数量 + 名词」由前端装配——此前界面解析
	// 中文汇总句（「规则 15 条」）取标签，英文界面必然是中文。
	Register("backup.restoredRules", "规则")
	Register("backup.restoredUpstreams", "上游")
	Register("backup.restoredUsers", "用户")
	Register("backup.restoredApiKeys", "密钥")
	Register("backup.restoredCaProviders", "CA")
	Register("backup.restoredDnsConfigs", "DNS")
	Register("backup.restoredCertJobs", "任务")
	Register("backup.restoredSecurityPolicies", "安全策略")
	Register("backup.restoredCustomRules", "自定义规则")
	Register("backup.restoredBlockPages", "拦截页")
	Register("backup.restoredIpLists", "IP 地址列表")
	Register("backup.restoredCrsVersions", "CRS 版本")
	Register("backup.restoredIp2RegionVersions", "IP2Region 版本")
	Register("backup.restoredThreatSources", "威胁情报库源")
	Register("backup.restoredCrawlerSources", "爬虫地址库源")
	Register("backup.restoredNodes", "节点")
	Register("backup.restoredTlsRules", "TLS 规则")
	Register("backup.restoredSkippedRules", "跳过")
	// v1 备份导入成功的主文案（只覆盖规则部分；TLS 规则与跳过条数为可选尾缀）。
	Register("backup.v1ImportSucceeded", "配置导入成功：规则 %d 条、上游 %d 个%s%s")
	Register("backup.importRuleCertificateWarning", "规则 %s（%s）：%s")
	Register("backup.validateRuleCertificateWarning", "规则 %s：%s")
	Register("cert.certChainPossiblyIncomplete", "证书链可能不完整，部分客户端将握手失败")
	Register("cert.certDoesNotCoverRuleDomain", "证书域名与规则域名不匹配")
	Register("cert.certExpired", "证书已过期 (过期时间: %s)")
	Register("cert.certNotYetValid", "证书尚未生效 (生效时间: %s)")

	// 自动封禁运行期收敛说明（services.AutobanConfigReplaceEffectNote，分句与
	// 列举项的连接符随语言）、导入钳制说明、冲突明细原因。
	Register("security.autoBanStatsWindowChanged", "统计窗口由 %d 分钟改为 %d 分钟")
	Register("security.autoBanStatsScopeChanged", "统计口径由 %s 改为 %s")
	Register("security.autoBanCountingModeChanged", "计数方式由 %s 改为 %s")
	Register("security.autoBanSuspicionMultiplierChanged", "嫌疑累计倍率由 %d 改为 %d")
	Register("security.autoBanConfirmFloorRatioChanged", "确证打底比例由 %s 改为 %s")
	Register("security.autoBanEvidenceTierParamsChanged", "证据分层计数参数变更（%s）")
	Register("security.autoBanStatsCountersCleared", "，已清空自动封禁统计计数（旧计数不适用于新口径）")
	Register("security.autoBanThresholdChangedReachedRecomputed", "封禁阈值由 %d 改为 %d，已按新阈值重算统计达标标记")
	Register("security.autoBanDisabledFinalizationDone", "自动封禁已停用，已执行禁用收尾（到期条目解封、统计计数清空）")
	Register("security.autoBanRemainsDisabledCleanupDone", "自动封禁处于停用态，已清理到期条目并清空统计计数")
	Register("security.autoBanEnabledSchedulerStarted", "自动封禁已启用，调度已按新配置开启")
	Register("security.autoBanConfigChanged", "自动封禁配置变更：")
	Register("backup.importAutobanThresholdClamped", "autoban_threshold 越界（%d），已钳位为 %d")
	Register("backup.importAutobanThresholdNotIntegerNormalized", "autoban_threshold 非整数形态，已归一为 %d")
	Register("backup.importAutobanWindowMinutesClamped", "autoban_window_minutes 越界（%d），已钳位为 %d")
	Register("backup.importAutobanWindowMinutesNotIntegerNormalized", "autoban_window_minutes 非整数形态，已归一为 %d")
	Register("backup.importAutobanScopeEmptyNormalizedToDefault", "autoban_scope 空值，已归一为默认全选")
	Register("backup.importAutobanScopeLegacySingleValueMigrated", "autoban_scope 旧单值口径（%s）已迁移为多选集合（%s）")
	Register("backup.importAutobanSuspicionMultiplierClamped", "autoban_suspicion_multiplier 越界（%d），已钳位为 %d")
	Register("backup.importAutobanSuspicionMultiplierNotIntegerNormalized", "autoban_suspicion_multiplier 非整数形态，已归一为 %d")
	Register("backup.importAutobanFieldEmptyNormalizedToDefault", "%s 空值，已归一为 %s")
	Register("backup.importRequestBodyMaxSizeInvalidShapeNormalized", "request_body_max_size_mb 非法形态（%v），已归一为 %d")
	Register("backup.importRequestBodyMaxSizeOutOfRangeNormalized", "request_body_max_size_mb 越界（%d），已钳位为 %d")
	Register("backup.importConfigFieldInvalidShapeResetToDefault", "%s 非法形态，已重置为 %d")
	Register("backup.importConfigFieldNotPositiveIntegerResetToDefault", "%s 非法（须为正整数），已归默认 %d")
	Register("backup.importConfigFieldOutOfRangeResetToDefault", "%s 越界，已重置为 %d")
	Register("backup.importConfigFieldOutOfRangeClamped", "%s 越界（%d），已钳位为 %d")
	Register("backup.importConflictTlsAndPlainSamePort", "端口 %d 的 TLS 与明文规则不能混布（该端口监听器将整体切换为 TLS，明文规则不可达）")
	Register("backup.importConflictHttpDomainDuplicated", "HTTP 域名 %s 重复")
	Register("backup.importConflictHttpDomainShadowedByRedirect", "HTTP 域名 %s 被 HTTPS 跳转遮蔽")
	Register("backup.importConflictTcpPortDuplicated", "TCP 监听端口 %d 重复")
	Register("backup.importConflictTcpAndHttpSamePort", "TCP 与 HTTP 监听端口 %d 冲突")

	// v1（nginx）导入的转换/跳过/归一说明与三条固定说明。
	Register("backup.importV1StrategyUnmappableDefaulted", "规则 %s 的负载策略 %s 无法映射，已使用 weighted_round_robin")
	Register("backup.importV1RuleDomainInvalidSkipped", "规则 %s 的域名 %s 无效，已跳过导入: %s")
	Register("backup.importV1RuleInvalidSkipped", "规则 #%d（%s）：%v")
	Register("backup.importV1RuleProtocolInvalid", "规则 #%d（%s）：协议无效")
	Register("backup.importV1RuleDomainInvalid", "规则 #%d（%s）：域名 %s 无效")
	Register("backup.importV1HttpRuleUpstreamProtocolNormalized", "规则 #%d（%s）上游 #%d：HTTP 规则上游协议 %s 已按 %s 导入")
	Register("backup.importV1TcpRuleUpstreamProtocolNormalized", "规则 #%d（%s）上游 #%d：TCP 规则上游协议 %s 已按 %s 导入")
	Register("backup.importV1UpstreamProtocolInvalid", "规则 #%d（%s）上游 #%d：上游协议 %s 无效（支持 http/https/tcp/tls）")
	Register("backup.importV1HealthCheckIntervalRaised", "规则 #%d（%s）：v1 健康检查间隔过短，已提为 %d 秒（须大于健康检查超时 %d 秒）")
	Register("backup.importV1TcpRuleTlsTurnedOff", "规则 #%d（%s）：TCP 规则不支持入站 TLS，已按关闭 TLS 导入")
	Register("backup.importV1RuleTlsWithoutCertSkipped", "规则 #%d（%s）：启用 TLS 但证书或私钥为空，已跳过导入")
	Register("backup.importV1DisabledRuleTlsTurnedOff", "规则 #%d（%s）：规则为禁用状态且证书/私钥为空，已按关闭 TLS 导入（证书可后续补齐再启用）")
	Register("backup.importV1RulesOnly", "仅导入负载规则（用户、全局配置不导入；旧规则的证书任务、证书材料与日志将随规则替换一并清理）")
	Register("backup.importV1CertificatesImportedAsManual", "v1 不支持 ACME，HTTPS 规则的证书与私钥将以手动方式随规则导入")
	Register("backup.importV1NginxSpecificConfigIgnored", "nginx 特有配置（custom_config、日志路径等）已忽略")
	Register("backup.importV1PolicyBindingsCleared", "已解除 %d 条安全策略绑定；v1 备份不恢复策略绑定，导入后规则不再应用原 WAF/安全防护策略，请按需重新绑定")

	// lbbak 规则库/威胁库文件落盘、收敛与回退结论，提交不确定态的产物清理去向。
	Register("backup.importIp2RegionUnloadableFileRejected", "IP2Region 数据文件无法装载（%s）——已拒绝该文件并保留本地文件；IP2Region 版本记录已丢弃（记录与文件须同批）")
	Register("backup.importThreatSourceNotWrittenBundleRejected", "威胁库 %s 未落盘：同步包校验被拒（拒绝整包）——该源保留本地文件与记录")
	Register("backup.importCrsApplyFailedVersionRecordDropped", "CRS 规则库文件落盘失败: %s——CRS 版本记录已丢弃（记录与文件须同批）")
	Register("backup.importIp2RegionApplyFailedVersionRecordDropped", "IP2Region 数据文件未成功应用: %s——IP2Region 版本记录已丢弃（记录与文件须同批）")
	Register("backup.importCrsAppliedOnlyIp2RegionFailed", "CRS 规则库文件已落盘并保留版本记录；仅 IP2Region 应用失败")
	Register("backup.importThreatSourceApplyFailedLocalKept", "威胁库 %s %s: %s——该源保留本地文件与记录")
	Register("backup.importThreatSourceMkdirFailed", "mkdir 失败")
	Register("backup.importThreatSourceWriteCompileFailed", "落盘/编译失败")
	Register("backup.importIp2RegionCacheHotSwapFailed", "IP2Region 内存缓存热换失败（重启后生效）: %s")
	Register("backup.importThreatSourceLocalFileDeleteFailed", "删除威胁库 %s 本地文件失败: %s")
	Register("backup.importThreatSourceEmptyInBackupLocalFileRemoved", "威胁库 %s 在备份中为空（上次下载成功但无条目），已删除本地旧名单文件（记录按备份）")
	Register("backup.importThreatSourceFileNotInBackupLocalFileRemoved", "威胁库 %s 备份未携带该源文件（导出节点尚未成功下载），已删除本地旧名单文件——如该源需继续生效，请启用更新后手动触发一次威胁库更新")
	Register("backup.importThreatDirScanFailed", "扫描威胁库目录失败: %s")
	Register("backup.importIp2RegionFileNotRegularRollbackSkipped", "导入前 IP2Region 数据文件路径不是普通文件，未纳入回退（该路径的写入本身会失败）")
	Register("backup.importIp2RegionVersionMarkerNotRegularRollbackSkipped", "导入前 IP2Region 版本标记路径不是普通文件，未纳入回退")
	Register("backup.importThreatListDirNotDirectoryRollbackSkipped", "威胁名单目录路径不是目录，威胁名单未纳入回退（该路径下的写入本身会失败）")
	Register("backup.rollbackIp2RegionFileAbsentCacheNeedsRestart", "IP2Region 数据文件已回退为导入前的不存在状态——运行时内存缓存无法卸载导入的数据库，重启后与磁盘收敛")
	Register("backup.importCommitIndeterminateRuleLibraryFilesKept", "规则库文件已按备份落盘且保持导入后状态（未回退）——数据库提交结果不确定：若提交实际成功则文件与数据库一致，若实际未提交则文件与版本记录分叉，请核对规则库页版本后重新导入或触发规则库更新收敛")
	Register("backup.importDbRolledBackRuleLibraryFilesRestoreFailed", "规则库文件已按备份落盘，数据库已回滚，但规则库文件回退失败: %s——文件与版本记录可能分裂，请重新导入或触发规则库更新以收敛")
	Register("backup.importDbRolledBackRuleLibraryFilesRestored", "规则库文件已按备份落盘，数据库已回滚——规则库文件已回退到导入前状态（文件与版本记录一致）")
	Register("backup.importDbRolledBackRuleLibraryFilesKept", "规则库文件已按备份落盘，但数据库已回滚——文件与版本记录可能分裂，请重新导入或触发规则库更新以收敛")
	Register("backup.importCommitIndeterminateLeftoverCertCleanupRechecked", "数据库提交结果不确定：无材料规则的残留证书文件清理将按已提交视图复核后执行（实际回滚时自动跳过）")
	Register("backup.importCommitIndeterminateRuleCleanupRecheckFailed", "数据库提交结果不确定：本次导入移除规则的证书文件/指标/日志清理未能核对已提交视图（%v）——请人工核对 certs/ 与各日志目录")
	Register("backup.importCommitIndeterminateRulesStillPresentNoCleanup", "数据库提交结果不确定：已提交视图仍包含本次导入替换的规则（提交实际未落地），无需清理产物")
	Register("backup.importCommitIndeterminateRulesRemovedCleanupPending", "数据库提交结果不确定：已按已提交视图确认本次导入移除的 %d 条规则，其证书文件/指标/日志将在导入收尾后清理（实际回滚时自动跳过）")

	// 日志存储条的安全事件行保留提示（天数 + 行帽 + 体积上限同句表达）。
	Register("security.eventsRetentionPolicySummary", "每日清理 · 保留 %d 天 / 上限 %d 行（按行计，单行最大约 %s，理论体积上限约 %s）")

	// 中间件认证/限流/只读守卫与 API 密钥、集群登录票据、OIDC 连接测试的响应词条：
	// 认证类文案语义与措辞保持原样（键化不改口径），限流 429 由 clusterRateLimit
	// 转发键、428 step-up 由 apimsg.Envelope 构造。
	Register("auth.loginRateLimited", "登录尝试过于频繁，请稍后再试")
	Register("auth.registerRateLimited", "注册请求过于频繁，请稍后再试")
	Register("auth.setupStatusRateLimited", "初始化状态查询过于频繁，请稍后再试")
	Register("auth.oidcStatusRateLimited", "OIDC 状态查询过于频繁，请稍后再试")
	Register("auth.oidcCallbackRateLimited", "OIDC 回调请求过于频繁，请稍后再试")
	Register("system.brandingQueryRateLimited", "品牌配置查询过于频繁，请稍后再试")
	Register("cluster.serviceControlRateLimited", "服务控制请求过于频繁，请稍后再试")
	Register("apikey.invalid", "API 密钥无效")
	Register("apikey.verifyFailed", "API 密钥校验失败")
	Register("apikey.ipWhitelistConfigInvalid", "API Key IP 白名单配置无效")
	Register("apikey.ipNotAllowed", "来源 IP 不在白名单")
	Register("apikey.restApiDisabled", "REST API 接入已全局停用")
	Register("apikey.apiAccessDisabled", "该密钥的 REST API 接入未开启")
	Register("apikey.readOnlyExportDenied", "只读 API Key 不能导出配置备份")
	Register("apikey.readOnlyWriteDenied", "只读 API 密钥禁止写操作")
	Register("apikey.mcpApiKeyAuthRequired", "MCP 仅支持 API 密钥认证")
	Register("apikey.mcpFeatureDisabled", "MCP 功能未开启")
	Register("apikey.secretShownOnce", "完整密钥仅显示一次，请妥善保存。")
	Register("auth.adminRequired", "需要管理员权限")
	Register("auth.userIdInvalid", "用户 ID 无效")
	Register("auth.mfaStepUpRequired", "此操作需要 MFA 验证")
	Register("auth.oidcDiscoveryDocReadFailed", "读取发现文档失败: %s")
	Register("auth.oidcJwksProbeFailed", "JWKS 探测失败: %s")
	Register("cluster.ticketMfaStatusLoadFailed", "读取 MFA 状态失败")
	Register("cluster.ticketMfaNotEnabled", "登录从节点需先启用 MFA（在“系统设置 → 用户管理”中对自己的账号绑定）")
	Register("cluster.ticketMfaStepUpRequired", "登录从节点需要 MFA 验证")

	// 规则域「应用失败」响应（动作词在句子里，模板只做字符串填槽，参数无法按语言
	// 渲染，因此按动作各有一键）：Unchanged = 配置被拒且错误详情作唯一槽；
	// NotApplied = 传输/系统失败，响应不含底层详情（端点地址只进日志）。
	Register("rule.caddyApplyFailedCreateRuleUnchanged", "Caddy 配置应用失败，规则未创建: %s")
	Register("rule.caddyApplyFailedUpdateRuleUnchanged", "Caddy 配置应用失败，规则未更新: %s")
	Register("rule.caddyApplyFailedDeleteRuleUnchanged", "Caddy 配置应用失败，规则未删除: %s")
	Register("rule.caddyApplyFailedEnableRuleUnchanged", "Caddy 配置应用失败，规则未启用: %s")
	Register("rule.caddyApplyFailedDisableRuleUnchanged", "Caddy 配置应用失败，规则未禁用: %s")
	Register("rule.caddyApplyFailedCreateRuleNotApplied", "Caddy 配置应用失败，规则未创建")
	Register("rule.caddyApplyFailedUpdateRuleNotApplied", "Caddy 配置应用失败，规则未更新")
	Register("rule.caddyApplyFailedDeleteRuleNotApplied", "Caddy 配置应用失败，规则未删除")
	Register("rule.caddyApplyFailedEnableRuleNotApplied", "Caddy 配置应用失败，规则未启用")
	Register("rule.caddyApplyFailedDisableRuleNotApplied", "Caddy 配置应用失败，规则未禁用")

	// 提交后证书任务入队失败（409 三类可处置状态 + 500 固定文案）。底层错误原文
	// 只作参数（409）或进日志（5xx）。
	Register("rule.certQueueInactive", "证书签发任务已停止，请先在任务监控中恢复后再试（%s）")
	Register("rule.certRuleStateConflict", "规则状态已变更，请刷新后重试（%s）")
	Register("rule.certRuleBusy", "证书任务入队失败：%s")

	// 签发任务入队失败（证书域 500 固定文案；409 共用规则域 cert* 键）。
	Register("cert.issueTaskCreateFailed", "创建签发任务失败")

	// 规则存量/载荷校验错误（*configValidationError 的键；前端按语言渲染）。
	Register("rule.acmeDnsProviderRequired", "使用 ACME 签发时必须选择 DNS 提供商配置")
	Register("rule.acmeDnsProviderNotFoundOrDisabled", "选择的 DNS 提供商配置不存在或已禁用")
	Register("rule.caProviderNotFoundOrDisabled", "指定的 CA 提供商不存在或已禁用")
	Register("rule.ntlmCompatibleInvalid", "ntlm_compatible 必须为 0 或 1")
	Register("rule.ntlmRequiresCookieStrategy", "NTLM 兼容模式要求负载策略为 Cookie 会话保持")
	Register("rule.tlsSourceRequired", "启用 TLS 时必须选择证书来源（manual 或 acme_dns）")
	Register("rule.dynamicDnsSingleUpstream", "动态 DNS 模式仅支持一个启用的上游")
	Register("rule.configGenerationFailed", "生成规则配置失败: %s")

	// 导入/还原响应按动作词拆键（动作词不能作为模板参数下传：英文界面会残留中文）。
	// 母本渲染结果与拆分前的「配置已%s…」逐字一致。
	Register("backup.restorePartialSuccess", "配置已还原（部分完成）：证书任务恢复失败: %s")
	Register("backup.importSucceeded", "配置导入成功：%s")
	Register("backup.restoreSucceeded", "配置还原成功：%s")
	Register("backup.importInProgressBeginNotAllowed", "配置导入进行中，暂不能开始新的导入")
	Register("backup.importInProgressRestoreBeginNotAllowed", "配置导入进行中，暂不能开始新的还原")
	// 导入预览的错误文案（Data.error_node 结构化下发给前端按键渲染，Data.error 保留母本）。
	Register("backup.importFileFormatInvalidDetail", "备份文件格式不正确: %s")
	Register("backup.validateV1AllRulesFailed", "所有规则均校验失败")
	Register("backup.importUnrecognizedFileFormat", "无法识别的备份文件格式（既不是 V2 备份，也不是 V1 备份）")

	// 角色门专用文案（有键时响应用键；中文只作日志/兜底）。
	Register("backup.autoBackupMasterOnly", "仅主节点支持管理自动备份")
	Register("notification.masterOnlyOperation", "通知配置仅主节点生效，请在主节点操作")

	// 提交前应用失败（CLI 不可用 + 未校验）的 5xx 固定文案：恢复结果两态各键，
	// %s 是资源名（与 security.caddyValidationFailedNotSaved 同口径）。
	Register("security.caddyUnvalidatedApplyRolledBack", "Caddy 应用失败且 CLI 校验不可用，%s未保存（已回滚到已提交运行配置，恢复 Caddy/CLI 后重试）")
	Register("security.caddyUnvalidatedApplyRollbackFailed", "Caddy 应用失败且 CLI 校验不可用，%s未保存（回滚到已提交运行配置失败，请立即检查 Caddy 状态，恢复 Caddy/CLI 后重试）")

	// OIDC 登录/回调的失败短句：两条 302 通道（oidc_error / error fragment）只
	// 携带稳定键，文案由前端登录页按词条渲染——此前后端把中文整句放进 URL，
	// 英文界面只能原样显示中文（且前端靠「固定文案白名单」识别，改一个字即
	// 降级为通用失败）。
	Register("auth.oidcConfigReadFailed", "OIDC 配置读取失败")
	Register("auth.oidcNotEnabled", "OIDC 未启用")
	Register("auth.oidcLoginTooFrequent", "登录请求过于频繁，请稍后再试")
	Register("auth.oidcUnreachable", "OIDC 服务不可达，请检查配置")
	Register("auth.oidcStateGenerateFailed", "生成状态失败")
	Register("auth.oidcNonceGenerateFailed", "生成 nonce 失败")
	Register("auth.oidcStateBrowserMismatch", "登录状态与当前浏览器不匹配,请重新登录")
	Register("auth.oidcStateInvalidOrExpired", "登录状态无效或已过期,请重新登录")
	Register("auth.oidcStateExpired", "登录状态已过期,请重新登录")
	// 提供商拒绝授权的前缀：实际下传「前缀: 标准错误码」，前端按码表翻译后缀。
	Register("auth.oidcProviderDenied", "提供商拒绝授权")
	Register("auth.oidcTokenExchangeFailed", "OIDC 令牌交换失败，请稍后重试")
	Register("auth.oidcMissingIdToken", "提供商未返回 id_token")
	Register("auth.oidcIdTokenInvalid", "ID Token 校验失败，请稍后重试")
	Register("auth.oidcClaimsParseFailed", "解析用户信息失败")
	Register("auth.oidcNonceMismatch", "nonce 不匹配(疑似重放)")
	Register("auth.oidcMissingSubject", "提供商未返回用户标识(sub)")
	Register("auth.oidcAccountNotAllowed", "账号不在允许登录的范围，请联系管理员")
	Register("auth.oidcAccountDisabled", "账号已被禁用")
	Register("auth.oidcUserProvisionFailed", "创建 OIDC 用户失败，请稍后重试")
	Register("auth.oidcUserLookupFailed", "查询用户失败")
	Register("auth.oidcTokenSignFailed", "签发登录令牌失败")

	// 证书配置 404（此前回英文 "Config not found"，中文界面同样错语言）。
	Register("cert.configNotFound", "证书配置不存在")
	// cert_jobs.message 的任务消息母本：任务列表是界面（前端按 message_key +
	// message_params 用自己的词条渲染，缺键回落 message 原文）。写入点 =
	// services 任务状态机与 handlers/certjobs 的直写 SQL；未键化的阶段细节
	// （jobLogger.Log）仍只有母本、无键，走回落。
	Register("cert.jobDeploymentPending", "等待重新部署")
	Register("cert.jobDeploymentRestorePending", "删除失败，等待恢复部署")
	Register("cert.jobCompensationFastDeploy", "补偿重排队：证书材料已落库，转快速部署")
	Register("cert.jobCompensationWaitRedeploy", "补偿重排队：证书材料已落库，等待重新部署")
	Register("cert.jobCompensationRequeued", "补偿重排队")
	Register("cert.jobMaterialMissingRequeued", "证书材料未落库（签发中断），已重新排队签发")
	Register("cert.jobSanMismatchRequeued", "已签发证书不覆盖当前域名，重新排队签发")
	Register("cert.jobSanMismatchCapReached", "已签发证书连续 %d 次不覆盖当前域名，停止自动重签（请检查 CA 提供商与规则域名后手动重试）")
	Register("cert.jobRuleDetached", "关联规则已不再使用当前 ACME 证书任务")
	Register("cert.jobCooldownEndedRequeued", "冷却结束，重新排队签发")
	Register("cert.jobExistingCertSkipIssuance", "检测到已有有效证书，跳过恢复签发")
	Register("cert.jobWaitingQueueIssuance", "等待排队签发")
	Register("cert.jobWaitingQueueRenewal", "等待排队续期")
	Register("cert.jobFirstIssuanceRetry", "首次签发失败，冷却结束自动重试")
	Register("cert.jobLifecycleResumeQueue", "节点生命周期切换后恢复排队")
	Register("cert.jobStrandedRequeued", "周期巡检发现队列外滞留，重新排队")
	Register("cert.jobCanceled", "证书任务已取消")
	Register("cert.jobIssuanceTimeout", "证书签发执行超时")
	Register("cert.jobTimeoutMaterialKept", "执行超时：证书材料已落库，等待重新部署")
	Register("cert.jobLifecycleWaitRedeploy", "节点生命周期切换，等待恢复部署")
	Register("cert.jobLifecycleWaitReissue", "节点生命周期切换，等待恢复签发")
	Register("cert.jobRateLimitedCooldown", "CA 频率限制，冷却到期后自动重签")
	Register("cert.jobDeploymentDeferred", "部署延迟：%s（证书材料已落库，等待重新部署）")
	Register("cert.jobMaxRenewalAttempts", "%s（已达到最大重试次数 %d，停止自动重试，可手动重试）")
	Register("cert.jobDomainChanged", "规则域名已变更，旧任务不再适用")
	Register("cert.jobIssuanceStarted", "开始申请证书")
	Register("cert.jobAcmeConfigReadFailed", "读取规则 ACME 配置失败")
	Register("cert.jobDnsCredentialReadFailed", "读取 DNS 凭证配置失败")
	Register("cert.jobDnsProviderMissing", "未选择可用的 DNS 提供商，请先在规则中选择 DNS 凭证")
	Register("cert.jobAlreadyDeployed", "证书已部署，无需重新部署")
	Register("cert.jobRedeployed", "证书文件重新部署成功")
	Register("cert.jobIssued", "签发成功")
	Register("cert.jobDeploymentFailed", "部署失败 [attempt=%d/%d]: %s")
	Register("cert.jobDeploymentFailedMaterialKept", "部署失败 [attempt=%d/%d]: %s；证书材料已保留，已停止自动重试（请在证书任务中手动重试）")
	Register("cert.jobSnapshotReadFailed", "读取现有证书文件失败: %s")
	Register("cert.jobRedeployExistingFailed", "已有证书重新部署失败: %s")
	Register("cert.jobReloadAfterRedeployFailed", "重新部署后重载 Caddy 失败: %s")
	Register("cert.jobDeployConfirmFailed", "证书部署确认失败: %s")
	Register("cert.jobDeployPersistConflict", "证书部署落库冲突: %s")
	Register("cert.jobDeployPersistFailed", "证书部署落库失败: %s")
	Register("cert.jobCertWriteFailed", "证书文件写入失败: %s")
	Register("cert.jobCaddyReloadFailed", "Caddy 重载失败: %s")
	Register("cert.jobTxBeginFailed", "开启证书事务失败: %s")
	Register("cert.jobReadIssuedMaterialFailed", "读取已签发证书材料失败: %s")
	Register("cert.jobCaProviderTestFailed", "CA 提供商测试失败: %s")
	Register("cert.jobCaProviderUnavailable", "CA Provider 不可用：配置已禁用或删除（ID %d）")
	Register("cert.jobCaProviderUnavailableDetail", "CA Provider 不可用: %s")
	Register("cert.jobSchedulerPanic", "调度器异常: %s")
	Register("cert.jobIssuanceFailed", "CA 签发失败: %s")
	Register("cert.jobSyncedFromMaster", "从主节点同步")
	Register("cert.jobSyncedFromMasterSource", "从主节点同步，源任务状态：%s")
	Register("cert.jobRetryNotTriggered", "部署重试未触发，等待自动部署")
	Register("cert.jobManualDeployRetryNotTriggered", "手动重试未触发，等待自动部署")
	Register("cert.jobManualDeployRetryBlocked", "手动重试未触发：规则证书操作被屏障阻塞，等待自动部署")
	Register("cert.jobDeleteFailedRequeued", "删除失败，重新排队签发")
	Register("cert.jobDeleteFailedQueueRestoreFailed", "删除失败且恢复队列失败")
	Register("cert.acmeCertNotIssued", "ACME 证书尚未签发或不存在")
	// 证书配置/任务端点的响应文案（此前直写英文，中文界面收到英文）与入参校验。
	Register("cert.invalidRequest", "无效的请求")
	Register("cert.unknownDnsProvider", "未知的 DNS 提供商")
	Register("cert.unknownProvider", "未知的提供商")
	Register("cert.invalidIdParam", "无效的 ID 参数")
	Register("cert.configCreated", "证书配置创建成功")
	Register("cert.configUpdated", "证书配置更新成功")
	Register("cert.configUnchanged", "证书配置未变化")
	Register("cert.configDeleted", "证书配置删除成功")
	Register("cert.jobIdInvalid", "无效的任务 ID")
	Register("cert.jobNotFound", "任务不存在")
	Register("cert.retryTriggered", "已触发重试")
	Register("cert.deploymentRetryTriggered", "已触发部署重试")
	Register("cert.jobDeleted", "任务已删除")
	Register("caddy.applyFailedAfterStart", "Caddy 已启动；但 Caddy 配置应用失败：%s")
	Register("caddy.applyFailedAfterRestart", "Caddy 已重启；但 Caddy 配置应用失败：%s")
	Register("system.metricsReadFailed", "读取系统指标失败")
	Register("system.trafficReadFailed", "读取实时流量失败")
	Register("system.connectionStatsReadFailed", "读取连接统计失败")
	Register("system.logReadFailed", "读取日志失败")
	Register("system.logOpenFailed", "打开日志文件失败")
	Register("security.crawlerSourceReadFailed", "读取爬虫源失败")
	Register("security.threatSourceReadFailed", "读取威胁库源失败")
	Register("security.libSourceUpdateFailed", "更新失败")
	Register("security.trustedProxyRangesLimit", "受信代理网段条数上限 %d（当前 %d）")
	Register("security.trustedProxyHeadersLimit", "受信代理请求头条数上限 %d（当前 %d）")
	Register("system.adminTlsCertFileTooLarge", "证书文件 超过 1 MiB 上限，请裁剪后重试")
	Register("system.adminTlsKeyFileTooLarge", "私钥文件 超过 1 MiB 上限，请裁剪后重试")
	Register("system.adminTlsPemFieldMissing", "缺少 %s 字段（PEM 字符串）")
	Register("system.adminTlsUploadFieldMissing", "请上传 %s 文件")
	Register("system.adminTlsJsonInvalid", "JSON 解析失败: %s")
	Register("system.adminTlsEnabledFormatInvalid", "enabled 字段格式无效")
	Register("system.adminTlsEnabledTypeInvalid", "enabled 字段须为布尔、字符串或 0/1 数值")
	Register("system.adminTlsEnabledValueInvalid", "enabled 仅支持 true、1、false 或 0")
	// MCP 工具错误回包：稳定键 + 母本（MCP 客户端/Agent 是外部界面，键语言无关）。
	Register("mcp.opsPlaybookDescription", "Lazy Balancer V2 MCP 完整操作手册（接入/权限范围/工作流/排障/纪律/性能建议）")
	Register("mcp.missingParam", "缺少参数 %s")
	Register("mcp.invalidPathParam", "参数非法 %s：路径段不能包含 /")
	Register("mcp.apiKeyMissing", "MCP 请求缺少 API 密钥")
	Register("mcp.redirectTargetMissing", "内部 API 重定向缺少目标地址")
	Register("mcp.redirectTargetParseFailed", "解析内部 API 重定向地址: %s")
	Register("mcp.redirectTargetNotLoopback", "拒绝非回环内部 API 重定向地址")
	Register("mcp.redirectLimitExceeded", "内部 API 重定向次数超过限制")
	Register("mcp.requestFailed", "内部 API 请求失败: %s")
	Register("mcp.binaryExportUnsupported", "配置备份为 lbbak 二进制压缩包（tar.gz），MCP 通道不支持二进制下载，请经管理面板或 REST /config/export 下载")
	Register("mcp.generatedPasswordNotice", "\n（本次密码为系统生成：%s，请立即转交用户保存）")
	Register("mcp.requestUncertain", "内部 API 请求超时或连接中断: %s（操作可能已在服务端生效,请先用查询类工具核对状态再重试）")
	Register("mcp.requestUncertainPassword", "\n（本次候选密码为系统生成：%s；密码重置可能已生效，若未生效请继续使用旧密码）")

	// finishTxApply 成功响应（安全域写操作）：SuccessMsg 只取母本，message_key
	// 让前端按界面语言渲染；rule.updated / rule.deleted 复用既有词条。
	Register("security.ruleCreatedSuccess", "规则创建成功")
	Register("security.blockPageCreated", "拦截页面创建成功")
	Register("security.blockPageUpdated", "拦截页面已更新")
	Register("security.blockPageDeleted", "拦截页面已删除")
	Register("security.policyCreated", "安全策略创建成功")
	Register("security.policyUpdated", "安全策略更新成功")
	Register("security.policyDeleted", "安全策略已删除")
	Register("security.rulePolicyBound", "规则已关联")
	Register("security.rulePolicyUpdated", "规则安全策略已更新")
	Register("security.policyBindingsBulkUpdated", "策略绑定批量更新完成")
	Register("security.bulkBindCompleted", "批量绑定完成")
	Register("security.policySplitMigrated", "拆分迁移完成")
	Register("security.rulePolicyUnbound", "已取消关联")

	// 导入窗口写门（rejectWriteDuringImport）：动作词会作为响应正文渲染，不能
	// 作为模板参数下传（英文界面会残留中文），按动作各一键。
	Register("backup.importInProgressDeliverRuleLibraryFile", "配置导入进行中，暂不能下发规则库文件")
	Register("backup.importInProgressDeliverClusterSnapshot", "配置导入进行中，暂不能下发集群快照（含节点令牌交付）")
	Register("backup.importInProgressSaveCAProvider", "配置导入进行中，暂不能保存 CA 提供商")
	Register("backup.importInProgressSaveOIDCSettings", "配置导入进行中，暂不能保存 OIDC 设置")
	Register("backup.importInProgressSaveRawCaddyConfig", "配置导入进行中，暂不能保存原始 Caddy 配置")
	Register("backup.importInProgressSaveBasicSettings", "配置导入进行中，暂不能保存基础设置")
	Register("backup.importInProgressSaveAdminTLSConfig", "配置导入进行中，暂不能保存管理面板 HTTPS 配置")
	Register("backup.importInProgressSaveAutoBackupSettings", "配置导入进行中，暂不能保存自动备份设置")
	Register("backup.importInProgressSaveCertificateConfig", "配置导入进行中，暂不能保存证书配置")
	Register("backup.importInProgressUpdateTaskSchedule", "配置导入进行中，暂不能修改任务排程")
	Register("backup.importInProgressUpdateAutoBanConfig", "配置导入进行中，暂不能修改自动封禁配置")
	Register("backup.importInProgressToggleIPv6GeoDB", "配置导入进行中，暂不能切换 IPv6 地理库开关")
	Register("backup.importInProgressDeleteOIDCConfig", "配置导入进行中，暂不能删除 OIDC 配置")
	Register("backup.importInProgressDeleteAutoBanRepeatOffender", "配置导入进行中，暂不能删除自动封禁累犯记录")
	Register("backup.importInProgressDeleteCertificateConfig", "配置导入进行中，暂不能删除证书配置")
	Register("backup.importInProgressControlCaddyService", "配置导入进行中，暂不能启停 Caddy 服务")
	Register("backup.importInProgressExportConfigBackup", "配置导入进行中，暂不能导出配置备份")
	Register("backup.importInProgressApiKeyWrite", "配置导入进行中，暂不能执行 API 密钥写操作")
	Register("backup.importInProgressIpListWrite", "配置导入进行中，暂不能执行 IP 名单写操作")
	Register("backup.importInProgressMfaWrite", "配置导入进行中，暂不能执行 MFA 写操作")
	Register("backup.importInProgressSecurityPolicyWrite", "配置导入进行中，暂不能执行安全策略写操作")
	Register("backup.importInProgressSecurityPolicyBinding", "配置导入进行中，暂不能执行安全策略绑定操作")
	Register("backup.importInProgressBlockPageWrite", "配置导入进行中，暂不能执行拦截页写操作")
	Register("backup.importInProgressServiceControl", "配置导入进行中，暂不能执行服务控制")
	Register("backup.importInProgressRestartService", "配置导入进行中，暂不能执行服务重启")
	Register("backup.importInProgressUserWrite", "配置导入进行中，暂不能执行用户写操作")
	Register("backup.importInProgressCustomRuleWrite", "配置导入进行中，暂不能执行自定义规则写操作")
	Register("backup.importInProgressNodeWrite", "配置导入进行中，暂不能执行节点写操作")
	Register("backup.importInProgressRuleWrite", "配置导入进行中，暂不能执行规则写操作")
	Register("backup.importInProgressValidateCaddyConfig", "配置导入进行中，暂不能校验 Caddy 配置")
	Register("backup.importInProgressTestCAProvider", "配置导入进行中，暂不能测试 CA 提供商")
	Register("backup.importInProgressTriggerCertificateIssuance", "配置导入进行中，暂不能触发证书签发")
	Register("backup.importInProgressResetAutoBanRepeatOffender", "配置导入进行中，暂不能重置自动封禁累犯记录")
	Register("backup.importInProgressReloadCaddyConfig", "配置导入进行中，暂不能重载 Caddy 配置")
	Register("backup.importInProgressUpdateCrawlerLibSettings", "配置导入进行中，暂不能修改爬虫地址库设置")
	Register("backup.importInProgressUpdateThreatLibSettings", "配置导入进行中，暂不能修改威胁情报库设置")
	Register("backup.importInProgressUpdateRuleLibAutoUpdate", "配置导入进行中，暂不能修改规则库自动更新设置")
	Register("backup.importInProgressUpdateIPLibraryAutoUpdate", "配置导入进行中，暂不能修改 IP 地址库自动更新设置")
}
