// 通知中心接线钉：页面键注册、App/侧栏接线、四页签组件投影、REST 端点契约
// 消费点、zh/en 词条同位。每条断言对应本功能的一个可观察接线点；关键边界用
// section()/带边界的断言，避免全文空转假绿。
//
// 运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, member, section } from './_helpers.ts'
import { PAGE_IDS } from '../src/utils/pageIds.ts'

const leafKeys = (node: unknown, prefix = ''): string[] => {
  if (typeof node !== 'object' || node === null) return [prefix]
  const out: string[] = []
  for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
    out.push(...leafKeys(v, prefix ? `${prefix}.${k}` : k))
  }
  return out
}

test('页面键注册：notifications 进入 PAGE_IDS 并通过 App.vue 机械对表', () => {
  assert.ok((PAGE_IDS as readonly string[]).includes('notifications'), 'notifications 页面键必须注册（否则深链/OIDC return_to 拒绝）')
  // infraWiring 的机械对表会逐键核对 App.vue 分支；此处钉本页异步组件导入存在
  const app = code('src/App.vue')
  assert.match(app, /const NotificationCenter = createAsyncPage\(\(\) => import\('@\/views\/notifications\/NotificationCenter\.vue'\)\)/)
  assert.match(app, /<NotificationCenter v-else-if="currentPage === 'notifications'" \/>/)
})

test('侧栏接线：通知中心菜单项紧跟 API 密钥之后（铃铛图标）', () => {
  const text = code('src/components/layout/AppLayout.vue')
  const apikeysAt = text.indexOf('index="settings-apikeys"')
  const notificationsAt = text.indexOf('index="notifications"')
  assert.ok(apikeysAt > 0, 'API 密钥菜单项存在')
  assert.ok(notificationsAt > apikeysAt, '通知中心菜单项必须排在 API 密钥之后')
  const item = text.slice(notificationsAt, text.indexOf('</el-menu-item>', notificationsAt))
  assert.match(item, /<Bell \/>/, '通知中心必须用铃铛图标')
  assert.match(item, /NAV_LABELS\.notifications/)
  // 面包屑与侧栏文案单源：NAV_ITEMS 必须登记（漏登记=面包屑回退仪表盘）
  const navItems = text.slice(text.indexOf('const NAV_ITEMS'), text.indexOf('const navLabels'))
  assert.match(navItems, /id: 'notifications'/)
  assert.match(navItems, /navNotifications/, '侧栏文案必须走 navNotifications 词条')
})

test('通知页五 tab 投影：概览/规则/通道/投递/通知设置', () => {
  const text = code('src/views/notifications/NotificationCenter.vue')
  assert.match(text, /el-tabs/, '必须使用 tabs')
  // 取数失败由页面自己的错误条呈现（silent），调用形态允许携带请求选项。
  assert.match(text, /request\.get<[^>]*>\(rulesUrl[,)]/, '必须消费规则端点')
  // 概览=仪表盘（stat 卡+ECharts 趋势+通道分布），非简易 div bar
  assert.match(text, /v-chart/, '概览趋势必须用 ECharts（全站图表规范）')
  assert.match(text, /axisChartBase|pieChartBase/, '图表必须经共享基线构建')
  assert.match(text, /<StatCard :icon=/, '概览统计卡必须走 StatCard 单源（DESIGN_SPEC §27.31 / §27.37.3）')
  assert.doesNotMatch(text, /class="stat-item"|\.stat-value\s*\{/, '概览不得再自写统计卡（与接入统计两套样式）')
  assert.match(text, /DialogHeader/, '模板编辑弹窗必须用 DialogHeader')
  for (const comp of ['DeliveryLog', 'ChannelCards', 'SystemCredentials']) {
    assert.match(text, new RegExp(`import ${comp} from './${comp}\\.vue'`), `${comp} 必须在位`)
  }
})




test('通道卡 REST 契约：卡片网格+测试/启停/删除+样式编辑', () => {
  const text = code('src/views/notifications/ChannelCards.vue')
  assert.match(text, /request\.get<NotificationChannelsResponse>\(url\)/)
  assert.match(text, /request\.post\(`\/notification\/channels\/\$\{ch\.id\}\/test`/)
  assert.match(text, /request\.put\(`\/notification\/channels\/\$\{ch\.id\}`/, '启停/编辑')
  assert.match(text, /request\.delete\(`\/notification\/channels\/\$\{ch\.id\}`\)/)
  // 卡片网格形态（非表格）
  // 卡片网格形态（非表格）：ch-card 语义类 + ds-card 卡片基线（DESIGN_SPEC §27 / DS-C-1）
  assert.match(text, /class="ds-card ch-card"/, '通道必须为卡片网格形态')
  assert.match(text, /class="ch-icon/, '卡片必须有类型彩色图标')
  // 消息样式编辑（style_config 全量覆盖；键白名单与后端一致）
  assert.match(text, /style_config: buildStyleConfig\(\)/, '编辑保存必须提交样式')
  // 全量覆盖语义下未知键（daily_mode 等）必须原样带回：表单重建不得抹掉
  assert.match(text, /channelStyleExtras\(ch\.style_config\)/, '未知键必须在打开编辑时进 extras')
  assert.match(text, /buildChannelStyleConfig\(drawerForm\.value\.type, styleForm\.value, headers, styleExtras\.value\)/, '保存体必须合并 extras（daily_mode 不被抹掉）')
  assert.match(text, /ElMessageBox\.confirm/, '删除必须走站内确认框（非 window.confirm）')
})


test('规则编辑契约：行内草稿保存+每通道模板部分更新，不改启用态；事件可读标题', () => {
  const text = code('src/views/notifications/NotificationCenter.vue')
  const tplBlock = text.slice(text.indexOf('const saveTemplate'), text.indexOf('const testRule'))
  assert.doesNotMatch(tplBlock, /channel_ids/, '模板保存不再写通道选择（已前移到事件规则表格内联）')
  assert.match(tplBlock, /channel_templates: tpls/, '保存必须提交每通道模板')
  assert.doesNotMatch(tplBlock, /enabled: true/, '模板保存不得强制启用规则')
  assert.doesNotMatch(tplBlock, /body_template:/, '每通道模板取代单一 body_template 直写')
  assert.match(tplBlock, /ElMessageBox\.confirm/, '模板保存需确认（取消不写）')
  // 卡头统一保存：事件/通道部分更新（多级聚合事件可带逐事件 event_min_levels，禁止回传组级 min_level）
  const rowBlock = text.slice(text.indexOf('const anyRuleDirty'), text.indexOf('const cancelAllRuleDrafts'))
  assert.match(rowBlock, /events: d\.events,[\s\S]*channel_ids: d\.channel_ids/, '卡头保存提交事件与通道')
  assert.doesNotMatch(rowBlock, /\bmin_level\b/, '卡头保存不得回传组级 min_level')
  assert.match(rowBlock, /ElMessageBox\.confirm/, '卡头保存需确认（取消不写）')
  assert.match(rowBlock, /mfaAwareSuccess/, '卡头保存成功经 MFA 感知提示')
  // 摘要卡保存：项目/通道/时间三键部分更新 + 确认
  const dailyBlock = text.slice(text.indexOf('const saveDailyDraft'), text.indexOf('const cancelDailyDraft'))
  assert.match(dailyBlock, /items: d\.items, channel_ids: d\.channel_ids, send_time: d\.send_time/, '卡保存只提交项目/通道/时间三键')
  assert.match(dailyBlock, /ElMessageBox\.confirm/, '卡保存需确认（取消不写）')
  assert.match(dailyBlock, /mfaAwareSuccess/, '卡保存成功经 MFA 感知提示')
  // 最低级别列已下线：行草稿不承载组级 min_level
  assert.doesNotMatch(text, /app\.notification\.rules\.minLevel/, '最低级别列已下线')
  assert.doesNotMatch(member(text, 'const newRuleDraft ='), /\bmin_level\b/, '行草稿不承载组级 min_level')
  // 事件/发送至列=点击浮层内的 bordered 多选（绑定行草稿；停用/会话待刷新禁选，未测仅提示）
  assert.match(text, /<el-popover[^>]*trigger="click"/, '事件/发送至列必须为点击浮层多选')
  assert.match(text, /el-checkbox-group v-model="ruleDraftOf\(asRule\(row\)\)\.events"/, '事件列必须为浮层多选（绑定行草稿）')
  assert.match(text, /el-checkbox-group v-model="ruleDraftOf\(asRule\(row\)\)\.channel_ids"/, '发送至列必须为浮层多选（绑定行草稿）')
  assert.match(text, /<el-checkbox[^>]*border size="small"/, '多选组必须为 bordered 复选组')
  assert.match(text, /:disabled="!channelSendable\(ch\)"/, '停用/会话待刷新通道禁选（未测通道保留可投递；channelSendable 单源）')
  // 每日摘要独立卡片（不混事件规则表格）+ 三字段卡内联编辑
  assert.match(text, /daily-card/, '每日摘要必须独立卡片')
  assert.match(text, /el-time-select v-model="dailyDraft\.send_time"/, '投递时间必须卡内联编辑')
  assert.match(text, /:model-value="dailyModuleChecked"/, '包含模块勾选必须绑定模块选中集（2026-11-21 裁定：按模块选择）')
  assert.match(text, /@update:model-value="toggleDailyModule"/, '模块勾选切换必须走 toggleDailyModule（整组项目入/出 items）')
  assert.match(text, /el-checkbox-group v-model="dailyDraft\.channel_ids"/, '目标通道必须卡内联编辑')
  assert.match(text, /eventRules/, '事件规则独立表格数据源')
  // 规则测试走 /test 端点（按选定通道+模板渲染）
  assert.match(text, /\/test/, '规则测试必须走规则级 test 端点')
  // 事件展示=可读标题（event_titles 单源），禁止裸事件键
  assert.match(text, /eventTitle\(asRule\(row\), ev\)/, '事件选项必须经可读标题映射')
  // 模板弹框不再承载接收通道选择（tplSelectedChannels 残留清零）
  assert.doesNotMatch(text, /tplSelectedChannels/, '接收通道选择已前移到表格，弹框残留必须清零')
  // 邮件 HTML 预览=sandbox iframe；webhook/邮件编辑=CodeEditor 高亮
  assert.match(text, /sandbox="" :srcdoc="previewText"/, '邮件渲染预览必须 sandbox iframe')
  assert.match(text, /CodeEditor v-if="tplEditorLang !== 'text'"/, 'JSON/HTML 必须高亮编辑')
  // 概览=全平台（无用户筛选）；三维分布图在位
  assert.match(text, /delivery-stats/, '分布统计端点必须消费')
  assert.match(text, /distByChannelTitle/, '通道投递分布图必须在位')
  assert.match(text, /distByEventTitle/, '事件分布图必须在位')
})

test('统一模板弹框+停用通道联动+事件级别分区+正文语言切换', () => {
  const text = code('src/views/notifications/NotificationCenter.vue')

  // 1) 日报配置弹框整体并入统一模板弹框（旧弹框/入口零残留；日报卡只剩「编辑模板」）
  assert.doesNotMatch(text, /dailyConfigVisible|dailyConfigLoading|openDailyConfig/, '日报配置弹框状态/入口必须清零')
  assert.doesNotMatch(text, /daily-config-dialog|daily-config-row/, '日报配置弹框版式残留必须清零')
  assert.doesNotMatch(text, /配置日报/, '“配置日报”按钮语义必须改为“编辑模板”')
  assert.match(text, /@click="openDailyTpl"[\s\S]{0,80}daily\.editTemplate/, '日报卡入口=编辑模板（打开统一弹框）')
  assert.match(text, /const openDailyTpl = async \(\): Promise<void> => \{[\s\S]{0,300}tplMode\.value = 'daily'/, '日报入口进入 daily 模式（同一弹框）')
  assert.match(text, /const tplMode = ref<'rule' \| 'daily'>/, 'rule/daily 共用同一模板弹框')

  // 2) 停用通道联动：全量通道 DTO + 禁选 + 已选自动移出草稿 + 提示
  assert.match(text, /const allChannels = ref<RuleChannel\[\]>\(\[\]\)/, '停用通道态必须经全量通道 DTO 补齐')
  assert.match(text, /const channelOptions = computed<RuleChannel\[\]>/, '发送至选项=启用+停用通道合并集')
  assert.match(text, /request\.get<NotificationChannelsResponse>\(url, \{ silent: true \}\)/, '全量通道经 /notification/channels')
  assert.match(text, /const pruneChannelIds = \(ids: number\[\]\): number\[\] =>/, '停用通道必须从草稿中移出')
  const seedBlock = text.slice(text.indexOf('const seedDrafts'), text.indexOf('const ruleDraftOf'))
  assert.match(seedBlock, /pruneChannelIds/, '草稿播种时停用通道同样移出（不产生伪脏态）')
  assert.match(text, /const baselineChannelIds = \(ids\?: number\[\]\): number\[\] =>/, '脏判定基线同口径裁剪')
  assert.match(text, /channelDisabledHint/, '停用通道必须有提示（info-note-bar/form-hint）')
  assert.match(text, /<FormNote v-if="hasDisabledChannels" block tone="warning"><p>\{\{ t\('app\.notification\.rules\.channelDisabledHint'\) \}\}<\/p><\/FormNote>/, '发送至浮层提示用纯文本提醒（FormNote warning）')
  assert.match(text, /:title="channelPickTitle\(ch\)"/, '停用/未测试通道 title 提示单源')

  // 3) 浮层宽度=触发器实测 offsetWidth（点击测量绑定）；底部不足翻上、不横向位移
  assert.match(text, /:width="pickWidth\.events"/, '事件浮层宽度绑定触发器实测值')
  assert.match(text, /:width="pickWidth\.channels"/, '发送至浮层宽度绑定触发器实测值')
  assert.match(text, /const measurePickWidth = \(e: MouseEvent, kind: 'events' \| 'channels'\)/, '点击时测量触发器宽度')
  assert.match(text, /offsetWidth/, '宽度来源=触发器 offsetWidth')
  assert.match(text, /@click="measurePickWidth\(\$event, 'events'\)"/, '事件触发器点击即测量')
  assert.match(text, /@click="measurePickWidth\(\$event, 'channels'\)"/, '发送至触发器点击即测量')
  assert.match(text, /pick-trigger--events \{ min-width: 340px; \}/, '事件触发器保留 min-width（下限）')
  assert.match(text, /pick-trigger--channels \{ min-width: 300px; \}/, '发送至触发器保留 min-width（下限）')
  assert.match(text, /placement="bottom-start"/, '定位底部优先')
  const popperBlock = text.slice(text.indexOf('const pickPopperOptions'), text.indexOf('const pickPopperOptions') + 400)
  assert.match(popperBlock, /fallbackPlacements: \['top-start', 'top'\]/, '底部空间不足翻到触发器上方')
  assert.doesNotMatch(popperBlock, /'right'|'left'/, '不得向右/左横向回退')
  assert.match(popperBlock, /altAxis: false/, 'preventOverflow 禁止横向位移')
  assert.doesNotMatch(text, /popperViewportSafe/, '横向回退工具不用于表格多选浮层')
  assert.match(text, /const pickWidth = ref<\{ events: number; channels: number \}>/, '宽度态按触发器类型分存')

  // 4) 事件浮层按级别分区（严重/警告/信息三段），中性样式：无着色、无图例
  assert.match(text, /const eventLevel = \(row: Rule, ev: string\): EventLevel =>/, '事件级别必须解析自目录')
  assert.match(text, /const eventLevelSections = \(rule: Rule\)/, '事件按级别分段')
  assert.match(text, /EVENT_SECTION_ORDER: readonly EventLevel\[\] = \['critical', 'warn', 'info'\]/, '分段顺序=严重→警告→信息')
  assert.match(text, /v-for="sec in eventLevelSections\(asRule\(row\)\)"/, '浮层按分区渲染')
  assert.match(text, /class="notif-level-head">\{\{ t\(`app\.notification\.subs\.levels\.\$\{sec\.level\}`\) \}\}/, '段标题=级别词条')
  assert.doesNotMatch(text, /class="notif-pick-title">/, '组标题已删（级别段标题即标题）')
  assert.doesNotMatch(text, /ev-level-|ev-level-legend|ev-legend-dot|ev-dot-/, '级别着色与图例必须清零')
  assert.doesNotMatch(text, /--ev-critical/, '级别色变量必须清零')

  // 5) 模板弹框语言切换：zh/en 默认预设（保存即正文语言）
  assert.match(text, /const tplLang = ref<TplLang>/, '弹框语言态')
  assert.match(text, /<el-radio-button value="zh">中文<\/el-radio-button>/, '中文切换项')
  assert.match(text, /<el-radio-button value="en">English<\/el-radio-button>/, 'English 切换项')
  assert.match(text, /const onTplLangChange = \(v: string \| number \| boolean \| undefined\): void =>/, '切换即载入该语言预设')
  assert.match(text, /const defaultTplFor = \(typ: string, lang: TplLang\): string =>/, '事件预置 zh/en 双版本')
  assert.match(text, /const defaultDailyTplFor = \(typ: string, lang: TplLang\): string =>/, '日报预置 zh/en 双版本')
  assert.match(text, /mergeChannelTemplateDrafts\(/, '模板保存必须合并不展示通道的既有键（停用通道不丢模板）')
  assert.match(text, /bodyTemplate: tplEditingRule\.value\?\.body_template/, '事件级 body 不钉成 per-channel 副本')
  assert.match(text, /tplChannelLabel/, '通道切换必须带“通道”标签词条')
  assert.match(text, /class="tpl-channel-row">\s*<span class="tpl-format-label">\{\{ t\('app\.notification\.rules\.tplChannelLabel'\) \}\}/, '通道切换行带 label')

  // 6) 消息模板列删除；编辑模板/测试在操作列；保存/取消统一到卡头（任一行脏时）
  assert.doesNotMatch(text, /rules\.bodyTemplate/, '消息模板列必须删除')
  const actionsAt = text.indexOf("t('app.notification.rules.actions')")
  const actionsBlock = text.slice(actionsAt, text.indexOf('</el-table-column>', actionsAt))
  assert.match(actionsBlock, /editTemplate\(asRule\(row\)\)/, '操作列必须有编辑模板按钮')
  assert.match(actionsBlock, /testRule\(asRule\(row\)\)/, '测试在操作列')
  assert.doesNotMatch(actionsBlock, /saveRuleDraft|cancelRuleDraft/, '保存/取消已移出操作列')
  assert.match(text, /anyRuleDirty/, '卡头保存显隐依赖任一行脏')
  assert.match(text, /saveAllRuleDrafts/, '卡头统一保存')
  assert.match(text, /cancelAllRuleDrafts/, '卡头统一取消')
  assert.doesNotMatch(text, /privacy-hint|privacyHint/, '脱敏描述已删')
})

test('投递记录消费 deliveries 契约：恒全量+用户/通道维度+失败重发', () => {
  const text = code('src/views/notifications/DeliveryLog.vue')
  assert.match(text, /params\.set\('page_size', String\(pageSize\.value\)\)/, '分页契约：page_size（默认 50 上限 200）')
  assert.match(text, /params\.set\('page', String\(page\.value\)\)/, '分页契约：page')
  assert.match(text, /total\.value = res\.data\?\.total/, '底部统计 total 必须消费')
  assert.match(text, /params\.set\('status', statusFilter\.value\)/)
  assert.doesNotMatch(text, /allScope/, '全平台开关已删（投递记录恒全量，用户裁定）')
  assert.match(text, /request\.get<NotificationDeliveriesResponse>\(`\/notification\/deliveries\?/)
  assert.match(text, /request\.post\(`\/notification\/deliveries\/\$\{row\.id\}\/resend`\)/)
  // 用户维度列在位；投递通道列改为「成功/失败」计数（细节在展开行）；裸事件键列禁止回潮
  assert.match(text, /colResult/, '成功/失败计数列必须在位')
  assert.doesNotMatch(text, /colChannels/, '投递通道列已移除（细节在展开行）')
  assert.match(text, /scope\.row\.username/, '用户列必须显示用户名')
  assert.doesNotMatch(text, /colEventType/, '裸事件键列禁止回潮（可读标题单源）')
  const resendable = text.slice(text.indexOf('const RESENDABLE'), text.indexOf('const deliveries ='))
  assert.match(resendable, /\['failed', 'dead'\]/, '重发入口仅失败态（failed/dead）')
})

test('日报默认模板分节与后端单源一致：threat_db/logged 归安全风险', () => {
  const nc = code('src/views/notifications/NotificationCenter.vue')
  const qqStart = nc.indexOf("if (typ === 'qq') return [")
  const qqEnd = nc.indexOf('const line = (label: string, key: string)')
  assert.ok(qqStart > 0 && qqEnd > qqStart, 'QQ 日报预置块必须存在')
  const qq = nc.slice(qqStart, qqEnd)
  const secSecurity = qq.indexOf('## ${L.secSecurity}')
  const secCert = qq.indexOf('## ${L.secCert}')
  assert.ok(secSecurity > 0 && secCert > secSecurity, '安全风险/证书分节必须存在')
  assert.ok(qq.indexOf("row(L.logged") > secSecurity && qq.indexOf("row(L.logged") < secCert, 'logged 必须在安全风险段')
  assert.ok(qq.indexOf("row(L.threatDb") > secSecurity && qq.indexOf("row(L.threatDb") < secCert, 'threat_db 必须在安全风险段')
  assert.ok(qq.indexOf("row(L.threatDb") > qq.indexOf("row(L.blocked"), 'threat_db 不得回到服务状态段')
  // 飞书预置（2026-12-08 六轮实测裁定）：卡片单卡表格上限 3 张——预置恒 2 张
  // 指标表，其余分节列表化，多值不注入表格。
  const fsStart = nc.indexOf("if (typ === 'feishu') return [")
  const fsEnd = nc.indexOf("if (typ === 'qq') return [", fsStart)
  assert.ok(fsStart > 0 && fsEnd > fsStart, '飞书日报预置块必须存在')
  const fs = nc.slice(fsStart, fsEnd)
  assert.equal((fs.match(/\| :---/g) ?? []).length, 2, '飞书预置必须恒 2 张指标表')
  assert.match(fs, /\*\*\$\{L\.blocked\}\*\*：\{\{blocked\}\}/, '安全风险必须列表化')
  assert.ok(!fs.includes('mdMultiValueTable'), '飞书预置多值不得注入表格（上限 3 张）')
})

test('重绑落库后用真实测试刷新卡片验证态', () => {
  const text = code('src/views/notifications/ChannelCards.vue')
  const finalize = text.slice(text.indexOf('const finalizeRebind'), text.indexOf('const startRebind'))
  assert.match(finalize, /await verifyReboundChannel\(rb\.channelId\)/, '重绑落库后必须用真实测试刷新卡片验证态')
})

test('系统凭据消费 settings 契约：GET 嵌套形状+secret 留空不提交', () => {
  const text = code('src/views/notifications/SystemCredentials.vue')
  assert.match(text, /request\.get<NotificationSettingsResponse>\('\/notification\/settings'\)/)
  assert.match(text, /request\.put\('\/notification\/settings', payload\)/)
  assert.match(text, /data\?\.smtp\?\.pass_configured === true/)
  const saveBlock = text.slice(text.indexOf('const payload: NotificationSettingsPayload'), text.indexOf('await request.put'))
  // 空 secret 必须以条件展开省略键（不能提交空串覆盖既有凭据）
  assert.match(saveBlock, /\.\.\.\(form\.value\.smtpPass \? \{ pass: form\.value\.smtpPass \} : \{\}\)/)
  assert.match(saveBlock, /host: form\.value\.smtpHost\.trim\(\)/, 'SMTP host 保存必须 trim（测试/快照同口径）')
  // 页面收敛裁定：系统凭据页只剩 SMTP——QQ 凭据单源=扫码绑定自动落库
  // （通道向导承载展示与编辑），MCP 全局开关归 MCP 会话卡；手工形态禁止回潮
  assert.doesNotMatch(text, /qqSecret|qqAppId|wxCred|mcpEnabled|WxQRLogin|bind-state/, 'QQ 凭据与 MCP 开关不得在系统凭据页回潮')
  assert.match(text, /creds\.smtpSection/, '页面收敛为邮件凭据单一卡')
})

test('zh/en 通知词条同位：叶子键集一致且 app.notification 前缀', async () => {
  const [{ default: zh }, { default: en }] = await Promise.all([
    import('../src/locales/zh/notifications.ts'),
    import('../src/locales/en/notifications.ts'),
  ]) as Array<{ default: Record<string, unknown> }>
  const app = (tree: Record<string, unknown>): Record<string, unknown> => {
    assert.ok(tree.app && typeof tree.app === 'object', '词条必须挂在 app 下')
    const inner = (tree.app as Record<string, unknown>).notification
    assert.ok(inner && typeof inner === 'object', '必须存在 app.notification 子树（键前缀契约）')
    return inner as Record<string, unknown>
  }
  const zhKeys = leafKeys(app(zh)).sort()
  const enKeys = leafKeys(app(en)).sort()
  assert.deepEqual(enKeys, zhKeys, 'en/zh 叶子键集必须完全同位')
  assert.ok(zhKeys.length >= 80, `通知词条规模异常（${zhKeys.length}）——疑似解析事故`)
  // 关键文案双语言抽查（漂移即红）
  const zhApp = app(zh) as Record<string, Record<string, string>>
  const enApp = app(en) as Record<string, Record<string, string>>
  assert.equal(zhApp.tabs.credentials, '邮件凭据')
  assert.equal(enApp.tabs.credentials, 'Email credentials')
})

// 2026-11-22 日报渲染模式显式开关（用户裁定）：弹窗 radio + daily_mode 落库 +
// 模块拼装只读/预览提示；Markdown 预览=消息卡 CSS 方案（主题变量，禁 hex）。
test('日报渲染模式显式开关与消息卡预览样式', () => {
  const nc = code('src/views/notifications/NotificationCenter.vue')
  assert.match(nc, /t\('app\.notification\.daily\.renderMode'\)/, '渲染模式行必须在弹窗')
  assert.match(nc, /value="modules"/, '模块拼装选项必须在位')
  assert.match(nc, /value="template"/, '自定义模板选项必须在位')
  // 保存链路：逐通道算计划（模式来自弹框选择，缺省 modules），只提交有差异的
  // 通道；全部 PUT 成功后才提示成功（后端确认后提示词）。
  const saveBlock = nc.slice(nc.indexOf('const saveDailyTplFromDialog'), nc.indexOf('const tplSaving'))
  assert.match(saveBlock, /mode: dailyModes\.value\[String\(ch\.id\)\] \?\? 'modules'/, '保存必须落 daily_mode（缺省 modules）')
  assert.match(saveBlock, /for \(const ch of tplTabChannels\.value\)/, '多 tab 全量保存=遍历全部通道（rule 模式同口径）')
  assert.match(saveBlock, /if \(plan\.changed\) plans\.push/, '只提交真正变化的通道')
  assert.match(saveBlock, /await request\.put\(`\/notification\/channels\/\$\{ch\.id\}`, \{ style_config: style \}\)/, 'style_config 全量覆盖（plan 已带回未知键）')
  assert.ok(saveBlock.indexOf('mfaAwareSuccess') > saveBlock.indexOf('await request.put'), '成功提示必须在后端确认（PUT 完成）之后')
  assert.match(saveBlock, /full\.style_config = JSON\.stringify\(style\)/, '保存成功后本地状态必须回写（重开弹框/后续计划读到新样式）')
  assert.doesNotMatch(nc, /savingTplChannelId/, '单 tab 保存态已退役')
  assert.match(nc, /templateInactiveHint/, '内置模板模式提示词必须与开关一致')
  assert.match(nc, /modeModulesPreviewHint/, '内置模板预览必须带只读口径说明（编辑弹框内）')
  // 格式来源：rule 模式由模板内容决定（webhook=JSON 载荷；邮件含 HTML 标签=HTML、
  // 否则纯文本，与后端派发同判据），格式行只展示不可选；daily 模式 webhook/email
  // 读持久化格式，auto 回退类型映射。
  assert.match(nc, /if \(tplMode\.value === 'rule'\) \{\n\s+if \(ch\.type === 'webhook'\) return 'json'\n\s+if \(ch\.type === 'email'\) return ruleTemplateIsHtml\(tplText\.value\) \? 'html' : 'text'/, 'rule 模式格式必须由内容决定（预览=实发形态）')
  assert.match(nc, /const f = dailyRule\.value \? dailyFormatOf\(dailyRule\.value, ch\.type\) : 'auto'\n\s+return f === 'auto' \? autoDailyFormat\(ch\.type\) : f/, 'daily 格式必须读持久化格式，auto 回退类型映射')
  assert.match(nc, /<StatusTag v-if="tplMode === 'rule' \|\| isBotChannel\(tplActiveChannel\?\.type \|\| ''\)"/, 'rule 模式与机器人的格式行=固定 tag，不得提供与实发不一致的下拉')
  // 取数会话守卫不得丢掉强制播种：被作废会话的强制标志由胜出会话继承，草稿
  // 属主变更一律重播种——否则上一位用户的行内草稿会留在新视角并被保存进他人规则。
  assert.match(nc, /if \(reseedDrafts\) reseedArmed = true/, '强制播种意图必须跨会话粘滞')
  assert.match(nc, /seedDrafts\(reseedArmed \|\| owner !== draftsOwnerUserId\)/, '胜出会话必须继承强制播种，且草稿属主变更即重播种')
  assert.match(nc, /const moduleLabel = \(mod: \{ id: string; label: string \}\)/, '模块名必须经词条映射（缺键回落后端 label）')
  assert.match(nc, /:readonly="tplMode === 'daily' && tplDailyMode === 'modules'"/, '模块拼装模式编辑器必须只读')
  assert.match(nc, /modeModulesPreviewHint/, '模块拼装预览提示必须在位')
  assert.match(nc, /seedDailyModes/, '弹窗打开必须按存量/显式值播种渲染模式')
  // 每日摘要卡描述统一走 FormNote（DESIGN_SPEC §26-5 修订：说明只有行内右置与
  // 分区级块两种形态，旧 form-tip-line/form-hint 一律废止）：
  // 模块/投递时间/发送至全部迁移，且发送至仍是两条文案合并的单个说明。
  assert.match(nc, /<FormNote :text="t\('app\.notification\.daily\.modulesHint'\)" \/>/, '模块描述=FormNote 行内形态')
  assert.match(nc, /<FormNote :text="t\('app\.notification\.rules\.dailyTimeHint'\)" \/>/, '投递时间描述=FormNote 行内形态')
  assert.match(nc, /t\('app\.notification\.rules\.channelSelectHint'\) \+ \(hasDisabledChannels \? '；' \+ t\('app\.notification\.rules\.channelDisabledHint'\) : ''\)/, '发送至两条描述合并为单条（条件拼接）')
  const zhNotif = code('src/locales/zh/notifications.ts')
  const enNotif = code('src/locales/en/notifications.ts')
  assert.match(zhNotif, /channelSelectHint:[^\n]*保存后固定[^\n]*新增通道需手动勾选/, 'zh channelSelectHint 必须明示保存后固定且新增通道需手动勾选')
  assert.match(enNotif, /channelSelectHint:[^\n]*pinned on save[^\n]*newly added channels must be checked manually/, 'en channelSelectHint must state channels are pinned on save and new ones need manual selection')
  assert.ok(!/form-hint.*modulesHint/.test(nc), '模块描述禁用遗留 form-hint')
  // QQ 日报预置=内置模板镜像：每日报告标题/数据周期前缀/对齐分隔行/尾部分节线
  assert.match(nc, /`# \$\{L\.dailyHeaderFull\}`/, '预置标题用内置形态（每日报告）')
  assert.match(nc, /`> \$\{L\.dataPeriod\} \{\{date\}\} · \$\{L\.generatedAt\} \{\{time\}\}`/, '预置头部带数据周期前缀')
  // qq 6 张 + 飞书 2 张（六轮实测：飞书卡片单卡表格上限 3 张，预置恒 2 张指标表）
  assert.equal((nc.match(/'\| :--- \| ---: \|',/g) || []).length, 8, '预置分隔行：QQ 六段 + 飞书两段对齐内置')
  assert.match(nc, /'---',\n    '> \{\{brand\}\}',/, '预置尾部分节线+品牌引用（镜像内置）')
  // 消息卡：主题变量 + designGuard 高度 token 保持
  assert.match(nc, /\.tpl-md-preview \{ background: var\(--surface-head\)/, '预览画布必须用主题变量')
  assert.ok(!/\.tpl-md-preview[^\n]*#f9fafb/.test(nc), '预览样式禁硬编码 hex')
  assert.match(code('src/styles/main.css'), /\.md-preview hr \{ border: none; border-top: 1px solid var\(--border\)/, '分节 hr 须主题变量（单源 .md-preview）')
  // 设计规范：直角对齐，预览样式禁 border-radius（2026-11-22 用户纠偏）
  const mdPreviewCss = nc.split('\n').filter(l => l.includes('.tpl-md-preview')).join('\n')
  assert.ok(!/border-radius/.test(mdPreviewCss), '预览样式禁用圆角（直角对齐设计规范）')
  // 表格网格必须可见（lighter 边框实测近不可见）+ 标题层级可辨（18/15/14）
  assert.match(code('src/styles/main.css'), /\.md-preview th, \.md-preview td \{ border: 1px solid var\(--border\); padding: 6px 12px;/, '表格边框须用可见档位（非 lighter）')
  // marked 层级（# → h1）：18/16/14 递减可辨
  assert.match(code('src/styles/main.css'), /\.md-preview h1, \.md-preview h2 \{ font-size: var\(--fs-heading\)/, '标题层级单源（h1/h2 16、h3 14）')
  assert.match(code('src/styles/main.css'), /\.md-preview h3, \.md-preview h4, \.md-preview h5, \.md-preview h6 \{ font-size: var\(--fs-base\)/, 'h3+ 层级 14')
  // v-html 子元素无组件 data-v 属性——scoped 后代选择器（.tpl-md-preview <el>）永不匹配，
  // 样式静默失效（2026-11-22 三轮「预览无变化」根因）。后代样式必须 :deep。
  assert.ok(!/\.tpl-md-preview (h[1-6]|p|ul|ol|li|table|th|td|blockquote|code|pre|hr|a|em|strong|tbody)[^{]*\{/.test(nc), '预览 v-html 后代样式必须 :deep（scoped 直写永不匹配）')
})

// 全源码接线钉（补齐）：此前 spec 只按主题分块抽断言，REST 端点
// 与渲染管线存在「漏钉」区（趋势/总览/日报测试/日报预览/规则写端点只在函数名
// 断言里被间接覆盖，端点改名/路径漂移无人发现）。本用例把 NotificationCenter
// 的**全部** request.* 消费面与预览渲染管线逐条钉住，新增断点必须同步登记。
test('通知中心全源码接线：REST 端点全量 + 预览防抖 + 模板单源', () => {
  const nc = code('src/views/notifications/NotificationCenter.vue')
  // 概览三维/趋势/总览：三条只读端点
  assert.match(nc, /request\.get<[^>]*>\('\/notification\/delivery-stats'/, '投递分布端点')
  assert.match(nc, /request\.get<[^>]*>\('\/notification\/delivery-trend'/, '投递趋势端点')
  assert.match(nc, /request\.get<[^>]*>\('\/notification\/admin\/overview'/, '全平台总览端点')
  // 规则/通道读写：列表 + 每规则 POST（ruleWriteUrl）+ 通道 PUT
  assert.match(nc, /const rulesUrl = isAdmin\.value && rulesUserId\.value > 0 \? `\/notification\/rules\?user_id=\$\{rulesUserId\.value\}` : '\/notification\/rules'/, '规则端点与用户筛选参数')
  assert.match(nc, /const ruleWriteUrl = \(ruleId: string\): string =>/, '规则写端点单源（含用户筛选参数）')
  assert.match(nc, /request\.post\(ruleWriteUrl\(/, '规则部分更新必须走 ruleWriteUrl')
  // 日报测试/预览（管理员代管视角携带 ?user_id）
  assert.match(nc, /\/notification\/daily\/test\?user_id=\$\{rulesUserId\.value\}/, '日报测试发送端点（代管视角）')
  assert.match(nc, /request\.post\(dailyTestUrl, \{\}\)/, '日报测试发送经 dailyTestUrl 调用')
  assert.match(nc, /request\.post<[^>]*>\('\/notification\/daily\/preview'/, '日报预览端点')
  // 通道样式保存（每日摘要弹框的多 tab 保存路径）
  assert.match(nc, /request\.put\(`\/notification\/channels\/\$\{ch\.id\}`, \{ style_config: style \}\)/, '通道样式保存端点')
  // 预览渲染管线：marked+DOMPurify 全文解析必须防抖（同步 computed 会逐键重解析）
  assert.match(nc, /const tplPreviewHtml = shallowRef\(mdToHtml\(previewText\.value\)\)/, '模板预览首帧立即渲染')
  assert.match(nc, /watchDebounced\(previewText, \(raw: string\) => \{ tplPreviewHtml\.value = mdToHtml\(raw\) \}/, '模板预览必须防抖')
  assert.ok(!/const tplPreviewHtml = computed\(/.test(nc), '预览渲染不得回退同步 computed')
  // 事件缺省模板单源：SFC 不自写字符串（zh 逐字等价由跨栈夹具 + utils 钉）
  assert.match(nc, /return defaultEventTpl\(typ, lang\)/, '事件缺省模板必须委托 utils/eventDefaultTemplates')
  assert.ok(!nc.includes('levelB'), '事件标签词已收敛到事件模板单源（SFC 残留即双源）')
})

// 样式块去重与死类清理：同一选择器重复声明曾让后出现的
// 值静默覆盖前一处（预览高度 360→300、弹框体 240→100dvh），无人知道最终值。
test('通知中心样式块：同选择器单声明 + 死类清零', () => {
  const nc = code('src/views/notifications/NotificationCenter.vue')
  // 行首锚定：后代作用域覆写是合法的单条窄覆写，不构成同选择器重复声明。
  const declCount = (selector: RegExp): number => (nc.match(selector) || []).length
  assert.equal(declCount(/^\.tpl-html-preview \{/gm), 1, '.tpl-html-preview 只允许一条声明')
  assert.equal(declCount(/^\.rule-edit-dialog \.el-dialog__body \{/gm), 1, '弹框体覆写只允许一条（禁横向滚动）')
  // 弹框体限高/滚动走全局单源（DESIGN_SPEC §26-2）：组件自写 max-height 会在同选择器上
  // 静默覆盖全局值（本节注释的「弹框体 240→100dvh」正是此形态），驻留即红。
  assert.equal(declCount(/^\.rule-edit-dialog[^\n]*\{[^\n]*max-height/gm), 0, '弹框体限高禁自写公式')
  assert.equal(declCount(/^\.notif-level-head \{/gm), 1, '级别段标题只允许一条声明')
  assert.equal(declCount(/^\.notif-pick-group \.el-checkbox\.is-bordered \.el-checkbox__label \{/gm), 1, 'bordered 标签只允许一条声明')
  // 死类：模板从未使用（tpl-section-head 仍在用，仅其子标签类残留）
  assert.ok(!/tpl-section-label/.test(nc), '死类 .tpl-section-label 必须清零')
  assert.ok(!/tpl-preview-mode/.test(nc), '死类 .tpl-preview-mode 必须清零')
})

test('停用通道禁选且取消选择；未测通道不剪枝', () => {
  const nc = code('src/views/notifications/NotificationCenter.vue')
  assert.match(nc, /const channelSendable = \(ch: RuleChannel\): boolean =>/, '就绪判定必须单源')
  assert.ok(!/last_test_ok !== true" :title/.test(nc), 'picker 禁用不得再手写旧条件（须走 channelSendable）')
  assert.match(nc, /disabled="!channelSendable\(ch\)"/, '两处选择面必须统一走 channelSendable')
  assert.match(nc, /pruneChannelIds = \(ids: number\[\]\): number\[\] => ids\.filter\(id => \{ const c = channelOptions\.value\.find/, '显示层必须自动取消失效通道选择（prune 单源）')
})

test('投递记录展开行：通道标签/描述/耗时垂直居中', () => {
  const log = code('src/views/notifications/DeliveryLog.vue')
  assert.match(log, /\.ch-expand-row \{[^}]*align-items:\s*center/, '展开行必须垂直居中（align-items:center）')
  assert.match(log, /\.ch-expand-row \{[^}]*min-height:\s*24px/, '展开行最小高度与标签一致')
  assert.doesNotMatch(log, /\.ch-expand-error \{[^}]*padding-top/, '错误描述不得用 padding-top 冒充居中')
})

test('事件订阅浮层与通道配置项 hover 必带说明（避免只凭标题猜测）', () => {
  const nc = code('src/views/notifications/NotificationCenter.vue')
  assert.match(nc, /interface CatalogEvent \{[^}]*description/, 'CatalogEvent 必须携带后端 description')
  assert.match(nc, /const eventDescription = \(rule: Rule, ev: string\)/, '事件说明必须单源取值')
  assert.match(nc, /:content="eventDescription\(asRule\(row\), ev\)"/, '事件选项必须挂 hover 说明')
  const cards = code('src/views/notifications/ChannelCards.vue')
  for (const key of ['helpName', 'helpType', 'helpTarget', 'helpMethod', 'helpHeaders', 'helpSubject', 'helpBodyFormat']) {
    assert.match(cards, new RegExp(`help${key.replace(/^help/, '')}`), `通道配置项 ${key} 缺少 hover 说明`)
  }
})

test('未测通道不剪枝：channelSendable 不再要求 last_test_ok，未测仅提示', () => {
  const nc = code('src/views/notifications/NotificationCenter.vue')
  const sendable = section(nc, 'const channelSendable = (ch: RuleChannel): boolean =>', 'const pruneChannelIds')
  assert.doesNotMatch(sendable, /last_test_ok/, '未测试通道必须保留在草稿（后端语义：未测≠不可投递）')
  assert.match(sendable, /ch\.enabled !== false/, '停用通道仍然禁选')
  assert.match(nc, /channelUntestedHint/, '未测仍是可提示态（不是禁选/剪枝）')
})

test('通知设置 DTO 与后端 JSON 同形：api_enabled/数值阈值，无 qq 旧凭据字段', () => {
  const types = code('src/types/notifications.ts')
  const settings = section(types, 'interface NotificationSettings {', '\n}')
  assert.match(settings, /api_enabled:\s*boolean/, '后端 GET 返回 api_enabled（Keys 全局开关消费）')
  assert.match(settings, /attack_info_at:\s*number/, '信息阈值后端是 int（JSON number）')
  assert.match(settings, /attack_warn_at:\s*number/, '阈值后端是 int（JSON number），不得声明 string')
  assert.match(settings, /attack_critical_at:\s*number/, '阈值后端是 int（JSON number）')
  assert.doesNotMatch(settings, /wx_bot_cred_configured/, '后端不回显 wx 凭据布尔（凭据单源=扫码绑定）')
  assert.doesNotMatch(settings, /\bqq:\s*\{/, '后端不回显 qq 凭据对象（已删除手工字段）')
  const payload = section(types, 'export interface NotificationSettingsPayload {', '\n}')
  assert.match(payload, /api_enabled\?:\s*boolean/, 'PUT 支持 api_enabled')
  assert.match(payload, /attack_info_at\?:\s*number/, 'PUT 信息阈值是 int')
  assert.match(payload, /attack_warn_at\?:\s*number/, 'PUT 阈值是 int')
  assert.match(payload, /attack_critical_at\?:\s*number/, 'PUT 阈值是 int')
  assert.doesNotMatch(payload, /\bqq\?:\s*\{/, 'PUT 不接受 qq 凭据（后端没有该路径）')
})
