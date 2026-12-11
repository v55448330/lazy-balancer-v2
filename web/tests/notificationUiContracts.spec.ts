// 通知中心 / 安全策略 / 威胁大屏的交互与可访问性契约：
//   - 默认策略折叠行键盘可达（role/tabindex/aria-expanded/Enter+Space 去重）
//   - 秒级刷新的大屏主时钟不得是 live region（读屏每秒播报）
//   - 混合策略查看弹框体限高 + 内部滚动（§16，与同文件另两个弹框同口径）
//   - 通知面表单描述必须用 §16 标准类（form-tip-inline/form-tip-line）
//   - tab 重入刷新：三子组件的 defineExpose 由父组件真实消费
//   - 投递展开行失败无错误不得显示「无错误」；未知通道状态不得伪装成失败；
//     没有分通道结果（发送前就终止）时显示主行原因
//   - 通道卡轮询随页面可见性暂停（createVisibilityIntervals 单源）
//   - webhook 日报载荷预览同样替换日报变量（JSON 编码，与后端同口径）
//
// 运行：cd web && node --test tests/notificationUiContracts.spec.ts

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { channelErrorKind, channelStatusMessageKey, channelStatusTagType } from '../src/utils/deliveryLog.ts'
import { renderDailySamples } from '../src/utils/dailySamples.ts'
import { code, openTags, section } from './_helpers.ts'

const NOTIFICATIONS = 'src/views/notifications'
const POLICIES = 'src/views/security/SecurityPolicies.vue'
const THREAT = 'src/views/security/ThreatScreen.vue'

const openTagWith = (text: string, tag: string, marker: RegExp): string => {
  const hit = openTags(text, tag).find((candidate) => marker.test(candidate))
  assert.ok(hit, `未找到匹配 ${marker} 的 <${tag}> 开标签`)
  return hit
}

// ── 默认策略折叠行的键盘可达性 ──
test('默认策略折叠行：role=button + tabindex + aria-expanded + Enter/Space 去重激活', () => {
  const policies = code(POLICIES)
  const row = openTagWith(policies, 'div', /class="defaults-row"/)
  assert.match(row, /role="button"/, '可点击行必须声明按钮语义')
  assert.match(row, /:tabindex="0"/, '行必须进入 Tab 序（纯键盘用户可达）')
  assert.match(row, /:aria-expanded="defaultsExpanded\.has\(section\.key \+ row\.name\)"/, '展开态必须暴露给读屏')
  assert.match(row, /@keydown\.enter\.prevent="activateOnce\(\$event,/, 'Enter 激活且长按去重')
  assert.match(row, /@keydown\.space\.prevent="activateOnce\(\$event,/, 'Space 激活且阻止页面滚动')
  assert.match(row, /@click="toggleDefaultsRow\(section\.key \+ row\.name\)"/, '鼠标路径保持原有行为')
  // 同文件既有 a11y 范式（rule-picker-trigger）必须在位，两处同形
  assert.match(openTagWith(policies, 'div', /class="rule-picker-trigger"/), /role="button" tabindex="0"/)
})

// ── 大屏主时钟不是 live region ──
test('秒级刷新主时钟不得标 role=status（读屏每秒播报）', () => {
  const threat = code(THREAT)
  const clock = openTagWith(threat, 'div', /class="main-clock"/)
  assert.doesNotMatch(clock, /role="status"/, '主时钟是装饰性 HUD，不得作为 live region')
  assert.doesNotMatch(clock, /aria-live="(?:polite|assertive)"/, '主时钟不得声明 live 区域')
  // 真正的 live region 必须保留：攻击弹框与错误栈
  assert.match(threat, /class="toasts" role="status" aria-live="polite"/, '攻击弹框仍须播报')
  assert.match(threat, /class="error-stack" role="status" aria-live="polite"/, '错误栈仍须播报')
})

// ── 弹框体高度门（§26-2：全局单源限高）──
test('安全策略三个弹框：正文不再自写限高公式，统一走全局单源', () => {
  const policies = code(POLICIES)
  const dialog = openTagWith(policies, 'el-dialog', /v-model="viewPolicyVisible"/)
  assert.match(dialog, /class="[^"]*\bdlg-form\b/, '只读弹框必须挂 dlg-form（表单行/标签/说明语义）')
  // 2026-11-25 §26-2 裁定：弹框体限高只允许全局 .el-dialog .el-dialog__body 一处，
  // 组件自写的 100vh − 300px 一类公式一律删除——否则同一弹框出现两条滚动区。
  for (const selector of ['.view-policy-body', '.wizard-content', '.defaults-dialog-body']) {
    assert.doesNotMatch(
      policies,
      new RegExp(`\\${selector}\\s*\\{[^}]*max-height`),
      `${selector} 不得自写限高公式（§26-2）`,
    )
  }
})

// ── 描述类标准（§16）──
test('通知三组件：form-hint/bind-hint 清零，标准描述类在位且不再组件内重定义', () => {
  for (const file of ['NotificationCenter.vue', 'ChannelCards.vue', 'SystemCredentials.vue']) {
    const src = code(`${NOTIFICATIONS}/${file}`)
    assert.doesNotMatch(src, /class="[^"]*\bform-hint\b/, `${file}: form-hint 为 §16 遗留类，禁止再用`)
    assert.doesNotMatch(src, /class="[^"]*\bbind-hint\b/, `${file}: 自写 bind-hint 与 §16 冲突`)
    assert.doesNotMatch(src, /^\.form-hint \{/m, `${file}: 不得在 scoped CSS 重定义 form-hint`)
    assert.doesNotMatch(src, /^\.bind-hint \{/m, `${file}: 不得在 scoped CSS 重定义 bind-hint`)
    assert.doesNotMatch(src, /creds-inline-hint/, `${file}: 自写行内 hint 覆写必须删除`)
  }
  const center = code(`${NOTIFICATIONS}/NotificationCenter.vue`)
  assert.match(center, /<FormNote [^>]*:text=/, '同行描述走 FormNote（行内形态）')
  const cards = code(`${NOTIFICATIONS}/ChannelCards.vue`)
  assert.match(cards, /<FormNote block>/, '块级描述走 FormNote block')
  const creds = code(`${NOTIFICATIONS}/SystemCredentials.vue`)
  // 2026-11-26 三次修订：短/中档控件旁的说明走行内右置，满宽控件走 hint-layout="below"。
  assert.doesNotMatch(creds, /form-tip-/, 'SMTP 说明一律走 FormNote，legacy 类已删除')
  assert.match(creds, /<FormNote [^>]*:text=/, 'SMTP 行内描述走 FormNote')
})

// ── tab 重入刷新：defineExpose 真实消费 ──
test('tab 重入刷新：三子组件挂 ref，activeTab 切换调用其实例方法', () => {
  const center = code(`${NOTIFICATIONS}/NotificationCenter.vue`)
  assert.match(center, /<ChannelCards ref="channelCardsRef" \/>/, '通道卡必须挂 ref（否则重入陈旧）')
  assert.match(center, /<DeliveryLog ref="deliveryLogRef" \/>/, '投递记录必须挂 ref')
  assert.match(center, /<SystemCredentials ref="systemCredentialsRef" \/>/, '邮件服务必须挂 ref')
  const watchTab = section(center, 'watch(activeTab,', '\n})')
  assert.match(watchTab, /channelCardsRef\.value\?\.fetchChannels\(/, '切回通道 tab 必须静默重取')
  assert.match(watchTab, /deliveryLogRef\.value\?\.fetchDeliveries\(\)/, '切回投递 tab 必须重取')
  assert.match(watchTab, /systemCredentialsRef\.value\?\.fetchSettings\(\)/, '切回邮件服务 tab 必须重取')
  assert.match(watchTab, /fetchRules\(false\)/, '规则 tab 行为保持不变')
  // 被消费的三个 expose 必须仍在子组件里（脚本侧契约）
  assert.match(code(`${NOTIFICATIONS}/ChannelCards.vue`), /defineExpose\(\{ fetchChannels \}\)/)
  assert.match(code(`${NOTIFICATIONS}/DeliveryLog.vue`), /defineExpose\(\{ fetchDeliveries \}\)/)
  assert.match(code(`${NOTIFICATIONS}/SystemCredentials.vue`), /defineExpose\(\{ fetchSettings \}\)/)
})

// ── 失败无错误 / 未知状态 ──
test('分通道状态：未知状态中性回显原文，已知状态走词条', () => {
  assert.equal(channelStatusMessageKey('sent'), 'statusSent')
  assert.equal(channelStatusMessageKey('failed'), 'statusFailed')
  assert.equal(channelStatusMessageKey('dead'), 'statusDead')
  assert.equal(channelStatusMessageKey('pending'), 'statusPending')
  assert.equal(channelStatusMessageKey('throttled'), null, '未知状态不得映射成任何既有词条')
  assert.equal(channelStatusTagType('sent'), 'success')
  assert.equal(channelStatusTagType('failed'), 'danger')
  assert.equal(channelStatusTagType('throttled'), 'info', '未知状态必须中性着色（不得伪装成失败）')
})

test('展开行错误文案形态：失败无错误=未记录原因，成功/等待=无错误', () => {
  assert.equal(channelErrorKind({ status: 'sent' }), 'none')
  assert.equal(channelErrorKind({ status: 'pending' }), 'none')
  assert.equal(channelErrorKind({ status: 'failed', error: '  ' }), 'missing', '空白错误等同未记录')
  assert.equal(channelErrorKind({ status: 'dead', error: null }), 'missing')
  assert.equal(channelErrorKind({ status: 'failed', error: 'connection refused' }), 'error')
})

test('投递展开行接线：错误文案/状态标签单源化，两条死 CSS 清零', () => {
  const log = code(`${NOTIFICATIONS}/DeliveryLog.vue`)
  assert.match(log, /\{\{ channelErrorText\(ch\) \}\}/, '错误列必须走单源文案（区分未记录原因）')
  assert.match(log, /:tone="channelStatusTone\(ch\.status\)"/, '通道状态标签类型必须走单源判据')
  assert.match(log, /expandErrorMissing/, '失败无错误必须有专门文案（不得显示「无错误」）')
  assert.doesNotMatch(log, /ch\.error \|\| t\('app\.notification\.deliveries\.expandNoError'\)/, '「失败但无错误」不得落成「无错误」')
  assert.doesNotMatch(log, /^\.delivery-filters \{/m, '死类 .delivery-filters 必须清零')
  assert.doesNotMatch(log, /^\.scope-hint \{/m, '死类 .scope-hint 必须清零')
})

// ── 可见性感知轮询 + 死 CSS ──
test('通道卡 15s 轮询随可见性暂停（仓库单源），不达标致轮询清零', () => {
  const cards = code(`${NOTIFICATIONS}/ChannelCards.vue`)
  assert.match(cards, /createVisibilityIntervals\(\{ intervals: \[\{ tick: \(\) => \{ void fetchChannels\(true\) \}, ms: 15000 \}\] \}\)/, '轮询必须走可见性单源')
  assert.match(cards, /linkPoll\.start\(\)/, '挂载即启动')
  assert.match(cards, /linkPoll\?\.stop\(\)/, '卸载必须摘监听并清定时器')
  assert.doesNotMatch(cards, /setInterval\(\(\) => \{ void fetchChannels\(true\) \}, 15000\)/, '裸 setInterval 常驻轮询必须清零')
})

// ── 用户筛选切换：用户发起的刷新不得被当成静默轮询 ──
test('通道卡用户筛选 @change：零参箭头（裸引用会把选中 id 传进 silent 形参）', () => {
  const cards = code(`${NOTIFICATIONS}/ChannelCards.vue`)
  const sel = section(cards, 'v-model="filterUserId"', '</el-select>')
  // fetchChannels(silent=false)：模板编译产物对裸标识符是「原样引用」——EP 的
  // change 事件带选中值，选中用户时实参=用户 id → silent=true → 不出加载遮罩/
  // 空态不切换；清空时实参 undefined 反而正常（失真只在「选中某用户」半边）。
  assert.match(sel, /@change="\(\) => fetchChannels\(\)"/, '用户发起的筛选刷新必须零参调用')
  assert.doesNotMatch(sel, /@change="fetchChannels"/, '裸函数引用形态必须清零')
  // 判别自检：变异回裸引用（旧形态），守卫必红。
  const old = sel.replace('@change="() => fetchChannels()"', '@change="fetchChannels"')
  assert.notEqual(old, sel, '变异未生效：@change 形态变了')
  assert.match(old, /@change="fetchChannels"/, '旧形态必须命中禁用模式（守卫判别力）')
})

// ── 规则读取会话内的通道 DTO：晚到旧响应不得覆盖当前视角 ──
test('通道 DTO 写入必须位于规则读取会话 onSuccess（晚到旧会话不得覆盖当前视角）', () => {
  const center = code(`${NOTIFICATIONS}/NotificationCenter.vue`)
  // fetchChannels 只返回不写入：load 闭包内的副作用写入不受会话保护
  // （viewAsyncState 只丢弃过期会话的 onSuccess/onError/onFinally，管不到闭包
  // 内部写入）——「A 规则先到、A 通道后到」时 A 的通道集会覆盖当前视角 B 的，
  // B 的规则卡伪脏、点「取消」把草稿基线裁成 []。
  const fc = section(center, 'const fetchChannels = async', 'const rulesReadSession')
  assert.match(fc, /Promise<NotificationChannel\[\] \| null>/, 'fetchChannels 必须返回通道列表（null=取数失败保留既有集合）')
  assert.doesNotMatch(fc, /dailyFullChannels\.value =/, 'fetchChannels 不得直接写 dailyFullChannels（必须由会话 onSuccess 消费）')
  assert.doesNotMatch(fc, /allChannels\.value =/, 'fetchChannels 不得直接写 allChannels')
  const fetchRules = section(center, 'const fetchRules = (reseedDrafts: boolean)', 'const ruleWriteUrl')
  assert.match(fetchRules, /const channels = await fetchChannels\(\)/, 'load 闭包必须取回通道列表')
  assert.match(fetchRules, /return \{ res, channels \}/, '通道列表必须随响应交回会话（不得旁路写入）')
  const success = section(center, 'onSuccess: (payload) => {', '\n      onError:')
  assert.match(success, /dailyFullChannels\.value = payload\.channels/, 'dailyFullChannels 写入必须由会话 onSuccess 消费')
  assert.match(success, /allChannels\.value = payload\.channels\.map/, 'allChannels 写入必须由会话 onSuccess 消费')
  assert.match(success, /seedDailyTplDrafts\(\)/)
  assert.ok(success.indexOf('dailyFullChannels.value') < success.indexOf('seedDailyTplDrafts()'),
    '通道写入必须先于 seedDailyTplDrafts（草稿基线裁剪依赖全量通道）')
  // 判别自检：把 dailyFullChannels 赋值移出 onSuccess（旧形态旁路写入），守卫必红。
  const mutated = center.replace('        dailyFullChannels.value = payload.channels', '')
  assert.notEqual(mutated, center, '变异未生效：onSuccess 写入形态变了')
  assert.doesNotMatch(section(mutated, 'onSuccess: (payload) => {', '\n      onError:'), /dailyFullChannels\.value = payload\.channels/,
    '旁路写入的旧形态必须判红（守卫判别力）')
})

// ── webhook 日报预览变量替换 ──
test('日报样例替换：json=后端同口径（值一律 JSON 编码），文本/markdown 原样', () => {
  const json = renderDailySamples('{\n  "date": {{date}},\n  "requests": {{requests}}\n}', { format: 'json' })
  assert.equal(json, '{\n  "date": "2026-11-18",\n  "requests": "128340"\n}', 'JSON 载荷模板的占位值必须加引号（后端 renderStyleTemplateJSON 同口径）')
  const text = renderDailySamples('日期 {{date}} / 请求 {{requests}}', { format: 'text' })
  assert.equal(text, '日期 2026-11-18 / 请求 128340', '文本格式原样嵌入')
  const md = renderDailySamples('{{top_ips}}', {
    format: 'markdown',
    mdMultiValue: (key, value) => (key === 'top_ips' ? `| IP | 次数 |\n| --- | --- |\n| ${value.split('\n')[0]} |` : null),
  })
  assert.match(md, /^\n\| IP \| 次数 \|/, 'markdown 多值变量按语义表格展开（前后留空行）')
  assert.match(md, /\n$/)
  const untouched = renderDailySamples('无变量模板', { format: 'json' })
  assert.equal(untouched, '无变量模板', '无占位符时原样返回')
})

test('预览接线：webhook 不再被排除，过期注释与实现同口径', () => {
  const center = code(`${NOTIFICATIONS}/NotificationCenter.vue`)
  assert.doesNotMatch(center, /tplActiveChannel\.value\?\.type !== 'webhook'/, 'webhook 不得跳过日报变量样例替换')
  assert.match(center, /renderDailySamples\(text, \{/, '预览替换必须委托单源纯函数')
  assert.match(center, /const format = isWebhookPayload \? 'json' :/, 'webhook 载荷模板按 JSON 值语义替换')
  const ph = section(center, 'const tplActivePh = computed', '\n})')
  assert.doesNotMatch(ph, /webhook 载荷模板仅事件变量/, '过期注释（后端日报派发对 webhook 同样替换日报变量）必须修正')
  assert.match(ph, /\[\.\.\.dailyPh, \.\.\.tplPh\]/, '日报模式两类变量都可用（含 webhook）')
})

test('投递记录展开行：主行原因可见——没有分通道结果（发送前就终止）或已终止（dead，含重发后再次终止）时显示主行 error', () => {
  const log = code(`${NOTIFICATIONS}/DeliveryLog.vue`)
  const block = section(log, 'type="expand"', 'colReqTime')
  const reasonTag = openTagWith(block, 'span', /^<span v-if="\(!scope\.row\.channels\?\.length \|\| scope\.row\.status === 'dead'\) && scope\.row\.error"/)
  const reasonEl = block.slice(block.indexOf(reasonTag), block.indexOf('</span>', block.indexOf(reasonTag)) + '</span>'.length)
  assert.match(reasonEl, /\{\{ deliveryErrorText\(scope\.row\) \}\}<\/span>$/, '主行原因分支必须经按键渲染入口显示主行 error（不得落成空态文案，也不得直出后端原文）')
  assert.match(reasonTag, /class="ch-expand-error ch-expand-error-failed"/, '主行原因复用分通道失败的失败色')
  const fallbackTag = openTagWith(block, 'span', /^<span v-else-if="!scope\.row\.channels\?\.length"/)
  const fallbackEl = block.slice(block.indexOf(fallbackTag), block.indexOf('</span>', block.indexOf(fallbackTag)) + '</span>'.length)
  assert.match(fallbackEl, /\{\{ t\('app\.notification\.deliveries\.expandEmpty'\) \}\}<\/span>$/, '回退分支只渲染空态文案')
})
