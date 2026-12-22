// 通知域三处接线钉（前端面）：
//  1) 通道卡保存：编辑目标在任何 await 之前捕获（关抽屉会清 editTarget，
//     保存后再判会导致机器人通道「保存即自动测试」整段静默跳过）；
//  2) 事件规则浮层：events=已订阅子集后，选项源必须仍是组内全量
//     （catalog.group 优先，回退 event_titles 键集），events 只作订阅态回显；
//     空勾选=全不选合法保存，非空时确认文案提示将启用 N 个事件；
//  3) 任务监控：通知任务族 6 项的显示名/描述/分类排序与 zh/en 词条齐全。
//
// 运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, member, repoCode } from './_helpers.ts'
import { notificationEventTitle } from '../src/utils/notificationEventTitle.ts'

const CHANNEL_CARDS = code('src/views/notifications/ChannelCards.vue')
const CENTER = code('src/views/notifications/NotificationCenter.vue')
const TASK_MONITOR = code('src/views/settings/TaskMonitor.vue')

/**
 * 通知任务族：事实源=internal/services/notification_tasks.go 的 Descriptor
 * （Family=="notification"）ID/Name；后端任务显示码表（taskmonitor.go 的
 * taskDisplayKeys）按注册 id 给出稳定码，前端词条按码后缀渲染——
 * 缺码/缺词条即红（硬编码期望表会随后端新增任务静默脱节）。
 */
const notificationTasks = (): { ids: string[]; keys: string[] } => {
  const go = repoCode('internal/services/notification_tasks.go')
  const blocks = go.split('mustRegisterTask(te, taskengine.Descriptor{').slice(1)
  const ids = blocks
    .filter((block) => /Family:\s*"notification"/.test(block))
    .map((block) => block.match(/\bID:\s*"([^"]+)"/)?.[1])
    .filter((id): id is string => !!id)
  const codeTable = repoCode('internal/services/taskmonitor.go')
  const byID = new Map([...codeTable.matchAll(/"([a-z0-9:-]+)":\s*"task\.([A-Za-z0-9]+)"/g)].map((m) => [m[1], m[2]] as const))
  const missing = ids.filter((id) => !byID.has(id))
  assert.deepEqual(missing, [], `taskmonitor.go 的 taskDisplayKeys 缺通知任务映射: ${missing.join('、')}`)
  return { ids, keys: ids.map((id) => byID.get(id) ?? '') }
}

test('通道卡保存：editTarget 在首个 await 前捕获，并按捕获目标类型触发自动测试', () => {
  const fn = member(CHANNEL_CARDS, 'const saveDrawer = async')
  const captureAt = fn.indexOf('const editing = editTarget.value')
  const firstAwaitAt = fn.indexOf('await request.')
  assert.ok(captureAt > 0, '必须在保存前捕获编辑目标')
  assert.ok(firstAwaitAt > captureAt, '捕获必须早于任何写请求 await')
  // 编辑分支与自动测试判型都消费捕获值（不再在 await 之后读 editTarget.value）
  assert.match(fn, /request\.put\(`\/notification\/channels\/\$\{editing\.id\}`/)
  assert.match(fn, /if \(editing\.type === 'qq' \|\| editing\.type === 'feishu'\)/)
  assert.match(fn, /channels\.value\.find\(c => c\.id === editing\.id\)/)
  assert.doesNotMatch(fn, /editTarget\.value && \(drawerForm/, '保存后判 editTarget 已失效（关抽屉清空）')
})

test('事件规则浮层：选项源=组内全量（catalog 优先，event_titles 键集回退），events 仅订阅态', () => {
  const fn = member(CENTER, 'const rowEventOptions =')
  assert.match(fn, /eventCatalog\.value\.filter\(e => e\.group === rule\.title\)/)
  assert.match(fn, /Object\.keys\(rule\.event_titles \?\? \{\}\)/, '回退必须用组内全量键集')
  const titlesAt = fn.indexOf('Object.keys(rule.event_titles')
  const eventsFallbackAt = fn.indexOf('(rule.events ?? [])')
  assert.ok(titlesAt > 0 && eventsFallbackAt > titlesAt, 'events（已订阅子集）只能作最后回退，不得优先于全量键集')
})

test('事件规则保存：空勾选合法（不拦截），非空确认文案提示将启用 N 个事件', () => {
  const fn = member(CENTER, 'const saveAllRuleDrafts = async')
  assert.match(fn, /eventsToEnable/)
  assert.match(fn, /t\('app\.notification\.rules\.saveRuleConfirmWithEvents', \{ rules: dirty\.length, events: eventsToEnable \}\)/)
  assert.match(fn, /t\('app\.notification\.rules\.saveRuleConfirm'\)/, '零勾选仍可保存（回落普通确认）')
  // 空勾选不得被前置 return 拦截（全不选=取消订阅本组，合法保存）
  assert.doesNotMatch(fn, /events\.length === 0[\s\S]{0,60}return/)
  // 保存不回传组级 min_level（避免让新勾选的 info 级事件继承组内其他行的级别）；
  // 仅对显式勾选的多级聚合事件附带逐事件 event_min_levels。
  assert.match(fn, /request\.post\(ruleWriteUrl\(rule\.id\), \{[\s\S]*events: d\.events,[\s\S]*channel_ids: d\.channel_ids/, '卡头保存提交事件与通道')
  assert.doesNotMatch(fn, /\bmin_level\b/, '保存不得回传组级 min_level')
})

test('任务监控：通知任务族映射后端注册名（Go Descriptor 扫描对表，缺/多均红）', () => {
  const { ids, keys } = notificationTasks()
  assert.ok(ids.length >= 6, `Go 通知任务族解析异常（${ids.length}）——扫描器失效`)
  assert.deepEqual(keys, notificationTasks().keys, '重复调用必须稳定')
  assert.equal(new Set(keys).size, keys.length, '通知任务族词条键不得重复')
  for (const key of keys) assert.match(key, /^[a-z][A-Za-z0-9]*$/, `词条键必须是驼峰标识符（${key}）`)
})

test('事件规则草稿不承载组级 min_level：仅承载多级聚合事件的逐事件 event_min_levels', () => {
  assert.match(CENTER, /interface RuleDraft \{ events: string\[\]; channel_ids: number\[\]; event_min_levels: Record<string, EventLevel> \}/, '行草稿仅承载事件/通道与逐事件聚合级别')
  assert.doesNotMatch(member(CENTER, 'const newRuleDraft ='), /\bmin_level\b/, '草稿种子不得读组级 min_level')
  assert.doesNotMatch(member(CENTER, 'const ruleDraftDirty ='), /\bmin_level\b/, '组级 min_level 不参与未保存改动判定')
})


test('任务监控：通知分类可翻译且排入分类序（不落 9 号兜底）', () => {
  assert.match(TASK_MONITOR, /'通知': 'notifications'/, 'categoryLabel 必须登记通知分类')
  // categoryOrder 单源迁到 utils/taskGrouping.ts（任务监控按场景分组与其排序共用）。
  assert.match(code('src/utils/taskGrouping.ts'), /categoryOrder: Record<string, number> = \{[^}]*'通知': 5/, '通知类必须有显式排序位')
  assert.ok(code('src/locales/zh/settings.ts').includes('"notifications": "通知"'))
  assert.ok(code('src/locales/en/settings.ts').includes('"notifications": "Notifications"'))
})

test('任务监控：6 项显示名与描述 zh/en 成对（不回落后端中文原文）', () => {
  const { keys } = notificationTasks()
  for (const locale of ['zh', 'en']) {
    const names = code(`src/locales/${locale}/misc.ts`)
    const descs = code(`src/locales/${locale}/common.ts`)
    for (const key of keys) {
      assert.match(names, new RegExp(`^\\s*${key}: '`, 'm'), `${locale} taskNames 缺 ${key}`)
      assert.match(descs, new RegExp(`^\\s*${key}: '`, 'm'), `${locale} taskDesc 缺 ${key}`)
    }
  }
})

test('模板保存 / 组开关后同步该行草稿基线：写之前没有未保存改动时登记，刷新落地后按新订阅态重建', () => {
  // 模板保存会把默认订阅事件物化为启用行、组开关整组启用/停用——订阅态变了而草稿
  // 播种按设计保留旧草稿；不同步会让该行立刻显示「有未保存改动」，再点保存会把刚
  // 启用的事件退订。登记必须发生在写之前，重建必须发生在刷新真正落地（onSuccess）
  // 的草稿播种之后；刷新失败时登记保留到下一次落地。
  const save = member(CENTER, 'const saveTemplate = async')
  const saveArmAt = save.indexOf('armRuleDraftReseed(editingRule)')
  const savePostAt = save.indexOf('await request.post(')
  assert.ok(saveArmAt > 0 && savePostAt > saveArmAt, '模板保存：登记必须早于写请求')
  assert.match(save, /const editingRule = tplEditingRule\.value/, '写请求前捕获规则行（await 之后编辑目标可能已被置空）')
  assert.doesNotMatch(save.slice(savePostAt), /tplEditingRule\.value\./, '写请求 await 之后不得再解引用 tplEditingRule.value')
  assert.match(save, /pendingReseed\.ruleIDs\.delete\(/, '写失败时撤销登记')

  const toggle = member(CENTER, 'const toggleRule = async')
  const toggleArmAt = toggle.indexOf('armRuleDraftReseed(rule)')
  const togglePostAt = toggle.indexOf('await request.post(')
  assert.ok(toggleArmAt > 0 && togglePostAt > toggleArmAt, '组开关：登记必须早于写请求')
  assert.match(toggle, /pendingReseed\.ruleIDs\.delete\(rule\.id\)/, '组开关写失败时撤销登记')

  const arm = member(CENTER, 'const armRuleDraftReseed =')
  assert.match(arm, /if \(ruleDraftDirty\(rule\)\) return/, '已有未保存的内联编辑时不登记（不抹掉用户的选择）')
  assert.match(arm, /pendingReseed\.owner = rulesOwnerUserId\.value/, '按属主登记')
  assert.match(member(CENTER, 'const reseedRuleDraft ='), /newRuleDraft\(/, '重建必须走与草稿播种同一工厂')

  const fetched = member(CENTER, 'const fetchRules = ')
  const seedAt = fetched.indexOf('seedDrafts(reseedArmed || owner !== draftsOwnerUserId)')
  const consumeAt = fetched.indexOf('for (const id of pendingReseed.ruleIDs) reseedRuleDraft(id)')
  assert.ok(seedAt > 0 && consumeAt > seedAt, '重建必须在刷新落地内的草稿播种之后')
  assert.match(fetched, /if \(pendingReseed\.owner === owner\)/, '只套用到登记时的同一属主')
  assert.match(fetched, /pendingReseed\.ruleIDs\.clear\(\)/, '落地后清空登记')
})

test('事件标题多语言单源：概览分布图与投递记录共用词条映射（目录外事件不显示裸键）', () => {
  const DELIVERY_LOG = code('src/views/notifications/DeliveryLog.vue')
  const util = code('src/utils/notificationEventTitle.ts')
  assert.match(util, /tm\('app\.notification\.eventTitles'\)/, '单源工具必须读当前语言 eventTitles')
  assert.match(util, /hasOwn\(m, eventType\)/, '键含点号：原始对象索引 + hasOwn')
  const dist = member(CENTER, 'const byEventOption = computed')
  assert.match(dist, /notificationEventTitle\(tm, d\.event_type, d\.title\)/, '分布图类目必须经词条映射')
  assert.doesNotMatch(dist, /rows\.map\(d => d\.title\)/, '后端标题是中文母本/裸键，不得直出')
  assert.match(DELIVERY_LOG, /notificationEventTitle\(tm, scope\.row\.event_type, scope\.row\.event_title \|\| scope\.row\.title\)/, '投递记录必须走同一工具')
  assert.match(member(CENTER, 'const eventTitle ='), /return notificationEventTitle\(tm, ev,/, '规则浮层的事件标题走同一工具')
})

test('notificationEventTitle：词条命中返回译文；缺词条回退后端标题，再回退事件键', () => {
  const table: Record<string, string> = { 'cert.failed': '证书签发失败' }
  const tm = (key: string): unknown => (key === 'app.notification.eventTitles' ? table : undefined)
  assert.equal(notificationEventTitle(tm, 'cert.failed', '后端标题'), '证书签发失败')
  assert.equal(notificationEventTitle(tm, 'sys.daily_report', '每日日报'), '每日日报', '目录外事件回退后端标题')
  assert.equal(notificationEventTitle(tm, 'channel.test', ''), 'channel.test', '后端标题为空回退事件键')
  assert.equal(notificationEventTitle(tm, '__proto__', '后端标题'), '后端标题', '原型链键不得当成命中')
})
