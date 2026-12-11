// 通知中心失败态：①普通用户的通道数 / 活跃规则 / 通道分布取自规则端点——该端点
// 单独失败而统计端点成功时，概览不得静默落成 0 /「暂无启用通道」：错误条必须在
// 概览页签可见，「立即重试」必须一并重取规则，两张卡显示「—」，旧分布图不得继续
// 展示；②通道测试的投递记录写失败回执（消息其实已发出）不得提示「发送失败」。
//
// 运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code } from './_helpers.ts'

const page = (): string => code('src/views/notifications/NotificationCenter.vue')

// 概览页签第一张卡片（统计卡 + 错误条）的模板段。
const overviewCard = (text: string): string => {
  const start = text.indexOf('class="overview-card"')
  const end = text.indexOf('</SectionCard>', start)
  assert.ok(start > 0 && end > start, '概览统计卡模板段必须存在')
  return text.slice(start, end)
}

test('概览错误态并入普通用户的规则取数失败', () => {
  const text = page()
  // 失败态是派生值：三源任一失败，或（非管理员且规则取数失败）。
  assert.match(text, /const overviewRulesFailed = computed\(\(\) => !isAdmin\.value && rulesLoadError\.value\)/)
  assert.match(text, /const overviewError = computed\(\(\) => overviewLoadError\.value \|\| overviewRulesFailed\.value\)/)
  const card = overviewCard(text)
  assert.match(card, /<el-alert v-if="overviewError"/, '概览错误条必须由合并后的失败态驱动')
  // 文案分流：三源失败=概览加载失败；仅规则失败=规则加载失败（都是既有词条）。
  assert.match(card, /<span v-if="overviewLoadError">\{\{ t\('app\.notification\.rules\.overviewLoadFailed'\) \}\}<\/span>/)
  assert.match(card, /<span v-else>\{\{ t\('app\.notification\.rules\.rulesLoadFailed'\) \}\}<\/span>/)
})

test('规则取数失败时两张卡不显示 0，通道分布不显示「暂无启用通道」', () => {
  const text = page()
  const card = overviewCard(text)
  assert.match(card, /:value="overviewRulesFailed \? '—' : overviewStats\.channels"/, '通道数卡在规则失败时显示「—」')
  assert.match(card, /:value="overviewRulesFailed \? '—' : overviewStats\.rules"/, '活跃规则卡在规则失败时显示「—」')
  const distStart = text.indexOf("t('app.notification.rules.channelDistTitle')")
  const dist = text.slice(distStart, text.indexOf('</SectionCard>', distStart))
  assert.match(dist, /<v-chart v-if="channelDist\.length && !overviewRulesFailed"/, '规则失败后不得继续渲染上一次成功的分布图')
  assert.match(dist, /<EmptyState v-else-if="overviewRulesFailed" :description="t\('app\.notification\.rules\.rulesLoadFailed'\)"/)
  assert.match(dist, /<EmptyState v-else :description="t\('app\.notification\.rules\.channelDistEmpty'\)"/)
})

test('概览「立即重试」一并重取规则', () => {
  const text = page()
  const card = overviewCard(text)
  assert.match(card, /@click="retryOverview"/, '重试按钮必须走合并重试入口')
  const retry = text.slice(text.indexOf('const retryOverview'), text.indexOf('const asRule'))
  assert.match(retry, /void loadOverview\(\)/)
  assert.match(retry, /if \(overviewRulesFailed\.value\) void fetchRules\(false\)/, '规则取数失败时重试必须重取规则')
})

test('通道测试：投递记录写失败的回执不说「发送失败」', () => {
  const text = code('src/views/notifications/ChannelCards.vue')
  assert.match(text, /import \{[^}]*ApiRequestError[^}]*\} from '@\/utils\/api'/)
  // 消息已外发、只是投递记录没落下：提示「发送失败」会让用户重发（重复外发）。
  assert.match(text, /if \(e instanceof ApiRequestError && e\.messageKey === 'notify\.testDeliveryRecordFailed'\) toast\.warning\(e\.message\)/)
})

test('通道测试：发送前就能判定的原因按键渲染后的文案提示（DESIGN_SPEC §25-8）', () => {
  const text = code('src/views/notifications/ChannelCards.vue')
  assert.match(text, /import \{[^}]*ApiRequestError[^}]*\} from '@\/utils\/api'/)
  // 消息已外发、只是投递记录没落下：提示「发送失败」会让用户重发（重复外发）。
  assert.match(text, /if \(e instanceof ApiRequestError && e\.messageKey === 'notify\.testDeliveryRecordFailed'\) toast\.warning\(e\.message\)/)
  // QQ 通道没带机器人凭据：后端在任何请求发出之前回 notify.qqBotUnbound。
  // 飞书凭据/接收者问题（notify.feishu* 稳定键族）同理——只提示「测试消息发送
  // 失败」的话，用户不知道该去绑定机器人/修应用配置。
  // 链形钉死：三支互斥（warning → else if 带键 error → else 通用 error）。
  // 历史回归形态是「两条独立 if」——record-failed 键会同时命中首支警告与
  // 兜底 else，多弹一条「发送失败」诱导重发。
  const KEYED = /else if \(e instanceof ApiRequestError && e\.messageKey && \(e\.messageKey === 'notify\.qqBotUnbound' \|\| e\.messageKey\.startsWith\('notify\.feishu'\)\)\) toast\.error\(e\.message\)/
  assert.match(text, KEYED, '带键分支必须是首支警告的 else if（三条对照各只弹一条）')
  // 通用提示仍在：带原始错误的回执（notify.testMessageSendFailed）不显示原文。
  assert.match(text, /else toast\.error\(t\('app\.notification\.channels\.testFailed'\)\)/)
  // 判别自检：去掉这条分支（旧代码只有通用提示），必须判红。
  const old = text.replace(KEYED, '')
  assert.notEqual(old, text, '变异未生效：带键分支形态变了')
  assert.doesNotMatch(old, KEYED)
})

test('通道测试 catch 链形守卫：record-failed 键只弹警告一条（拆链必红）', () => {
  const text = code('src/views/notifications/ChannelCards.vue')
  // 切出 doTestChannel 函数体再提取 catch（文件里另有多个 catch (e)，裸扫会跨函数）。
  const fn = text.slice(text.indexOf('const doTestChannel'), text.indexOf('const testChannel'))
  const m = fn.match(/catch \(e\) \{([\s\S]*?)\n  \} finally \{/)
  assert.ok(m, 'doTestChannel 的 catch 块必须可提取（测试通道回执的唯一入口）')
  // 从真实源文件提取 catch 块执行：桩只替换 ApiRequestError/toast/t，分支
  // 逻辑跑的是仓库原文（不是手抄复刻）。
  const runCatch = (body: string, messageKey: string | undefined): string[] => {
    const calls: string[] = []
    class ApiRequestError extends Error {
      messageKey?: string
      constructor(msg: string) { super(msg); this.messageKey = messageKey }
    }
    const toast = {
      warning: (msg: string) => calls.push(`warning:${msg}`),
      error: (msg: string) => calls.push(`error:${msg}`),
    }
    const t = (k: string) => `<${k}>`
    new Function('e', 'ApiRequestError', 'toast', 't', body)(new ApiRequestError('后端文案'), ApiRequestError, toast, t)
    return calls
  }
  // 目标形状：record-failed 键（消息已真实外发）只允许警告一条——再弹
  // 「发送失败」会诱导用户重发造成重复外发。
  assert.deepEqual(runCatch(m[1], 'notify.testDeliveryRecordFailed'), ['warning:后端文案'],
    'record-failed 键必须只弹警告一条（else if 链形，兜底不得命中）')
  // 对照形状：QQ/飞书带键回执只弹一条带键 error；无键原文只弹一条通用 error。
  assert.deepEqual(runCatch(m[1], 'notify.qqBotUnbound'), ['error:后端文案'], 'qqBotUnbound 只弹一条带键 error')
  assert.deepEqual(runCatch(m[1], 'notify.feishuAppSecretRequired'), ['error:后端文案'], 'notify.feishu* 只弹一条带键 error')
  assert.deepEqual(runCatch(m[1], undefined), ['error:<app.notification.channels.testFailed>'], '无键回执只弹通用 error 一条')
  // 判别自检（对旧代码红）：把 else if 拆回两条独立 if（回归引入的旧形态），
  // 同一键必须双弹——证明守卫对拆链有判别力。
  const old = m[1].replace('    else if (', '    if (')
  assert.notEqual(old, m[1], '变异未生效：catch 已不是 else if 链形')
  const oldCalls = runCatch(old, 'notify.testDeliveryRecordFailed')
  assert.equal(oldCalls.length, 2, '拆链后 record-failed 键必须双弹（守卫判别力）')
})
