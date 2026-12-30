import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'

const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const code = (p: string): string =>
  readFileSync(join(root, p), 'utf8')
    .replace(/<!--[\s\S]*?-->/g, '')
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/(^|[^:])\/\/.*$/gm, '$1')

test('原型B处置行为单行摘要：未启用前置「开启后：」弱化说明，摘要不再切胶囊或四格', () => {
  const card = code('src/views/security/scenarios/ScenarioCard.vue')
  assert.match(card, /actionSummary/, '仍保留 actionSummary 契约')
  assert.match(card, /actionLineText/, '处置行为经 actionLineText 计算')
  assert.ok(card.includes("t('app.security.scenarios.card.hk.activatePrefix', { text: actionLineText })"), '未启用显示「开启后：」前缀')
  assert.ok(!card.includes('v-for="(part, i) in actionParts"'), '不再把处置标签按胶囊循环切分')
  assert.ok(!card.includes('scenario-card-cell'), '不再使用四格摘要网格')
  assert.ok(card.includes(`:class="{ 'is-off': !enabled }"`), '未启用挂 is-off 弱化类')
  assert.match(card, /\.scenario-kv-row\s*\{[^}]*height:\s*23px/s, '固定键值行高恒定防卡片高度抖动（23px 紧凑行容纳 4 行摘要）')
  // 判别自检：只去掉处置说明行上的 is-off 绑定后，该行须不再满足弱化态绑定断言
  const anchor = `<div v-else class="scenario-card-act-note" :class="{ 'is-off': !enabled }"`
  const noOff = card.replace(anchor, `<div v-else class="scenario-card-act-note"`)
  assert.ok(noOff !== card, '判别自检须真的替换了处置说明行')
  const line = noOff.split('\n').find((l) => l.includes('scenario-card-act-note')) ?? ''
  assert.ok(!line.includes(`:class="{ 'is-off': !enabled }"`), '去掉处置行 is-off 绑定后该行断言须判红')
})

test('场景卡处置短标签按真实业务语义生成：拦截/信任/排队/误报优化各自准确且不混用长句', () => {
  const view = code('src/views/security/SecurityScenarios.vue')
  assert.ok(view.includes("card.respAutoShort"), '自适应使用短词条')
  assert.ok(view.includes("card.respHtmlShort") && view.includes("card.respJsonShort"), 'HTML/JSON 使用短词条')
  assert.ok(!view.includes("responseAuto"), '卡片处置条不再使用「自动（按请求类型）」长句冒充动作')
  assert.ok(view.includes("card.trustActionShort"), '信任地址使用信任放行语义标签')
  assert.ok(view.includes("card.fpActionShort"), '常见误报优化使用降低误报语义标签')
  assert.ok(view.includes("scenarioModeLabel('blocking')"), '无 mode 拦截类场景补拦截动作标签而非裸「自动」')

  assert.ok(view.includes("key === 'falsePositive'"), '误报优化按真实 key falsePositive 匹配')
  assert.ok(!view.includes("'fpOptimize'"), '不得再引用不存在的场景 key fpOptimize')
  assert.ok(view.includes('respHeaderAction') && view.includes('trustedProxyAction') && view.includes('adminProtectAction'), '响应头/受信代理/后台保护使用各自语义动作标签而非通用拦截')
  assert.ok(view.includes('rateLimitAction') && view.includes('autobanAction'), '限流/自动封禁使用专属动作标签')
  assert.ok(view.includes('summaryParams.hide_server_tokens'), '信息防泄漏摘要展示隐藏标识开关生效状态')

})

test('zh/en 卡片短词条成对且无直角引号', async () => {
  const zhMod = await import('../src/locales/zh/security.ts')
  const enMod = await import('../src/locales/en/security.ts')
  const zhCard = ((zhMod.default ?? zhMod) as Record<string, any>).app.security.scenarios.card
  const enCard = ((enMod.default ?? enMod) as Record<string, any>).app.security.scenarios.card
  for (const k of ['respAutoShort', 'respHtmlShort', 'respJsonShort', 'fpActionShort', 'trustActionShort', 'onShort', 'offShort', 'respHeaderAction', 'autobanAction', 'adminProtectAction', 'trustedProxyAction', 'rateLimitAction']) {
    assert.equal(typeof zhCard[k], 'string', `zh card.${k} 存在`)
    assert.equal(typeof enCard[k], 'string', `en card.${k} 存在`)
    assert.ok(!/「|」/.test(zhCard[k]) && !/[\u4e00-\u9fff]/.test(enCard[k]), `${k} 无直角引号且英文无中文`)
  }
})
