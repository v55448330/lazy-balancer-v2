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

test('场景卡处置条拆为独立胶囊标签渲染（组级换行不产生单字孤儿折行），仍引用 props.actionSummary', () => {
  const card = code('src/views/security/scenarios/ScenarioCard.vue')
  assert.match(card, /props\.actionSummary/, '仍保留 props.actionSummary 契约')
  assert.ok(card.includes('v-for="(part, i) in actionParts"'), '处置条按 actionParts 循环渲染独立标签')
  assert.ok(!/<span[^>]*>\{\{ actionLineText \}\}<\/span>/.test(card), '不再把整句拼成单个 span 文本块')
  // 摘要格去灰底盒、单行省略防孤儿字
  const cellStart = card.indexOf('.scenario-card-cell {')
  const cellEnd = card.indexOf('}', cellStart)
  assert.ok(cellStart > 0 && cellEnd > cellStart, '摘要格样式存在')
  assert.ok(!card.slice(cellStart, cellEnd).includes('background:'), '摘要格不再用灰底小盒平铺')
  assert.match(card, /\.scenario-card-cell-text\s*\{[^}]*-webkit-line-clamp:\s*2/s, '摘要值最多两行收束防超长溢出')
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
