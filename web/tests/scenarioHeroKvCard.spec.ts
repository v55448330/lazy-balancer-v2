import { test } from 'node:test'
import assert from 'node:assert/strict'
import { code } from './_helpers.ts'
import { scenarioHeroKvSummary } from '../src/views/security/scenarios/scenarioVocabulary.ts'

test('原型B场景卡片：18 个场景全部映射到 hero + 固定键值纯函数分支', () => {
  const vocab = code('src/views/security/scenarios/scenarioVocabulary.ts')
  assert.match(vocab, /export const scenarioHeroKvSummary/)
  const body = vocab.slice(vocab.indexOf('export const scenarioHeroKvSummary'))
  const keys = ['webAttack','dataLeak','responseHeaders','sensitiveFiles','hotlink','csrf','falsePositive','cc','pathRateLimit','loginProtect','waitingRoom','autoban','threatIntel','geo','adminProtect','trustSources','trustedProxy','virtualPatch']
  for (const k of keys) assert.ok(body.includes(`case '${k}':`), `缺少场景 ${k} 的摘要分支`)
  assert.ok(!body.replace("case 'hotlink':", '').includes("case 'hotlink':"), '判别自检：删 hotlink 分支必须判红')
})

test('原型B场景卡片：卡片模板含核心指标横幅与三行KV，底部只保留一个站点范围入口', () => {
  const card = code('src/views/security/scenarios/ScenarioCard.vue')
  assert.match(card, /scenario-card-hero/)
  assert.match(card, /scenario-card-kv-rows/)
  assert.doesNotMatch(card, /scenario-card-cell|configSummary\.split\(' · '\)/, '不得再按字符串分隔符硬切四格摘要')
  assert.doesNotMatch(card, /sitesWithCount/, '旧「生效站点 N」按钮不再与范围行并排重复')
  const scopeBtns = (card.match(/emit\('open-sites'\)/g) || []).length
  assert.equal(scopeBtns, 1, '整张卡片只能有一个打开站点范围弹框的入口')
  assert.doesNotMatch(card, /PanelTlsSettings/)
})

test('原型B场景卡片：父页面传结构化摘要与真实生效站数（服务端 site_count）', () => {
  const page = code('src/views/security/SecurityScenarios.vue')
  assert.match(page, /:summary-model="cardSummaryModelOf\(entry\.key\)"/)
  assert.match(page, /:site-target-count="stateOf\(entry\.key\)\?\.site_count \?\? 0"/)
  assert.doesNotMatch(page, /siteTargetCountOf/)
  assert.doesNotMatch(page, /:scope-summary=/)
})

test('原型B摘要行为：18 场景真实调用纯函数产出的数值与标签均不含未解析的裸词条键且为 3–4 行', () => {
  const keys = ['webAttack','dataLeak','responseHeaders','sensitiveFiles','hotlink','csrf','falsePositive','cc','pathRateLimit','loginProtect','waitingRoom','autoban','threatIntel','geo','adminProtect','trustSources','trustedProxy','virtualPatch']
  const lvl = { autoban_threshold: 100, autoban_duration: '10m', autoban_escalation: 'off', autoban_counting: 'classic' }
  for (const k of keys) {
    const m = scenarioHeroKvSummary(k, {}, lvl, { enabled: false })
    assert.ok(m.rows.length >= 3 && m.rows.length <= 4, `${k} 必须为 3–4 行键值`)
    const texts = [m.hero.num, m.hero.unit, m.hero.caption, m.hero.sideValue, m.hero.sideLabel, ...m.rows.flatMap((r) => [r.label, r.value])]
    for (const txt of texts) {
      assert.ok(!txt.includes('app.security'), `${k} 不得泄漏未解析词条键: ${txt}`)
      assert.ok(txt.trim() !== '', `${k} 数值与标签不得为空字符串`)
    }
  }
})
