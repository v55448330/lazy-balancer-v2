// 场景防护 CC 卡片在手动规模模式下展示的阈值行/横幅 RPS，
// 必须与设置弹框初值同源（ccDominantManualScale 众数），而不是取站点列表首行的 scale。
import { test } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import { fileURLToPath } from 'node:url'
import { stripTypeScriptTypes } from 'node:module'

import { ccDominantManualScale, ccDominantScaleKey } from '../src/views/security/scenarios/scenarioSplitCards.ts'
import { scenarioHeroKvSummary, scenarioScaleLabel } from '../src/views/security/scenarios/scenarioVocabulary.ts'

const sfcPath = fileURLToPath(new URL('../src/views/security/SecurityScenarios.vue', import.meta.url))
const sfc = fs.readFileSync(sfcPath, 'utf8')

function loadScaleFns(view: unknown, stateOf: (k: string) => Record<string, unknown>) {
  const start = sfc.indexOf('const currentScaleMode =')
  const end = sfc.indexOf('const sharedCcActionLabel =', start)
  if (start < 0 || end < 0) throw new Error('未找到 SecurityScenarios.vue 中 currentScaleMode 代码块边界')
  const block = sfc.slice(start, end)
  // 直接执行 SFC 原样函数体（剥离类型标注）；同时注入 ccDominantManualScale 使修复后直接复用单源即可通过。
  const factory = new Function(
    'view', 'stateOf', 't', 'scenarioScaleLabel', 'ccDominantScaleKey', 'ccDominantManualScale',
    stripTypeScriptTypes(block, { mode: 'strip' }) +
      '\nreturn { currentScaleMode, currentScaleEffectiveRow, currentScaleSourceText };',
  )
  return factory(view, stateOf, (k: string) => k, scenarioScaleLabel, ccDominantScaleKey, ccDominantManualScale) as {
    currentScaleMode: () => 'manual' | 'auto'
    currentScaleEffectiveRow: () => Record<string, number> | null
    currentScaleSourceText: () => string
  }
}

// 后端 scale_effective 行无 key 字段，顺序对应 scales [personal, business, heavy, api]。
const scaleKeys = ['personal', 'business', 'heavy', 'api']
const scaleEffective = [
  { window: 10, rps_limit: 40, queue_wait_sec: 5, ratio_4xx: 90, count_4xx: 30, min_requests: 20 },
  { window: 10, rps_limit: 80, queue_wait_sec: 10, ratio_4xx: 80, count_4xx: 0, min_requests: 20 },
  { window: 10, rps_limit: 240, queue_wait_sec: 20, ratio_4xx: 80, count_4xx: 0, min_requests: 50 },
  { window: 10, rps_limit: 200, queue_wait_sec: 15, ratio_4xx: 0, count_4xx: 200, min_requests: 50 },
]

function cardSummaryFor(sites: Array<{ caddy_id: string; protocol: string; scale: string }>) {
  const stateOf = (k: string) => (k === 'cc' ? { scale_effective: scaleEffective } : {})
  const view = { value: { sites, autotune_allowed: false, scales: scaleKeys.map((key) => ({ key })) } }
  const fns = loadScaleFns(view, stateOf)
  const row = fns.currentScaleEffectiveRow()
  const summary = scenarioHeroKvSummary('cc', {}, undefined, {
    enabled: true, levelLabel: '标准', modeLabel: '拦截', triggerActionLabel: '挑战',
    scaleItem: row as never, scaleSourceText: fns.currentScaleSourceText(), sharedTriggerAction: '人机挑战',
  })
  return { mode: fns.currentScaleMode(), row, heroNum: summary.hero.num, rateRow: summary.rows[0]?.value }
}

test('正常对照：站点档位单一或手动模式未开启时，卡片阈值行与弹框规模行一致', () => {
  const uniform = cardSummaryFor([
    { caddy_id: 's1', protocol: 'http', scale: 'business' },
    { caddy_id: 's2', protocol: 'http', scale: 'business' },
  ])
  assert.equal(uniform.mode, 'manual')
  assert.equal(uniform.row?.rps_limit, 80)
  assert.equal(uniform.heroNum, '80')
  assert.equal(uniform.rateRow, '80 RPS · 10s')

  const allPersonal = cardSummaryFor([
    { caddy_id: 's1', protocol: 'http', scale: 'personal' },
    { caddy_id: 's2', protocol: 'http', scale: 'personal' },
  ])
  assert.equal(allPersonal.row?.rps_limit, 40)
})

test('目标：手动模式下 CC 卡片阈值行与横幅 RPS 取站点众数档（与弹框 manualScaleDraft 同源），与首行顺序无关', () => {
  const cases: Array<{ name: string; sites: Array<{ caddy_id: string; protocol: string; scale: string }> }> = [
    {
      name: 'personal 在前 3 个 business 在后',
      sites: [
        { caddy_id: 's1', protocol: 'http', scale: 'personal' },
        { caddy_id: 's2', protocol: 'http', scale: 'business' },
        { caddy_id: 's3', protocol: 'http', scale: 'business' },
        { caddy_id: 's4', protocol: 'http', scale: 'business' },
      ],
    },
    {
      name: '同一多重集换序（business 在前）',
      sites: [
        { caddy_id: 's2', protocol: 'http', scale: 'business' },
        { caddy_id: 's3', protocol: 'http', scale: 'business' },
        { caddy_id: 's4', protocol: 'http', scale: 'business' },
        { caddy_id: 's1', protocol: 'http', scale: 'personal' },
      ],
    },
    {
      name: 'api 在前 heavy 众数（3 heavy + 1 api）',
      sites: [
        { caddy_id: 's1', protocol: 'http', scale: 'api' },
        { caddy_id: 's2', protocol: 'http', scale: 'heavy' },
        { caddy_id: 's3', protocol: 'http', scale: 'heavy' },
        { caddy_id: 's4', protocol: 'http', scale: 'heavy' },
      ],
    },
    {
      name: '平局时与弹框 ccDominantManualScale 优先级一致',
      sites: [
        { caddy_id: 's1', protocol: 'http', scale: 'personal' },
        { caddy_id: 's2', protocol: 'http', scale: 'business' },
      ],
    },
  ]

  for (const item of cases) {
    const got = cardSummaryFor(item.sites)
    const dialogManual = ccDominantManualScale(item.sites)
    const expectedRow = scaleEffective[scaleKeys.indexOf(dialogManual)]
    assert.equal(got.mode, 'manual', item.name)
    assert.equal(
      got.row?.rps_limit,
      expectedRow.rps_limit,
      `${item.name}：卡片 scaleItem.rps_limit=${got.row?.rps_limit} 与弹框初值档 ${dialogManual} 的 rps_limit=${expectedRow.rps_limit} 不一致`,
    )
    assert.equal(got.heroNum, String(expectedRow.rps_limit), `${item.name}：卡片横幅 RPS 应取众数档阈值`)
    assert.equal(got.rateRow, `${expectedRow.rps_limit} RPS · ${expectedRow.window}s`, `${item.name}：卡片速率阈值行应与弹框档位行一致`)
    assert.deepEqual(got.row, expectedRow, `${item.name}：整张 scaleItem 阈值行应与弹框众数档对应行一致`)
  }
})
