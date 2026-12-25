// KPI 指标卡单源（2026-11-26 用户裁定）：三层字号/字重硬契约 + 禁止各页自写。
import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code } from './_helpers.ts'

const CARD = 'src/components/common/StatCard.vue'

test('R-1 判别自检：数值与说明同字号必须判红', () => {
  const sameSize = (block: string): boolean => {
    const v = /\.sc-value \{[^}]*font-size:\s*(\d+)px/.exec(block)?.[1]
    const l = /\.sc-label \{[^}]*font-size:\s*(\d+)px/.exec(block)?.[1]
    return !!v && !!l && v === l
  }
  assert.equal(sameSize('.sc-value { font-size: 13px; } .sc-label { font-size: 13px; }'), true)
  assert.equal(sameSize(code(CARD)), false)
})

test('DS-SC-1 三层字号：数值 20/600 等宽数字、单位 13/600、指标名 12/400 灰字、辅助 12（字号取 §27.58 类别令牌）', () => {
  const s = code(CARD)
  assert.match(s, /\.sc-value \{[^}]*font-size: var\(--fs-stat\);[^}]*font-weight: 600;[^}]*font-variant-numeric: tabular-nums/s)
  assert.match(s, /\.sc-unit \{[^}]*font-size: var\(--fs-body\);[^}]*font-weight: 600/s)
  // 2026-11-30 用户裁定「描述文字不应和数字一样大，喧宾夺主」：指标名从 13/500 深色
  // 降为 12/400 灰字——汉字占满字高，13px 深色指标名与 20px 数字视觉上同大。
  assert.match(s, /\.sc-label \{[^}]*font-size: var\(--fs-note\);[^}]*font-weight: 400;[^}]*color: var\(--text-muted\)/s)
  assert.match(s, /\.sc-hint \{[^}]*font-size: var\(--fs-note\)/s)
  assert.match(s, /border-radius: 0/, 'KPI 卡直角')
})

test('DS-SC-2 同类 KPI 统一走 StatCard，页面不得自写数值样式', () => {
  const users = ['src/views/Dashboard.vue', 'src/views/settings/AccessStatsCards.vue', 'src/views/settings/TaskMonitor.vue', 'src/views/notifications/NotificationCenter.vue']
  for (const f of users) {
    const s = code(f)
    assert.match(s, /<StatCard|import StatCard/, `${f} 必须消费 StatCard`)
    assert.doesNotMatch(s, /\.stat-value\s*\{/, `${f} 不得自写 .stat-value`)
    assert.doesNotMatch(s, /\.tm-kpi-num\s*\{/, `${f} 不得自写 .tm-kpi-num`)
  }
})

// 2026-12-02 用户裁定：任务监控 KPI 卡「数值贴左、指标名居中」错位非常难看——
// 全站 KPI 卡只剩一种形态（图标块 + 数值 + 指标名，左对齐），centered 形态退役。
const hasIcon = (card: string): boolean => /:icon="/.test(card)
test('DS-SC-6 KPI 卡唯一形态：图标块 + 数值 + 指标名；centered 形态退役', () => {
  const s = code(CARD)
  assert.doesNotMatch(s, /centered/, 'StatCard 不再提供 centered 形态')
  const tm = code('src/views/settings/TaskMonitor.vue')
  const cards = tm.match(/<StatCard\b[^>]*>/g) ?? []
  assert.equal(cards.length, 4, `任务监控 KPI 卡=${cards.length}, want 4`)
  assert.equal(cards.filter(hasIcon).length, 4, '每张 KPI 卡都带图标块（与接入统计/通知中心同形）')
  assert.doesNotMatch(tm, /ds-card tm-kpi/, '不再套 el-card 外壳（StatCard 自带面与内边距）')
  // 判别自检：去掉图标属性后判据必红
  const mutated = cards.map((c, i) => (i === 0 ? c.replace(/:icon="[^"]*"\s*/, '') : c))
  assert.equal(mutated.filter(hasIcon).length, 3)
})

test('DS-SC-6 任务监控 KPI 四卡包在外层 SectionCard 内（白底 + 阴影 + 标题，与接入统计/通知中心同形）', () => {
  const tm = code('src/views/settings/TaskMonitor.vue')
  const rowAt = tm.indexOf('<el-row :gutter="16" class="tm-kpis">')
  assert.ok(rowAt > 0, 'KPI 行缺失')
  const cardAt = tm.lastIndexOf('<SectionCard', rowAt)
  const cardEnd = tm.indexOf('</SectionCard>', rowAt)
  assert.ok(cardAt >= 0 && cardEnd > rowAt, 'KPI 行必须在 <SectionCard>…</SectionCard> 之内')
  assert.match(tm.slice(cardAt, rowAt), /:title="t\('app\.settings\.taskMonitor\.kpi\.title'\)"/, '外层卡片带标题')
})
