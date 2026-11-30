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

test('DS-SC-1 三层字号：数值 20/600 等宽数字、单位 13/600、指标名 12/400 灰字、辅助 12', () => {
  const s = code(CARD)
  assert.match(s, /\.sc-value \{[^}]*font-size: 20px;[^}]*font-weight: 600;[^}]*font-variant-numeric: tabular-nums/s)
  assert.match(s, /\.sc-unit \{[^}]*font-size: 13px;[^}]*font-weight: 600/s)
  // 2026-11-30 用户裁定「描述文字不应和数字一样大，喧宾夺主」：指标名从 13/500 深色
  // 降为 12/400 灰字——汉字占满字高，13px 深色指标名与 20px 数字视觉上同大。
  assert.match(s, /\.sc-label \{[^}]*font-size: 12px;[^}]*font-weight: 400;[^}]*color: var\(--text-muted\)/s)
  assert.match(s, /\.sc-hint \{[^}]*font-size: 12px/s)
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
