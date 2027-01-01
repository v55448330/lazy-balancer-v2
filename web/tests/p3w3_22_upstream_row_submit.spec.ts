import { test } from 'node:test'
import assert from 'node:assert/strict'

import { MAX_UPSTREAM_ROWS, normalizeWeights } from '../src/utils/upstreamWeights.ts'
import { code, member, section } from './_helpers.ts'

test('上游新增按钮仍受行数上限约束且超限既有行权重正常分配（对照）', () => {
  const page = code('src/views/Rules.vue')
  const addUpstreamBody = member(page, 'const addUpstream = ')
  assert.match(addUpstreamBody, /wizardForm\.upstreams\.length\s*>=\s*MAX_UPSTREAM_ROWS/, '新增行入口仍须保留按钮上限')
  assert.match(page, /:disabled="wizardForm\.upstreams\.length\s*>=\s*MAX_UPSTREAM_ROWS/, '新增按钮禁用态仍须保留')

  const rows = Array.from({ length: MAX_UPSTREAM_ROWS + 50 }, (_, i) => ({ weight: (i % 7) + 1, enabled: true }))
  normalizeWeights(rows)
  assert.equal(rows.reduce((sum, row) => sum + row.weight, 0), 150, '每行最小权重 1，总和不低于行数')
  assert.ok(rows.every((row) => row.weight >= 1), '150 条既有上游全部继续参与权重分配且不被清零')
})

test('向导提交不因既有上游超过 MAX_UPSTREAM_ROWS 而整单拦截', () => {
  const page = code('src/views/Rules.vue')
  const submitBody = section(page, 'const submitWizard = async', 'const data: UpdateRuleRequest')
  assert.doesNotMatch(
    submitBody,
    /upstreamRowLimit|upstreams\.length\s*>\s*MAX_UPSTREAM_ROWS/,
    'submitWizard 不得把编辑器新增按钮的 100 行上限当作整单提交硬上限',
  )
})
