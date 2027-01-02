import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code } from './_helpers.ts'
import zhViews from '../src/locales/zh/views.ts'
import enViews from '../src/locales/en/views.ts'

const zhMap = zhViews.app.views.trigDetail as Record<string, string>
const enMap = enViews.app.views.trigDetail as Record<string, string>

test('命中明细：SecurityEvent 类型声明与详情弹框只读区块', () => {
  const listView = code('src/views/security/SecurityEvents.vue')
  assert.match(listView, /interface\s+SecurityEventHit\s*\{[^}]*rule_id:\s*string[^}]*hit_count:\s*number/s, 'SecurityEventHit 字段声明缺失')
  assert.match(listView, /hits\?:\s*SecurityEventHit\[\]/, 'SecurityEvent 必须声明可选 hits 字段')

  const dialog = code('src/components/events/TriggerDetailDialog.vue')
  assert.match(dialog, /v-if="row\?\.hits\s*&&\s*row\.hits\.length\s*>\s*0"/, 'row.hits 为空或未返回时不得渲染命中明细区块')
  for (const key of ['hitsTitle', 'hitsSummary', 'hitCount', 'sampleLabel']) {
    assert.ok(dialog.includes(`t('common.app.views.trigDetail.${key}'`), `弹框未消费词条 trigDetail.${key}`)
  }
  for (const field of ['hit.rule_id', 'hit.rule_msg', 'hit.hit_count', 'hit.sample_data']) {
    assert.ok(dialog.includes(field), `弹框未展示明细字段 ${field}`)
  }
})

test('命中明细词条：zh/en 键成对、参数对等、英文无中文', () => {
  for (const key of ['hitsTitle', 'hitsSummary', 'hitCount', 'sampleLabel']) {
    assert.ok(zhMap[key] && zhMap[key].trim(), `zh 缺少 trigDetail.${key}`)
    assert.ok(enMap[key] && enMap[key].trim(), `en 缺少 trigDetail.${key}`)
    assert.ok(!/[一-鿿]/.test(enMap[key]), `en 词条含中文: ${enMap[key]}`)
    assert.ok(!zhMap[key].includes('「') && !enMap[key].includes('「'))
  }
  for (const p of ['types', 'total']) {
    assert.ok(zhMap.hitsSummary.includes(`{${p}}`), `zh hitsSummary 缺参数 ${p}`)
    assert.ok(enMap.hitsSummary.includes(`{${p}}`), `en hitsSummary 缺参数 ${p}`)
  }
  assert.ok(zhMap.hitCount.includes('{count}') && enMap.hitCount.includes('{count}'))
})
