import { test } from 'node:test'
import assert from 'node:assert/strict'
import { code } from './_helpers.ts'
import {
  ccSuggestedValueForKey,
  ccDominantScaleKey,
  ccDominantManualScale,
} from '../src/views/security/scenarios/scenarioSplitCards.ts'

test('DS-SN-35：建议值映射取自后端 scale_effective 同源字段，判别自检 null 与缺字段', () => {
  const row = { window: 10, min_requests: 20, rps_limit: 100, ratio_4xx: 75, count_4xx: 30, ua_threshold: 8 }
  assert.equal(ccSuggestedValueForKey(row, 'cc_window_sec'), 10)
  assert.equal(ccSuggestedValueForKey(row, 'cc_min_requests'), 20)
  assert.equal(ccSuggestedValueForKey(row, 'cc_4xx_ratio'), 75)
  assert.equal(ccSuggestedValueForKey(row, 'cc_4xx_count'), 30)
  assert.equal(ccSuggestedValueForKey(row, 'cc_ua_threshold'), 8)
  assert.equal(ccSuggestedValueForKey(null, 'cc_4xx_ratio'), null)
  assert.equal(ccSuggestedValueForKey(row, 'unknown_key'), null)
})

test('DS-SN-35：主导规模档选择（手动优先；自动跳过 TCP 与停用站点）与手动众数档', () => {
  assert.equal(ccDominantScaleKey([], 'heavy', 'manual'), 'heavy')
  const sites = [
    { protocol: 'tcp', scale: 'api' },
    { protocol: 'http', enabled: false, scale: 'heavy' },
    { protocol: 'http', scale: 'personal' },
    { protocol: 'http', estimated_scale: 'heavy' },
    { protocol: 'http', estimated_scale: 'heavy' },
  ]
  assert.equal(ccDominantScaleKey(sites, 'business', 'auto'), 'heavy')
  assert.equal(ccDominantManualScale([{ scale: 'heavy' }, { scale: 'heavy' }, { scale: 'personal' }]), 'heavy')
  assert.equal(ccDominantManualScale([]), 'business')
})

test('DS-SN-35：统一 CC 卡档位联动、判据常显准确值与社区/专业规模来源门控源码契约（含判别自检）', () => {
  const page = code('src/views/security/SecurityScenarios.vue')
  const dlg = code('src/views/security/scenarios/ScenarioSettingsDialog.vue')
  const vocab = code('src/views/security/scenarios/scenarioVocabulary.ts')

  assert.ok(!page.includes("key === 'errorRateLimit' ? 'cc' : key"), '合并后不再保留 errorRateLimit 档位映射特判')
  assert.ok(page.includes('applyCcExtras') && page.includes('@cc-extras="applyCcExtras"'), '档位与倍率经 applyCcExtras 写回 cc 卡')
  assert.ok(dlg.includes(':disabled="!autotuneAllowed"'), '弹框自动预估规模必须受 autotuneAllowed 门控')
  assert.ok(dlg.includes('value="smart" :disabled="!autotuneAllowed"'), '智能流量预估必须在无专业版授权时禁用')
  assert.ok(dlg.includes('suggestionNoteFor(') && dlg.includes('restoreSuggested'), '参数必须展示建议值并提供恢复建议值')
  assert.ok(dlg.includes('v-model="ccRatioInput"') && dlg.includes('v-model="ccMinInput"') && dlg.includes('v-model="ccUaInput"'), '判据阈值必须常显在输入框中并绑定实时基准值')
  assert.ok(!dlg.includes('v-model="draft.cc_4xx_ratio"'), '判据输入框绑定实时合成值 ccRatioInput，不再仅显示 null 占位')
  assert.ok(!dlg.includes('entry.key === \'errorRateLimit\''), '弹框不再包含已合并场景 errorRateLimit 的条件分支')
  assert.ok(!dlg.includes('<el-tabs'), 'DS-SN-24：场景弹框保持单页分区无页签')

  const ccStart = vocab.indexOf("case 'cc': {")
  const ccBlock = vocab.slice(ccStart, vocab.indexOf("case '", ccStart + 10))
  assert.ok(ccBlock.includes('scaleItem'), '摘要判据与速率必须参考 scaleItem 真实建议值')
  assert.ok(ccBlock.includes('ccJudgeRatioMin'), '摘要须包含比例与样本下限组合的判据阈值行')
})
