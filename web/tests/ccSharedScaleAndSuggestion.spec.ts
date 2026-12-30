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

test('DS-SN-35：双卡共享强度档位、共享动作感知与社区/专业规模来源门控源码契约（含判别自检）', () => {
  const page = code('src/views/security/SecurityScenarios.vue')
  const dlg = code('src/views/security/scenarios/ScenarioSettingsDialog.vue')
  const sitesTable = code('src/views/security/scenarios/ScenarioSitesTable.vue')
  const vocab = code('src/views/security/scenarios/scenarioVocabulary.ts')

  assert.ok(page.includes("key === 'errorRateLimit' ? 'cc' : key"), '异常卡必须共享 CC 强度档位')
  assert.ok(page.includes('applyCcExtras') && page.includes('@cc-extras="applyCcExtras"'), '两卡修改必须经 applyCcExtras 同步档位与倍率')
  assert.ok(dlg.includes(':disabled="!autotuneAllowed"'), '弹框自动预估规模必须受 autotuneAllowed 门控')
  assert.ok(sitesTable.includes(':disabled="autotuneAllowed === false"'), '站点规模 auto 选项必须在无授权时禁用')
  assert.ok(dlg.includes('suggestionNoteFor(') && dlg.includes('restoreSuggested'), '参数必须展示建议值并提供恢复建议值')
  assert.ok(dlg.includes('sharedStrategyNoteText'), '弹框必须展示同一条策略与共享动作说明')
  assert.ok(!dlg.includes('<el-tabs'), 'DS-SN-24：场景弹框保持单页分区无页签')

  // 判别自检：旧写死 80 而不看 scaleItem 的异常卡比例不得出现。
  const errStart = vocab.indexOf("case 'errorRateLimit': {")
  const errorBlock = vocab.slice(errStart, vocab.indexOf("case '", errStart + 10) > 0 ? vocab.indexOf("case '", errStart + 10) : errStart + 1600)
  assert.ok(errorBlock.includes('scaleItem'), '异常卡比例必须参考 scaleItem 真实建议值')
  assert.ok(errorBlock.includes('sharedTriggerAction'), '异常卡摘要必须能展示共享触发动作')
})
