import { test } from 'node:test'
import { scenarioCommitLevelParams } from '../src/views/security/scenarios/scenarioVocabulary.ts'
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
  assert.ok(!dlg.includes('restoreSuggested') && !dlg.includes('suggestionNoteFor('), 'DS-SN-38：不再显示恢复建议值按钮与建议尾缀，恢复默认靠重选强度档')
  assert.ok(dlg.includes('v-model="levelDraft.cc_4xx_ratio"') && dlg.includes('v-model="levelDraft.cc_min_requests"') && dlg.includes('v-model="levelDraft.cc_ua_threshold"'), '判据阈值必须常显在输入框中并绑定当前强度档 levelDraft 参数')
  assert.ok(!dlg.includes('v-model="draft.cc_4xx_ratio"'), '判据输入框绑定档位参数 levelDraft，不再仅显示 null 占位')
  assert.ok(!dlg.includes('entry.key === \'errorRateLimit\''), '弹框不再包含已合并场景 errorRateLimit 的条件分支')
  assert.ok(!dlg.includes('<el-tabs'), 'DS-SN-24：场景弹框保持单页分区无页签')

  const ccStart = vocab.indexOf("case 'cc': {")
  const ccBlock = vocab.slice(ccStart, vocab.indexOf("case '", ccStart + 10))
  assert.ok(ccBlock.includes('scaleItem'), '摘要判据与速率必须参考 scaleItem 真实建议值')
  assert.ok(ccBlock.includes('ccJudgeRatioMin'), '摘要须包含比例与样本下限组合的判据阈值行')
})

test('CC 档位自定义判定：阈值绑定与档位参数同一 levelDraft 单源，修改阈值跳自定义、改回推荐恢复档位', async () => {
  const dlg = code('src/views/security/scenarios/ScenarioSettingsDialog.vue')
  assert.match(dlg, /v-model="levelDraft\.cc_4xx_ratio"/, '4xx 比例输入框必须绑定 levelDraft.cc_4xx_ratio（档位参数单源）')
  assert.match(dlg, /v-model="levelDraft\.cc_min_requests"/, '最小请求输入框必须绑定 levelDraft.cc_min_requests（档位参数单源）')
  assert.match(dlg, /v-model="levelDraft\.cc_ua_threshold"/, 'UA 阈值输入框必须绑定 levelDraft.cc_ua_threshold（档位参数单源）')
  assert.doesNotMatch(dlg, /v-model="ccRatioInput"|v-model="ccMinInput"|v-model="ccUaInput"/, '不再用与 levelDraft 脱节的独立 draft 绑定导致切档与自定义判定失真')

  const isCustomBlock = dlg.slice(dlg.indexOf('const isLevelCustom = computed'), dlg.indexOf('const onLevelChange ='))
  assert.ok(!isCustomBlock.includes('if (isCcFamily.value)'), 'isLevelCustom 不得只对 cc 比对 cc_multiplier 而忽略其它档位阈值')

  const keys = ['cc_multiplier', 'cc_4xx_ratio', 'cc_min_requests', 'cc_ua_threshold']
  const defaults = { cc_multiplier: 0.5, cc_4xx_ratio: 60, cc_min_requests: 10, cc_ua_threshold: 4 }
  const draft: Record<string, unknown> = { ...defaults }
  assert.deepEqual(scenarioCommitLevelParams(keys, draft, defaults), {}, '等于档位推荐值时不判自定义')
  draft.cc_4xx_ratio = 75
  const changed = scenarioCommitLevelParams(keys, draft, defaults)
  assert.deepEqual(changed, { cc_4xx_ratio: 75 }, '手动改阈值后偏离集合非空，isLevelCustom 据此跳自定义')
  draft.cc_4xx_ratio = 60
  assert.deepEqual(scenarioCommitLevelParams(keys, draft, defaults), {}, '改回档位推荐值后重新判定非自定义')
})

test('CC 单一 4xx 功能、统计窗口归档位参数与排队明细双入口契约', () => {
  const dlg = code('src/views/security/scenarios/ScenarioSettingsDialog.vue')
  const card = code('src/views/security/scenarios/ScenarioCard.vue')
  assert.ok(!dlg.includes('anom-status-sub-section') && !dlg.includes('statusSubExpanded'), 'CC 弹框不得再嵌套指定状态码限次子区（只有一个 4xx 功能、一个统计窗口）')
  assert.match(dlg, /v-model="levelDraft\.cc_window_sec"/, '统计窗口必须绑定 levelDraft.cc_window_sec 随强度档与自定义联动')
  assert.ok(!dlg.includes('ccWinManual'), '统计窗口不再由规模档建议值强制刷写（含关闭规模）')
  assert.ok(dlg.includes('data-test="settings-queue-live-entry"'), '排队设置弹框内必须有查看实时排队明细入口')
  assert.ok(dlg.includes('QueueLiveDialog'), '设置弹框须挂载实时排队明细弹框组件')
  assert.ok(card.includes('data-test="card-queue-detail-btn"'), '排队卡按钮组必须常驻排队详情按钮（不依赖 queueRuntime 非空才显示）')
})
