import { test } from 'node:test'
import assert from 'node:assert/strict'
import { code } from './_helpers.ts'
import {
  CC_ACCURATE_PARAM_KEYS,
  isCcAccurateParamKey,
  ccAccurateRowValue,
  applyCCAccurateRowToDraft,
  hasCCAccurateCustom,
  ccAccurateCommitParams,
} from '../src/views/security/scenarios/scenarioVocabulary.ts'

// DS-SN-39：规模档加成 + 准确值显示 + 策略按准确值渲染 + 智能预估禁改受控阈值。
// 来源：用户裁定「问题1，如果阈值字段的数值受智能流量预估控制，那就应该禁止用户修改，
// 手动指定规模时也应该根据固定规模更新各个相关联阈值显示，且策略渲染时也应该使用选择的规模档位加成过后的策略数值」。

const businessRow = {
  window: 10, min_requests: 20, rps_limit: 40, ratio_4xx: 80, count_4xx: 30,
  ua_threshold: 8, session_anomaly: true, max_active: 500, queue_capacity: 5000,
}
const heavyRow = {
  window: 10, min_requests: 40, rps_limit: 120, ratio_4xx: 80, count_4xx: 60,
  ua_threshold: 16, session_anomaly: true, max_active: 2000, queue_capacity: 20000,
}
const smallRow = {
  window: 10, min_requests: 10, rps_limit: 20, ratio_4xx: 80, count_4xx: 15,
  ua_threshold: 4, session_anomaly: true, max_active: 100, queue_capacity: 1000,
}

test('DS-SN-39：未手改字段跟随后端准确值回填，手改字段不被预览覆盖，切规模清空 dirty 后全部联动', () => {
  const dirty: Record<string, boolean> = {}
  const draft: Record<string, unknown> = {}
  const clean: Record<string, unknown> = {}

  applyCCAccurateRowToDraft(businessRow, dirty, draft, clean)
  assert.equal(draft.cc_min_requests, 20)
  assert.equal(draft.cc_4xx_count, 30)
  assert.equal(draft.cc_rps_limit, 40)
  assert.equal(draft.cc_ua_threshold, 8)
  assert.equal(isCcAccurateParamKey('cc_rps_limit'), true)
  assert.equal(isCcAccurateParamKey('trigger_action'), false)
  assert.equal(ccAccurateRowValue(heavyRow, 'cc_session_anomaly'), true)
  assert.equal(ccAccurateRowValue(heavyRow, 'cc_rps_limit'), 120)
  assert.equal(hasCCAccurateCustom(dirty, draft, clean), false, '纯准确默认回填不判自定义')

  // 用户手改 4xx 次数为 99：后续预览只刷新未手改项。
  draft.cc_4xx_count = 99
  dirty.cc_4xx_count = true
  assert.equal(hasCCAccurateCustom(dirty, draft, clean), true, '手改偏离默认准确值判自定义')

  applyCCAccurateRowToDraft(heavyRow, dirty, draft, clean)
  assert.equal(draft.cc_4xx_count, 99, '手改覆盖值不被预览覆盖')
  assert.equal(draft.cc_min_requests, 40, '未手改的最小请求切到大型规模变 40')
  assert.equal(draft.cc_rps_limit, 120, '未手改的触发速率切到大型规模变 120')
  assert.equal(draft.cc_ua_threshold, 16)
  assert.equal(hasCCAccurateCustom(dirty, draft, clean), true)

  // 切回中型并清空 dirty（切档/切规模回调）：全部恢复该规模准确默认且立即非自定义。
  for (const k of Object.keys(dirty)) delete dirty[k]
  applyCCAccurateRowToDraft(businessRow, dirty, draft, clean)
  assert.equal(draft.cc_4xx_count, 30)
  assert.equal(draft.cc_min_requests, 20)
  assert.equal(hasCCAccurateCustom(dirty, draft, clean), false, '清空 ccDirty 后立即恢复非自定义')

  // 手改回默认准确值同样不判自定义。
  dirty.cc_min_requests = true
  draft.cc_min_requests = 20
  assert.equal(hasCCAccurateCustom(dirty, draft, clean), false)
  // 切小型后准确值与规模系数对应。
  for (const k of Object.keys(dirty)) delete dirty[k]
  applyCCAccurateRowToDraft(smallRow, dirty, draft, clean)
  assert.equal(draft.cc_4xx_count, 15)
  assert.equal(draft.cc_min_requests, 10)
  assert.equal(draft.cc_ua_threshold, 4)
  assert.equal(draft.cc_rps_limit, 20)
})

test('DS-SN-39：保存提交包含全部 7 个准确参数键，判别自检缺键或残留旧 delete 判红', () => {
  const out = ccAccurateCommitParams({
    cc_rps_limit: 120, cc_window_sec: 8, cc_4xx_ratio: 75, cc_4xx_count: 45,
    cc_min_requests: 30, cc_session_anomaly: false, cc_ua_threshold: 12,
  }, 45)
  assert.deepEqual(Object.keys(out).sort(), [...CC_ACCURATE_PARAM_KEYS].sort())
  assert.deepEqual(out, {
    cc_rps_limit: 120, cc_window_sec: 8, cc_4xx_ratio: 75, cc_4xx_count: 45,
    cc_min_requests: 30, cc_session_anomaly: false, cc_ua_threshold: 12,
  })
})

const assertDialogAccurateContract = (src: string): void => {
  assert.ok(src.includes('data-test="cc-rps-limit-field"'), '缺少触发速率上限输入项')
  assert.ok(src.includes('v-model="levelDraft.cc_rps_limit"'), '触发速率上限绑定草稿')
  assert.ok(src.includes(':min="1" :max="100000"'), '触发速率合法域 1–100000')
  assert.ok(!src.includes('delete params.cc_window_sec'), '禁止删除保存参数 cc_window_sec')
  assert.ok(src.includes('ccAccurateCommitParams(levelDraft, ccSaveCount4xx)'), '保存须整体写入 7 个准确值参数')
  assert.ok(src.includes('resetCCDirtyAndRefresh'), '切档或切规模必须清空 ccDirty 并立即预览')
  assert.ok(src.includes("scaleModeDraft === 'smart'"), 'smart 模式须锁定受控阈值')
  assert.ok(!src.includes('restoreSuggested'), '不得出现恢复建议按钮')
}

test('DS-SN-39：弹框源码契约（触发速率输入、无 delete window、7 键提交、smart 锁定、切档清 dirty）含判别自检', () => {
  const dlg = code('src/views/security/scenarios/ScenarioSettingsDialog.vue')
  assertDialogAccurateContract(dlg)

  // 智能预估锁定清单：5 个随规模/档联动项带 smart 禁用，窗口与比例不锁。
  const rpsIdx = dlg.indexOf('v-model="levelDraft.cc_rps_limit"')
  assert.ok(rpsIdx > 0 && dlg.slice(rpsIdx, rpsIdx + 200).includes(':disabled="scaleModeDraft === \'smart\'"'), 'cc_rps_limit 在 smart 下必须禁用')
  for (const key of ['cc_4xx_count', 'cc_min_requests', 'cc_session_anomaly', 'cc_ua_threshold']) {
    const idx = dlg.indexOf(`v-model="levelDraft.${key}"`)
    assert.ok(idx > 0 && dlg.slice(idx, idx + 200).includes(':disabled="scaleModeDraft === \'smart\'"'), `${key} 在 smart 下必须禁用`)
  }
  const winIdx = dlg.indexOf('v-model="levelDraft.cc_window_sec"')
  assert.ok(!dlg.slice(winIdx, winIdx + 200).includes('scaleModeDraft === \'smart\''), '统计窗口在 smart 下仍可改')
  const ratioIdx = dlg.indexOf('v-model="levelDraft.cc_4xx_ratio"')
  assert.ok(!dlg.slice(ratioIdx, ratioIdx + 200).includes('scaleModeDraft === \'smart\''), '4xx 比例在 smart 下仍可改')

  // 判别自检：退回旧形态必须被同一判据判红。
  assert.throws(() => assertDialogAccurateContract(dlg.replace('data-test="cc-rps-limit-field"', '')))
  assert.throws(() => assertDialogAccurateContract(dlg + '\nif (props.entry.key === \'cc\') delete params.cc_window_sec\n'))
  assert.throws(() => assertDialogAccurateContract(dlg.replace('ccAccurateCommitParams(levelDraft, ccSaveCount4xx)', '{}')))
})
