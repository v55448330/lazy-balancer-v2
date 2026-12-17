// CC 触发证据详情：历史快照与当前策略必须分区，观测计数不得写成阈值；
// 旧事件/force 挑战无快照时明确显示 unavailable，绝不回填当前配置。

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { code, section } from './_helpers.ts'
import { tSafe as t } from '../src/i18n/tSafe.ts'

const dialog = code('src/components/events/TriggerDetailDialog.vue')
const dialogTemplate = dialog

test('CC 详情将 Observed at trigger 与 Current policy 分区，旧证据明确不可用', () => {
  const observed = section(dialogTemplate, 'trigDetail.observedAtTrigger', 'trigDetail.currentPolicy')
  assert.match(observed, /v-if="ccEvidence"/)
  assert.match(observed, /v-else/)
  assert.match(observed, /trigDetail\.evidenceUnavailable/)
  assert.match(observed, /ccEvidence\.request_count/)
  assert.match(observed, /ccEvidence\.status_4xx_count/)
  assert.match(observed, /ccEvidence\.distinct_ua_count/)
  assert.match(observed, /ccEvidenceReasons/)
  assert.match(observed, /ccEvidenceThresholds/)
  assert.match(observed, /ccEvidenceAction/)
  assert.match(observed, /ccEvidence\.node_name/)
  assert.match(observed, /ccEvidence\.rule_id/)
  assert.match(observed, /ccEvidence\.ip_key/)
  assert.match(observed, /ccEvidence\.window_start/)
  assert.match(observed, /ccEvidence\.window_sec/)
  const current = section(dialogTemplate, 'trigDetail.currentPolicy', "kind === 'trust'")
  assert.match(current, /trigDetail\.currentPolicy/)
  assert.match(current, /trigDetail\.ccSpikeValue/, '当前阈值只能出现在 Current policy 区')
})

test('观测值和阈值分别命名，双语词条不混淆 count 与 threshold', () => {
  assert.equal(t('common.app.views.trigDetail.observedAtTrigger'), '触发时观测')
  assert.equal(t('common.app.views.trigDetail.currentPolicy'), '当前策略')
  assert.equal(t('common.app.views.trigDetail.evidenceUnavailable'), '触发证据不可用')
  assert.equal(t('common.app.views.trigDetail.evidenceRequestCount'), '触发前窗口请求数')
  assert.equal(t('common.app.views.trigDetail.evidenceThresholds'), '触发时阈值')
  const en = code('src/locales/en/views.ts')
  assert.match(en, /'observedAtTrigger': 'Observed at trigger'/)
  assert.match(en, /'currentPolicy': 'Current policy'/)
  assert.match(en, /'evidenceUnavailable': 'Evidence unavailable'/)
  assert.match(en, /'evidenceRequestCount': 'Requests before trigger'/)
  assert.match(en, /'evidenceThresholds': 'Thresholds at trigger'/)
})

test('cc_evidence 同时接受 IPC 查询的 JSON 字符串和对象，畸形值保持 unknown', () => {
  assert.match(dialog, /const parseCCEvidence = \(raw: TriggerRow\['cc_evidence'\]\): CCTriggerEvidence \| null =>/)
  assert.match(dialog, /typeof raw === 'string'/)
  assert.match(dialog, /JSON\.parse\(raw\)/)
  assert.match(dialog, /catch \{\s*return null\s*\}/)
  assert.match(dialog, /const ccEvidence = computed<CCTriggerEvidence \| null>\(\(\) => parseCCEvidence\(props\.row\?\.cc_evidence\)\)/)
  assert.match(dialog, /Number\.isFinite/, '数值字段必须验证，缺字段不能让 Invalid Date/NaN 进入详情')
  assert.match(dialog, /matched_reasons\.every\(\(reason\) => typeof reason === 'string'\)/)
})
