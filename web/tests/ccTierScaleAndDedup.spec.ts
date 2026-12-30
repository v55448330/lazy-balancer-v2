import { test } from 'node:test'
import assert from 'node:assert/strict'
import { code } from './_helpers.ts'
import { normalizeCC4xxCountInput, isCC4xxCountValid } from '../src/views/security/scenarios/scenarioSplitCards.ts'

test('DS-SN-38：4xx 次数 1–4 自动修正为 5、0 保持关闭、5–500 合法判定（行为测试 + 判别自检）', () => {
  assert.equal(normalizeCC4xxCountInput(1), 5)
  assert.equal(normalizeCC4xxCountInput(3), 5)
  assert.equal(normalizeCC4xxCountInput(4), 5)
  assert.equal(normalizeCC4xxCountInput(0), 0)
  assert.equal(normalizeCC4xxCountInput(5), 5)
  assert.equal(normalizeCC4xxCountInput(500), 500)
  assert.equal(normalizeCC4xxCountInput(null), null)

  assert.equal(isCC4xxCountValid(0), true)
  assert.equal(isCC4xxCountValid(5), true)
  assert.equal(isCC4xxCountValid(500), true)
  assert.equal(isCC4xxCountValid(3), false)
  assert.equal(isCC4xxCountValid(501), false)
  assert.equal(isCC4xxCountValid(null), false)
  assert.equal(isCC4xxCountValid(undefined), false)
  assert.equal(isCC4xxCountValid(3.5), false)
})

// 判别辅助：检测站点规模 el-form-item 内是否外层多包了 <div> 且把 radio-group 包在里面。
const scaleModeHasWrapperDiv = (src: string): boolean => {
  const labelIdx = src.indexOf(':label="t(\'app.security.scenarios.settings.label.scaleMode\')"')
  if (labelIdx < 0) return true
  const openEnd = src.indexOf('>', labelIdx)
  const after = src.slice(openEnd + 1, openEnd + 160)
  return /^\s*<div\b/.test(after)
}

test('DS-SN-38：站点规模命名、radio 不包裸 div 防下移、删恢复建议值、预览静默与生效摘要源码契约（含判别自检）', () => {
  const dlg = code('src/views/security/scenarios/ScenarioSettingsDialog.vue')
  const api = code('src/api/securityScenarios.ts')
  const zh = code('src/locales/zh/security.ts')
  const en = code('src/locales/en/security.ts')

  assert.equal(scaleModeHasWrapperDiv(dlg), false, '站点规模 el-form-item 下禁止外层裸 div（会把 radio 挤到 32px 伪元素后第二行）')
  assert.equal(scaleModeHasWrapperDiv('<el-form-item :label="t(\'app.security.scenarios.settings.label.scaleMode\')">\n  <div>\n    <el-radio-group>'), true, '判别自检：旧版带外层 div 的片段必须被判为违规')

  assert.ok(zh.includes('"scaleMode": "站点规模"'), '中文 scaleMode 标签必须为「站点规模」')
  assert.ok(en.includes('"scaleMode": "Site scale"'), '英文 scaleMode 标签必须为 Site scale')

  assert.ok(!dlg.includes('restoreSuggested'), 'CC 弹框不得再出现恢复建议值按钮')
  assert.ok(!dlg.includes('suggestionNoteFor('), '不再拼接 · 建议 N / 已自定义 尾缀')
  assert.ok(dlg.includes('v-model="levelDraft.cc_4xx_count"'), '4xx 次数绑定 levelDraft.cc_4xx_count')
  assert.ok(dlg.includes('v-model="levelDraft.cc_session_anomaly"'), '多 UA 开关绑定 levelDraft.cc_session_anomaly')
  assert.ok(dlg.includes('@change="onCC4xxCountChange"'), '4xx 次数失焦/回车触发范围修正')
  assert.ok(dlg.includes('cc4xxCountInvalid'), '保存时中文提示 4xx 次数取值范围')
  assert.ok(dlg.includes('data-test="cc-scale-effective-summary"'), '展示当前规模生效摘要（含 RPS 上限）')
  assert.ok(api.includes('{ silent: true }'), '预览 scale-preview 请求必须带 silent:true 防全局报错 toast')

  // DS-SN-39：触发速率上限输入、准确值保存与智能预估锁定。
  assert.ok(dlg.includes('data-test="cc-rps-limit-field"'), '必须有触发速率上限输入项 data-test=cc-rps-limit-field')
  assert.ok(!dlg.includes('delete params.cc_window_sec'), '保存与预览均不得 delete cc_window_sec')
  assert.ok(dlg.includes('ccAccurateCommitParams(levelDraft, ccSaveCount4xx)'), '保存必须整体提交 7 个准确值参数')
  assert.ok(dlg.includes("ccSmartThresholdLocked"), '智能预估锁定提示词条必须展示')
  assert.ok(!dlg.includes('restoreSuggested'), '无恢复建议按钮')
})
