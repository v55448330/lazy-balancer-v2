// 策略向导各步骤不画分区分隔线（DESIGN_SPEC §27.55 DS-DG-19，2026-12-20 用户裁定）：
// 分区靠分区标题与标题上间距分界；分隔线连上下间距每条约占 49px，挤压弹框高度。
// 取代 2026-11-26 的「分区间加分隔线」与 COR-7 的「区域之间分隔线」。
//
// 红于旧代码的判据：旧代码 CC 步骤有 5 条 .dlg-region-divider，标准响应头步骤与阶段 1
// 各有 1 条 .settings-region-divider，并带两条针对分隔线的 CC 样式。
//
// 运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, codeSection } from './_helpers.ts'

const DIVIDER_ELEMENT = /<div class="(?:dlg|settings)-region-divider"/

test('DS-DG-19：策略向导模板内不出现分区分隔线，分区标题仍是分区起点', () => {
  const src = code('src/views/security/SecurityPolicies.vue')
  const template = src.slice(0, src.indexOf('<script setup'))
  assert.doesNotMatch(template, DIVIDER_ELEMENT, '分区之间不画分隔线')
  assert.doesNotMatch(template, /<el-divider\b/, '分区标题不使用分隔线式标题')
  assert.doesNotMatch(src, /\.cc-step \.dlg-region-divider/, 'CC 步骤不再有针对分隔线的样式')

  // 去线后 CC 步骤的五个分区标题齐全（防护模式 / 推荐配置 / 统计口径 / 触发条件 / 触发后动作）。
  const cc = codeSection('src/views/security/SecurityPolicies.vue', 'currentStep === WIZARD_STEP.CC', 'currentStep === WIZARD_STEP.STANDARD_HEADERS')
  for (const key of ['whenLabel', 'ccPresetSection', 'ccScopeSection', 'ccCondSection', 'actionLabel']) {
    assert.ok(cc.includes(`policies.human.${key}')`), `CC 步骤缺分区标题 ${key}`)
  }
  // 阶段 1 的区域控制仍是带标题的独立分区。
  const acl = codeSection('src/views/security/SecurityPolicies.vue', 'currentStep === WIZARD_STEP.IP_ACL', 'currentStep === WIZARD_STEP.CC')
  assert.ok(acl.includes(`policies.geo.divider')`), '区域控制缺分区标题')

  // 判别自检：带分隔线的旧模板必须被同一判据判红。
  const oldShape = '<DialogSectionHeader :title="t(\'x\')" />\n<div class="dlg-region-divider" role="separator" />\n<DialogSectionHeader :title="t(\'y\')" />'
  assert.match(oldShape, DIVIDER_ELEMENT)
})

test('DS-DG-19：分隔线样式单源保留给非向导弹框，向导专用的区域分隔线类已删除', () => {
  const css = code('src/styles/main.css')
  assert.match(css, /\.dlg-region-divider \{/, '弹框分区分隔线单源仍在（授权弹框使用）')
  assert.doesNotMatch(css, /\.settings-region-divider/, '向导与设置页专用的区域分隔线类不再定义')
})
