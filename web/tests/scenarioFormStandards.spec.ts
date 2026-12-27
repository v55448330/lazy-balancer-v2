// 场景防护表单标准守卫（条款+守卫成对：DS-FM-7 单位进说明；DS-DG-22 弹框禁阴影卡片）。
//
// 裁定 → 断言映射（2026-12-28）：
//   表单标签不带单位括号，单位写在字段说明里 → test 1（zh 词条场景设置标签 + 响应安全头标签扫描）
//   弹框内容不用带阴影的背景卡片包装         → test 2（scenarios 弹框组件源码负断言）
//
// 每条带判别自检。
//
// 运行：cd web && node --test tests/scenarioFormStandards.spec.ts

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code } from './_helpers.ts'

const ZH = 'src/locales/zh/security.ts'
const SCENARIOS_DIR = 'src/views/security/scenarios'

// 判别自检夹具：含单位括号的合成标签必须被同一判据判红。
const UNIT_RE = /（(?:秒|分钟|小时|天|次|条|个|毫秒|%)）/

test('DS-FM-7 表单标签不带单位括号，单位写在字段说明里（含判别自检）', () => {
  const zh = code(ZH)
  // 判别自检：判据本身必须能命中单位括号（否则守卫恒绿=无效）。
  assert.ok(UNIT_RE.test('有效时长（秒）'), '判据自检：单位括号正则失效')

  // 场景设置标签命名空间（settings.label.*）逐值扫描。
  const labelBlock = zh.slice(zh.indexOf('"label": {'), zh.indexOf('"inheritBlockPage"'))
  const labels = [...labelBlock.matchAll(/"([a-z_]+)":\s*"([^"]+)"/g)]
  assert.ok(labels.length >= 10, `场景设置标签词条应有十项以上，实得 ${labels.length}`)
  for (const [, key, value] of labels) {
    assert.doesNotMatch(value, UNIT_RE, `设置标签 ${key} 带单位括号：${value}（单位应写在 note 里）`)
  }

  // 响应安全头标签（与策略页共享命名空间）抽钉：有效时长不带单位、单位在 note。
  assert.doesNotMatch(zh, /"hstsMaxAge": "[^"]*（[^"]*）/)
  assert.match(zh, /hstsMaxAgeNote": "单位为秒。/)
})

test('DS-DG-22 弹框内容不用带阴影的背景卡片包装（含判别自检）', () => {
  // 判别自检：el-card 形状识别必须可命中（页面卡片 ScenarioCard 就在用）。
  assert.ok(code(`${SCENARIOS_DIR}/ScenarioCard.vue`).includes('<el-card'), '判据自检：el-card 识别失效')

  const dialogFiles = [
    'ScenarioSettingsDialog.vue',
    'ScenarioApplyDialog.vue',
    'ScenarioRulePacksDialog.vue',
    'ScenarioRulesDialog.vue',
    'ScenarioSiteBindingDialog.vue',
    'ScenarioSiteConfigDialog.vue',
  ]
  for (const file of dialogFiles) {
    const src = code(`${SCENARIOS_DIR}/${file}`)
    assert.doesNotMatch(src, /<el-card\b/, `${file} 弹框内出现 el-card（阴影背景卡片）`)
    assert.doesNotMatch(src, /shadow="(?:always|hover)"/, `${file} 弹框内出现阴影属性`)
  }
  // 站点表在生效站点弹框内渲染，同样不吃卡片包装。
  const sitesTable = code(`${SCENARIOS_DIR}/ScenarioSitesTable.vue`)
  assert.doesNotMatch(sitesTable, /<el-card\b/)
})
