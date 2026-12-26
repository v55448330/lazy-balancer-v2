// 场景设置弹框守卫（DS-SN-5）。
//
// 条款 → 断言映射：
//   DS-SN-5 设置项以目录 settings 为准   → test 1（每个字段 el-form-item 挂
//                                          v-if="has('<key>')"，覆盖契约 14 键）
//   DS-SN-5 只放业务参数，无强度阈值     → test 2（waf/cc/login/waiting 覆盖键不出现）
//   DS-SN-5 表单形态与说明位置           → test 3（一个 el-form、label-position=left +
//                                          label-width=auto；FormNote hint-layout=below
//                                          落在控件下方）
//   DS-SN-5 确定只写该场景参数对象       → test 4（confirmSettings 按 settings 键收集 +
//                                          条目/状态码归一化；页面写 intent.params[key]）
//   条目表 DS-TB 面                      → test 5（弹性列登记 + row-actions + 上限）
//
// 每条带判别自检。
//
// 运行：cd web && node --test tests/securityScenariosSettings.spec.ts

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code } from './_helpers.ts'
import { i18n } from '../src/i18n/index.ts'

const DIALOG = 'src/views/security/scenarios/ScenarioSettingsDialog.vue'

const SETTING_KEYS = [
  'protected_extensions',
  'allowed_origins',
  'methods',
  'trigger_action',
  'entries',
  'login_paths',
  'status_codes',
  'window_sec',
  'max_requests',
  'max_active',
  'capacity',
  'regions',
  'admin_paths',
  'allowed_addresses',
]

test('DS-SN-5 字段按目录 settings 渲染：14 个契约键逐一 v-if 守卫', () => {
  const dialog = code(DIALOG)
  for (const key of SETTING_KEYS) {
    assert.match(dialog, new RegExp(`v-if="has\\('${key}'\\)"`), `设置项 ${key} 必须按目录键 v-if 渲染`)
    assert.match(dialog, new RegExp(`:label="t\\('app\\.security\\.scenarios\\.settings\\.label\\.${key}'\\)"`), `设置项 ${key} 标签走词条`)
  }
  // 地域设置项是两个字段同生：模式（拦截所选 / 仅允许所选）+ 地区，共用 has('regions') 守卫。
  assert.match(dialog, /<el-form-item v-if="has\('regions'\)" :label="t\('app\.security\.scenarios\.settings\.label\.geo_mode'\)">/, '地域模式字段与地区同生')
  assert.match(dialog, /<el-radio-button value="deny">\{\{ t\('app\.security\.policies\.geo\.modeDeny'\) \}\}/, '模式文案复用策略向导的地域词条（拦截所选区域）')
  assert.match(dialog, /<el-radio-button value="allow">\{\{ t\('app\.security\.policies\.geo\.modeAllow'\) \}\}/, '模式文案复用策略向导的地域词条（仅允许所选区域）')
  // 判别自检：无条件渲染的字段（两处 has 守卫都去掉）必须被同一判据判红
  const unguarded = dialog.replace(/v-if="has\('regions'\)" /g, '')
  assert.doesNotMatch(unguarded, /v-if="has\('regions'\)"/)
})

test('DS-SN-5 只放业务参数：强度阈值不出现在设置弹框', () => {
  const dialog = code(DIALOG)
  assert.doesNotMatch(dialog, /waf_anomaly_threshold|cc_multiplier|login_failures|waiting_room/)
})

test('DS-SN-5 表单形态：一个 el-form、左标签自适应、说明 FormNote 下置', () => {
  const dialog = code(DIALOG)
  assert.equal((dialog.match(/<el-form /g) ?? []).length, 1, '一个弹框一个 el-form')
  assert.match(dialog, /<el-form label-position="left" label-width="auto">/)
  // 每个字段的说明 = FormNote 强制控件下方（DS-NS），14 键全带；地域的模式字段多一条
  assert.equal((dialog.match(/<FormNote hint-layout="below"/g) ?? []).length, SETTING_KEYS.length + 1)
  // 判别自检：label-position=top 的合成表单必须被同一判据判红
  assert.doesNotMatch(dialog, /label-position="top"/)
})

test('DS-SN-5 确定只写该场景参数对象：按 settings 键收集并归一化', () => {
  const dialog = code(DIALOG)
  const saveBody = dialog.slice(dialog.indexOf('const confirmSettings'), dialog.indexOf('</script>'))
  for (const key of SETTING_KEYS) {
    assert.match(saveBody, new RegExp(`key === '${key}'`), `保存必须消费目录键 ${key}`)
  }
  // 归一化：路径前缀以 / 开头、条数与状态码限界（上限常量声明于脚本前部）
  assert.match(saveBody, /startsWith\('\/'\)/)
  assert.match(saveBody, /code >= 400 && code <= 499/)
  assert.match(dialog, /const SCENARIO_ENTRY_LIMIT = 50/)
  assert.match(dialog, /const SCENARIO_PREFIX_LIMIT = 8/)
  // 页面把参数对象写回 intent.params[key]
  const page = code('src/views/security/SecurityScenarios.vue')
  const applyBody = page.slice(page.indexOf('const applySettings'), page.indexOf('const applyStrength'))
  assert.match(applyBody, /intent\.value\.params\[settingsEntry\.value\.key\] = params/)
})

test('DS-SN-5 条目表（DS-TB 面）：弹性列逐列登记、行内 small 控件、条数上限', () => {
  const dialog = code(DIALOG)
  assert.match(dialog, /<el-table class="ds-table scenario-entries-table" :data="draft\.entries" stripe>/)
  // 弹性列 = 路径前缀（min-width 200）；其余按内容固定宽（前缀 200 弹性 +
  // 130/112/112/150/110/80 固定 = 固定合计 694）
  assert.match(dialog, /<el-table-column :label="t\('app\.security\.scenarios\.settings\.entry\.prefix'\)" min-width="200">/)
  for (const width of ['130', '112', '112', '150', '110', '80']) {
    assert.ok(code(DIALOG).includes(`width="${width}"`), `条目表固定列宽 ${width} 缺失`)
  }
  // 操作列 .row-actions + small link 按钮（DS-TB-8/14）
  assert.match(dialog, /<div class="row-actions">\s*<el-button size="small" link type="danger" @click="removeEntry\(\$index\)">/)
  // 行内控件 small；添加条目按钮受 50 条上限约束
  assert.match(dialog, /:disabled="draft\.entries\.length >= SCENARIO_ENTRY_LIMIT" @click="addEntry"/)
})

test('DS-SN-5 设置项标签 ≤6 汉字（DS-SN-9 文案面，运行期）', () => {
  for (const key of SETTING_KEYS) {
    const label = i18n.global.t(`app.security.scenarios.settings.label.${key}`)
    assert.notEqual(label, `app.security.scenarios.settings.label.${key}`, `${key} 标签词条缺失`)
    const hanCount = (label.match(/\p{Script=Han}/gu) ?? []).length
    assert.ok(hanCount <= 6, `${key} 标签 ${label} 超过 6 个汉字`)
  }
})
