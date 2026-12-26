// 强度弹框守卫（DS-SN-4）。
//
// 条款 → 断言映射：
//   DS-SN-4 五张档位卡横排、选档高亮     → test 1（v-for 档位卡 + active 绑定工作档）
//   DS-SN-4 参数对照表：行=参数、列=五档   → test 2（STRENGTH_PARAM_ROWS 6 行 +
//                                          列 v-for levels + 当前档整列高亮）
//   DS-SN-4 数值微调只出在当前档列        → test 3（isEditableRow 判别 + 其它列纯文本）
//   DS-SN-4 改任一项 → 自定义（基于 X 档）→ test 4（dialogTitle 双态）
//   DS-SN-4 已有微调切档先确认，确认=丢弃并整组回填 → test 5
//   词汇映射（DS-SN-9 面上）             → test 6（strengthCellText / 档名运行期）
//
// 每条带判别自检。
//
// 运行：cd web && node --test tests/securityScenariosStrength.spec.ts

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code } from './_helpers.ts'
import {
  STRENGTH_PARAM_ROWS,
  autobanProfileLabel,
  requestGroupsLabel,
  strengthCellState,
  strengthCellText,
  strengthLevelLabel,
  type StrengthParamRow,
} from '../src/views/security/scenarios/scenarioVocabulary.ts'
import type { SecurityScenarioStrengthLevel } from '../src/api/securityScenarios.ts'

const DIALOG = 'src/views/security/scenarios/ScenarioStrengthDialog.vue'

const row = (param: StrengthParamRow['param']): StrengthParamRow =>
  STRENGTH_PARAM_ROWS.find((entry) => entry.param === param) as StrengthParamRow

const standardLevel = {
  level: 'standard',
  waf_anomaly_threshold: 5,
  request_groups: 'all',
  autoban_enabled: true,
  autoban_profile: 'standard',
  cc_multiplier: 1,
  login_failures: 10,
  waiting_room_multiplier: 1,
}

test('DS-SN-4 五张档位卡横排，当前档高亮；标题随微调切换', () => {
  const dialog = code(DIALOG)
  assert.match(dialog, /<div class="strength-level-row">/)
  assert.match(dialog, /<button[\s\S]*?v-for="level in levels"[\s\S]*?:class="\{ active: level\.level === workLevel \}"/)
  assert.match(dialog, /class="strength-level-name">[\s\S]*?strengthLevelLabel\(level\.level\)/)
  // 判别自检：active 绑定缺失的合成卡行必须被同一判据判红
  const noActive = dialog.replace(':class="{ active: level.level === workLevel }"', '')
  assert.doesNotMatch(noActive, /:class="\{ active: level\.level === workLevel \}"/)
  // 标题：无微调显示档位名；有微调显示自定义（基于 X 档）
  assert.match(dialog, /<DialogHeader :icon="Odometer" :title="dialogTitle" tone="primary" \/>/)
  const titleBody = dialog.slice(dialog.indexOf('const dialogTitle'), dialog.indexOf('/** 行数据里当前基准档的参数原值'))
  assert.match(titleBody, /hasOverrides\.value/)
  assert.match(titleBody, /t\('app\.security\.scenarios\.strength\.customizedTitle', \{ level: strengthLevelLabel\(workLevel\.value\) \}\)/)
})

test('DS-SN-4 参数对照表：行 = 参数，列 = 五档，当前档整列高亮', () => {
  // 行单源：6 行（阈值/检测范围/自动封禁/CC 倍率/失败次数/名额倍率），
  // 其中 4 行可微调（overrideKey 非空），2 行只随档位变化。
  assert.equal(STRENGTH_PARAM_ROWS.length, 6)
  assert.deepEqual(
    STRENGTH_PARAM_ROWS.filter((entry) => entry.overrideKey !== null).map((entry) => entry.overrideKey),
    ['waf_anomaly_threshold', 'cc_multiplier', 'login_failures', 'waiting_room_multiplier'],
  )
  assert.deepEqual(
    STRENGTH_PARAM_ROWS.filter((entry) => entry.overrideKey === null).map((entry) => entry.param),
    ['requestGroups', 'autoban'],
  )
  const dialog = code(DIALOG)
  assert.match(dialog, /<el-table class="ds-table strength-param-table" :data="rows" stripe :cell-class-name="cellClass">/)
  assert.match(dialog, /<el-table-column\s+v-for="level in levels"\s+:key="level\.level"\s+:label="strengthLevelLabel\(level\.level\)"\s+:property="level\.level"\s+width="140"\s*>/)
  // 当前档列高亮：cellClass 按 column.property === workLevel 输出 is-current-level
  const cellClassBody = dialog.slice(dialog.indexOf('const cellClass'), dialog.indexOf('/** 点另一档'))
  assert.match(cellClassBody, /column\.property === workLevel\.value \? 'is-current-level' : ''/)
  assert.match(dialog, /\.strength-param-table :deep\(\.is-current-level\) \{ background: var\(--primary-bg\); \}/)
})

test('DS-SN-4 数值格绑定：每列取该档自己的值，微调只在当前档列', () => {
  const dialog = code(DIALOG)
  // 组件只消费纯函数 strengthCellState（cellOf），不再自算绑定值
  assert.match(dialog, /v-if="cellOf\(row as EditableRow, level\)\.editable"/)
  assert.match(dialog, /:model-value="cellOf\(row as EditableRow, level\)\.value"/)
  assert.match(dialog, /@update:model-value="setOverride\(row as EditableRow, level\.level, \$event\)"/)
  assert.match(dialog, /<span v-else[\s\S]*?\{\{ cellText\(row as EditableRow, level\) \}\}/)
  // 微调写 overrides：仅当前档列可写入；等于档位原值时撤销覆盖
  const overrideBody = dialog.slice(dialog.indexOf('const setOverride'), dialog.indexOf('const cellClass'))
  assert.match(overrideBody, /columnLevel !== workLevel\.value/) 
  assert.match(overrideBody, /workOverrides\.value\[row\.overrideKey\] = value/)
  assert.match(overrideBody, /delete workOverrides\.value\[row\.overrideKey\]/)
  // 行数据不得再携带「当前档」标记（历史缺陷：五列全命中当前档分支）
  assert.doesNotMatch(dialog, /level: workLevel\.value/)
})

test('strengthCellState 逐格取值（五档 × 四个可数值参数，行为钉）', () => {
  const levels: Partial<SecurityScenarioStrengthLevel>[] = [
    { level: 'relaxed', waf_anomaly_threshold: 15, cc_multiplier: 2, login_failures: 20, waiting_room_multiplier: 2 },
    { level: 'lenient', waf_anomaly_threshold: 10, cc_multiplier: 1.5, login_failures: 15, waiting_room_multiplier: 1.5 },
    { level: 'standard', waf_anomaly_threshold: 5, cc_multiplier: 1, login_failures: 10, waiting_room_multiplier: 1 },
    { level: 'strict', waf_anomaly_threshold: 3, cc_multiplier: 0.75, login_failures: 8, waiting_room_multiplier: 0.75 },
    { level: 'tightest', waf_anomaly_threshold: 1, cc_multiplier: 0.5, login_failures: 5, waiting_room_multiplier: 0.5 },
  ]
  const numericRows = STRENGTH_PARAM_ROWS.filter((entry) => entry.overrideKey !== null)
  assert.equal(numericRows.length, 4)
  // 无微调：每格 = 该档基准值；只有当前档列可编辑
  for (const row of numericRows) {
    const key = row.overrideKey as keyof SecurityScenarioStrengthLevel
    for (const columnLevel of levels) {
      const cell = strengthCellState(row, columnLevel, 'standard', {})
      assert.equal(cell.value, columnLevel[key], `${columnLevel.level}/${row.overrideKey} 应显示 ${String(columnLevel[key])}`)
      assert.equal(cell.editable, columnLevel.level === 'standard')
      assert.equal(cell.overridden, false)
    }
  }
  // 当前档有微调：只有当前档列显示微调值；其余列仍是各自基准值
  const wafRow = numericRows.find((entry) => entry.overrideKey === 'waf_anomaly_threshold') as StrengthParamRow
  const overrides = { waf_anomaly_threshold: 7 }
  assert.deepEqual(strengthCellState(wafRow, levels[2]!, 'standard', overrides), { value: 7, editable: true, overridden: true })
  assert.equal(strengthCellState(wafRow, levels[3]!, 'standard', overrides).value, 3)
  assert.equal(strengthCellState(wafRow, levels[3]!, 'standard', overrides).editable, false)
  assert.equal(strengthCellState(wafRow, levels[0]!, 'standard', overrides).value, 15)
  // 非当前档有微调也不显示（微调只属于工作档）
  assert.equal(strengthCellState(wafRow, levels[0]!, 'strict', overrides).value, 15)
  // 不可数值行永不编辑
  const groupsRow = STRENGTH_PARAM_ROWS.find((entry) => entry.overrideKey === null) as StrengthParamRow
  assert.equal(strengthCellState(groupsRow, levels[2]!, 'standard', overrides).editable, false)
})

test('DS-SN-4 已有微调时切档先经确认：确认 = 丢弃微调并切档', () => {
  const dialog = code(DIALOG)
  const chooseBody = dialog.slice(dialog.indexOf('const chooseLevel'), dialog.indexOf('const confirmStrength'))
  assert.match(chooseBody, /if \(hasOverrides\.value\) \{/)
  assert.match(chooseBody, /await ElMessageBox\.confirm\(/)
  assert.match(chooseBody, /workLevel\.value = level/)
  assert.match(chooseBody, /workOverrides\.value = \{\}/, '切档整组回填并清除微调')
  // 取消不切档
  assert.match(chooseBody, /catch \{\s*return\s*\}/)
  // 判别自检：无确认直接切档的合成实现必须被同一判据判红
  const noConfirm = chooseBody.replace(/if \(hasOverrides\.value\) \{[\s\S]*?\n  \}\n/, '')
  assert.doesNotMatch(noConfirm, /await ElMessageBox\.confirm\(/)
})

test('确定写回档位与微调并关闭弹框', () => {
  const dialog = code(DIALOG)
  const confirmBody = dialog.slice(dialog.indexOf('const confirmStrength'), dialog.indexOf('</script>'))
  assert.match(confirmBody, /emit\('save', workLevel\.value, \{ \.\.\.workOverrides\.value \}\)/)
  assert.match(confirmBody, /emit\('update:visible', false\)/)
  // 页面接住 save 后只写本地意图
  const page = code('src/views/security/SecurityScenarios.vue')
  const applyBody = page.slice(page.indexOf('const applyStrength'), page.indexOf('const setSiteScale'))
  assert.match(applyBody, /intent\.value\.strength = level/)
  assert.match(applyBody, /intent\.value\.strength_overrides = \{ \.\.\.overrides \}/)
})

test('对照表单元格文本与档名词表（DS-SN-9 映射面）', () => {
  // 数值倍率带 × 前缀；阈值裸数值
  assert.equal(strengthCellText(row('ccMultiplier'), standardLevel), '×1')
  assert.equal(strengthCellText(row('wafThreshold'), standardLevel), '5')
  assert.equal(strengthCellText(row('requestGroups'), standardLevel), '全部规则组')
  assert.equal(strengthCellText(row('autoban'), standardLevel), '标准')
  const relaxedLevel = { ...standardLevel, level: 'relaxed', autoban_enabled: false, autoban_profile: '', request_groups: 'injection_and_rce', cc_multiplier: 2, waf_anomaly_threshold: 15 }
  assert.equal(strengthCellText(row('autoban'), relaxedLevel), '关闭')
  assert.equal(strengthCellText(row('requestGroups'), relaxedLevel), '注入与命令执行类')
  assert.equal(strengthCellText(row('ccMultiplier'), relaxedLevel), '×2')
  // 未知档键回落显示标识本身（DS-SN-9），不报错不空白
  assert.equal(strengthLevelLabel('mystery'), 'mystery')
  assert.equal(requestGroupsLabel('future_groups'), 'future_groups')
  assert.equal(autobanProfileLabel(true, 'future'), 'future')
  // 判别自检：同一行数据换参数必须得到不同文本（映射真的按行判别）
  assert.notEqual(strengthCellText(row('ccMultiplier'), standardLevel), strengthCellText(row('wafThreshold'), standardLevel))
})
