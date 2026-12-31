import { test } from 'node:test'
import assert from 'node:assert/strict'
import { code, section } from './_helpers.ts'

test('自定义规则条件行各列与首行输入对齐（固定标签列网格纵向对齐，不再错列悬空）', () => {
  const page = code('src/views/security/SecurityRules.vue')
  const row = section(page, '.rule-condition-row {', '}')
  assert.match(row, /flex-direction:\s*column/, '条件卡片须纵向堆叠而非横向混排')
  const line = section(page, '.cond-grid-line {', '}')
  assert.match(line, /display:\s*flex/, '网格行须为 flex 行')
  const label = section(page, '.cond-line-label {', '}')
  assert.match(label, /width:\s*88px/, '统一标签列宽使各首控件左缘严格对齐')
  const button = section(page, '.rule-condition-row .cond-remove-btn {', '}')
  assert.match(button, /position:\s*absolute/, '删除按钮绝对定位于右上角不挤占条件行')
})
