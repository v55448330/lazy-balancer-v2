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
  assert.match(label, /height:\s*28px/, '标签固定 28px 行高，与 28px 输入框中线严格对齐不被下方 FormNote 拉偏')
  assert.match(line, /align-items:\s*flex-start/, '条件网格行顶对齐')
  const button = section(page, '.rule-condition-row .cond-remove-btn {', '}')
  assert.match(button, /margin:\s*0 0 0 auto/, '删除按钮在首行流内靠右（margin-left:auto）与输入框同行居中')
  assert.doesNotMatch(button, /position:\s*absolute/, '删除按钮不再脱离文档流')
  // 删除按钮模板位置在首行 .cond-grid-line 闭合之前
  const firstLineEnd = page.indexOf('<div v-if="!isSetConditionTarget(cond.target)" class="cond-grid-line">')
  const removeIdx = page.indexOf('class="cond-remove-btn"')
  assert.ok(removeIdx > 0 && removeIdx < firstLineEnd, '删除按钮须位于首行 cond-grid-line 内')
})
