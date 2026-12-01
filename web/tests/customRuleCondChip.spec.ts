// 自定义规则表条件 chip 契约钉（2026-12-01 用户裁定）：
//   A. chip 单行不折行：此前 CSS 允许 chip 内换行（长正则年代的口径，摘要已不带正则），
//      「请求头 Content-Encoding 包含」会撑成两行的方框。改为 nowrap + 省略号，全文在悬停气泡。
//   B. 请求头条件不在 chip 里显示具体头名（头名与匹配内容仍在悬停气泡：conditionSummary 带
//      头名的整句由 securityRuleHeaderName.spec 钉住，本文件只钉 chip 不带头名）。
//   C. 目标与操作两段分开呈现：分隔符「›」+ 操作词着色（目标灰字、操作词用标签主色）。
//   判别自检：chip 改回 conditionSummary 整串 → 判据必红。
//
// 运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, cssDeclarations, elementSlice, openTags, section } from './_helpers.ts'

const page = code('src/views/security/SecurityRules.vue')
const mainCss = code('src/styles/main.css')

const chipSlice = (text: string): string => {
  const tag = openTags(text, 'StatusTag').find((t) => t.includes('class="cond-chip"'))
  assert.ok(tag, '找不到 cond-chip StatusTag')
  return elementSlice(text, text.indexOf(tag), 'StatusTag')
}

test('chip 两段式：目标 / 分隔符「›」/ 操作词（C）', () => {
  const chip = chipSlice(page)
  assert.match(chip, /class="cond-target"[\s\S]*\{\{ conditionChipParts\(([^)]*)\)\.target \}\}/, '目标段必须来自 conditionChipParts')
  assert.match(chip, /class="cond-sep"[^>]*>›</, '分隔符「›」')
  assert.match(chip, /class="cond-op"[\s\S]*\{\{ conditionChipParts\(([^)]*)\)\.operator \}\}/, '操作词段必须来自 conditionChipParts')
  // 判别自检：改回整串摘要 → 判据必红
  const mutated = page.replace(/class="cond-target"[\s\S]*?class="cond-op"[\s\S]*?<\/span>/, '<span class="cond-target">{{ conditionSummary(row.conditions[0]) }}</span>')
  assert.notEqual(mutated, page, '变异未生效')
  assert.doesNotMatch(chipSlice(mutated), /class="cond-sep"[^>]*>›</)
})

test('chip 不带具体头名：conditionChipParts 实现不读 header_name（B）', () => {
  const parts = section(page, 'const conditionChipParts = (cond: CustomRuleCondition)', '\n}')
  assert.ok(parts, '缺少 conditionChipParts')
  assert.doesNotMatch(parts, /header_name/)
  // 共用查表仍过 hasOwn（vocabularyProtoKeys 口径）
  assert.match(page, /hasOwn\(CONDITION_TARGET_LABEL_KEYS, cond\.target\)/)
  assert.match(page, /hasOwn\(CONDITION_OPERATOR_LABEL_KEYS, cond\.operator\)/)
  // 带头名的整句摘要仍只服务悬停气泡
  assert.match(page, /\{\{ conditionSummary\(cond\) \}\}：\{\{ cond\.pattern \}\}/)
})

test('chip 单行：nowrap + 省略号，不再 anywhere 换行（A）', () => {
  const decls = cssDeclarations(mainCss, '.cond-chip .el-tag__content')
  assert.equal(decls.get('white-space'), 'nowrap')
  assert.equal(decls.get('overflow'), 'hidden')
  assert.equal(decls.get('text-overflow'), 'ellipsis')
  assert.equal(decls.get('overflow-wrap'), undefined, 'anywhere 换行已退役')
  assert.equal(decls.get('word-break'), undefined, 'break-word 已退役')
})

test('目标与操作词颜色可区分（C）', () => {
  const target = cssDeclarations(mainCss, '.cond-chip .cond-target').get('color')
  const op = cssDeclarations(mainCss, '.cond-chip .cond-op').get('color')
  assert.ok(target && op, '两段都必须显式声明 color')
  assert.notEqual(target, op, `目标色 ${target} 与操作词色 ${op} 相同——只剩分隔符没有颜色区分`)
})
