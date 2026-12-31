// 自定义规则条件「不匹配」（negate）开关契约钉：
//   - 后端条件模型带 negate（omitempty：存量规则缺键=false，渲染逐字节不变）；
//   - 规则编辑器每条条件行可勾选（EP 常驻标签开关，缺省关）；
//   - 条件摘要（chip 操作词与悬停整句同源 conditionOperatorText）标示取反；
//   - 面板条件类型透传 negate；词条 zh/en 成对。
// 判别自检：删掉开关 v-model 或 negateMark 组合 → 对应判据必红。
//
// 运行：cd web && node --test tests/customRuleNegate.spec.ts

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, openTags, repoCode, section } from './_helpers.ts'

const page = code('src/views/security/SecurityRules.vue')
const stages = code('src/utils/securityStages.ts')
const goModel = repoCode('internal/models/security.go')

test('后端条件模型带 negate（omitempty：存量渲染不变）', () => {
  assert.match(goModel, /Negate bool `json:"negate,omitempty"`/)
})

test('编辑器每条条件行带「条件取反」开关（缺省关、左侧单一固定标签，无两侧同词重复标签）', () => {
  assert.match(page, /v-model="cond\.negate"/, '开关必须绑定 cond.negate')
  assert.match(page, /<span class="negate-label">\{\{ t\('common\.app\.views\.secRules\.ruleDialog\.negateLabel'\) \}\}<\/span>\s*<el-switch v-model="cond\.negate" :aria-label="t\('common\.app\.views\.secRules\.ruleDialog\.negateLabel'\)" \/>/, '开关须为左置固定标签 + 纯开关')
  const switchTag = openTags(page, 'el-switch').find((tag) => tag.includes('v-model="cond.negate"')) ?? ''
  assert.doesNotMatch(switchTag, /active-text|inactive-text/, '开关不得再带 active-text/inactive-text 同词双标签（判别：恢复同词双标签此处判红）')
  // 条件类型带可选 negate；新建条件工厂不写 negate 键（缺省=关）
  assert.match(page, /ip_list_ids\?: number\[\]; negate\?: boolean \}/)
  assert.doesNotMatch(page, /negate: (false|true)/)
})

test('条件摘要标示取反（chip 操作词段与悬停整句同源）', () => {
  const fn = section(page, 'const conditionOperatorText', '\n}')
  assert.match(fn, /cond\.negate/, '取反判定必须在 conditionOperatorText 内')
  assert.match(fn, /ruleDialog\.negateMark/, '取反标记必须走词条')
  // chip 操作词段来自 conditionChipParts → conditionOperatorText，摘要整句共用
  assert.match(page, /operator: conditionOperatorText\(cond\)/)
  assert.match(page, /\$\{conditionOperatorText\(cond\)\}\$\{value\}/)
})

test('面板条件类型透传 negate（securityStages）', () => {
  assert.match(stages, /header_name\?: string; negate\?: boolean \}/)
})

test('策略测试面板逐条件展示取反标记（后端 negated → 复用 negateMark 词条）', () => {
  const dialog = code('src/views/security/SecurityTestDialog.vue')
  const goResult = repoCode('internal/services/security_test_site.go')
  // 模型字段 → 展示标记的链路逐环钉住：后端结果带 negated、面板类型透传、展示走词条
  assert.match(goResult, /Negated bool `json:"negated,omitempty"`/)
  assert.match(dialog, /interface ConditionRow \{ index: number; target: string; hit: boolean; negated\?: boolean \}/)
  assert.match(dialog, /c\.negated \? t\('common\.app\.views\.secRules\.ruleDialog\.negateMark'\) : ''/)
})

test('「不匹配」开关下方常驻说明（DS-NS + D-1：整行块内下置，占满控件列宽）', () => {
  // 存在性 + 位置：开关块与 UA 快捷标签/正则模板块同族（preset-section 整行块，
  // flex:1 1 100% + margin-top 4），FormNote 紧随开关，说明占满整行宽（≥240）。
  // 开关行必须是 flex 行类（pattern-input-row）：块流行盒的字形下伸会把 belowGap
  // 撑到 10.7（D-1 上限 10）；flex 行行高=开关实高，说明只剩 margin-top 4。
  assert.match(page, /<div class="preset-section">\s*<div class="pattern-input-row">\s*<span class="negate-label">[\s\S]*?<\/span>\s*<el-switch v-model="cond\.negate"/)
  assert.match(page, /<\/div>\s*<FormNote :text="t\('common\.app\.views\.secRules\.ruleDialog\.negateTip'\)" \/>/)
  const cell = page.slice(page.indexOf('<div class="preset-section">'), page.indexOf('negateTip') + 60)
  assert.doesNotMatch(cell, /v-if=/)
})

test('词条 zh/en 成对（negateLabel + negateMark + 双态 negateTip + 字段引用词条）', () => {
  const zh = code('src/locales/zh/views.ts')
  const en = code('src/locales/en/views.ts')
  assert.ok(zh.includes("'negateLabel': '条件取反'"), 'zh 缺 negateLabel 词条')
  assert.ok(zh.includes("'negateMark': '（不匹配）'"), 'zh 缺 negateMark 词条')
  assert.ok(en.includes("'negateLabel': 'Negate condition'"), 'en 缺 negateLabel 词条')
  assert.ok(en.includes("'negateMark': ' (negated)'"), 'en 缺 negateMark 词条')
  assert.ok(zh.includes("'valueSourceField': '引用字段'") && en.includes("'valueSourceField': 'Request field'"), '缺字段引用来源词条')
  assert.ok(zh.includes('refTargetRequestHost') && en.includes('refTargetRequestHost'), '缺引用字段选项词条')
  for (const k of ['valueSourceLabel', 'refHostOnlyLabel', 'fieldRefUsedTip', 'refTargetMethod', 'refTargetClientIp', 'refTargetUri', 'refTargetUserAgent']) {
    assert.ok(zh.includes(`'${k}':`) && en.includes(`'${k}':`), `缺词条 ${k}`)
  }
})
