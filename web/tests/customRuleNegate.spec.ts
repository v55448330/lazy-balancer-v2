// 自定义规则否定判定契约钉（DS-SN-49 二次裁定：并入判定动作下拉，不单设取反开关行）：
//   - 后端条件模型带 negate（omitempty：存量规则缺键=false，渲染逐字节不变）；
//   - 运算符下拉成对提供「包含/不包含、完全匹配/不等于、前缀匹配/非前缀匹配、正则匹配/正则不匹配」，
//     UI 编码 not:<op> 映射回 cond.operator + cond.negate，无独立取反开关行；
//   - 条件摘要（chip 操作词与悬停整句同源 conditionOperatorText）显示否定运算符词而非拼接「（不匹配）」；
//   - 条件行按固定标签列网格对齐（DS-SN-49 对齐条款）；面板条件类型透传 negate；词条 zh/en 成对。
// 判别自检：删掉 not:contains 选项、恢复独立开关行或把摘要改回拼接 negateMark → 对应判据必红。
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

test('运算符下拉提供否定项且不单设取反开关行（DS-SN-49 二次裁定）', () => {
  assert.doesNotMatch(page, /v-model="cond\.negate"/, '不得再渲染独立取反开关（判别：恢复开关 v-model 此处判红）')
  assert.doesNotMatch(page, /class="negate-label"/, '不得残留独立取反标签行')
  for (const val of ['not:contains', 'not:equals', 'not:starts_with', 'not:regex']) {
    const opt = openTags(page, 'el-option').find((tag) => tag.includes(`value="${val}"`)) ?? ''
    assert.ok(opt, `运算符下拉必须含否定选项 value="${val}"（判别：删掉该项此处判红）`)
    assert.ok(opt.includes('!isSetConditionTarget(cond.target)'), '否定运算符只对非集合目标展示')
  }
  // 集合目标只保留 in / not_in 两项且非引用字段模式
  const inOpt = openTags(page, 'el-option').find((tag) => tag.includes('value="in"')) ?? ''
  assert.ok(inOpt.includes('isSetConditionTarget(cond.target)') && inOpt.includes('!cond.ref_target'))
  // 下拉通过 operatorChoiceValue 编码、setConditionOperatorChoice 解码回 operator + negate
  assert.match(page, /:model-value="operatorChoiceValue\(cond\)"[\s\S]*?@update:model-value="setConditionOperatorChoice\(cond, \$event\)"/)
  const setter = section(page, 'const setConditionOperatorChoice', '\n}')
  assert.match(setter, /s\.startsWith\('not:'\)/)
  assert.match(setter, /cond\.operator = s\.slice\(4\)/)
  assert.match(setter, /cond\.negate = true/)
  assert.match(setter, /cond\.negate = false/)
  // 条件类型带可选 negate；新建条件工厂不写 negate 键（缺省=关）
  assert.match(page, /ip_list_ids\?: number\[\]; negate\?: boolean \}/)
  assert.doesNotMatch(page, /negate: (false|true)/)
})

test('条件摘要直接显示否定运算符词（不拼「（不匹配）」后缀）', () => {
  const fn = section(page, 'const conditionOperatorText', 'const operatorChoiceValue = ')
  assert.match(fn, /NEGATED_OPERATOR_LABEL_KEYS/, '取反摘要必须查否定运算符词条表')
  assert.match(fn, /opNotIn/, '集合属于取反显示「不属于」')
  assert.doesNotMatch(fn.slice(0, fn.indexOf('if (!cond.negate) return label')), /negateMark/, '常见运算符取反分支不得走 negateMark 拼接')
  assert.match(page, /operator: conditionOperatorText\(cond\)/)
  assert.match(page, /\$\{conditionOperatorText\(cond\)\}\$\{value\}/)
})

test('条件行使用固定标签列网格对齐，各控件列左缘一致（请求头/头名/匹配值不再错列）', () => {
  const row = section(page, '<div v-for="(cond, idx) in ruleForm.conditions"', 'class="add-condition-row"')
  assert.ok(row.includes('class="cond-grid-line"'), '条件行须使用 cond-grid-line 网格行')
  assert.ok(row.includes('class="cond-line-label"'), '须有固定宽度 cond-line-label')
  assert.ok(row.includes('class="header-name-input"'), 'headers 头名输入框保留语义锚')
  // 头名输入框与目标/运算符下拉在同一首行网格内（不再掉到来源子块后面单独错列）
  const firstLine = section(row, '<div class="cond-grid-line">', 'class="cond-value-group"')
  assert.ok(firstLine.includes('cond-target-select') && firstLine.includes('cond-op-select') && firstLine.includes('header-name-input'), '目标、运算符与头名输入框必须在同一行网格内（判别：把 header-name-input 移出首行此处判红）')
  const rowCss = section(page, '.rule-condition-row {', '}\n')
  assert.match(rowCss, /flex-direction:\s*column/, '条件卡片须纵向堆叠而非 flex-wrap 混排（判别：改回 wrap 此处判红）')
  assert.doesNotMatch(rowCss, /flex-wrap:\s*wrap/)
})

test('条件行标签 28px 顶对齐、「仅主机」常规字重与弹框内部滚动条右轨道留白守卫', () => {
  const labelCss = section(page, '.cond-line-label {', '}')
  assert.match(labelCss, /height:\s*28px;\s*font-size:\s*var\(--fs-body\);\s*color:\s*var\(--text-regular\);\s*line-height:\s*28px/, '标签高与行高固定 28px，不被 FormNote 撑偏（判别：改回 var(--btn-h-sm) 此处判红）')
  assert.match(page, /ref-host-only-check[^>]*font-weight:\s*400|\.ref-host-only-check\s*\{[^}]*font-weight:\s*400/, '仅主机 checkbox 显式覆盖 EP 默认 500 字重为 400')
  const hostCss = section(page, '.cond-value-group .ref-host-only-check {', '}')
  assert.match(hostCss, /font-weight:\s*400/, '仅主机去异常加粗')
  const css = code('src/styles/main.css')
  assert.match(css, /body \.el-dialog \.el-dialog__body \.scenario-settings-scroll,[\s\S]*?\{\s*padding-right:\s*16px/, '弹框内部限高滚动容器须预留 16px（令牌尺）右侧滚动轨道留白')
})

test('前端保存门与后端同口径：字段引用条件允许空 pattern', () => {
  const save = section(page, 'const saveCustomRule = async', 'const deletingCustomRuleId')
  assert.match(save, /!cond\.ref_target && !cond\.pattern\.trim\(\)/, '保存门须对 ref_target 非空条件放行空 pattern（判别：去掉 !cond.ref_target 此处判红）')
})

test('面板条件类型透传 negate（securityStages）', () => {
  assert.match(stages, /header_name\?: string; negate\?: boolean \}/)
})

test('策略测试面板逐条件展示取反标记（后端 negated → 复用 negateMark 词条）', () => {
  const dialog = code('src/views/security/SecurityTestDialog.vue')
  const goResult = repoCode('internal/services/security_test_site.go')
  assert.match(goResult, /Negated bool `json:"negated,omitempty"`/)
  assert.match(dialog, /interface ConditionRow \{ index: number; target: string; hit: boolean; negated\?: boolean \}/)
  assert.match(dialog, /c\.negated \? t\('common\.app\.views\.secRules\.ruleDialog\.negateMark'\) : ''/)
})

test('词条 zh/en 成对（四个否定运算符 + 网格标签 + negateMark + 字段引用词条）', () => {
  const zh = code('src/locales/zh/views.ts')
  const en = code('src/locales/en/views.ts')
  assert.ok(zh.includes("'negateMark': '（不匹配）'"), 'zh 保留测试面板共用 negateMark 词条')
  assert.ok(en.includes("'negateMark': ' (negated)'"), 'en 保留测试面板共用 negateMark 词条')
  for (const [k, zv, ev] of [
    ['opNotContains', '不包含', 'Does not contain'],
    ['opNotEquals', '不等于', 'Does not equal'],
    ['opNotStartsWith', '非前缀匹配', 'Does not start with'],
    ['opNotRegex', '正则不匹配', 'Regex does not match'],
    ['matchTargetLabel', '匹配条件', 'Match rule'],
    ['matchValueLabel', '匹配值', 'Value'],
  ] as const) {
    assert.ok(zh.includes(`'${k}': '${zv}'`), `zh 缺词条 ${k}`)
    assert.ok(en.includes(`'${k}': '${ev}'`), `en 缺词条 ${k}`)
  }
  assert.ok(zh.includes("'valueSourceField': '引用字段'") && en.includes("'valueSourceField': 'Request field'"), '缺字段引用来源词条')
  assert.ok(zh.includes('refTargetRequestHost') && en.includes('refTargetRequestHost'), '缺引用字段选项词条')
  for (const k of ['valueSourceLabel', 'refHostOnlyLabel', 'fieldRefUsedTip', 'refTargetMethod', 'refTargetClientIp', 'refTargetUri', 'refTargetUserAgent']) {
    assert.ok(zh.includes(`'${k}':`) && en.includes(`'${k}':`), `缺词条 ${k}`)
  }
})
