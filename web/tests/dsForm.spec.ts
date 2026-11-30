// 表单与输入控件守卫（DESIGN_SPEC §27 / 设计系统 v1.1 §2.4、§2.7，B3 批）。
//
// 条款 → 断言映射：
//   DS-IN-1 输入壳高 28               → test 2（main.css 28px 契约 + 组件禁写其它高度）
//   DS-IN-2 宽度只有 160/320/满宽      → test 1（控件内联 width ∈ {160,320}/100%/var 令牌）
//   DS-IN-11 独占一行的输入类控件不写内联宽度 → test 1b（全局规则撑满控件列，§27.35）
//   DS-IN-12 标签左对齐 + 控件撑满     → test 1c（main.css 规则钉；页面卡片封顶 480）
//   DS-IN-6 文本域 rows 3–6            → test 3
//   DS-IN-2 标签宽两档 112/144        → test 4（禁 $flw 运行时加宽；无 auto/第三档）
//   DS-NT-1 说明只经 FormNote          → test 5（legacy form-tip-* = 0）
//
// 运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, cssDeclarations, source, webFiles } from './_helpers.ts'

const VUE = webFiles('src', ['.vue'])
const CONTROLS = ['el-input', 'el-input-number', 'el-select', 'el-date-picker', 'el-time-picker', 'el-autocomplete']
const openTagOf = (text: string, tag: string): string[] =>
  [...text.matchAll(new RegExp(`<${tag}(?=[\\s/>])(?:[^>"']|"[^"]*"|'[^']*')*>`, 'g'))].map((m) => m[0])

/** 控件内联宽度档违规（判据单源：自检与全仓断言共用）。 */
const widthTierViolations = (text: string): string[] => {
  const bad: string[] = []
  for (const tag of CONTROLS.flatMap((tagName) => openTagOf(text, tagName))) {
    const style = /\sstyle="([^"]*)"/.exec(tag)?.[1]
    if (!style) continue
    for (const m of style.matchAll(/width\s*:\s*([^;]+)/g)) {
      const value = m[1].trim()
      if (['160px', '320px', '100%'].includes(value)) continue
      if (/^var\(--form-control-w-(short|mid)\)$/.test(value)) continue
      // 筛选工具栏统一宽（DS-FT：值 = 160，与短档同值）——令牌消费不算越档。
      if (value === 'var(--filter-w)') continue
      bad.push(`width: ${value}`)
    }
  }
  return bad
}

test('DS-IN-2：控件内联宽度只允许 160 / 320 / 满宽（或等值令牌）', () => {
  assert.deepEqual(widthTierViolations('<el-input style="width: 120px" />'), ['width: 120px'])
  assert.deepEqual(widthTierViolations('<el-select style="width: 320px;" />'), [])
  assert.deepEqual(widthTierViolations('<el-input style="width: 100%" />'), [])
  assert.deepEqual(widthTierViolations('<el-input style="width: var(--filter-w)" />'), [])
  const bad = VUE.flatMap((f) => widthTierViolations(code(f)).map((v) => `${f}: ${v}`))
  assert.deepEqual(bad, [], `输入宽度只有短 160 / 中 320 / 满宽三档：\n${bad.join('\n')}`)
})

/** §27.35：独占一行的输入类控件（该字段只有它一个控件，其后只允许说明）不得再写内联宽度。 */
const INPUT_LIKE = ['el-input', 'el-select', 'el-date-picker', 'el-time-picker', 'el-time-select', 'el-cascader', 'el-tree-select', 'el-autocomplete']
const FORM_CONTROLS = new Set([...INPUT_LIKE, 'el-input-number', 'el-switch', 'el-radio-group', 'el-radio', 'el-radio-button', 'el-checkbox-group', 'el-checkbox', 'el-button', 'el-upload'])
const loneControlWidthViolations = (text: string): string[] => {
  const bad: string[] = []
  for (const item of text.matchAll(/<el-form-item\b[^>]*>([\s\S]*?)<\/el-form-item>/g)) {
    const body = item[1]
    if (/<el-form-item\b/.test(body)) continue // 嵌套字段壳交给内层
    const tags = [...body.matchAll(/<(el-[a-z-]+|input|AccessibleLink|el-link)\b([^>]*?)>/g)]
      .filter((m) => !(m[1] === 'input' && /display:\s*none/.test(m[2])))
    const controls = tags.filter((m) => m[1] === 'input' || FORM_CONTROLS.has(m[1]))
    if (controls.length !== 1 || tags.length !== 1) continue // 复合行（控件 + 按钮/链接）保留紧凑宽度
    const [only] = controls as RegExpMatchArray[]
    if (!INPUT_LIKE.includes(only[1]!)) continue // 数字输入保留 160
    const style = /\sstyle="([^"]*)"/.exec(only[2] ?? '')?.[1]
    if (style && /width\s*:/.test(style)) bad.push(`<${only[1]} style="${style}">`)
  }
  return bad
}

test('DS-IN-11：独占一行的输入类控件不写内联宽度（全局规则撑满控件列）', () => {
  assert.deepEqual(loneControlWidthViolations('<el-form-item><el-input style="width: 320px" /></el-form-item>'), ['<el-input style="width: 320px">'])
  assert.deepEqual(loneControlWidthViolations('<el-form-item><el-select style="width: 160px" /><el-button>x</el-button></el-form-item>'), [])
  assert.deepEqual(loneControlWidthViolations('<el-form-item><el-input-number style="width: 160px" /></el-form-item>'), [])
  assert.deepEqual(loneControlWidthViolations('<el-form-item><el-input style="width: 100%" /><FormNote :text="x" /></el-form-item>'), ['<el-input style="width: 100%">'])
  const bad = VUE.flatMap((f) => loneControlWidthViolations(code(f)).map((v) => `${f}: ${v}`))
  assert.deepEqual(bad, [], `独占一行的输入类控件由全局规则撑满控件列，不得写内联宽度：\n${bad.join('\n')}`)
})

/** §27.35 表单栅格（main.css 单源）：标签文字左对齐；输入类控件撑满控件列；页面卡片封顶 480。 */
const formGridViolations = (css: string): string[] => {
  const out: string[] = []
  const LABEL = ':is(.dlg-form, .page-form) .el-form-item .el-form-item__label'
  for (const sel of [LABEL, '.el-form-item > .el-form-item__label']) {
    if (cssDeclarations(css, sel).get('justify-content') !== 'flex-start') out.push(`${sel} 必须 justify-content: flex-start（标签文字左对齐）`)
  }
  if (cssDeclarations(css, LABEL).get('text-align') !== 'left') out.push('标签 text-align 必须为 left')
  if (!/--form-control-w: 480px;/.test(css)) out.push('缺少 --form-control-w: 480px 令牌')
  const FILL = /\.el-form-item__content >\s*:is\(\.el-input, \.el-select, \.el-date-editor, \.el-cascader, \.el-textarea\)[^{]*\{\s*flex: 1 1 auto;\s*width: 100%;\s*min-width: 0;/
  if (!FILL.test(css)) out.push('缺少「独占一行的输入类控件撑满控件列」规则')
  if (!/\.page-form \.el-form-item__content >\s*:is\([^)]*\)[^{]*\{\s*max-width: var\(--form-control-w\);/.test(css)) out.push('页面卡片输入类控件必须封顶 --form-control-w')
  return out
}

test('DS-IN-12：标签文字左对齐；输入类控件撑满控件列（页面卡片封顶 480）', () => {
  // 剥注释视图：注释混在声明之间会污染 cssDeclarations 的键。
  const css = code('src/styles/main.css')
  assert.deepEqual(formGridViolations(css), [])
  // R-1 变异：标签退回右对齐 / 控件不再撑满，必须各自判红。
  assert.ok(formGridViolations(css.replace('justify-content: flex-start;\n  text-align: left;', 'justify-content: flex-end;\n  text-align: left;')).length >= 1)
  assert.ok(formGridViolations(css.replace('flex: 1 1 auto;\n  width: 100%;', 'flex: 1 1 auto;\n  width: auto;')).length >= 1)
  assert.ok(formGridViolations(css.replace('max-width: var(--form-control-w);', 'max-width: none;')).length >= 1)
})

test('DS-IN-1：输入/选择/数字框高度 28（large 白名单除外）', () => {
  const css = source('src/styles/main.css')
  assert.match(css, /\.el-input\.el-input:not\(\.el-input--large\) \.el-input__wrapper\s*\{\s*height:\s*28px/)
  assert.match(css, /\.el-input-number\.el-input-number:not\(\.el-input-number--large\) \.el-input__wrapper\s*\{\s*height:\s*28px/)
  assert.match(css, /\.el-select\.el-select:not\(\.el-select--large\) \.el-select__wrapper:not\(:has\(\.el-select__selection\)\)\s*\{[\s\S]*?height:\s*28px/)
  // 组件内不得再写控件高度（28 之外的历史 32/36 等已清零；合法值只有 28 / 令牌 / auto）。
  const bad: string[] = []
  for (const f of VUE) {
    for (const m of code(f).matchAll(/\.el-(?:input|select)__wrapper[^{}]*\{[^}]*height:\s*(\d+)px/g)) {
      if (m[1] !== '28') bad.push(`${f}: height ${m[1]}px`)
    }
  }
  assert.deepEqual(bad, [], `控件高度只允许 28（DS-IN-1）：\n${bad.join('\n')}`)
})

test('DS-IN-6：文本域 rows ∈ 3..6', () => {
  const bad: string[] = []
  for (const f of VUE) {
    for (const tag of openTagOf(code(f), 'el-input')) {
      if (!/\stype="textarea"/.test(tag)) continue
      const rows = /\s:?rows="(\d+)"/.exec(tag)
      if (!rows) continue
      const n = Number(rows[1])
      if (n < 3 || n > 6) bad.push(`${f}: rows="${n}"`)
    }
  }
  assert.deepEqual(bad, [], `文本域 rows 只允许 3–6（DS-IN-6）：\n${bad.join('\n')}`)
})

test('DS-IN-2：表单标签宽只两档 112/144，$flw 运行时加宽已删除', () => {
  const bad: string[] = []
  for (const f of VUE) {
    for (const tag of openTagOf(code(f), 'el-form')) {
      const width = /\s:?label-width="([^"]*)"/.exec(tag)
      if (!width) continue
      if (!['112px', '144px', "'112px'", "'144px'"].includes(width[1].trim())) bad.push(`${f}: label-width=${width[1]}`)
    }
  }
  assert.deepEqual(bad, [], `标签宽只有 112/144 两档：\n${bad.join('\n')}`)
  const flw = VUE.filter((f) => code(f).includes('$flw'))
  assert.deepEqual(flw, [], `$flw 已删除（语言无关的固定标签宽）：${flw.join(', ')}`)
  assert.equal(code('src/main.ts').includes('$flw'), false, '$flw 全局 helper 必须从 main.ts 删除')
})

test('DS-NT-3：分区级说明块独占一行（basis 100% + 容器允许换行）', () => {
  const css = source('src/styles/main.css')
  // EP 表单内容区是 flex 容器：只写 width:100% 会被 flex-shrink 压成「控件右侧窄柱」，
  // 块级说明必须 flex-basis 100% 且容器允许 wrap（否则溢出卡片右边界）。
  assert.match(css, /\.form-note-block \{[^}]*flex: 0 0 100%/)
  assert.match(css, /:has\(> \.form-note-block\) \{ flex-wrap: wrap; \}/)
})

test('DS-NT-1：legacy form-tip-inline / form-tip-line 全仓清零', () => {
  const bad = VUE.filter((f) => code(f).includes('form-tip-'))
  assert.deepEqual(bad, [], `说明只经 FormNote：${bad.join(', ')}`)
  assert.equal(source('src/styles/main.css').includes('.form-tip-'), false, 'main.css 不得再声明 form-tip-* 类')
  // 判别自测：类名出现即可被同一判据识别。
  assert.equal(code('src/components/common/FormNote.vue').includes('form-tip-'), false)
  assert.match(code('src/components/common/FormNote.vue'), /form-hint-inline/)
})
