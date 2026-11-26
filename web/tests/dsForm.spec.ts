// 表单与输入控件守卫（DESIGN_SPEC §27 / 设计系统 v1.1 §2.4、§2.7，B3 批）。
//
// 条款 → 断言映射：
//   DS-IN-1 输入壳高 28               → test 2（main.css 28px 契约 + 组件禁写其它高度）
//   DS-IN-2 宽度只有 160/320/满宽      → test 1（控件内联 width ∈ {160,320}/100%/var 令牌）
//   DS-IN-6 文本域 rows 3–6            → test 3
//   DS-IN-2 标签宽两档 112/144        → test 4（禁 $flw 运行时加宽；无 auto/第三档）
//   DS-NT-1 说明只经 FormNote          → test 5（legacy form-tip-* = 0）
//
// 运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, source, webFiles } from './_helpers.ts'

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
