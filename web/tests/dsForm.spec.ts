// 表单与输入控件守卫（设计规范 §27 / 设计系统 v1.1 §2.4、§2.7，B3 批）。
//
// 条款 → 断言映射（右侧是本文件的测试名）：
//   DS-IN-2 / DS-IN-19 字段宽度四档 160/320/480/满列 → 「控件内联宽度只允许内容四档」
//   DS-IN-11 带左标签列的弹框不取 520                  → 「带左标签列表单的弹框宽度不取 520」
//   DS-IN-12 标签文字左对齐；禁「一律撑满字段列」规则   → 「标签文字左对齐；内容四档令牌齐全…」
//   DS-IN-1 输入壳高 28                                → 「输入/选择/数字框高度 28」
//   DS-IN-6 文本域 rows 3–6                            → 「文本域 rows ∈ 3..6」
//   DS-IN-2 / DS-IN-20 标签列按内容自适应（无固定宽档） → 「表单标签列按内容自适应」
//   DS-NT-3 分区级说明块独占一行                        → 「分区级说明块独占一行」
//   DS-NT-1 说明只经 FormNote                          → 「legacy form-tip-* 全仓清零」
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
      if (['160px', '320px', '480px', '100%'].includes(value)) continue
      if (/^var\(--form-control-w-(short|mid|long)\)$/.test(value)) continue
      // 筛选工具栏统一宽（DS-FT：值 = 160，与短档同值）——令牌消费不算越档。
      if (value === 'var(--filter-w)') continue
      bad.push(`width: ${value}`)
    }
  }
  return bad
}

test('DS-IN-2：控件内联宽度只允许内容四档 短 160 / 中 320 / 长 480 / 满宽（或等值令牌）', () => {
  assert.deepEqual(widthTierViolations('<el-input style="width: 120px" />'), ['width: 120px'])
  assert.deepEqual(widthTierViolations('<el-select style="width: 320px;" />'), [])
  assert.deepEqual(widthTierViolations('<el-input style="width: 100%" />'), [])
  assert.deepEqual(widthTierViolations('<el-input style="width: var(--filter-w)" />'), [])
  const bad = VUE.flatMap((f) => widthTierViolations(code(f)).map((v) => `${f}: ${v}`))
  assert.deepEqual(bad, [], `输入宽度只有短 160 / 中 320 / 满宽三档：\n${bad.join('\n')}`)
})

/** §27.35：带左标签列表单的弹框不得取 520——字段列（520 − 48 − 标签列）落在中档 320 与满列之间，
 *  多行文本会比单行输入长出 8–40px（实测「IP 白名单比密钥名称、过期时间长」）。
 *  字段列要么正好是中档（480 = 48 + 112 + 320），要么宽到一眼可辨（≥ 640）。 */
const narrowColumnDialogViolations = (text: string): string[] => {
  const bad: string[] = []
  for (const m of text.matchAll(/<el-dialog\b[^>]*width="min\(520px, 94vw\)"[^>]*>([\s\S]*?)<\/el-dialog>/g)) {
    if (/<el-form\b[^>]*:?label-width="/.test(m[1] ?? '')) bad.push(`第 ${text.slice(0, m.index).split('\n').length} 行的弹框`)
  }
  return bad
}

test('DS-IN-11：带左标签列表单的弹框宽度不取 520（字段列不落在中档与满列之间）', () => {
  assert.deepEqual(narrowColumnDialogViolations('<el-dialog width="min(520px, 94vw)"><el-form label-width="112px"><el-input /></el-form></el-dialog>'), ['第 1 行的弹框'])
  assert.deepEqual(narrowColumnDialogViolations('<el-dialog width="min(480px, 94vw)"><el-form label-width="112px" /></el-dialog>'), [])
  assert.deepEqual(narrowColumnDialogViolations('<el-dialog width="min(520px, 94vw)"><p>确认？</p></el-dialog>'), [])
  const bad = VUE.flatMap((f) => narrowColumnDialogViolations(code(f)).map((v) => `${f}: ${v}`))
  assert.deepEqual(bad, [], `带左标签列的弹框用 480 / ≥640，不用 520：\n${bad.join('\n')}`)
})

/** §27.35 表单栅格（main.css 单源）：标签文字左对齐；内容四档令牌齐全；页面卡片单行字段封顶长档；
 *  不得再出现「输入类控件一律撑满字段列」的规则（2026-11-30 约定：按内容给宽度，不撑满）。 */
const formGridViolations = (css: string): string[] => {
  const out: string[] = []
  const LABEL = ':is(.dlg-form, .page-form) .el-form-item .el-form-item__label'
  for (const sel of [LABEL, ':is(.el-form-item > .el-form-item__label, .el-form-item > .el-form-item__label-wrap > .el-form-item__label)']) {
    if (cssDeclarations(css, sel).get('justify-content') !== 'flex-start') out.push(`${sel} 必须 justify-content: flex-start（标签文字左对齐）`)
  }
  if (cssDeclarations(css, LABEL).get('text-align') !== 'left') out.push('标签 text-align 必须为 left')
  for (const [token, value] of [['short', '160px'], ['mid', '320px'], ['long', '480px']] as const) {
    if (!css.includes(`--form-control-w-${token}: ${value};`)) out.push(`缺少 --form-control-w-${token}: ${value} 令牌`)
  }
  if (!/\.page-form \.el-form-item__content >\s*:is\([^)]*\)[^{]*\{\s*max-width: min\(var\(--form-control-w-long\), 100%\);/.test(css)) out.push('页面卡片单行字段必须封顶 --form-control-w-long 且不超字段列 min(480, 100%)')
  if (!/:where\(\.el-form-item > \.el-form-item__content\) > :where\(\.el-input, \.el-select, \.el-date-editor, \.el-cascader, \.el-input-number, \.el-range-editor, \.el-radio-group, \.el-checkbox-group\) \{ max-width: 100%; \}/.test(css)) out.push('字段控件必须兜底 max-width: 100%（行高带伪元素占位时，基准宽超字段列的控件会被换行挤到第二行）')
  if (/\.el-form-item__content >[^{]*\{\s*flex: 1 1 auto;\s*width: 100%;/.test(css)) out.push('不得给输入类控件写「一律撑满字段列」规则（宽度按内容四档）')
  return out
}

test('DS-IN-12：标签文字左对齐；内容四档令牌齐全；页面卡片单行字段封顶 480；无「一律撑满」规则', () => {
  // 剥注释视图：注释混在声明之间会污染 cssDeclarations 的键。
  const css = code('src/styles/main.css')
  assert.deepEqual(formGridViolations(css), [])
  // R-1 变异：标签退回右对齐 / 封顶被去掉 / 加回撑满规则，必须各自判红。
  assert.ok(formGridViolations(css.replace('justify-content: flex-start;\n  text-align: left;', 'justify-content: flex-end;\n  text-align: left;')).length >= 1)
  assert.ok(formGridViolations(css.replace('max-width: min(var(--form-control-w-long), 100%);', 'max-width: none;')).length >= 1)
  assert.ok(formGridViolations(css.replace('max-width: min(var(--form-control-w-long), 100%);', 'max-width: var(--form-control-w-long);')).length >= 1, '封顶缺 100% 下限必须判红')
  assert.ok(formGridViolations(css.replace(/:where\(\.el-form-item > \.el-form-item__content\) > :where\([^)]*\) \{ max-width: 100%; \}/, '')).length >= 1, '去掉 100% 兜底必须判红')
  assert.ok(formGridViolations(css + '\n.dlg-form .el-form-item__content > .el-input { flex: 1 1 auto;\n  width: 100%; }').length >= 1)
})

test('DS-IN-1：输入/选择/数字框高度 28（large 白名单除外）', () => {
  const css = source('src/styles/main.css')
  assert.match(css, /\.el-input\.el-input:not\(\.el-input--large\) \.el-input__wrapper\s*\{\s*height:\s*28px/)
  assert.match(css, /\.el-input-number\.el-input-number:not\(\.el-input-number--large\) \.el-input__wrapper\s*\{\s*height:\s*28px/)
  assert.match(css, /\.el-select\.el-select:not\(\.el-select--large\) \.el-select__wrapper:not\(:has\(\.el-select__selection\)\)\s*\{[\s\S]*?height:\s*28px/)
  // DS-IN-16：多选标签换行节奏——多选框内标签 20 高、壳内边距上下 4、标签行列间距 4
  //（单行 4+20+4=28 与单选同高；多行时贴边与行距同为 4）；级联多选同口径；small 维持原样不在此断言。
  assert.match(css, /\.el-select\.el-select:not\(\.el-select--large\):not\(\.el-select--small\) \.el-select__wrapper:has\(\.el-select__selection\)\s*\{[\s\S]*?padding-top:\s*4px;[\s\S]*?padding-bottom:\s*4px/, '多选壳内边距上下 4')
  assert.match(css, /\.el-select\.el-select:not\(\.el-select--large\):not\(\.el-select--small\) \.el-select__selection\s*\{\s*gap:\s*4px/, '多选标签行列间距 4')
  assert.match(css, /\.el-select__selection \.el-tag\.el-tag\s*\{\s*height:\s*20px;\s*line-height:\s*18px/, '多选框内标签 20 高（DS-TG 22 唯一例外）')
  assert.match(css, /\.el-cascader:not\(\.el-cascader--large\):not\(\.el-cascader--small\) \.el-cascader__tags\s*\{[\s\S]*?padding:\s*4px;[\s\S]*?row-gap:\s*4px/, '级联多选同节奏')
  assert.match(css, /\.el-cascader__tags \.el-tag\.el-tag\s*\{\s*height:\s*20px/, '级联多选标签 20 高')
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

test('DS-IN-2：表单标签列按内容自适应（label-width="auto"），固定宽与 $flw 已删除', () => {
  const bad: string[] = []
  for (const f of VUE) {
    for (const tag of openTagOf(code(f), 'el-form')) {
      const width = /\s:?label-width="([^"]*)"/.exec(tag)
      if (!width) continue
      // 固定宽（112/144）让短标签离控件一大截（2026-11-30 实测）；auto 必须与 label-position="left" 同写，
      // 否则 EP 会把差额补在标签左侧、标签退回右对齐。
      if (width[1].trim() !== 'auto' || !/label-position="left"/.test(tag)) bad.push(`${f}: ${tag.slice(0, 80)}`)
    }
  }
  assert.deepEqual(bad, [], `标签列按内容自适应：label-position="left" label-width="auto"：\n${bad.join('\n')}`)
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
