// 弹框表单基座守卫（web/DESIGN_SPEC.md §26「三段留白 / 字段行 / 说明形态」，
// 2026-11-26 二次修订：留白钉在 Element 部件上；英文超长靠折行解决，不再压缩文案）。
//
// 覆盖对象：全站 SFC 的样式段（三段留白不得覆写）+ 带 <el-dialog> 的 SFC 的弹框模板段
// + 声明折行口径的 main.css 单源规则。页面级表单（.page-form）与弹框共用同一套
// 字段行 / 标签 / 说明口径，规则在 main.css 由 :is(.dlg-form, .page-form) 承载。
//
//   R1 旧写法：弹框内不得出现控件下方成行的说明（form-tip-line / form-tip-inline
//      裸类），说明只能经 FormNote 渲染（行内默认，block 为分区级块）。
//   R2 混用：同一弹框不得同时出现行内说明与控件下方说明行；且每个分区（步骤内以
//      DialogSectionHeader 切分）最多一条说明块。
//   R3 间距：弹框模板的内联 style 与节奏选择器样式里，纵向 margin/padding 只允许
//      节奏 token（var(--form-*) / var(--dlg-*)）或 0。
//   R4 标签列：弹框内 el-form 一律 label-position="left" label-width="auto"（按内容自适应，
//      2026-11-30 用户裁定；固定宽 112/144 让短标签离控件太远，不许再写）。
//   R5 颜色：弹框模板内联 style 与节奏选择器样式里不得硬编码 hex（必须走 var()，
//      允许 var(--x, #hex) 形式的回退值）。
//   R6 三段留白：任何 SFC 样式段不得给 .el-dialog__header/__body/__footer 写 padding
//      （留白单源在 main.css，钉在 Element 部件上；要贴边的内容改成内部子元素覆写）。
//   R7 折行口径：标签不得 nowrap / 省略号，行高 ≤1.3；行内说明不得 nowrap，行高
//      ≤1.4；两者都允许任意长单词断开（overflow-wrap: anywhere）。
//
// 运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, cssDeclarations, webFiles } from './_helpers.ts'

interface DialogTarget {
  path: string
  /** 弹框模板段（一个文件可能有多段）。 */
  regions: string[]
}

// 扫描面：全站带 <el-dialog> 的 SFC（占位类 .dlg-form 的消费方）+ 只在弹框内部使用、
// 自身没有弹框的说明片段组件。RestoreResultDialog.vue 由另一批次整改，显式排除——
// 排除项写在这里可被审查（而不是静默漏扫）。
const DIALOG_EXCLUDED: Record<string, true> = {
  'src/components/settings/RestoreResultDialog.vue': true,
}
const FRAGMENT_FILES: readonly string[] = [
  // 规则向导「自定义路由 / 代理超时」两步的子组件（说明落在向导弹框内）
  'src/components/rules/PathRulesEditor.vue',
  'src/components/rules/ProxyTimeoutFields.vue',
]

/** 弹框模板段：逐个 <el-dialog> 配对（按开闭标签嵌套深度），边界缺失即硬失败。 */
const dialogRegions = (text: string): string[] => {
  const out: string[] = []
  let cursor = 0
  while (true) {
    const start = text.indexOf('<el-dialog', cursor)
    if (start < 0) break
    let depth = 1
    let i = start + '<el-dialog'.length
    let end = -1
    while (depth > 0) {
      const nextOpen = text.indexOf('<el-dialog', i)
      const nextClose = text.indexOf('</el-dialog>', i)
      if (nextClose < 0) break
      if (nextOpen !== -1 && nextOpen < nextClose) {
        depth += 1
        i = nextOpen + '<el-dialog'.length
      } else {
        depth -= 1
        i = nextClose + '</el-dialog>'.length
        end = i
      }
    }
    assert.ok(end > start, '弹框缺少闭合标签（扫描面坏了，守卫必须硬失败）')
    out.push(text.slice(start, end))
    cursor = end
  }
  assert.ok(out.length > 0, '未解析到任何弹框段')
  return out
}

const templateRegion = (text: string): string => {
  const start = text.indexOf('<template>')
  const end = text.indexOf('</template>', start)
  assert.ok(start >= 0 && end > start, '文件缺少 <template> 段')
  return text.slice(start, end)
}

const TARGETS: readonly DialogTarget[] = [
  ...webFiles('src', ['.vue'])
    .filter((path) => DIALOG_EXCLUDED[path] !== true && code(path).includes('<el-dialog'))
    .map((path) => ({ path, regions: dialogRegions(code(path)) })),
  ...FRAGMENT_FILES.map((path) => ({ path, regions: [templateRegion(code(path))] })),
]

/** 全部弹框段拼接（逐段断言 + 逐段说明块计数）。 */
const dialogRegion = (target: DialogTarget): string => target.regions.join('\n')

/** 文件内全部 <style> 块。 */
const styleBlocks = (path: string): string[] =>
  [...code(path).matchAll(/<style[^>]*>([\s\S]*?)<\/style>/g)].map((match) => match[1]!)

// —— R1 / R2：说明形态 ————————————————————————————————————————————

// 旧的「控件下方成行说明」类：弹框内出现即红（新标准下说明只能经 FormNote）。
const BELOW_CONTROL_HINT = /class="[^"]*\bform-tip-(?:line|inline)\b[^"]*"/g
// 裸用新类名（绕过 FormNote）同样拒绝：类名只允许组件内出现，保证 title / 单行
// 省略 / 语气色不可能被调用点写漏。
const RAW_HINT_CLASS = /class="[^"]*\bform-(?:hint-inline|note-block)\b[^"]*"/g
const FORM_NOTE = /<FormNote\b[^>]*>/g
const FORM_NOTE_BLOCK = /<FormNote\b[^>]*\sblock\b[^>]*>/g

const hintViolations = (region: string): string[] => [
  ...(region.match(BELOW_CONTROL_HINT) ?? []).map((hit) => `旧写法 ${hit}`),
  ...(region.match(RAW_HINT_CLASS) ?? []).map((hit) => `裸类名 ${hit}`),
]

/** 分区切分：步骤段（v-show="currentStep === …"）内再按分区标题切分。 */
const sections = (region: string): string[] => {
  const steps = region.split(/(?=<div v-show="currentStep ===)/)
  const out: string[] = []
  for (const step of steps) {
    for (const part of step.split(/(?=<DialogSectionHeader)/)) out.push(part)
  }
  return out
}

/** 每个分区最多一条**分区级**说明块。
 * 字段级说明块（挂在 el-form-item 内容里的 FormNote block，如两列网格中宽控件
 * 下方的说明）不属于「分区说明块」：它归属该字段，不占用分区的唯一名额
 * （§27.28 DS-DG-5 自动封禁两列网格即此形态）。
 * 互斥分支只算一个名额：标签自带 v-else-if/v-else，或位于 `<template v-else-if>`
 * 分支里的说明块，与首分支的那条不会同时出现（按事件类型切换的只读说明等），
 * 不重复计数——首分支没有说明块时允许少算，宁松不误报。 */
const insideFormItem = (text: string, index: number): boolean => {
  const opens = [...text.matchAll(/<el-form-item\b/g)].filter((m) => m.index! < index).length
  const closes = [...text.matchAll(/<\/el-form-item>/g)].filter((m) => m.index! < index).length
  return opens > closes
}

const insideElseBranch = (text: string, index: number): boolean => {
  const stack: string[] = []
  const re = /<template\b[^>]*>|<\/template>/g
  let m: RegExpExecArray | null
  while ((m = re.exec(text)) !== null && m.index < index) {
    if (m[0].startsWith('</')) stack.pop()
    else stack.push(m[0])
  }
  return stack.some((tag) => /\sv-else(?:-if)?\b/.test(tag))
}

const blocksPerSectionViolations = (region: string): string[] => {
  const out: string[] = []
  for (const part of sections(region)) {
    const blocks = [...part.matchAll(FORM_NOTE_BLOCK)]
    const count = blocks.filter((m) => !insideFormItem(part, m.index!) && !/\sv-else(?:-if)?\b/.test(m[0]) && !insideElseBranch(part, m.index!)).length
    if (count > 1) out.push(`分区内 ${count} 条说明块`)
  }
  return out
}

// —— R3 / R5：间距与颜色 ————————————————————————————————————————

// 节奏选择器：弹框基座、步骤容器、说明、分区标题、卡片网格、路径/内联行等由本
// 批次统一改写的结构选择器。
// 注意：这里不列裸 .dsh-head —— 其它弹框（默认策略弹框等）也在用该组件，属后续
// 批次；弹框内分区标题的间距由 .dlg-form/.step-content 前缀规则约束。
const RHYTHM_SELECTOR =
  /(?:\.dlg-form|\.step-content|\.wizard-|\.form-hint|\.form-note|\.upstream-header|\.strategy-card|\.active-check-control|\.acl-inline-row)/

const VERTICAL_LONGHAND = /^(?:margin|padding)-(?:top|bottom)$/
const VERTICAL_SHORTHAND = /^(?:margin|padding)$/
const TOKEN_ALLOWED = /^(?:0|auto|var\(--(?:form|dlg)-[a-z-]+\))$/

/** 顶层空白切分（var(...) 内的逗号/空格不切开）。 */
const splitValues = (value: string): string[] => {
  const out: string[] = []
  let depth = 0
  let current = ''
  for (const ch of value.trim()) {
    if (ch === '(') depth++
    if (ch === ')') depth--
    if (/\s/.test(ch) && depth === 0) {
      if (current) out.push(current)
      current = ''
      continue
    }
    current += ch
  }
  if (current) out.push(current)
  return out
}

/** 纵向分量（简写取 top / bottom 位）。 */
const verticalTokens = (declaration: string, value: string): string[] => {
  const tokens = splitValues(value)
  if (tokens.length === 0) return []
  if (VERTICAL_LONGHAND.test(declaration)) return [tokens[0]!]
  if (tokens.length === 1) return [tokens[0]!]
  if (tokens.length === 2) return [tokens[0]!]
  return [tokens[0]!, tokens[2] ?? tokens[0]!]
}

const spacingViolations = (css: string): string[] => {
  const out: string[] = []
  for (const rule of css.matchAll(/([^{}]+)\{([^{}]*)\}/g)) {
    const selector = rule[1]!.trim().split('\n').pop()!.trim()
    if (!selector || !RHYTHM_SELECTOR.test(selector)) continue
    for (const decl of rule[2]!.matchAll(/([a-z-]+)\s*:\s*([^;]+)(?:;|$)/g)) {
      const property = decl[1]!.trim()
      if (!VERTICAL_LONGHAND.test(property) && !VERTICAL_SHORTHAND.test(property)) continue
      const value = decl[2]!.trim()
      for (const token of verticalTokens(property, value)) {
        if (!TOKEN_ALLOWED.test(token)) out.push(`${selector} { ${property}: ${value} }`)
      }
    }
  }
  return out
}

/** 模板内联 style 里的纵向 margin/padding。 */
const inlineSpacingViolations = (region: string): string[] => {
  const out: string[] = []
  for (const attr of region.matchAll(/(?:^|[\s"])style="([^"]*)"/g)) {
    for (const decl of attr[1]!.split(';')) {
      const [rawProperty, ...rest] = decl.split(':')
      const property = (rawProperty ?? '').trim()
      const value = rest.join(':').trim()
      if (!value) continue
      if (!VERTICAL_LONGHAND.test(property) && !VERTICAL_SHORTHAND.test(property)) continue
      for (const token of verticalTokens(property, value)) {
        if (!TOKEN_ALLOWED.test(token)) out.push(`style="${attr[1]}"`)
      }
    }
  }
  return out
}

/** 硬编码 hex（var(--x, #hex) 回退值除外）。 */
const HEX = /#[0-9a-fA-F]{3,8}\b/
const stripVarFallbacks = (text: string): string => text.replace(/var\(--[a-z0-9-]+,\s*#[0-9a-fA-F]{3,8}\)/g, 'var(--token)')

const colorViolations = (css: string): string[] => {
  const out: string[] = []
  for (const rule of css.matchAll(/([^{}]+)\{([^{}]*)\}/g)) {
    const selector = rule[1]!.trim().split('\n').pop()!.trim()
    if (!selector || !RHYTHM_SELECTOR.test(selector)) continue
    if (HEX.test(stripVarFallbacks(rule[2]!))) out.push(`${selector} { ${rule[2]!.trim()} }`)
  }
  return out
}

const inlineColorViolations = (region: string): string[] =>
  [...region.matchAll(/(?:^|[\s"])style="([^"]*)"/g)]
    .filter((attr) => HEX.test(stripVarFallbacks(attr[1]!)))
    .map((attr) => `style="${attr[1]}"`)

// —— R4：标签宽 ————————————————————————————————————————————————

const LABEL_WIDTH = /\slabel-width="([^"]*)"|:label-width="([^"]*)"/g
const ALLOWED_LABEL_WIDTH: Record<string, true> = { auto: true }

const labelWidthViolations = (region: string): string[] => {
  const out: string[] = []
  // 只看 <el-form>（自绘行 FormRow 的 label-width 是组件 prop，不在本条管辖）。
  for (const tag of region.match(/<el-form(?=[\s/>])(?:[^>"']|"[^"]*"|'[^']*')*>/g) ?? []) {
    for (const match of tag.matchAll(LABEL_WIDTH)) {
      const value = (match[1] ?? match[2] ?? '').trim()
      // 固定宽 / 动态写法一律拒绝：标签列按内容自适应，只有 auto 一档。
      if (ALLOWED_LABEL_WIDTH[value] !== true) out.push(`label-width="${value}"`)
      if (value === 'auto' && !/label-position="left"/.test(tag)) out.push('label-width="auto" 必须与 label-position="left" 同写（否则差额补在标签左侧）')
    }
  }
  return out
}

// —— 用例 ————————————————————————————————————————————————————————

test('R1 弹框内不再有控件下方成行的旧式说明，且说明只经 FormNote 渲染', () => {
  let noteTotal = 0
  for (const target of TARGETS) {
    const region = dialogRegion(target)
    noteTotal += (region.match(FORM_NOTE) ?? []).length
    assert.deepEqual(hintViolations(region), [], `${target.path} 弹框段`)
  }
  // 空转防线：全站弹框里的说明必须是 FormNote，且数量级正确
  assert.ok(noteTotal >= 60, `FormNote 渲染点只有 ${noteTotal} 处（扫描面可能失效）`)
})

test('R2 每个分区最多一条说明块（不出现逐字段说明块）', () => {
  for (const target of TARGETS) {
    for (const region of target.regions) {
      assert.deepEqual(blocksPerSectionViolations(region), [], `${target.path} 弹框段`)
    }
  }
})

test('R3 弹框模板纵向间距只允许节奏 token 或 0', () => {
  for (const target of TARGETS) {
    assert.deepEqual(inlineSpacingViolations(dialogRegion(target)), [], `${target.path} 弹框段`)
  }
})

test('R3 节奏选择器的纵向 margin/padding 只允许节奏 token 或 0', () => {
  for (const target of TARGETS) {
    for (const css of styleBlocks(target.path)) {
      assert.deepEqual(spacingViolations(css), [], `${target.path} 样式段`)
    }
  }
})

test('R4 弹框标签列按内容自适应（label-width="auto"）', () => {
  let labelTotal = 0
  for (const target of TARGETS) {
    const region = dialogRegion(target)
    labelTotal += (region.match(LABEL_WIDTH) ?? []).length
    assert.deepEqual(labelWidthViolations(region), [], `${target.path} 弹框段`)
  }
  assert.ok(labelTotal >= 20, `弹框里 label-width 只找到 ${labelTotal} 处（扫描面可能失效）`)
})

test('R5 弹框内不硬编码 hex 色值（var 回退值除外）', () => {
  for (const target of TARGETS) {
    assert.deepEqual(inlineColorViolations(dialogRegion(target)), [], `${target.path} 模板`)
    for (const css of styleBlocks(target.path)) {
      assert.deepEqual(colorViolations(css), [], `${target.path} 样式段`)
    }
  }
})

// —— R6：三段留白不得在组件内覆写 ———————————————————————————————
// 留白单源 = main.css 的 :is(.el-dialog__header…) / .el-dialog__body / .el-dialog__footer
// 三条规则（钉在 Element 部件上）。组件覆写一次，该弹框就与全站走形；用户实测
// 「编辑消息模板」语言行贴头正是分层错误（留白曾挂在 .dlg-form 类上）的直接后果。
// 例外形态是「覆写内部子区域」（代码编辑器滚动区、表格容器），那条选择器不含
// __body/__header/__footer，本守卫不拦；真正需要整块贴边的内容应改为子元素承担。

const DIALOG_PART = /el-dialog__(?:header|body|footer)\b/
const PADDING_DECL = /(?:^|\s|;)(?:padding|padding-(?:top|right|bottom|left))\s*:/

const partPaddingViolations = (css: string): string[] => {
  const out: string[] = []
  for (const rule of css.matchAll(/([^{}]+)\{([^{}]*)\}/g)) {
    const selector = rule[1]!.trim().split('\n').pop()!.trim()
    if (!selector || !DIALOG_PART.test(selector)) continue
    if (PADDING_DECL.test(rule[2]!)) out.push(`${selector} { ${rule[2]!.trim()} }`)
  }
  return out
}

// —— R7：折行口径（main.css 单源）————————————————————————————————
// 英文长标签不再压缩文案：允许折行到 2 行（line-height 收紧），超过 2 行改标签上置。
// 说明同理（2 行内同行右置，超过降级为分区说明块）。此处钉样式口径，行数由 CDP 实测
// 复核（tests/dialogFormRhythm.spec.ts 覆盖的是「允许折行、行高收紧」这条前提）。

const lineHeightOf = (decls: Map<string, string>): number => {
  const raw = decls.get('line-height')
  assert.ok(raw, 'line-height 必须显式声明（否则折行行高随 UA/继承漂移）')
  const value = Number.parseFloat(raw!)
  assert.ok(Number.isFinite(value) && value > 0, `line-height 无法解析: ${raw}`)
  return value
}

// —— 判别自测：守卫本身不得空转（判据在此锚定，源码改动不会把守卫改空） ——

test('判别自测：违规样本必须被抓到', () => {
  assert.deepEqual(hintViolations('<div class="form-tip-line">x</div>'), ['旧写法 class="form-tip-line"'])
  assert.deepEqual(hintViolations('<span class="form-hint-inline">x</span>'), ['裸类名 class="form-hint-inline"'])
  assert.deepEqual(blocksPerSectionViolations('<div v-show="currentStep === 1"><FormNote block><p>a</p></FormNote><FormNote block><p>b</p></FormNote></div>'), ['分区内 2 条说明块'])
  // 字段级说明块（el-form-item 内）不占分区名额：两列网格里每个宽控件各挂一条是合法形态
  assert.deepEqual(blocksPerSectionViolations('<div v-show="currentStep === 1"><el-form-item><FormNote block><p>a</p></FormNote></el-form-item><el-form-item><FormNote block><p>b</p></FormNote></el-form-item></div>'), [])
  // 互斥分支（template v-else-if / 标签自带 v-else）与首分支不会同时出现：只算一个名额；首分支内两条仍违规
  assert.deepEqual(blocksPerSectionViolations('<div><template v-if="a"><FormNote block><p>a</p></FormNote></template><template v-else-if="b"><FormNote block><p>b</p></FormNote></template><FormNote v-else block><p>c</p></FormNote></div>'), [])
  assert.deepEqual(blocksPerSectionViolations('<div><template v-if="a"><FormNote block><p>a</p></FormNote><FormNote block><p>a2</p></FormNote></template><template v-else><FormNote block><p>b</p></FormNote></template></div>'), ['分区内 2 条说明块'])
  assert.deepEqual(spacingViolations('.dlg-form .el-form-item { margin-bottom: 18px }'), ['.dlg-form .el-form-item { margin-bottom: 18px }'])
  assert.deepEqual(spacingViolations('.dlg-form .el-form-item { margin-bottom: var(--form-row-gap) }'), [])
  assert.deepEqual(spacingViolations('.dlg-form .strategy-card { padding: 6px 10px }'), ['.dlg-form .strategy-card { padding: 6px 10px }'])
  assert.deepEqual(spacingViolations('.dlg-form .strategy-card { padding: 0 10px }'), [])
  assert.deepEqual(inlineSpacingViolations('<div style="margin-top: 14px">x</div>'), ['style="margin-top: 14px"'])
  assert.deepEqual(inlineSpacingViolations('<div style="margin-left: 6px">x</div>'), [])
  assert.deepEqual(labelWidthViolations('<el-form label-width="$flw(\'144px\')">'), ['label-width="$flw(\'144px\')"'])
  assert.deepEqual(labelWidthViolations('<el-form label-width="112px">'), ['label-width="112px"'])
  assert.deepEqual(labelWidthViolations('<el-form label-position="left" label-width="auto">'), [])
  assert.deepEqual(labelWidthViolations('<el-form label-width="auto">'), ['label-width="auto" 必须与 label-position="left" 同写（否则差额补在标签左侧）'])
  assert.deepEqual(partPaddingViolations('.x .el-dialog__body { padding: 0 16px }'), ['.x .el-dialog__body { padding: 0 16px }'])
  assert.deepEqual(partPaddingViolations(':deep(.el-dialog__header) { padding-top: 8px }'), [':deep(.el-dialog__header) { padding-top: 8px }'])
  assert.deepEqual(partPaddingViolations('.el-dialog__body { overflow: hidden }'), [])
  assert.deepEqual(partPaddingViolations('.block-page-form--scroll { padding-right: 6px }'), [])
  assert.deepEqual(colorViolations('.dlg-form .x { color: #9ca3af }'), ['.dlg-form .x { color: #9ca3af }'])
  assert.deepEqual(colorViolations('.dlg-form .form-hint-inline { color: var(--text-muted, #9ca3af) }'), [])
})

// —— R6 / R7 用例 ————————————————————————————————————————————————

test('R6 任何 SFC 样式段不得覆写弹框三段 padding（留白单源在 main.css）', () => {
  const violations: string[] = []
  for (const path of webFiles('src', ['.vue'])) {
    for (const css of styleBlocks(path)) {
      for (const hit of partPaddingViolations(css)) violations.push(`${path}: ${hit}`)
    }
  }
  assert.deepEqual(violations, [], '弹框三段留白只能在 main.css 定义（组件覆写=该弹框与全站走形）')
})

test('R6 主源三条留白规则存在且用节奏 token（防止有人把单源也改回字面量）', () => {
  const css = code('src/styles/main.css')
  for (const [selector, expected] of [
    [':is(.el-dialog__header, .el-drawer__header)', 'var(--dlg-title-pad-y) var(--dlg-inset) var(--dlg-gap)'],
    ['.el-dialog__body', 'var(--dlg-body-pad-y) var(--dlg-inset) var(--dlg-body-pad-bottom)'],
    ['.el-dialog__footer', 'var(--form-note-gap) var(--dlg-inset) var(--dlg-footer-pad-y)'],
  ] as const) {
    assert.equal(cssDeclarations(css, selector).get('padding'), expected, `${selector} 留白必须走 token`)
  }
  // 正文首末子元素不留外部间距（首行贴头 / 末行多空白的另一种来源）
  assert.equal(cssDeclarations(css, '.el-dialog__body > :first-child').get('margin-top'), '0')
  assert.equal(cssDeclarations(css, '.el-dialog__body > :last-child').get('margin-bottom'), '0')
})

test('R7 标签与行内说明允许折行、行高收紧（不得 nowrap / 省略号）', () => {
  const css = code('src/styles/main.css')
  const label = cssDeclarations(css, ':is(.dlg-form, .page-form) .el-form-item .el-form-item__label')
  assert.equal(label.get('white-space'), 'normal', '标签必须允许折行（英文超长不再压缩文案）')
  assert.equal(label.get('overflow-wrap'), 'anywhere', '长单词必须可断开')
  assert.ok(!/ellipsis|nowrap/.test(label.get('text-overflow') ?? ''), '标签不得省略号（会藏掉文案）')
  assert.ok(lineHeightOf(label) <= 1.3, `标签行高必须 ≤1.3（实际 ${label.get('line-height')}）`)

  const hint = cssDeclarations(css, '.form-hint-inline')
  assert.equal(hint.get('white-space'), 'normal', '行内说明必须允许折行（最多 2 行）')
  assert.equal(hint.get('overflow-wrap'), 'anywhere')
  assert.ok(!/ellipsis/.test(hint.get('text-overflow') ?? ''), '行内说明不得省略号')
  assert.ok(lineHeightOf(hint) <= 1.4, `说明行高必须 ≤1.4（实际 ${hint.get('line-height')}）`)

  // 页面级表单与弹框共用同一套（不得只改弹框、页面留第二套口径）
  assert.match(css, /:is\(\s*\.dlg-form,\s*\.page-form\s*\)\s*\.el-form-item\s*\{/, '字段行规则必须同时覆盖 .page-form')
})
