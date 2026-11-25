// 弹框表单基座守卫（web/DESIGN_SPEC.md §26「弹框三段式 / 字段行 / 说明形态」，
// 2026-11-26 修订：行内说明为默认形态，控件下方成行说明废止）。
//
// 覆盖对象：全站带 <el-dialog> 的 SFC（基座类 .dlg-form 的全部消费方）的弹框模板段
// 与样式段，外加只在弹框内使用的说明片段组件。页面级（非弹框）的历史 form-tip-*
// 不属本守卫：扫描面按「弹框段落」切分，页面段落不被当成弹框放过（见 dialogRegions）。
//
//   R1 旧写法：弹框内不得出现控件下方成行的说明（form-tip-line / form-tip-inline
//      裸类），说明只能经 FormNote 渲染（行内默认，block 为分区级块）。
//   R2 混用：同一弹框不得同时出现行内说明与控件下方说明行；且每个分区（步骤内以
//      DialogSectionHeader 切分）最多一条说明块。
//   R3 间距：弹框模板的内联 style 与节奏选择器样式里，纵向 margin/padding 只允许
//      节奏 token（var(--form-*) / var(--dlg-*)）或 0。
//   R4 标签宽：弹框内 label-width 只允许 112px / 144px（不许 $flw 三档、不许 auto）。
//   R5 颜色：弹框模板内联 style 与节奏选择器样式里不得硬编码 hex（必须走 var()，
//      允许 var(--x, #hex) 形式的回退值）。
//
// 运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, webFiles } from './_helpers.ts'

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

/** 每个分区最多一条说明块。 */
const blocksPerSectionViolations = (region: string): string[] => {
  const out: string[] = []
  for (const part of sections(region)) {
    const count = (part.match(FORM_NOTE_BLOCK) ?? []).length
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
  /(?:\.dlg-form|\.step-content|\.wizard-|\.form-hint|\.form-note|\.upstream-header|\.strategy-card|\.dynamic-dns-content|\.active-check-control|\.stage-projection|\.acl-inline-row)/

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
const ALLOWED_LABEL_WIDTH: Record<string, true> = { '112px': true, '144px': true }

const labelWidthViolations = (region: string): string[] => {
  const out: string[] = []
  for (const match of region.matchAll(LABEL_WIDTH)) {
    const value = (match[1] ?? match[2] ?? '').trim()
    // 动态写法（$flw(...) 等）一律拒绝：标签宽只有两档，语言缩放会造出第三档。
    if (ALLOWED_LABEL_WIDTH[value] !== true) out.push(`label-width="${value}"`)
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

test('R4 弹框标签宽只有 112px / 144px 两档', () => {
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

// —— 判别自测：守卫本身不得空转（判据在此锚定，源码改动不会把守卫改空） ——

test('判别自测：违规样本必须被抓到', () => {
  assert.deepEqual(hintViolations('<div class="form-tip-line">x</div>'), ['旧写法 class="form-tip-line"'])
  assert.deepEqual(hintViolations('<span class="form-hint-inline">x</span>'), ['裸类名 class="form-hint-inline"'])
  assert.deepEqual(blocksPerSectionViolations('<div v-show="currentStep === 1"><FormNote block><p>a</p></FormNote><FormNote block><p>b</p></FormNote></div>'), ['分区内 2 条说明块'])
  assert.deepEqual(spacingViolations('.dlg-form .el-form-item { margin-bottom: 18px }'), ['.dlg-form .el-form-item { margin-bottom: 18px }'])
  assert.deepEqual(spacingViolations('.dlg-form .el-form-item { margin-bottom: var(--form-row-gap) }'), [])
  assert.deepEqual(spacingViolations('.dlg-form .strategy-card { padding: 6px 10px }'), ['.dlg-form .strategy-card { padding: 6px 10px }'])
  assert.deepEqual(spacingViolations('.dlg-form .strategy-card { padding: 0 10px }'), [])
  assert.deepEqual(inlineSpacingViolations('<div style="margin-top: 14px">x</div>'), ['style="margin-top: 14px"'])
  assert.deepEqual(inlineSpacingViolations('<div style="margin-left: 6px">x</div>'), [])
  assert.deepEqual(labelWidthViolations('<el-form label-width="$flw(\'144px\')">'), ['label-width="$flw(\'144px\')"'])
  assert.deepEqual(labelWidthViolations('<el-form label-width="auto">'), ['label-width="auto"'])
  assert.deepEqual(labelWidthViolations('<el-form label-width="144px">'), [])
  assert.deepEqual(colorViolations('.dlg-form .x { color: #9ca3af }'), ['.dlg-form .x { color: #9ca3af }'])
  assert.deepEqual(colorViolations('.dlg-form .form-hint-inline { color: var(--text-muted, #9ca3af) }'), [])
})
