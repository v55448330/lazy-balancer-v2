// 样式值不得出现未插值的设计令牌标识符（web/src 的字符串字面量）。
//
// 字符串里直接写 background:tokens.x / color:threatAlpha(...) 生成的是字面
// CSS——浏览器收到「tokens.x」「threatAlpha(...)」这种非法值时静默丢弃，样式
// 缺失且无任何告警。设计令牌进入样式值只有三种正确形态：模板插值
// `${tokens.x}`、字符串拼接（'color: ' + tokens.x）、CSS 原生 var(--token)。
//
// 契约：.ts 全文件与 .vue 的 <script> 块内，字符串字面量内容不得命中
//   (color|background|border|fill|stroke|outline|box-shadow)\s*:
//   [A-Za-z_$][\w$]* ( \.[\w$]+ | \( )
// 即「CSS 属性值直接是一个 JS 标识符（点成员引用 tokens.x / threatTokens.x，
// 或函数调用 threatAlpha(…)）」。该处不在模板插值 ${…} 内（插值段是代码，不是
// 字符串内容）。
// 扫描面不含 .vue 的 <template> 与 <style>：模板里 color: typeColorFor(x) 是
// Vue 绑定表达式（JS 对象字面量，求值正确），样式块内的令牌使用归
// dsColor/令牌单源守卫管。
//
// 运行：cd web && node --test tests/designTokenInterpolation.spec.ts

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, REGEX_PRECEDING_CHARS, REGEX_PRECEDING_KEYWORDS, webFiles } from './_helpers.ts'

// 前瞻不许是更长标识符的一部分：stop-color 的 color 子串不是 color 属性。
// （box-shadow 自带的连字符在模式内部，不受影响。）带 -color 后缀的属性
//（border-color/background-color/outline-color/caret-color）同属颜色值位。
const TOKEN_AS_VALUE =
  /(?<![A-Za-z0-9_$-])(color|background|border|fill|stroke|outline|box-shadow|(?:border|background|outline|caret)-color)\s*:\s*([A-Za-z_$][\w$]*)(\.[\w$]+|\()/g

// CSS 原生函数不是令牌引用：color:var(--x) 是正确形态。
const CSS_NATIVE_FUNCS: Record<string, true> = {
  var: true, url: true, calc: true, env: true, attr: true, counter: true, counters: true,
  rgb: true, rgba: true, hsl: true, hsla: true, hwb: true, lab: true, lch: true, oklab: true, oklch: true,
  color: true, 'color-mix': true, 'color-contrast': true, 'light-dark': true,
  clamp: true, min: true, max: true, image: true, 'image-set': true, 'cross-fade': true, paint: true, element: true,
}

/** .vue 文件的 <script> 块区间（模板与样式块不进扫描面）。 */
const scriptRanges = (text: string): Array<[number, number]> => {
  const ranges: Array<[number, number]> = []
  for (const m of text.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script>/g)) {
    const openEnd = m.index + m[0].indexOf('>') + 1
    ranges.push([openEnd, m.index + m[0].length - '</script>'.length])
  }
  if (ranges.length === 0 && !/<template\b/.test(text)) ranges.push([0, text.length])
  return ranges
}

/** 跳过 `'…'`/`"…"`（i 指向开引号），返回闭引号之后的位置。 */
const skipSimpleString = (text: string, start: number): number => {
  const quote = text[start]
  let i = start + 1
  while (i < text.length) {
    const ch = text[i]
    if (ch === '\\') { i += 2; continue }
    if (ch === quote) return i + 1
    i++
  }
  return text.length
}

/** 跳过 `` `…` ``（i 指向反引号），`${…}` 表达式段原样跨过（不算字符串内容）。 */
const skipTemplate = (text: string, start: number): number => {
  let i = start + 1
  while (i < text.length) {
    const ch = text[i]
    if (ch === '\\') { i += 2; continue }
    if (ch === '`') return i + 1
    if (ch === '$' && text[i + 1] === '{') { i = skipBraces(text, i + 1); continue }
    i++
  }
  return text.length
}

/** 跳过 `{…}` 平衡块（i 指向 `{`），内含字符串/模板/注释按字面量规则跨过。 */
const skipBraces = (text: string, open: number): number => {
  let depth = 0
  let i = open
  while (i < text.length) {
    const ch = text[i]
    if (ch === '"' || ch === "'") { i = skipSimpleString(text, i); continue }
    if (ch === '`') { i = skipTemplate(text, i); continue }
    if (ch === '/' && text[i + 1] === '/') { while (i < text.length && text[i] !== '\n') i++; continue }
    if (ch === '/' && text[i + 1] === '*') { i += 2; while (i < text.length && !(text[i] === '*' && text[i + 1] === '/')) i++; i += 2; continue }
    if (ch === '{') { depth++; i++; continue }
    if (ch === '}') { depth--; i++; if (depth === 0) return i; continue }
    i++
  }
  return text.length
}

/** 跳过 `/…/flags` 正则字面量（字符类内的 `/` 不结束字面量）。 */
const skipRegex = (text: string, start: number): number => {
  let i = start + 1
  let inClass = false
  while (i < text.length) {
    const ch = text[i]
    i++
    if (ch === '\\') { i++; continue }
    if (ch === '[') inClass = true
    else if (ch === ']') inClass = false
    else if ((ch === '/' && !inClass) || ch === '\n') break
  }
  while (i < text.length && /[a-z]/.test(text[i])) i++
  return i
}

/**
 * 收集代码区间 [from, to) 内字符串字面量的内容段（单/双引号取整段；模板量取
 * `${…}` 之间的段，插值段是代码不是内容）。注释与正则字面量不产生内容段。
 */
const stringContentSegments = (text: string, from: number, to: number): Array<{ start: number; end: number }> => {
  const segments: Array<{ start: number; end: number }> = []
  let i = from
  let lastSignificant = ''
  let lastWord = ''
  let lastIsArrow = false
  while (i < to) {
    const ch = text[i]
    if (ch === '/' && text[i + 1] === '/') { while (i < to && text[i] !== '\n') i++; continue }
    if (ch === '/' && text[i + 1] === '*') { i += 2; while (i < to && !(text[i] === '*' && text[i + 1] === '/')) i++; i = Math.min(i + 2, to); continue }
    if (ch === '"' || ch === "'" || ch === '`') {
      const quote = ch
      let segmentStart = i + 1
      i++
      while (i < to) {
        const c = text[i]
        if (c === '\\') { i += 2; continue }
        if (c === quote) { segments.push({ start: segmentStart, end: i }); i++; break }
        if (quote === '`' && c === '$' && text[i + 1] === '{') {
          segments.push({ start: segmentStart, end: i })
          i = skipBraces(text, i + 1)
          segmentStart = i
          continue
        }
        i++
      }
      lastSignificant = 'v'; lastWord = ''; lastIsArrow = false
      continue
    }
    if (ch === '/' && (lastSignificant === '' || lastIsArrow || REGEX_PRECEDING_CHARS[lastSignificant] === true || REGEX_PRECEDING_KEYWORDS[lastWord] === true)) {
      i = skipRegex(text, i)
      lastSignificant = 'v'; lastWord = ''; lastIsArrow = false
      continue
    }
    if (!/\s/.test(ch)) { lastIsArrow = ch === '>' && lastSignificant === '='; lastSignificant = ch; lastWord = '' }
    i++
  }
  return segments
}

test('判别自检：扫描器对「令牌当 CSS 值」有牙，对插值/var()/拼接不误报', () => {
  const flagged = (snippet: string): string[] => {
    const hits: string[] = []
    for (const seg of stringContentSegments(snippet, 0, snippet.length)) {
      for (const m of snippet.slice(seg.start, seg.end).matchAll(TOKEN_AS_VALUE)) {
        if (m[3] === '(' && CSS_NATIVE_FUNCS[m[2]] === true) continue
        hits.push(m[0])
      }
    }
    return hits
  }
  // 违规形态：点成员引用与函数调用被当成字面 CSS 值。
  assert.deepEqual(flagged(`const a = 'background:threatTokens.overlay'`), ['background:threatTokens.overlay'])
  assert.deepEqual(flagged('const b = "color:tokens.primary"'), ['color:tokens.primary'])
  assert.deepEqual(flagged('const c = `background:threatAlpha(threatTokens.edge, .45);color:#fff`'), ['background:threatAlpha('])
  // 合法形态：插值、CSS 原生函数、拼接、非值位置。
  assert.deepEqual(flagged('const d = `color:${tokens.danger}`'), [])
  assert.deepEqual(flagged(`const e = 'color: var(--primary); border: 1px solid var(--border)'`), [])
  assert.deepEqual(flagged(`const f = 'color: ' + tokens.danger`), [])
  assert.deepEqual(flagged(`const g = 'colorful: tokens.x stop-color: tokens.y'`), [], '属性名前缀/后缀更长标识符不构成该属性')
  assert.deepEqual(flagged(`const h = 'border-color: tokens.y; background-color: tokens.z; outline-color: tokens.w; caret-color: tokens.v'`), ['border-color: tokens.y', 'background-color: tokens.z', 'outline-color: tokens.w', 'caret-color: tokens.v'], '-color 后缀属性同属颜色值位，字面量令牌须被扫出')
})

test('全仓扫描：字符串内不得出现未插值的设计令牌标识符', () => {
  const files = webFiles('src', ['.ts', '.vue'])
  assert.ok(files.length > 250, `扫描面塌缩（${files.length} 文件，基线 274）`)

  const hits: string[] = []
  for (const rel of files) {
    const text = code(rel)
    const ranges = rel.endsWith('.vue') ? scriptRanges(text) : [[0, text.length] as [number, number]]
    for (const [from, to] of ranges) {
      for (const seg of stringContentSegments(text, from, to)) {
        const content = text.slice(seg.start, seg.end)
        for (const m of content.matchAll(TOKEN_AS_VALUE)) {
          if (m[3] === '(' && CSS_NATIVE_FUNCS[m[2]] === true) continue
          const line = text.slice(0, seg.start + m.index).split('\n').length
          hits.push(`${rel}:${line}: ${m[0]}`)
        }
      }
    }
  }
  assert.deepEqual(
    hits,
    [],
    `样式值里出现未插值的设计令牌标识符（生成字面 CSS，浏览器静默丢弃），共 ${hits.length} 处：\n${hits.join('\n')}\n` +
      '改法：模板插值 ${tokens.x} / 拼接 \'color: \' + tokens.x / CSS 原生 var(--token)',
  )
})

test('CertJobs 日志着色：必须导入 @/designTokens 的 tokens 并以插值生成颜色', () => {
  const text = code('src/views/settings/CertJobs.vue')
  assert.match(
    text,
    /import\s*\{[^}]*\btokens\b[^}]*\}\s*from\s*['"]@\/designTokens['"]/,
    'CertJobs.vue 必须从 @/designTokens 导入 tokens（日志着色目前把 tokens.primary 等当字面 CSS 值）',
  )
})
