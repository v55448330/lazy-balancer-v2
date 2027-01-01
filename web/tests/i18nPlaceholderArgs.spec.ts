// 词条插值实参守卫：t('key', { ... }) 调用点的实参键集合必须 ⊇ 词条占位符集合。
//
// vue-i18n 命名插值 {name} 缺实参时静默按原样渲染占位符（用户看到「已自动从
// {healthCheckTimeout} 秒调整为 {clampedTimeout} 秒」的花括号原文），全程无告
// 警。实参键拼写漂移（词条 {clampedTimeout} 而调用传 clampedTimeoutTimeout）
// 正是这类破损文案的根因。
//
// 检查形态（可复用）：给定调用点（键 + 实参对象字面量）与词条文本，解析实参
// 键集合与 zh/en 词条的命名占位符集合并断言覆盖；对 web/src 全部 .ts/.vue 的
// t() 调用点通用扫描（locales 词条文件本身不是调用点，排除）。
//   .ts 全文件按代码扫描；.vue 拆 <script> 块与 <template> 区：
//   script 按代码扫描；template 先按代码扫描（文本节点 {{ t(...) }} 插值），
//   再把模板内字符串字面量（属性绑定表达式）的内容当表达式二次扫描。
// 无法静态证明的调用点一律跳过：动态键、数组/数字参数、实参含展开运算符、
// 计算属性键、对象解析失败——宁可漏报，不可误报。
//
// 运行：cd web && node --test tests/i18nPlaceholderArgs.spec.ts

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { i18n } from '../src/i18n/index.ts'
import { code, matchBrace, REGEX_PRECEDING_CHARS, REGEX_PRECEDING_KEYWORDS, webFiles } from './_helpers.ts'

type Tree = Record<string, unknown>

// 直接取运行期实例的挂载树（index.ts 已做 deepMerge + commonApp 归一），
// common.app.* 与 app.* 双路径都能按点分段解析。
const messages = i18n.global.messages.value as Record<string, Tree>
const zhTree = messages['zh-CN']
const enTree = messages.en
assert.ok(zhTree && enTree, 'i18n 实例必须挂载 zh-CN/en 双侧词条树')

/** 按点分段在词条树取叶子字符串；取不到（段缺失/叶子非字符串）返回 null。 */
const resolveEntry = (tree: Tree, key: string): string | null => {
  let node: unknown = tree
  for (const seg of key.split('.')) {
    if (node === null || typeof node !== 'object' || Array.isArray(node)) return null
    node = (node as Tree)[seg]
  }
  return typeof node === 'string' ? node : null
}

/** 词条文本里的命名插值占位符（vue-i18n {name}；{0} 形态是列表占位符，不取）。 */
const PLACEHOLDER = /\{([A-Za-z_$][\w$]*)\}/g
const placeholdersOf = (text: string): Set<string> => new Set([...text.matchAll(PLACEHOLDER)].map((m) => m[1]))

// ---- 调用点扫描器 ----------------------------------------------------------

interface TCall {
  key: string
  /** 实参键集合；null = 含展开/计算键等不可静态解析形态（跳过判定）。 */
  argKeys: Set<string> | null
  line: number
}

interface ScanResult {
  calls: TCall[]
  /** 字符串字面量内容区间（模板量已剔除 ${…} 表达式段）；绝对偏移。 */
  strings: Array<{ start: number; end: number }>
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

/** 跳过 `` `…` ``（i 指向反引号），`${…}` 表达式整体原样跨过。 */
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
 * 代码态扫描 [from, to)：收集 t/$t/tSafe('key', { … }) 调用点与字符串字面量
 * 内容区间。模板量 `${…}` 内的表达式按代码递归（其内的 t 调用同样是调用点）。
 */
const walkCode = (text: string, from: number, to: number, collectStrings: boolean): ScanResult => {
  const calls: TCall[] = []
  const strings: ScanResult['strings'] = []
  let i = from
  let lastSignificant = ''
  let lastWord = ''
  let lastIsArrow = false
  while (i < to) {
    const ch = text[i]
    if (ch === '/' && text[i + 1] === '/') { while (i < to && text[i] !== '\n') i++; continue }
    if (ch === '/' && text[i + 1] === '*') { i += 2; while (i < to && !(text[i] === '*' && text[i + 1] === '/')) i++; i = Math.min(i + 2, to); continue }
    if (ch === '<' && text.slice(i, i + 4) === '<!--') { const end = text.indexOf('-->', i); i = end < 0 ? to : end + 3; continue }
    if (ch === '"' || ch === "'" || ch === '`') {
      const spans: Array<[number, number]> = []
      const quote = ch
      let segmentStart = i + 1
      i++
      while (i < to) {
        const c = text[i]
        if (c === '\\') { i += 2; continue }
        if (c === quote) { spans.push([segmentStart, i]); i++; break }
        if (quote === '`' && c === '$' && text[i + 1] === '{') {
          spans.push([segmentStart, i])
          const close = skipBraces(text, i + 1)
          // `${…}` 内是代码：其中的 t 调用同样是调用点。
          calls.push(...walkCode(text, i + 2, Math.min(close - 1, to), false).calls)
          i = close
          segmentStart = i
          continue
        }
        i++
      }
      if (spans.length === 0) spans.push([segmentStart, Math.min(i, to)])
      if (collectStrings) for (const [s, e] of spans) strings.push({ start: s, end: e })
      lastSignificant = 'v'; lastWord = ''; lastIsArrow = false
      continue
    }
    if (ch === '/' && (lastSignificant === '' || lastIsArrow || REGEX_PRECEDING_CHARS[lastSignificant] === true || REGEX_PRECEDING_KEYWORDS[lastWord] === true)) {
      i = skipRegex(text, i)
      lastSignificant = 'v'; lastWord = ''; lastIsArrow = false
      continue
    }
    if (/[A-Za-z0-9_$]/.test(ch)) {
      const wordStart = i
      while (i < to && /[\w$]/.test(text[i])) i++
      const word = text.slice(wordStart, i)
      const isTCall = (word === 't' || word === 'tSafe' || word === '$t') && text[wordStart - 1] !== '.'
      if (isTCall) {
        const call = parseCall(text, i)
        if (call) calls.push({ ...call, line: text.slice(0, wordStart).split('\n').length })
      }
      lastSignificant = 'a'; lastWord = word; lastIsArrow = false
      continue
    }
    if (!/\s/.test(ch)) { lastIsArrow = ch === '>' && lastSignificant === '='; lastSignificant = ch; lastWord = '' }
    i++
  }
  return { calls, strings }
}

/**
 * 解析 i 处（t 标识符之后）的调用实参：首参必须是字符串字面量键；第二参若是
 * `{` 开头的对象字面量则解析键集合。形态不认识（无参/数组/数字等）返回 null。
 */
const parseCall = (text: string, i: number): { key: string; argKeys: Set<string> | null } | null => {
  let j = i
  while (j < text.length && /\s/.test(text[j])) j++
  if (text[j] !== '(') return null
  j++
  while (j < text.length && /\s/.test(text[j])) j++
  const quote = text[j]
  if (quote !== "'" && quote !== '"') return null
  const strEnd = skipSimpleString(text, j)
  const key = text.slice(j + 1, strEnd - 1).replace(/\\'/g, "'").replace(/\\"/g, '"')
  if (!key || key.includes('${')) return null
  j = strEnd
  while (j < text.length && /\s/.test(text[j])) j++
  if (text[j] !== ',') return null
  j++
  while (j < text.length && /\s/.test(text[j])) j++
  if (text[j] !== '{') return null
  const close = matchBrace(text, j)
  if (close < 0) return null
  return { key, argKeys: parseObjectKeys(text.slice(j + 1, close)) }
}

/** 对象字面量键集合：顶层逗号分片后逐片取键；含展开/计算键/不可解析 → null。 */
const parseObjectKeys = (objText: string): Set<string> | null => {
  const parts: string[] = []
  let depth = 0
  let start = 0
  let i = 0
  while (i < objText.length) {
    const ch = objText[i]
    if (ch === '"' || ch === "'") { i = skipSimpleString(objText, i); continue }
    if (ch === '`') { i = skipTemplate(objText, i); continue }
    if (ch === '(' || ch === '[' || ch === '{') { depth++; i++; continue }
    if (ch === ')' || ch === ']' || ch === '}') { depth--; i++; continue }
    if (ch === ',' && depth === 0) { parts.push(objText.slice(start, i)); start = i + 1; i++; continue }
    i++
  }
  parts.push(objText.slice(start))
  const keys = new Set<string>()
  for (const raw of parts) {
    const part = raw.trim()
    if (part === '') continue
    if (part.startsWith('...') || part.startsWith('[')) return null
    const identKey = /^([A-Za-z_$][\w$]*)\s*:/.exec(part)
    if (identKey) { keys.add(identKey[1]); continue }
    const strKey = /^(['"])((?:\\.|(?!\1).)*)\1\s*:/.exec(part)
    if (strKey) { keys.add(strKey[2]); continue }
    const shorthand = /^([A-Za-z_$][\w$]*)$/.exec(part)
    if (shorthand) { keys.add(shorthand[1]); continue }
    return null
  }
  // 空对象字面量 {} 是合法空键集合（不是「无法静态解析」），否则 t(key, {}) 会被当成无实参跳过。
  return keys
}

// ---- 全仓扫描 --------------------------------------------------------------

/** 单文件的调用点：.ts 全文件；.vue 的 script 块 + template 区（含属性表达式二次扫描）。 */
const collectFileCalls = (rel: string, text: string): TCall[] => {
  const calls: TCall[] = []
  if (!rel.endsWith('.vue')) {
    calls.push(...walkCode(text, 0, text.length, false).calls)
    return calls
  }
  const scriptAt = text.search(/<script\b/)
  const templateEnd = scriptAt >= 0 ? scriptAt : text.length
  // template 区先按代码扫（文本节点 {{ t(...) }} 插值），收集字符串字面量
  //（属性绑定表达式）后把内容当表达式二次扫描。
  const template = walkCode(text, 0, templateEnd, true)
  calls.push(...template.calls)
  const T_IN_STRING = /(?<![\w$.])(?:tSafe|\$?t)\s*\(/
  for (const span of template.strings) {
    if (!T_IN_STRING.test(text.slice(span.start, span.end))) continue
    calls.push(...walkCode(text, span.start, span.end, false).calls)
  }
  for (const m of text.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script>/g)) {
    calls.push(...walkCode(text, m.index + m[0].indexOf('>') + 1, m.index + m[0].length - '</script>'.length, false).calls)
  }
  return calls
}

test('词条插值实参：t() 调用实参键必须覆盖词条占位符（zh/en 双侧）', () => {
  const files = webFiles('src', ['.ts', '.vue']).filter((p) => !p.startsWith('src/locales/'))
  assert.ok(files.length > 250, `扫描面塌缩（${files.length} 文件，过滤 locales 后基线 260）——webFiles 失效`)

  const violations: string[] = []
  let argCallCount = 0
  for (const rel of files) {
    const text = code(rel)
    for (const call of collectFileCalls(rel, text)) {
      if (!call.argKeys) continue
      argCallCount++
      const zhText = resolveEntry(zhTree, call.key)
      const enText = resolveEntry(enTree, call.key)
      if (!zhText && !enText) continue
      const zhPh = zhText ? placeholdersOf(zhText) : new Set<string>()
      const enPh = enText ? placeholdersOf(enText) : new Set<string>()
      const missingZh = [...zhPh].filter((p) => !call.argKeys?.has(p))
      const missingEn = [...enPh].filter((p) => !call.argKeys?.has(p))
      if (missingZh.length === 0 && missingEn.length === 0) continue
      violations.push(`${rel}:${call.line}: t('${call.key}') 实参缺词条占位符 → zh 缺 [${missingZh}] / en 缺 [${missingEn}]`)
    }
  }
  // 扫描量下限：防解析失效后零调用点假绿。
  assert.ok(argCallCount > 100, `带实参的 t() 调用点过少（${argCallCount}）——扫描器失效`)
  assert.deepEqual(violations, [], `词条插值实参必须覆盖占位符，共 ${violations.length} 处：\n${violations.join('\n')}`)
})

test('已知契约点：passiveCheckTimeoutAdjusted 占位符与 Rules.vue 实参对表', () => {
  const KEY = 'common.app.rules.msgs.passiveCheckTimeoutAdjusted'
  const zhText = resolveEntry(zhTree, KEY)
  const enText = resolveEntry(enTree, KEY)
  assert.ok(zhText && enText, '词条必须同时存在 zh/en')
  const expected = ['clampedTimeout', 'healthCheckInterval', 'healthCheckTimeout']
  assert.deepEqual([...placeholdersOf(zhText)].sort(), expected, 'zh 词条占位符集合漂移')
  assert.deepEqual([...placeholdersOf(enText)].sort(), expected, 'en 词条占位符集合漂移')

  const rules = code('src/views/Rules.vue')
  const calls = collectFileCalls('src/views/Rules.vue', rules).filter((c) => c.key === KEY)
  assert.equal(calls.length, 1, `Rules.vue 必须恰好有一处 ${KEY} 调用点`)
  const call = calls[0]
  assert.ok(
    call.argKeys?.has('clampedTimeout'),
    `Rules.vue:${call.line} 实参键必须含 clampedTimeout（词条占位符 {clampedTimeout}；实参键拼错=占位符原样露出）`,
  )
})
