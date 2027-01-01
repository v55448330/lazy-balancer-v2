// 配置项标签 ≤ 6 个汉字（2026-11-30 约定）：el-form-item / FormRow 的 label 经 t() 解析
// 成中文后，汉字数不得超过 6；超出者要么缩短标签、把解释挪到字段说明，要么在
// LABEL_LENGTH_ALLOWLIST 登记路径与理由。英文不限（英文按词折行，不是汉字计数问题）。
//
// 扫描面 = 全站 .vue 模板里静态可解析的 :label="t('…')" 与汉字字面量 label="…"；
// 动态标签（:label="someComputed"）无法静态解析，单独计数并在变化时提醒复核。
//
// 运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { globSync } from 'node:fs'
import { fileURLToPath } from 'node:url'

import { i18n } from '../src/i18n/index.ts'

type LocaleTree = { [key: string]: unknown }

const MAX_HAN = 6
const HAN = /\p{Script=Han}/u
const HAN_ALL = /\p{Script=Han}/gu
// 标签属性：:label="t('key')"（可解析）或 label="含汉字的字面量"；只看表单项/自绘行的标签。
const TAG = /<(el-form-item|FormRow)\b([^>]*?)>/g
const LABEL_T = /:label="t\('([^']+)'\)"/
const LABEL_LITERAL = /(?:^|\s)label="([^"]*)"/
const LABEL_DYNAMIC = /(?:^|\s)(?::label|v-bind:label)="(?!t\(')([^"]+)"/
const QUOTED = /'([^']*)'|"([^"]*)"/g
const IDENT = /[$_\p{ID_Start}][$\u200c\u200d\p{ID_Continue}]*/gu
const JS_KEYWORDS: Record<string, true> = { true: true, false: true, null: true, undefined: true, new: true, return: true, typeof: true }

const hanCount = (s: string): number => (s.match(HAN_ALL) ?? []).length

/** 提取标签表达式直接内嵌的字符串字面量，以及其引用标识符在脚本中的字符串字面量定义。 */
const dynamicLabelTexts = (expr: string, script: string): string[] => {
  const found: string[] = []
  for (const q of expr.matchAll(QUOTED)) {
    const s = q[1] ?? q[2] ?? ''
    if (HAN.test(s)) found.push(s)
  }
  const exprNoStrings = expr.replace(QUOTED, ' ')
  for (const idm of exprNoStrings.matchAll(IDENT)) {
    const name = idm[0]
    const before = exprNoStrings.slice(0, idm.index)
    const after = exprNoStrings.slice((idm.index ?? 0) + name.length)
    if (name === 't' || JS_KEYWORDS[name] || /\.\s*$/.test(before) || /^\s*\(/.test(after)) continue
    const decl = new RegExp(`(?:const|let|var)\\s+${name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b[^=\\n]*=`).exec(script)
    if (!decl) continue
    const start = (decl.index ?? 0) + decl[0].length
    const rest = script.slice(start, start + 2000)
    const endMatch = /;\s*\n|\n(?=\S)/.exec(rest)
    const rhs = endMatch ? rest.slice(0, endMatch.index) : rest.split('\n')[0]
    for (const q of rhs.matchAll(QUOTED)) {
      const s = q[1] ?? q[2] ?? ''
      if (HAN.test(s)) found.push(s)
    }
  }
  return found
}

const resolveZh = (tree: LocaleTree, key: string): string | undefined =>
  key.split('.').reduce<unknown>((node, part) => (node as LocaleTree | undefined)?.[part], tree) as string | undefined

const webRoot = fileURLToPath(new URL('..', import.meta.url))

test('配置项标签不超过 6 个汉字', () => {
  const messages = i18n.global.messages.value as Record<string, LocaleTree>
  const zh = messages['zh-CN'] ?? {}
  assert.ok(Object.keys(zh).length > 0, 'i18n 实例必须挂载中文词条')

  const offenders: string[] = []
  const unresolved: string[] = []
  let dynamic = 0
  let scanned = 0
  for (const file of globSync('src/**/*.vue', { cwd: webRoot })) {
    const src = readFileSync(`${webRoot}/${file}`, 'utf8')
    const scripts = [...src.matchAll(/<script[^>]*>([\s\S]*?)<\/script>/g)].map((s) => s[1]).join('\n')
    for (const m of src.matchAll(TAG)) {
      const attrs = m[2] ?? ''
      const line = src.slice(0, m.index).split('\n').length
      const at = `${file}:${line}`
      const key = LABEL_T.exec(attrs)?.[1]
      if (key) {
        scanned++
        const text = resolveZh(zh, key)
        if (text === undefined) {
          unresolved.push(`${at} ${key}`)
          continue
        }
        if ((text.match(HAN_ALL) ?? []).length > MAX_HAN) offenders.push(`${at} ${key} = ${text}`)
        continue
      }
      const literal = LABEL_LITERAL.exec(attrs)?.[1]
      if (literal && HAN.test(literal)) {
        scanned++
        if ((literal.match(HAN_ALL) ?? []).length > MAX_HAN) offenders.push(`${at} 字面量 = ${literal}`)
        continue
      }
      const dynExpr = LABEL_DYNAMIC.exec(attrs)?.[1]
      if (dynExpr !== undefined) {
        dynamic++
        for (const text of dynamicLabelTexts(dynExpr, scripts)) {
          if (hanCount(text) > MAX_HAN) offenders.push(`${at} 动态标签 = ${text}`)
        }
      }
    }
    // 脚本对象字面量里的 label: '…'（数组/配置驱动的表单项标签）。
    for (const lm of scripts.matchAll(/\blabel\s*:\s*(['"])([^'"]*?)\1/g)) {
      const text = lm[2]
      if (HAN.test(text) && hanCount(text) > MAX_HAN) offenders.push(`${file} 对象 label = ${text}`)
    }
  }
  // 扫描面防线：标签数量级正确，否则守卫假绿。
  assert.ok(scanned > 150, `只解析到 ${scanned} 个表单项标签（扫描面可能失效）`)
  assert.deepEqual(unresolved, [], `${unresolved.length} 个标签键在中文词条里不存在`)
  assert.deepEqual(offenders, [], `有 ${offenders.length} 个配置项标签超过 ${MAX_HAN} 个汉字（动态标签 ${dynamic} 个未静态解析）:\n` + offenders.join('\n'))

  // R-1 判别自测：7 个汉字必须判红，6 个不得误报，英文不计。
  assert.equal(('确认攻击打底比例'.match(HAN_ALL) ?? []).length, 8)
  // 6 字样例取一个与产品文案无关的词，避免产品标签调整时误伤本自测。
  assert.equal(('统计时间窗口'.match(HAN_ALL) ?? []).length, 6)
  assert.equal(('Blocked IPs'.match(HAN_ALL) ?? []).length, 0)
})
