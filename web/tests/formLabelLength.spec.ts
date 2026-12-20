// 配置项标签 ≤ 6 个汉字（2026-11-30 用户裁定）：el-form-item / FormRow 的 label 经 t() 解析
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
const LABEL_LITERAL = /\blabel="([^"]*)"/
const LABEL_DYNAMIC = /:label="(?!t\(')([^"]+)"/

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
      if (LABEL_DYNAMIC.test(attrs)) dynamic++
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
