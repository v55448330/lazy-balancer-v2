// 词条消息语法守卫（2026-12-08 实录）：vue-i18n 把 `{{x}}` 当作「占位符里嵌占位符」
// 解析，消息编译报 Not allowed nest placeholder → 用到该词条的组件整块渲染函数
// 抛错（邮件通道编辑弹框的「传输配置」整个表单消失，只剩分区标题，且界面无任何
// 提示）。词条文本里要显示字面量花括号必须写成 {'{'}…{'}'}（仓库既有口径）。
//
// 检查形态：遍历 zh-CN / en 两棵词条树的全部叶子字符串，裸 `{{` / `}}`（未被
// {'{'} / {'}'} 转义）即违规。运行：cd web && node --test tests/i18nMessageSyntax.spec.ts

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { i18n } from '../src/i18n/index.ts'

type Tree = Record<string, unknown>
const messages = i18n.global.messages.value as Record<string, Tree>
/** 把已转义的字面量花括号记号摘掉后，剩下的裸双花括号即违规。 */
// 任何转义记号 {'x'}（含 {'@'} / {'{'} / {'}'}）都是合法的字面量写法
const stripEscaped = (s: string): string => s.replace(/\{'[^']*'\}/g, '§')

// 不带 /g：带全局标志的正则直接 .test() 会把 lastIndex 带到下一次调用，相邻两条
// 违规词条的第二条可能漏报（守卫仍红，只是清单不全）。
const RAW_DOUBLE_BRACE = /\{\{|\}\}/

const offenders: string[] = []
for (const [lang, tree] of Object.entries(messages)) {
  const walk = (node: unknown, path: string) => {
    if (typeof node === 'string') {
      if (RAW_DOUBLE_BRACE.test(stripEscaped(node).replaceAll('§§', '§§'))) offenders.push(`${lang} ${path}: ${node.slice(0, 70)}`)
      return
    }
    if (node && typeof node === 'object') {
      for (const [k, v] of Object.entries(node as Tree)) walk(v, path ? `${path}.${k}` : k)
    }
  }
  walk(tree, lang)
}

test('词条文本不得含裸双花括号（vue-i18n 嵌套占位符会让组件渲染抛错）', () => {
  assert.deepEqual(offenders, [])
})

// 单花括号同样受限：`{` 后面只能是占位符名或转义记号（2026-12-09 实录：规则测试的
// curl 占位词条示例里写了 '{"a":1}'，vue-i18n 把它当插值编译失败，整个字段连同输入框
// 不渲染且无任何提示；双花括号守卫对它恒绿）。
const AFTER_STRIP_PLACEHOLDER = /\{[A-Za-z0-9_]+\}/g
const strayBraceOffenders: string[] = []
for (const [lang, tree] of Object.entries(messages)) {
  const walk = (node: unknown, path: string) => {
    if (typeof node === 'string') {
      const rest = stripEscaped(node).replace(AFTER_STRIP_PLACEHOLDER, '')
      if (rest.includes('{') || rest.includes('}')) strayBraceOffenders.push(`${lang} ${path}: ${node.slice(0, 70)}`)
      return
    }
    if (node && typeof node === 'object') {
      for (const [k, v] of Object.entries(node as Tree)) walk(v, path ? `${path}.${k}` : k)
    }
  }
  walk(tree, lang)
}

test('词条文本里的花括号只能是占位符或转义记号（其他形态会让组件渲染抛错）', () => {
  assert.deepEqual(strayBraceOffenders, [])
})

test('判别自检：示例里的 JSON 花括号会被判违规', () => {
  const bad = `curl --data '{"a":1}'`
  const rest = stripEscaped(bad).replace(AFTER_STRIP_PLACEHOLDER, '')
  assert.ok(rest.includes('{'))
  assert.equal(stripEscaped('a {n} b').replace(AFTER_STRIP_PLACEHOLDER, '').includes('{'), false)
})

// 判别自检：守卫必须能认出事故形态，并放过仓库既有的转义写法。
test('守卫鉴别力：裸双花括号判违规，转义写法放行', () => {
  assert.equal(RAW_DOUBLE_BRACE.test(stripEscaped('支持 {{title}} 等占位符')), true)
  assert.equal(RAW_DOUBLE_BRACE.test(stripEscaped("占位符 {'{'}title{'}'} 原样显示")), false)
  // 转义写法与真违规并存时仍能抓到违规——只拿「纯转义样本」自检，测不出转义函数失效。
  assert.equal(RAW_DOUBLE_BRACE.test(stripEscaped("占位符 {'{'}title{'}'} 与 {{bad}} 混排")), true)
  // lastIndex 不残留：同一正则连着判两条违规，第二条也必须判违规。
  assert.equal(RAW_DOUBLE_BRACE.test('{{a}}') && RAW_DOUBLE_BRACE.test('b}}'), true)
  // 事故形态：/g 正则两次 .test() 交替返回 true/false。
  const globalFlagged = /\{\{|\}\}/g
  assert.equal(globalFlagged.test('{{a}}') && globalFlagged.test('b}}'), false)
})
