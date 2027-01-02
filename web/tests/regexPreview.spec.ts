// 正则预览编译：合法性以后端 RE2(coraza) 为准。中置内联 flag((?i)) 在 JS
// 不识别，须剥离后试编译；剥离正则不得要求 flag 后紧跟非 ')' 字符——RE2 允许
// flag 紧邻分组闭括号（如 `(a(?i)b)`），旧 lookahead `(?=[^)]|$)` 会漏剥离并
// 把合法规则误判语法错误（保存被前端预校验挡住）。
//
// 运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { compileJSRegex } from '../src/utils/regexPreview.ts'
import { code } from './_helpers.ts'

test('RE2 合法 flag 形态不误拒：lead/中置/紧邻闭括号/flag 组/命名组/取反', () => {
  const valid = [
    '(?i)abc',
    'a(?m)b',
    '(a(?i)b)',
    '(?:abc(?i))',
    '(?i:abc)',
    '(?P<name>a)',
    '(?-i)a',
    'a(?i)(b)',
    '(?i)(?m)abc',
    'a(?i)b(?m:c)',
  ]
  for (const pattern of valid) {
    assert.equal(compileJSRegex(pattern).valid, true, `${pattern} 是 RE2 合法形态，不得误判`)
  }
})

test('真语法错误仍判 invalid（剥离兜底不得掩盖未闭合括号/非法 flag）', () => {
  for (const pattern of ['a(', '(?i', '(?q)abc', '(?=x)', '\\1', '\\k<n>']) {
    assert.equal(compileJSRegex(pattern).valid, false, `${pattern} 必须判非法`)
  }
})

test('SecurityRules 预览编译委托 utils 单源（不再内联第二份剥离逻辑）', () => {
  const page = code('src/views/security/SecurityRules.vue')
  assert.match(page, /import \{ compileJSRegex \} from '@\/utils\/regexPreview'/, '预览编译必须走共享 util')
  assert.doesNotMatch(page, /const midFlagStripped = src\.replace/, '内联编译实现不得残留（双源会再次漂移）')
})

test('RE2 合法字面与转义形态不误判 lookaround 或反向引用：词法扫描跳过字符类、引用块与转义对', () => {
  const valid = ['[(?=]', '\\\\1', '\\(?=', '\\Q(?=\\E', '\\Q\\1\\E', '\\\\k<', '\\Q||\\E', '[\\|]', '(?:)', '^/admin$|/login$', '\\|']
  for (const pattern of valid) {
    assert.equal(compileJSRegex(pattern).valid, true, `${pattern} 是 RE2 合法形态，词法预检不得误判`)
  }
  for (const pattern of ['(?=x)', '(?!x)', '(?<=x)', '(?<!x)', '\\1', '\\k<n>']) {
    assert.equal(compileJSRegex(pattern).valid, false, `${pattern} 裸 lookaround 或反向引用必须判非法`)
  }
})

test('RE2 空分支预检：首尾单竖线、组内相邻竖线、双竖线全部判 invalid，转义/字符类/引用块不误伤', () => {
  for (const pattern of ['(^/admin$|)', '|^/admin$', '^/admin$|', '(|/a)', '(/a|)', 'a||b', 'foo(|)bar']) {
    assert.equal(compileJSRegex(pattern).valid, false, `空分支正则 ${pattern} 必须判 invalid`)
  }
  for (const pattern of ['\\|', '[|]', '(foo|bar)', '\\Q||\\E', '(?:)', '^/admin$|/login$']) {
    assert.equal(compileJSRegex(pattern).valid, true, `合法正则 ${pattern} 不得误拒`)
  }
})
