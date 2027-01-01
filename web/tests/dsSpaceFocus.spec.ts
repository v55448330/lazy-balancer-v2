// 间距令牌尺与焦点环守卫（设计规范 §27 / 设计系统 v1.1 §2.8、§2.9，B2/B3 批）。
//
// 条款 → 断言映射：
//   DS-SP-1 padding/margin/gap 只允许令牌尺 {0,1,2,4,6,8,12,16,20,24,32}px → test 1
//   DS-SP-5 禁负间距（命中区两处登记白名单）                                  → test 1
//   DS-ST-2 focus-visible 全局单源（--focus-ring），组件侧只留白名单           → test 2
//   DS-ST-8 outline:none 只允许有替代焦点环（EP 表单控件/编辑器/暗色画布）      → test 3
//   DS-ST-4 禁 JS hover 模拟                                                  → test 3
//
// 运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, source, webFiles } from './_helpers.ts'

const VUE = webFiles('src', ['.vue'])
const SPACING_SCALE: Record<number, true> = { 0: true, 1: true, 2: true, 4: true, 6: true, 8: true, 12: true, 16: true, 20: true, 24: true, 32: true }

/** 间距越档白名单（逐条理由）：
 *  - ThreatScreen：暗色大屏自成视觉域，B4 批统一（§2.9 未含图表/大屏域）；
 *  - AccessibleLink：1px padding / -1px -3px margin 是键盘命中区扩展（焦点环不裁切）；
 *  - IPLocationAction：-1px -3px 同上（IP 快捷处置弹层命中区）。 */
const SPACING_WHITELIST: Record<string, true> = {
  'src/views/security/ThreatScreen.vue': true,
  'src/components/common/AccessibleLink.vue': true,
  'src/views/security/IPLocationAction.vue': true,
}

const styleBlocks = (text: string): string =>
  /<style[^>]*>/.test(text)
    ? [...text.matchAll(/<style[^>]*>([\s\S]*?)<\/style>/g)].map((m) => m[1]).join('\n')
    : text

/** 按括号配对整体剔除 var()（含嵌套括号与 fallback 内的 px），返回剩余 CSS 文本。 */
const stripCssVars = (value: string): string => {
  let out = ''
  for (let i = 0; i < value.length; i++) {
    if (value.startsWith('var(', i)) {
      let depth = 0
      let j = i + 3
      for (; j < value.length; j++) {
        if (value[j] === '(') depth++
        else if (value[j] === ')') {
          depth--
          if (depth === 0) {
            j++
            break
          }
        }
      }
      i = j - 1
      continue
    }
    out += value[i]
  }
  return out
}

/** 间距越档 + 负值（判据单源：自检与全仓断言共用；先剔除 var() 再校验剩余 px）。 */
const spacingViolations = (cssText: string): string[] => {
  const bad: string[] = []
  for (const m of cssText.matchAll(/(?:^|[;{\s])((?:padding|margin|gap)(?:-[a-z]+)?)\s*:\s*([^;}]+)/g)) {
    for (const value of stripCssVars(m[2]).matchAll(/(-?\d+(?:\.\d+)?)px/g)) {
      const n = Number(value[1])
      if (n < 0) bad.push(`${m[1]}: ${m[2].trim()}（负值）`)
      else if (!SPACING_SCALE[n]) bad.push(`${m[1]}: ${m[2].trim()}`)
    }
  }
  return bad
}

test('DS-SP-1/5：间距只取令牌尺，负间距清零（白名单外）', () => {
  assert.deepEqual(spacingViolations('.a { padding: 10px 14px; }'), ['padding: 10px 14px', 'padding: 10px 14px'])
  assert.deepEqual(spacingViolations('.a { gap: 12px; margin: 0 auto; }'), [])
  assert.deepEqual(spacingViolations('.a { margin: -1px -3px; }'), ['margin: -1px -3px（负值）', 'margin: -1px -3px（负值）'])
  const bad = VUE.filter((f) => !SPACING_WHITELIST[f]).flatMap((f) => spacingViolations(styleBlocks(code(f))).map((v) => `${f}: ${v}`))
  assert.deepEqual(bad, [], `间距越档（令牌尺 0/1/2/4/6/8/12/16/20/24/32）：\n${bad.join('\n')}`)
  const css = spacingViolations(styleBlocks(source('src/styles/main.css')))
  // main.css 只允许 1px 描边与令牌；含 var() 的混写声明也先剔除 var() 再校验剩余 px。
  assert.deepEqual(css, [], `main.css 间距必须取令牌：\n${css.join('\n')}`)
})

test('DS-ST-2：focus-visible 全局单源（--focus-ring），组件内只剩登记白名单', () => {
  const css = source('src/styles/main.css')
  assert.match(css, /--focus-ring:\s*2px solid var\(--primary\)/)
  assert.match(css, /:focus-visible\s*\{\s*border-radius:\s*0;\s*outline:\s*var\(--focus-ring\);\s*outline-offset:\s*2px;/, '全局焦点环规则缺失或漂移')
  assert.equal(css.includes('#app :focus-visible'), false, '全局焦点环不得带 #app 前缀（弹框 teleport 到 body 会漏掉）')
  // 白名单：表格 cell-tip 内嵌层需要自己的环（表格行 hover 底色改变对比度）。
  const allowed: Record<string, true> = { 'src/views/security/SecurityEvents.vue': true }
  const bad = VUE.filter((f) => !allowed[f] && code(f).includes(':focus-visible'))
  assert.deepEqual(bad, [], `组件内不得自写 :focus-visible（全局单源）：${bad.join(', ')}`)
  assert.match(code('src/views/security/SecurityEvents.vue'), /\.cell-tip:focus-visible/)
})

test('DS-ST-8/4：outline:none 只在有替代焦点环处；JS hover = 0', () => {
  const allowed: Record<string, true> = {
    'src/styles/main.css': true,
    'src/components/CodeEditor.vue': true,
    'src/views/security/ThreatScreen.vue': true,
  }
  const bad = VUE.filter((f) => !allowed[f] && /outline:\s*none/.test(code(f)))
  assert.deepEqual(bad, [], `outline:none 只允许 EP 表单控件/代码编辑器/暗色画布：${bad.join(', ')}`)
  const cssOnly = VUE.filter((f) => f !== 'src/styles/main.css' && /outline:\s*none/.test(code(f)))
  assert.deepEqual(cssOnly.filter((f) => !allowed[f]), [])
  const jsHover = VUE.filter((f) => /@mouseenter|mouseenter\(|onmouseover/.test(code(f)))
  assert.deepEqual(jsHover, [], `禁 JS 模拟 hover：${jsHover.join(', ')}`)
})
