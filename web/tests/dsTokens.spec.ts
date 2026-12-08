import { test } from 'node:test'
import assert from 'node:assert/strict'
import { source, webFiles, stripComments } from './_helpers.ts'
import { tokens } from '../src/designTokens.ts'

// 设计令牌一致性守卫（DESIGN_SPEC §27 / 方案 §2、§5.1 ds-tokens）。
//
// 断言三件（每条都是机制，不靠人记）：
//   ① src/styles/main.css 的 `ds-tokens:begin…end` 区与 src/designTokens.ts 的 tokens
//      表**逐键对表**：键集完全相同（CSS 缺失 / TS 缺失 / 任一侧多余 → 红），
//      值逐字相等（驼峰 ↔ --kebab-case 映射）。
//   ② Element Plus 的 --el-color-<semantic>-light-N 与 -dark-2 由 EP 公式重算后与
//      main.css 的值比对（防手抄错；四舍五入半上，与 SCSS mix() 一致）。
//   ③ 废弃变量只允许在本文件的别名处出现声明（值必须是 var(...) 别名，不是新色值）。
//
// 条款映射（方案 §5.5 要求守卫内维护）：
//   DS-COL-1（组件只走 var(--token)）→ 令牌集完整性 + 下游 dsColor 守卫；
//   DS-COL-4（EP 主题与 app 令牌同值）→ ②；
//   §2.9（TS 侧令牌与 CSS 同源）→ ①。

const mainCss = source('src/styles/main.css')

/** 提取颜色/面/线令牌区内的 `--name: value` 声明。 */
const tokenRegion = (css: string): Map<string, string> => {
  const begin = css.indexOf('ds-tokens:begin')
  const end = css.indexOf('ds-tokens:end')
  assert.ok(begin >= 0 && end > begin, 'main.css 必须有 ds-tokens:begin/end 标记（令牌区单源）')
  const region = css.slice(begin, end)
  const out = new Map<string, string>()
  for (const m of region.matchAll(/(--[a-z0-9-]+)\s*:\s*([^;]+);/g)) {
    const name = m[1] as string
    const value = (m[2] as string).trim()
    assert.ok(!out.has(name), `令牌区重复声明 ${name}`)
    out.set(name, value)
  }
  return out
}

/** 全部 `:root` 内的自定义属性声明（含后续 token 块）。 */
const allRootDecls = (css: string): Map<string, string> => {
  const out = new Map<string, string>()
  for (const block of css.matchAll(/:root\s*\{([\s\S]*?)\n\}/g)) {
    for (const m of (block[1] as string).matchAll(/(--[a-z0-9-]+)\s*:\s*([^;]+);/g)) {
      if (!out.has(m[1] as string)) out.set(m[1] as string, (m[2] as string).trim())
    }
  }
  return out
}

/** 驼峰键 → CSS 变量名（primaryBg → --primary-bg）。 */
const cssName = (key: string): string =>
  `--${key.replace(/[A-Z]/g, (c) => `-${c.toLowerCase()}`)}`

test('设计令牌：designTokens.ts 与 main.css 令牌区逐键相等（缺失/多余/值漂移全红）', () => {
  const cssTokens = tokenRegion(mainCss)
  const tsKeys = Object.keys(tokens)
  const cssKeySet = new Set([...cssTokens.keys()])

  // ① 键集：TS → CSS 缺失
  for (const key of tsKeys) {
    const name = cssName(key)
    assert.ok(cssKeySet.has(name), `designTokens.ts 的 ${key}（${name}）在 main.css 令牌区缺失`)
  }
  // ② 键集：CSS → TS 缺失（令牌区新增颜色必须同步进 TS，否则 TS 侧算不出图表色）
  for (const name of cssKeySet) {
    const present = tsKeys.some((k) => cssName(k) === name)
    assert.ok(present, `main.css 令牌区的 ${name} 在 designTokens.ts 缺失（新增颜色令牌必须两侧同步）`)
  }
  // ③ 值：逐字相等（大小写不敏感比较，统一按小写十六进制/关键字）
  for (const key of tsKeys) {
    const cssValue = (cssTokens.get(cssName(key)) as string).toLowerCase()
    assert.equal(cssValue, (tokens as Record<string, string>)[key].toLowerCase(), `${cssName(key)} 两侧值不同`)
  }
  assert.equal(cssKeySet.size, tsKeys.length, '两组令牌数量必须一致（多余项见上）')
})

/** EP mix()：ratio 为白/黑所占比例，round 半上。 */
const mix = (hex: string, withHex: '#fff' | '#000', ratio: number): string => {
  const parse = (h: string): [number, number, number] => [
    parseInt(h.slice(1, 3), 16),
    parseInt(h.slice(3, 5), 16),
    parseInt(h.slice(5, 7), 16),
  ]
  const base = parse(hex)
  const other = withHex === '#fff' ? [255, 255, 255] : [0, 0, 0]
  const to = (v: number, o: number): string =>
    Math.round(v + (o - v) * ratio)
      .toString(16)
      .padStart(2, '0')
  return `#${to(base[0], other[0] as number)}${to(base[1], other[1] as number)}${to(base[2], other[2] as number)}`
}

test('Element Plus 调色板：light-3/5/7/8/9 与 dark-2 必须符合 EP 公式（禁手抄）', () => {
  const decls = allRootDecls(mainCss)
  const semantics: Record<string, string> = {
    primary: tokens.primary,
    success: tokens.success,
    warning: tokens.warning,
    danger: tokens.danger,
    info: tokens.info,
  }
  for (const [name, base] of Object.entries(semantics)) {
    for (const n of [3, 5, 7, 8, 9]) {
      const key = `--el-color-${name}-light-${n}`
      assert.equal(
        (decls.get(key) ?? '').toLowerCase(),
        mix(base, '#fff', n / 10),
        `${key} 与 mix(#fff, ${base}, ${n * 10}%) 不一致`,
      )
    }
    const dark = `--el-color-${name}-dark-2`
    assert.equal((decls.get(dark) ?? '').toLowerCase(), mix(base, '#000', 0.2), `${dark} 与 mix(#000, ${base}, 20%) 不一致`)
  }
  // 语义主键必须直接取 app 令牌（不留第二份色值）
  for (const name of Object.keys(semantics)) {
    assert.equal(decls.get(`--el-color-${name}`), `var(--${name})`, `--el-color-${name} 必须 var(--${name})`)
  }
  assert.equal(decls.get('--el-color-error'), 'var(--danger)', '--el-color-error 必须归 --danger')
})

test('废弃变量：只允许别名声明，且不得再新增色值/被令牌区收录', () => {
  const decls = allRootDecls(mainCss)
  const aliases: Record<string, string> = {
    '--text-tertiary': 'var(--text-muted)',
    '--border-light': 'var(--border-strong)',
    '--border-lighter': 'var(--border-subtle)',
  }
  for (const [name, value] of Object.entries(aliases)) {
    assert.equal(decls.get(name), value, `${name} 必须保留为 ${value} 别名（保引用不炸）`)
  }
  // 别名区之外不得出现这三个名字的声明（防「别名 + 真值」双份漂移）
  const cssNoAliasBlock = mainCss
    .replace(/--text-tertiary: var\(--text-muted\);/g, '')
    .replace(/--border-light: var\(--border-strong\);/g, '')
    .replace(/--border-lighter: var\(--border-subtle\);/g, '')
  for (const name of Object.keys(aliases)) {
    assert.doesNotMatch(cssNoAliasBlock, new RegExp(`${name}\\s*:`), `${name} 只允许一处别名声明`)
  }
  const region = tokenRegion(mainCss)
  for (const name of Object.keys(aliases)) {
    assert.ok(!region.has(name), `${name} 是废弃变量，不得进令牌区（新代码不许消费）`)
  }
})

test('语义浅底与面/线令牌齐备（图标块与卡头/表格底色不得缺档）', () => {
  const region = tokenRegion(mainCss)
  const required = [
    '--primary-bg', '--success-bg', '--warning-bg', '--danger-bg', '--info-bg', '--accent-bg',
    '--surface-card', '--surface-head', '--surface-note', '--surface-stripe', '--surface-hover',
    '--border', '--border-strong', '--border-subtle',
  ]
  for (const name of required) assert.ok(region.has(name), `令牌区缺 ${name}`)
  // 取色口径（项目所有者拍定）：卡片边框 = #ebeef5，不改观感
  assert.equal(region.get('--border'), '#ebeef5', '--border 定案 #ebeef5（卡片边框不改观感）')
  assert.equal(region.get('--primary'), '#3b82f6', '主色 = 品牌蓝 #3b82f6')
})

// DS-COL-7（DESIGN_SPEC §27.28.8）：无回退值的 var(--token) 引用的令牌必须已在
// 样式源里声明。未声明的令牌不会「回落到组件库默认」——声明本身仍赢层叠，按 unset
// 计算：规则表固定操作列曾引用从未定义的 --surface，压掉 Element Plus 的不透明
// 背景，横向滚动时隔行与表头的操作列变透明、透出状态列（audit167 A167-W02-P3-03）。
// 带回退值的引用（var(--x, var(--y))）不在此门内：回退即显式声明了缺省行为。
const styleSources = (): Array<[string, string]> => {
  const out: Array<[string, string]> = webFiles('src/styles', ['.css']).map((p) => [p, source(p)])
  for (const p of webFiles('src', ['.vue'])) {
    const s = source(p)
    for (const m of s.matchAll(/<style[^>]*>([\s\S]*?)<\/style>/g)) out.push([p, m[1] as string])
  }
  return out
}

const undefinedTokenRefs = (sources: Array<[string, string]>): string[] => {
  const declared = new Set<string>()
  const uses: Array<[string, string]> = []
  for (const [p, raw] of sources) {
    const css = stripComments(raw)
    for (const m of css.matchAll(/(--[a-zA-Z0-9-]+)\s*:/g)) declared.add(m[1] as string)
    // 带回退值的 var(--x, …) 整段剔除（含嵌套的回退引用）后再找无回退的引用。
    const noFallback = css.replace(/var\(\s*--[a-zA-Z0-9-]+\s*,(?:[^()]|\([^()]*\))*\)/g, '')
    for (const m of noFallback.matchAll(/var\(\s*(--[a-zA-Z0-9-]+)\s*\)/g)) uses.push([p, m[1] as string])
  }
  return uses
    .filter(([, name]) => !name.startsWith('--el-') && !declared.has(name))
    .map(([p, name]) => `${p}: var(${name})`)
}

test('DS-COL-7：无回退值的 var(--token) 引用的令牌必须已声明', () => {
  const bad = undefinedTokenRefs(styleSources())
  assert.deepEqual([...new Set(bad)], [], '以下 var() 引用了从未声明的令牌（不会回落到组件库默认，而是按 unset 计算）')
})

test('DS-COL-7 判别自检：引用未声明令牌必须被识别，已声明或带回退值的放行', () => {
  const bad = undefinedTokenRefs([['x.css', 'a { background: var(--surface) }']])
  assert.deepEqual(bad, ['x.css: var(--surface)'], '变异未生效：未声明的 --surface 未被识别')
  assert.deepEqual(undefinedTokenRefs([
    ['x.css', ':root { --surface: #fff; } /* var(--ghost) */ a { color: var(--surface); border: 1px solid var(--edge, var(--border)) }'],
  ]), [], '已声明、注释里、带回退值的引用不得误报')
})
