// 颜色与语义守卫（DESIGN_SPEC §27 家族「颜色/标签」DS-COL-1~4、DS-TG-2；B4 批）。
//
// 条款 → 断言映射：
//   DS-COL-1 组件/页面禁写色值字面量，只允许 6 个单源文件（逐条理由见白名单） → test 1
//   DS-COL-2 图表色序 c1–c6 只在 designTokens；chartTheme 只做语义别名            → test 1/4
//   DS-COL-3 暗色大屏域 --ts-* 与 JS 镜像 threatTokens 逐键同值                    → test 2
//   DS-TG-2 禁覆写 --el-tag-*                                                     → test 3
//   §1.4 废弃别名（--border-light / --border-lighter / --text-tertiary）消费 = 0    → test 3
//
// 运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, source, webFiles } from './_helpers.ts'
import { threatTokens } from '../src/utils/threatTokens.ts'

const SOURCE_FILES = webFiles('src', ['.vue', '.ts', '.css'])

/** 色值字面量的**唯一**允许处（每一条都必须有理由，新增须同提交说明）。 */
const SOURCE_WHITELIST: Record<string, string> = {
  // 颜色/面/线令牌单源；CSS 侧由 tests/dsTokens.spec.ts 逐键对表
  'src/designTokens.ts': '颜色令牌单源（TS 侧）',
  // 全局契约：令牌区声明、EP 映射（light-N/dark-2 由公式生成）、阴影/遮罩/滚动条
  'src/styles/main.css': '全局令牌声明与 EP 映射单源',
  // 威胁大屏暗色域令牌单源（--ts-*）
  'src/styles/threat-screen-tokens.css': '暗色大屏域令牌单源（CSS 侧）',
  // 暗色域 JS 镜像（Canvas/Three.js 取不到 CSS 变量；与 CSS 逐键对表见 test 2）
  'src/utils/threatTokens.ts': '暗色大屏域令牌单源（JS 侧镜像）',
  // ANSI 终端调色板：终端 16 色/256 索引的语义色，不是界面配色（改为主题色会篡改日志语义）
  'src/utils/ansi.ts': 'ANSI 终端调色板（日志渲染语义色）',
  // OKLab 插值按数值计算 rgb()：运行期派生色，静态不可令牌化
  'src/utils/threatShared.ts': 'OKLab 插值计算的运行期颜色',
}

const HEX = /#[0-9a-fA-F]{3,8}\b/g
const RGB = /\b(?:rgba?|hsla?)\([^)]*\)/g
// THREE.Color(r,g,b) 浮点三元组：Canvas/Three 域的裸色值形态，hex/rgb/hsl 正则看不见
// （DS-TS-2 令牌化契约的守卫盲区，补模式后与 hex/rgb 同扫）。
const THREE_COLOR = /\bnew\s+THREE\.Color\(\s*(?:0(?:\.\d+)?|1(?:\.0+)?)\s*,\s*(?:0(?:\.\d+)?|1(?:\.0+)?)\s*,\s*(?:0(?:\.\d+)?|1(?:\.0+)?)\s*\)/g

/** 字面色值判定（自检与全仓断言共用；返回命中片段）。 */
const colorLiterals = (text: string): string[] => [...(text.match(HEX) ?? []), ...(text.match(RGB) ?? []), ...(text.match(THREE_COLOR) ?? [])]

test('DS-COL-1：白名单外不得出现色值字面量（hex/rgb/hsl/THREE.Color 三元组）', () => {
  // 自检（R-1 变异）：同一检测函数必须能命中坏样本、放行令牌引用
  assert.deepEqual(colorLiterals('.a { color: #ff0000; background: rgb(1 2 3); }'), ['#ff0000', 'rgb(1 2 3)'])
  assert.deepEqual(colorLiterals('.a { color: var(--primary); background: color-mix(in srgb, var(--danger) 10%, transparent); }'), [])
  assert.deepEqual(colorLiterals('const c = tokens.primary'), [])
  // THREE.Color 浮点三元组必须命中（旧正则盲区）；令牌取色与无参构造放行
  assert.deepEqual(colorLiterals('const c = new THREE.Color(0.56, 0.9, 1)'), ['new THREE.Color(0.56, 0.9, 1)'], 'THREE.Color 浮点三元组必须命中')
  assert.deepEqual(colorLiterals('const c = new THREE.Color(threatTokens.hoverDot)'), [])
  assert.deepEqual(colorLiterals('const c = new THREE.Color()'), [])

  const bad = SOURCE_FILES.filter((f) => !SOURCE_WHITELIST[f]).flatMap((f) =>
    colorLiterals(code(f)).map((lit) => `${f}: ${lit}`),
  )
  assert.deepEqual(bad, [], `白名单外色值字面量（改取 var(--token)/tokens.x）：\n${bad.join('\n')}`)
})

test('DS-COL-3：威胁大屏域 --ts-* 与 threatTokens 逐键同值（缺键/多键/漂移全红）', () => {
  const css = source('src/styles/threat-screen-tokens.css')
  const cssTokens = new Map<string, string>()
  for (const m of css.matchAll(/(--ts-[a-z0-9-]+)\s*:\s*([^;]+);/g)) cssTokens.set(m[1] as string, (m[2] as string).trim().toLowerCase())
  const tsKeys = Object.keys(threatTokens) as Array<keyof typeof threatTokens>

  assert.ok(cssTokens.size > 0, 'threat-screen-tokens.css 必须有 --ts-* 声明')
  for (const key of tsKeys) {
    const name = `--ts-${key.replace(/[A-Z]/g, (c) => `-${c.toLowerCase()}`)}`
    assert.ok(cssTokens.has(name), `threatTokens.${key}（${name}）在 CSS 侧缺失`)
    assert.equal(cssTokens.get(name), String(threatTokens[key]).toLowerCase(), `${name} 两侧值不同`)
  }
  for (const name of cssTokens.keys()) {
    assert.ok(
      tsKeys.some((k) => name === `--ts-${k.replace(/[A-Z]/g, (c) => `-${c.toLowerCase()}`)}`),
      `CSS 侧 ${name} 在 threatTokens 缺失（新增令牌必须两侧同步）`,
    )
  }
  assert.equal(cssTokens.size, tsKeys.length, '两侧令牌数量必须一致')
})

test('DS-TG-2 / §1.4：禁覆写 --el-tag-*，废弃别名消费清零', () => {
  // 自检（R-1 变异）：覆写形态命中、读取形态放行
  assert.equal(/--el-tag-[a-z-]+\s*:/.test('.x { --el-tag-bg-color: red; }'), true)
  assert.equal(/--el-tag-[a-z-]+\s*:/.test('.x { background: var(--el-tag-bg-color); }'), false)

  const tagOverrides = SOURCE_FILES.filter((f) => f !== 'src/styles/main.css' && /--el-tag-[a-z-]+\s*:/.test(code(f)))
  assert.deepEqual(tagOverrides, [], `组件不得覆写 --el-tag-*（标签色只由 StatusTag 语义 tone 决定）：${tagOverrides.join(', ')}`)

  const DEPRECATED = /var\(--(?:border-light|border-lighter|text-tertiary)\)/
  assert.equal(DEPRECATED.test('.a { color: var(--border-light); }'), true)
  const deprecatedUsers = SOURCE_FILES.filter((f) => f !== 'src/styles/main.css' && DEPRECATED.test(code(f)))
  assert.deepEqual(deprecatedUsers, [], `废弃别名消费必须改语义令牌（--border-strong/--border-subtle/--text-muted）：${deprecatedUsers.join(', ')}`)
})

test('DS-COL-2：chartTheme 只做语义别名（色值只在 designTokens）', () => {
  const theme = code('src/utils/chartTheme.ts')
  assert.match(theme, /from '\.\.\/designTokens(\.ts)?'/, 'chartTheme 必须从 designTokens 取色')
  assert.deepEqual(colorLiterals(theme), [], 'chartTheme 不得再写色值')
  assert.match(theme, /export const statusColor/)
  assert.match(theme, /export const httpStatusColors/)
  assert.match(theme, /export const securityActionColors/)
})
