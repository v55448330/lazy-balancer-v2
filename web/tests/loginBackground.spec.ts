// 登录页装饰背景（DESIGN_SPEC §27.12 DS-AU-9；2026-12-26 用户裁定：横扫的蓝色光柱太突兀）。
// 只允许「静态网格 + 网格交点上错峰呼吸的小点」，不允许任何横扫 / 移动的光带；
// 小点只动透明度、颜色只由 --primary 派生；系统开了「减弱动态效果」时停成静态。
//
// 运行：cd web && node --test tests/loginBackground.spec.ts

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code } from './_helpers.ts'

const login = code('src/views/Login.vue')
const style = login.slice(login.indexOf('<style scoped>'), login.indexOf('</style>'))

/** 从 head（选择器或 @ 规则开头）起到配平的花括号块尾，含两端；找不到返回空串。 */
const block = (css: string, head: string): string => {
  const start = css.indexOf(head)
  if (start < 0) return ''
  let depth = 0
  for (let i = css.indexOf('{', start); i < css.length; i += 1) {
    if (css[i] === '{') depth += 1
    if (css[i] === '}') {
      depth -= 1
      if (depth === 0) return css.slice(start, i + 1)
    }
  }
  return ''
}

test('DS-AU-9: 登录页没有移动的光带；装饰层只有静态网格与交点小方块', () => {
  assert.doesNotMatch(login, /login-sweep/, '不得再有横扫的光带')
  assert.doesNotMatch(style, /translateX\(\s*calc\(\s*100vw/, '不得有从视口外扫进来的位移动画')
  assert.match(login, /<div class="login-grid" aria-hidden="true"><\/div>/)
  assert.match(login, /<div class="login-nodes" aria-hidden="true">/)
  assert.match(login, /v-for="node in LOGIN_NODES"/)
})

test('DS-AU-9: 装饰层不拦截点击；小方块落在 48px 网格的交点上', () => {
  const layers = block(style, '.login-grid,\n.login-nodes {')
  assert.match(layers, /pointer-events:\s*none/)
  // 小点层的规则块要跳过前面那条两层共享的规则（那里同样出现「换行 + .login-nodes {」），
  // 所以从网格规则块之后开始找。
  const grid = block(style, '.login-grid {')
  const nodes = block(style.slice(style.indexOf('.login-grid {')), '\n.login-nodes {')
  const pitch = /background-size:\s*(\d+px) (\d+px)/.exec(grid)
  assert.ok(pitch, '网格必须声明 background-size')
  assert.match(nodes, new RegExp(`grid-auto-columns:\\s*${pitch[1]}`), '小点层列宽 = 网格横向间距')
  assert.match(nodes, new RegExp(`grid-auto-rows:\\s*${pitch[2]}`), '小点层行高 = 网格纵向间距')
  const dot = block(style, '.login-nodes i {')
  assert.match(dot, /place-self:\s*end/, '小方块贴在单元格右下角，再位移半个身位到网格线交点')
  assert.match(dot, /translate:\s*3px 3px/)
  assert.doesNotMatch(dot, /border-radius/, '小方块取直角，与全站容器同一口径（§26-10）')
})

test('DS-AU-9: 呼吸只动透明度，颜色只由主色派生；减弱动态效果时停成静态', () => {
  const node = block(style, '.login-nodes i {')
  const pulse = block(style, '@keyframes login-node-pulse')
  assert.match(node, /animation:\s*login-node-pulse/)
  assert.doesNotMatch(pulse, /transform|left|top|width|height/, '关键帧不得动位置或尺寸')
  assert.match(pulse, /opacity/)
  // 把合法的「主色按比例变淡」全部剔掉之后，不允许还剩下任何 color-mix 或写死色值。
  assert.match(node, /color-mix\(in srgb, var\(--primary\) \d+%, transparent\)/)
  assert.doesNotMatch(
    node.replace(/color-mix\(in srgb, var\(--primary\) \d+%, transparent\)/g, ''),
    /color-mix\(|#[0-9a-f]{3,8}\b|rgba?\(/,
    '小点颜色只能由 --primary 派生，不得写死色值',
  )

  // 亮起与熄灭等长（2026-12-26 用户裁定）：从最亮的关键帧回到很暗所占的进度，
  // 必须等于从起点亮到最亮所占的进度。
  const frames = [...pulse.matchAll(/([0-9.,\s%]+)\{\s*opacity:\s*([0-9.]+)/g)].flatMap((hit) =>
    (hit[1]!.match(/[0-9.]+/g) ?? []).map((stop) => ({ at: Number(stop), opacity: Number(hit[2]) })),
  )
  const peak = Math.max(...frames.map((frame) => frame.opacity))
  const litAt = frames.find((frame) => frame.opacity === peak)!.at
  const dimAt = frames.find((frame) => frame.at > litAt && frame.opacity <= 0.2)!.at
  assert.ok(Math.abs(dimAt - litAt * 2) <= 0.5, `熄灭（${dimAt - litAt}% 轮）必须与亮起（${litAt}% 轮）等长`)
  assert.match(node, /animation:\s*login-node-pulse 6s ease-in-out infinite/)

  const reduced = style.indexOf('@media (prefers-reduced-motion: reduce)')
  assert.ok(reduced >= 0, '必须有减弱动态效果的分支')
  const reducedNodes = block(style.slice(reduced), '.login-nodes i {')
  assert.match(reducedNodes, /animation:\s*none/)
})

test('判别自检：旧实现（240px 光带每 12 秒扫过页面）必须被同一组判据判红', () => {
  const oldTemplate = '<div class="login-grid" aria-hidden="true"></div>\n<div class="login-sweep" aria-hidden="true"></div>'
  const oldStyle = [
    '.login-sweep { width: 240px; animation: login-sweep 12s linear infinite; }',
    '@keyframes login-sweep { 100% { transform: translateX(calc(100vw + 240px)) skewX(-18deg); } }',
  ].join('\n')
  assert.match(oldTemplate, /login-sweep/)
  assert.match(oldStyle, /translateX\(\s*calc\(\s*100vw/)
  assert.equal(block(oldStyle, '.login-nodes {'), '')
})
