// 全站零圆角（2026-11-26 用户裁定：取消一切圆角白名单）。
// 静态零容忍：src/**/*.{vue,ts,css} 中任何非 0 的 border-radius 即红；
// ECharts 图例/序列不得出现圆角；状态点必须 8×8 方形。
// 几何判据（computed borderRadius）在 scripts/check-layout-standards.mjs RAD-0。
import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, webFiles } from './_helpers.ts'

const FILES = webFiles('src', ['.vue', '.ts', '.css'])

/** 非零圆角声明（剥离 !important 后既不是 0 也不是 0px）。 */
const nonZeroRadii = (text: string): string[] => {
  const out: string[] = []
  for (const m of text.matchAll(/border-radius\s*:\s*([^;}`\n]+)/g)) {
    const value = m[1]!.replace(/!important/g, '').trim()
    if (value !== '0' && value !== '0px') out.push(value)
  }
  return out
}

test('R-1 判别自检：非零圆角必须被识别', () => {
  assert.deepEqual(nonZeroRadii('.a { border-radius: 4px; }'), ['4px'])
  assert.deepEqual(nonZeroRadii('.a { border-radius: 50%; }'), ['50%'])
  assert.deepEqual(nonZeroRadii('.a { border-radius: 0; } .b { border-radius: 0px !important; }'), [])
})

test('零圆角：src 全域无非 0 border-radius', () => {
  const bad: string[] = []
  for (const f of FILES) {
    for (const value of nonZeroRadii(code(f))) bad.push(`${f}: ${value}`)
  }
  assert.deepEqual(bad, [], `任何非 0 圆角即违例（含 50%/9999px/--el-border-radius-*）：\n${bad.join('\n')}`)
})

test('零圆角：EP 变量与皮肤层统一归零（进度条/开关/单选/复选/骨架/头像）', () => {
  const css = code('src/styles/main.css')
  for (const token of ['--el-border-radius-base', '--el-border-radius-small', '--el-border-radius-round', '--el-border-radius-circle', '--el-card-border-radius']) {
    assert.match(css, new RegExp(`${token}: 0`), `缺 ${token}: 0`)
  }
  for (const el of ['el-progress-bar__outer', 'el-progress-bar__inner', 'el-radio__inner', 'el-checkbox__inner', 'el-skeleton__item', 'el-loading-spinner', 'el-avatar']) {
    assert.ok(css.includes(el), `EP 皮肤归零清单缺 .${el}`)
  }
  const thumb = /::-webkit-scrollbar-thumb\s*\{([^}]*)\}/.exec(css)?.[1] ?? ''
  assert.match(thumb, /border-radius:\s*0/, '滚动条滑块必须直角')
})

test('状态点一律 8×8 方形（不得圆点）', () => {
  const targets: [string, RegExp][] = [
    ['src/views/security/SecurityOverview.vue', /\.status-dot \{[^}]*width: 8px; height: 8px; border-radius: 0;/],
    ['src/views/security/SecurityOverview.vue', /\.proto-dot \{[^}]*width: 8px; height: 8px; border-radius: 0;/],
    ['src/views/settings/TaskMonitor.vue', /\.tm-dot \{[^}]*width: 8px; height: 8px; border-radius: 0;/],
    ['src/views/settings/TaskMonitor.vue', /\.tm-cq-dot \{[^}]*width: 8px; height: 8px; border-radius: 0;/],
    ['src/views/security/ThreatScreen.vue', /\.live-chip i \{[^}]*width: 8px; height: 8px; border-radius: 0;/],
  ]
  for (const [file, re] of targets) assert.match(code(file), re, `${file} 状态点必须 8×8 直角`)
})

test('ECharts：图例 icon=rect、无 bar/项圆角', () => {
  const base = code('src/utils/chartBase.ts')
  const legends = base.match(/legend:\s*\{[^}]*\}/g) ?? []
  assert.ok(legends.length >= 3, '图例基线不足（扫描面失效）')
  for (const l of legends) assert.match(l, /icon: 'rect'/, `图例必须 rect：${l.slice(0, 60)}`)
  const all = FILES.map((f) => code(f)).join('\n')
  assert.doesNotMatch(all, /roundCap|barBorderRadius|legend\.icon\s*=\s*'roundRect'/)
  for (const m of all.matchAll(/borderRadius\s*:\s*([^,}\n]+)/g)) {
    assert.equal(m[1]!.trim(), '0', `ECharts 圆角必须 0：${m[0]}`)
  }
})
