// 常驻 / 周期轮询的间隔档位守卫（设计规范 DS-LV-1，2026-12-26 约定）。
//
// 条款 → 断言映射：
//   DS-LV-1 常驻 / 周期轮询的间隔只九档 1 / 1.5 / 2 / 3 / 5 / 10 / 15 / 30 / 60 秒 → test 1
//     （进定时器的间隔值无论走哪种写法，都必须落在档位表内）
//   管辖范围：常驻 / 周期轮询。通道绑定与配对的会话等待（ChannelCards.vue，有限次、带终止条件，
//   0.5–3 秒按阶段取）不属本条，不在扫描面内。
//
// 运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, stripComments, webFiles } from './_helpers.ts'

const FILES = webFiles('src', ['.vue', '.ts'])

/** 轮询间隔档位（毫秒）。新增档位先在规范 DS-LV-1 登记，再加进这张表。 */
const TIERS: Record<number, true> = {
  1000: true, 1500: true, 2000: true, 3000: true, 5000: true, 10000: true, 15000: true, 30000: true, 60000: true,
}

/** 名字以 POLL_MS / INTERVAL_MS / TICK_MS 结尾、但不是轮询间隔的常量（逐条理由）。
 *  - ADAPTIVE_SAMPLE_MIN_SWITCH_INTERVAL_MS：采样换档限速（两次换档之间的最小间隔），轮询本身是 1s。 */
const NOT_POLLING: Record<string, true> = {
  ADAPTIVE_SAMPLE_MIN_SWITCH_INTERVAL_MS: true,
}

/** 数字字面量允许下划线分隔（60_000）。 */
const ms = (digits: string): number => Number(digits.replace(/_/g, ''))

/** 找出一段源码里所有进定时器的间隔值（判据单源：自检与全仓断言共用）。
 *  覆盖四种写法：`interval: N`（usePollingTask / useLogTailPolling）、`ms: N`（createVisibilityIntervals）、
 *  `setInterval(fn, N)`、名称以 POLL_MS / INTERVAL_MS / TICK_MS 结尾的常量，以及规则库更新弹框的
 *  `intervals?.running ?? N` 默认值。图表轴标签的 `axisLabel.interval` 不是定时器，跳过。 */
const pollingIntervals = (text: string): { site: string; ms: number }[] => {
  const out: { site: string; ms: number }[] = []
  for (const line of text.split('\n')) {
    if (/axisLabel/.test(line)) continue
    for (const m of line.matchAll(/\binterval:\s*([0-9][0-9_]*)(?![\w.])/g)) out.push({ site: `interval: ${m[1]}`, ms: ms(m[1]) })
    for (const m of line.matchAll(/\bms:\s*([0-9][0-9_]*)(?![\w.])/g)) out.push({ site: `ms: ${m[1]}`, ms: ms(m[1]) })
    for (const m of line.matchAll(/\bsetInterval\(\s*[^,()\n]+,\s*([0-9][0-9_]*)\s*\)/g)) out.push({ site: `setInterval(…, ${m[1]})`, ms: ms(m[1]) })
    for (const m of line.matchAll(/\bintervals\?\.(?:running|idle)\s*\?\?\s*([0-9][0-9_]*)(?![\w.])/g)) out.push({ site: `intervals?.?? ${m[1]}`, ms: ms(m[1]) })
  }
  for (const m of text.matchAll(/\b(?:const|let)\s+([A-Z][A-Z0-9_]*_(?:POLL|INTERVAL|TICK)_MS)\s*=\s*([0-9][0-9_]*)(?![\w.])/g)) {
    if (NOT_POLLING[m[1]]) continue
    out.push({ site: `${m[1]} = ${m[2]}`, ms: ms(m[2]) })
  }
  return out
}

const violations = (text: string): string[] =>
  pollingIntervals(text).filter((p) => !TIERS[p.ms]).map((p) => p.site)

test('DS-LV-1：常驻 / 周期轮询的间隔只取九档 1 / 1.5 / 2 / 3 / 5 / 10 / 15 / 30 / 60 秒（四种写法全覆盖）', () => {
  // 判别自检：每种写法的档外值都必须被抓住，非定时器的同名写法不得误报。
  assert.deepEqual(violations('usePollingTask(fn, { interval: 2500 })'), ['interval: 2500'])
  assert.deepEqual(violations('useLogTailPolling({ interval: 2000, content })'), [])
  assert.deepEqual(violations('createVisibilityIntervals({ intervals: [{ tick, ms: 45_000 }] })'), ['ms: 45_000'])
  assert.deepEqual(violations('createVisibilityIntervals({ intervals: [{ tick, ms: 60_000 }] })'), [])
  assert.deepEqual(violations('ruleLogPollTimer = setInterval(refreshRuleLogs, 300)'), ['setInterval(…, 300)'])
  assert.deepEqual(violations('const X_POLL_MS = 7000'), ['X_POLL_MS = 7000'])
  assert.deepEqual(violations('const RUN_POLL_INTERVAL_MS = 1500'), [])
  assert.deepEqual(violations('intervals?.running ?? 2500'), ['intervals?.?? 2500'])
  assert.deepEqual(violations('xAxisExtra: { axisLabel: { interval: 3 } }'), [], '图表轴标签 interval 不是定时器')
  assert.deepEqual(violations('min_interval_ms: 7000'), [], 'ACME 目录的 min_interval_ms 不是前端定时器')
  assert.deepEqual(violations('const RUN_POLL_TIMEOUT_MS = 120000'), [], '超时不是轮询间隔')
  assert.deepEqual(violations('const ADAPTIVE_SAMPLE_MIN_SWITCH_INTERVAL_MS = 4000'), [], '登记的限速常量不是轮询间隔')
  assert.deepEqual(violations(stripComments('// usePollingTask(fn, { interval: 2500 })\nconst n = 1')), [], '注释不算（全仓断言走 code() 剥注释）')
  assert.deepEqual(violations('bindTimer = setTimeout(() => { void tick() }, 500)'), [], '通道绑定与配对的会话等待不在本条范围')

  // 登记的豁免必须仍然存在（防过期条目）。
  for (const name of Object.keys(NOT_POLLING)) {
    assert.ok(FILES.some((f) => code(f).includes(name)), `豁免常量 ${name} 已不存在，请从 NOT_POLLING 删除`)
  }

  const found = FILES.flatMap((file) => pollingIntervals(code(file)).map((p) => ({ file, ...p })))
  const bad = found.filter((p) => !TIERS[p.ms]).map((p) => `${p.file}: ${p.site} = ${p.ms}ms`)
  assert.deepEqual(bad, [], `常驻 / 周期轮询的间隔越档（只允许 1 / 1.5 / 2 / 3 / 5 / 10 / 15 / 30 / 60 秒）：\n${bad.join('\n')}`)
  // 扫描面存在性：间隔值点少于这个数说明扫描判据失效（写法改名、文件没枚举到），不是「全部合规」。
  assert.ok(found.length >= 20, `扫描到的轮询间隔点只有 ${found.length} 处，判据可能已失效`)
})
