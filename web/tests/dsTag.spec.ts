// 标签与语义色守卫（DESIGN_SPEC §27 家族「标签」DS-TG-1/2/3/4/5；B4 批）。
//
// 条款 → 断言映射：
//   DS-TG-1 标签高度恒 22（--tag-h 全局契约）                                  → test 3
//   DS-TG-2 type 只有 5 语义值；禁 --el-tag-* 覆写（另一条在 dsColor）          → test 1/2
//   DS-TG-3 状态→色只经 utils/statusTone；动态实参禁三元/裸字面量               → test 2
//   DS-TG-4 effect 只 plain（light 白名单：统计/健康汇总块；dark 废止）          → test 4
//   DS-TG-5 size 只有 small（StatusTag 固定，调用方禁传）                        → test 1
//   DS-TG-8 同一状态跨页同色（规范表机械抽样）                                   → test 5
//
// 运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, source, webFiles } from './_helpers.ts'
import { boolTone, channelHealthTone, certQueueTone, codeTone, deliveryStatusTone, eventActionTone, protocolTone, ruleHealthTone, stateTone, taskResultTone } from '../src/utils/statusTone.ts'

const VUE = webFiles('src', ['.vue'])
const TONES: Record<string, true> = { primary: true, success: true, warning: true, danger: true, info: true }
const OPEN_TAG = /<StatusTag((?:[^>"']|"[^"]*"|'[^']*')*)>/g

/** effect=light 的白名单（统计 / 健康汇总 / 徽标块）：逐文件理由。 */
const LIGHT_EFFECT_WHITELIST: Record<string, string> = {
  'src/components/events/TriggerDetailDialog.vue': '命中来源徽标（分类色板，浅底白字对比不足改 plain 会丢语义）',
  'src/components/security/RecidivismTable.vue': '封禁状态汇总徽标',
  'src/components/SecurityBindingEditor.vue': '空允许策略警示徽标',
  'src/views/security/SecurityOverview.vue': '库健康/封禁状态汇总徽标',
  'src/views/security/SecurityPolicies.vue': '策略阶段汇总徽标',
  'src/views/security/SecurityRules.vue': '库健康汇总标签组（卡头统计）',
  'src/views/security/SecurityEvents.vue': '事件动作汇总徽标',
  'src/views/settings/AccessStatsCards.vue': '统计卡徽标',
  'src/components/settings/BackupHistoryTable.vue': '备份历史状态徽标（本地与云端两个页签共用）',
  'src/views/Users.vue': '角色汇总徽标',
}

const statusToneExports = (): Set<string> => {
  const text = code('src/utils/statusTone.ts')
  const names = new Set<string>()
  for (const m of text.matchAll(/export const (\w+)/g)) names.add(m[1] as string)
  for (const m of text.matchAll(/export \{ ([^}]+) \}/g)) for (const n of m[1]!.split(',')) names.add(n.trim())
  return names
}

/** 动态 tone 表达式判定（自检与全仓断言共用）。返回违规说明或 null。 */
const dynamicToneViolation = (expr: string, exported: Set<string>): string | null => {
  const normalized = expr.replace(/\?\?/g, ' ').replace(/\?\./g, '.')
  if (normalized.includes('?')) return '不得使用三元表达式（状态→色必须收敛到 statusTone）'
  if (/\.tone$/.test(expr.trim())) return null
  const call = /^([A-Za-z_$][\w$]*)\s*\(/.exec(expr.trim())
  if (!call) return '动态 tone 必须是 statusTone 导出的函数调用（或 *.tone 单源对象）'
  if (!exported.has(call[1] as string)) return `${call[1]} 未在 utils/statusTone 导出（单源要求）`
  return null
}

test('DS-TG-2/5：标签唯一实现 StatusTag；size 固定 small，调用方禁传 type/size', () => {
  const elTagUsers = VUE.filter((f) => f !== 'src/components/common/StatusTag.vue' && /<\/?el-tag\b/.test(code(f)))
  assert.deepEqual(elTagUsers, [], `标签必须经 StatusTag（禁直用 el-tag）：${elTagUsers.join(', ')}`)

  const comp = source('src/components/common/StatusTag.vue')
  assert.match(comp, /<el-tag/, 'StatusTag 内部渲染 el-tag')
  assert.match(comp, /size="small"/, 'StatusTag 固定 small')
  assert.doesNotMatch(comp, /\n\s+type\?:/, 'StatusTag 不接受调用方传 type')

  const bad = VUE.flatMap((f) => {
    if (f === 'src/components/common/StatusTag.vue') return []
    const hits: string[] = []
    for (const m of code(f).matchAll(OPEN_TAG)) {
      const attrs = m[1] as string
      if (/(^|\s)type=/.test(attrs)) hits.push(`${f}: 传了 type 属性`)
      if (/(^|\s)(:?)size=/.test(attrs)) hits.push(`${f}: 传了 size 属性`)
      if (!/(^|\s)tone=|:tone=/.test(attrs)) hits.push(`${f}: 缺 tone（<StatusTag 必须声明语义色调）`)
    }
    return hits
  })
  assert.deepEqual(bad, [], bad.join('\n'))
})

test('DS-TG-2/3：tone 只有 5 语义值；动态实参只来自 statusTone 单源（禁三元/裸字面量）', () => {
  // 自检（R-1 变异）：三元与裸字面量必须被拦，单源调用与 *.tone 必须放行
  const exported = statusToneExports()
  assert.match(dynamicToneViolation("row.enabled ? 'success' : 'info'", exported) ?? '', /三元/)
  assert.match(dynamicToneViolation("'success'", exported) ?? '', /函数调用/)
  assert.equal(dynamicToneViolation('boolTone(row.enabled)', exported), null)
  assert.equal(dynamicToneViolation('policyStatusTag.tone', exported), null)
  assert.match(dynamicToneViolation('localTagType(row)', exported) ?? '', /未在 utils\/statusTone 导出/)

  const bad: string[] = []
  for (const f of VUE) {
    if (f === 'src/components/common/StatusTag.vue') continue
    const text = code(f)
    let hasDynamic = false
    for (const m of text.matchAll(OPEN_TAG)) {
      const attrs = m[1] as string
      for (const lit of attrs.matchAll(/(^|\s)tone="([^"]*)"/g)) {
        if (!TONES[lit[2] as string]) bad.push(`${f}: 非法 tone 值 ${lit[2]}`)
      }
      for (const dyn of attrs.matchAll(/:tone="([^"]*)"/g)) {
        hasDynamic = true
        const problem = dynamicToneViolation(dyn[1] as string, exported)
        if (problem) bad.push(`${f}: ${dyn[1]} → ${problem}`)
      }
    }
    if (hasDynamic && !/from '@\/utils\/statusTone'/.test(text)) bad.push(`${f}: 有动态 tone 但未从 @/utils/statusTone 导入`)
  }
  assert.deepEqual(bad, [], bad.join('\n'))
})

test('DS-TG-1：标签高度由全局契约保证 22（--tag-h），组件禁写高度', () => {
  const css = source('src/styles/main.css')
  assert.match(css, /--tag-h:\s*22px/, '令牌 --tag-h 必须为 22px')
  assert.match(css, /\.el-tag\.el-tag\s*\{[^}]*height:\s*var\(--tag-h\)/, '全局 .el-tag 高度必须取 --tag-h')
  assert.match(css, /\.el-tag\.el-tag\s*\{[^}]*line-height:\s*20px/, '全局 .el-tag 行高 20（22 高居中）')
  const bad = VUE.filter((f) => f !== 'src/components/common/StatusTag.vue').filter((f) => /\.el-tag\s*\{[^}]*height:/.test(code(f)))
  assert.deepEqual(bad, [], `组件内禁写 .el-tag 高度（全局单源）：${bad.join(', ')}`)
})

test('DS-TG-4：effect 只 plain（light 白名单，dark 废止）', () => {
  assert.equal(/effect="dark"/.test('<StatusTag effect="dark">'), true)
  const dark = VUE.filter((f) => /effect="dark"/.test(code(f)))
  assert.deepEqual(dark, [], `effect=dark 已废止：${dark.join(', ')}`)

  const lightUsers = VUE.filter((f) => /effect="light"/.test(code(f)))
  const outside = lightUsers.filter((f) => !LIGHT_EFFECT_WHITELIST[f])
  assert.deepEqual(outside, [], `effect=light 只允许统计/健康汇总块（白名单）：${outside.join(', ')}`)
})

test('DS-TG-8：同一状态跨页同色（规范表机械抽样）', () => {
  // 附录 C：状态族 → tone 的唯一口径（跨页由同一函数产出，此处钉抽样矩阵）
  assert.equal(stateTone('enabled'), 'success')
  assert.equal(stateTone('running'), 'success')
  assert.equal(stateTone('disabled'), 'info')
  assert.equal(stateTone('unknown'), 'info')
  assert.equal(stateTone('degraded'), 'warning')
  assert.equal(stateTone('failed'), 'danger')
  assert.equal(stateTone('expired'), 'danger')
  assert.equal(boolTone(true), 'success')
  assert.equal(boolTone(false), 'info')
  assert.equal(protocolTone('tcp', false), 'warning')
  assert.equal(protocolTone('http', true), 'success')
  assert.equal(protocolTone('http', false), 'primary')
  assert.equal(ruleHealthTone('unhealthy'), 'danger')
  assert.equal(ruleHealthTone('degraded'), 'warning')
  assert.equal(channelHealthTone('test_failed'), 'danger')
  assert.equal(channelHealthTone('unverified'), 'info')
  assert.equal(deliveryStatusTone('sent'), 'success')
  assert.equal(deliveryStatusTone('failed'), 'danger')
  assert.equal(taskResultTone('cancelled'), 'warning')
  assert.equal(codeTone(200), 'success')
  assert.equal(codeTone(500), 'danger')
  assert.equal(certQueueTone(true, false), 'danger')
  assert.equal(certQueueTone(false, true), 'primary')
  assert.equal(eventActionTone('blocked'), 'danger')
  assert.equal(eventActionTone('trust'), 'success')
})
