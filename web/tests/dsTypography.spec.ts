// 文字样式按元素类别（DESIGN_SPEC §27.58 DS-TX；2026-12-26 用户裁定：设计规范标准不止是按某个
// 弹框或区域实现，而是表单、弹框、正文、标题等类别的样式）。
//   1) 正文默认落在应用根上（body 取正文令牌）——没写字号的文字不得回落到浏览器默认 16px；
//   2) 各类别的默认生效处只取令牌，不写裸像素；
//   3) 组件不得对文字写裸像素字号——存量按棘轮只减不增（每批收敛后把基线调低），新文件零容忍。
//
// 运行：cd web && node --test tests/dsTypography.spec.ts

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, section, webFiles } from './_helpers.ts'

const RAW_PX = /font-size:\s*[0-9.]+px/g
/** 一段文本里的裸像素字号声明数（棘轮与判别自检共用同一口径）。 */
const countRawPx = (text: string): number => (text.match(RAW_PX) ?? []).length

/** 棘轮基线：各文件当前的裸像素字号数量（2026-12-26 立规时 397 处；公共组件收敛后 385 处；
 *  批次 1（全局样式与公共组件）收敛后 341 处）。只减不增。 */
const BASELINE = new Map<string, number>([
  ['src/App.vue', 1],
  ['src/components/events/TriggerDetailDialog.vue', 10],
  ['src/components/layout/AppLayout.vue', 10],
  ['src/components/rules/PathRulesEditor.vue', 7],
  ['src/components/security/RecidivismTable.vue', 2],
  ['src/components/security/RuleExclusionEditor.vue', 3],
  ['src/components/settings/LicenseCard.vue', 4],
  ['src/components/settings/PrivacyConsentDialog.vue', 6],
  ['src/components/settings/RestoreResultDialog.vue', 6],
  ['src/components/settings/UpgradeOptionsDialog.vue', 3],
  ['src/views/AuditLog.vue', 1],
  ['src/views/Dashboard.vue', 3],
  ['src/views/Keys.vue', 14],
  ['src/views/Login.vue', 8],
  ['src/views/Rules.vue', 25],
  ['src/views/SecurityRuleSets.vue', 2],
  ['src/views/Users.vue', 3],
  ['src/views/notifications/ChannelCards.vue', 8],
  ['src/views/notifications/DeliveryLog.vue', 5],
  ['src/views/notifications/NotificationCenter.vue', 19],
  ['src/views/security/IPLocationAction.vue', 14],
  ['src/views/security/SecurityBlockPages.vue', 2],
  ['src/views/security/SecurityEvents.vue', 25],
  ['src/views/security/SecurityOverview.vue', 25],
  ['src/views/security/SecurityPolicies.vue', 34],
  ['src/views/security/SecurityRules.vue', 8],
  ['src/views/security/SecurityTestDialog.vue', 6],
  ['src/views/security/ThreatScreen.vue', 49],
  ['src/views/settings/AccessStatsCards.vue', 1],
  ['src/views/settings/BasicSettings.vue', 5],
  ['src/views/settings/CaddyGlobalSettings.vue', 1],
  ['src/views/settings/CertJobs.vue', 2],
  ['src/views/settings/ClusterSettings.vue', 4],
  ['src/views/settings/OIDCSettings.vue', 6],
  ['src/views/settings/TaskMonitor.vue', 12],
  ['src/views/settings/cluster/ClusterMasterPanel.vue', 5],
  ['src/views/settings/cluster/ClusterModeCard.vue', 1],
  ['src/views/settings/cluster/ClusterSlavePanel.vue', 1],
])

test('DS-TX-1 正文默认落在应用根上：body 取正文令牌', () => {
  const body = section(code('src/styles/main.css'), 'body {', '}')
  assert.match(body, /font-size:\s*var\(--fs-body\)/, 'body 必须取正文字号令牌——没写字号的文字不得回落到浏览器默认 16px')
  assert.match(body, /line-height:\s*var\(--lh-base\)/, 'body 行高取正文行高令牌')
})

test('DS-TX-2 各类别的默认生效处只取令牌', () => {
  const points: ReadonlyArray<readonly [file: string, head: string, wants: readonly RegExp[]]> = [
    ['src/components/DialogHeader.vue', '.dh-title {', [/font-size:\s*var\(--fs-page\)/, /font-weight:\s*600/]],
    ['src/components/DialogHeader.vue', '.dh-sub {', [/font-size:\s*var\(--fs-body\)/]],
    ['src/components/common/PageHeader.vue', '.ds-page-title {', [/font-size:\s*var\(--fs-page\)/]],
    ['src/components/common/SectionCard.vue', '.ds-card-title {', [/font-size:\s*var\(--fs-base\)/, /font-weight:\s*600/]],
    ['src/components/common/FormRow.vue', '.fr-label {', [/font-size:\s*var\(--fs-body\)/]],
    ['src/components/common/FormRow.vue', '.fr-control {', [/font-size:\s*var\(--fs-body\)/, /font-weight:\s*400/]],
    ['src/components/common/StatCard.vue', '.sc-value {', [/font-size:\s*var\(--fs-stat\)/, /font-weight:\s*600/]],
    ['src/styles/main.css', ':is(.ds-table, .el-table) th.el-table__cell {', [/font-size:\s*var\(--fs-body\)/]],
    ['src/styles/main.css', ':is(.ds-table, .el-table) td.el-table__cell {', [/font-size:\s*var\(--fs-body\)/]],
    ['src/styles/main.css', '.el-tag.el-tag {', [/font-size:\s*var\(--fs-note\)/]],
  ]
  for (const [file, head, wants] of points) {
    const block = section(code(file), head, '}')
    assert.ok(block.length > 0, `${file} 找不到规则 ${head}`)
    for (const want of wants) assert.match(block, want, `${file} ${head}`)
    assert.doesNotMatch(block, /font-size:\s*[0-9.]+px/, `${file} ${head} 不得写裸像素字号`)
  }
})

test('DS-TX-3 组件不得对文字写裸像素字号：存量按棘轮只减不增，新文件零容忍', () => {
  const now = new Map<string, number>()
  for (const file of webFiles('src', ['.vue'])) {
    const count = countRawPx(code(file))
    if (count > 0) now.set(file, count)
  }
  for (const [file, count] of now) {
    const allowed = BASELINE.get(file)
    assert.ok(allowed !== undefined, `${file} 是新出现的裸像素字号文件：请改用 --fs-* 令牌`)
    assert.ok(count <= allowed, `${file} 的裸像素字号从 ${allowed} 增加到 ${count}：只减不增`)
  }
  const baselineTotal = [...BASELINE.values()].reduce((sum, n) => sum + n, 0)
  const nowTotal = [...now.values()].reduce((sum, n) => sum + n, 0)
  assert.ok(nowTotal <= baselineTotal, `全仓裸像素字号总数 ${nowTotal} 超过基线 ${baselineTotal}`)
  // 判别自检：同一口径下裸像素计 1、令牌计 0——否则棘轮与零容忍都是假的。
  assert.equal(countRawPx('a { font-size: 12px }'), 1)
  assert.equal(countRawPx('a { font-size: 12.5px; } b { font-size:9px }'), 2)
  assert.equal(countRawPx('a { font-size: var(--fs-note) }'), 0)
})
