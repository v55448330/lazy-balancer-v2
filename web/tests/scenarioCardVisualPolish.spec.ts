// 场景卡视觉精修守卫（2026-12-29 用户裁定 cardVisual=iconGridActions）：
// 图标徽标 + 标题/开关/状态标签、2 列摘要网格、独立处置/拦截横条、范围/运行元信息行、
// 顶部分隔操作行（设置主按钮 + 规则默认按钮 + 生效站点链接），零下拉菜单、纯令牌样式。
//
// 运行：cd web && node --test tests/scenarioCardVisualPolish.spec.ts

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code } from './_helpers.ts'

const CARD = 'src/views/security/scenarios/ScenarioCard.vue'

const hasIconBadge = (src: string): boolean =>
  /class="scenario-card-icon-tile"/.test(src)
  && /<component :is="cardIcon" \/>/.test(src)
  && /\.scenario-card-icon-tile\s*\{[^}]*width:\s*var\(--sp-32\);[^}]*height:\s*var\(--sp-32\);/s.test(src)

const hasHeroKvSummary = (src: string): boolean =>
  /class="scenario-card-hero"/.test(src)
  && /class="scenario-card-kv-rows"/.test(src)
  && /v-for="\(row, i\) in model\.rows\.slice\(0, 3\)"/.test(src)
  && /model\.hero\.num/.test(src)
  && /model\.hero\.sideValue/.test(src)
  && !/scenario-card-grid/.test(src)

const hasActionStrip = (src: string): boolean =>
  /class="scenario-card-act-note"/.test(src)
  && /activatePrefix/.test(src)
  && /\.scenario-card-act-note\s*\{[^}]*border-left:\s*2px solid var\(/s.test(src)

const hasFooterZone = (src: string): boolean =>
  /<div class="scenario-card-actions">/.test(src)
  && /\.scenario-card-actions\s*\{[^}]*border-top:\s*1px solid var\(--border-subtle\);[^}]*margin-top:\s*auto;/s.test(src)
  && /<el-button size="small" type="primary" plain :disabled="busy \|\| !canWrite \|\| proLocked" @click="emit\('open-settings'\)">/.test(src)
  && /<el-button v-if="hasRulesEntry" size="small" :disabled="busy \|\| rulesDisabled \|\| proLocked" @click="emit\('open-rules'\)">/.test(src)

const keepsSwitchAndEmits = (src: string): boolean =>
  /<el-switch :model-value="enabled" :disabled="busy \|\| !canWrite \|\| proLocked"/.test(src)
  && /@update:model-value="onToggle"/.test(src)
  && /emit\('open-sites'\)/.test(src)
  && /emit\('open-settings'\)/.test(src)
  && /emit\('open-rules'\)/.test(src)
  && /emit\('toggle', on === true\)/.test(src)
  && /'open-sites': \[\]/.test(src)
  && /'open-settings': \[\]/.test(src)
  && /'open-rules': \[\]/.test(src)
  && /toggle: \[on: boolean\]/.test(src)

const cssUsesTokensOnly = (src: string): boolean => {
  const styles = [...src.matchAll(/<style[^>]*>([\s\S]*?)<\/style>/g)].map((m) => m[1]).join('\n')
  return styles.length > 0 && !/#[0-9a-fA-F]{3,8}\b/.test(styles) && !/\b(?:rgba?|hsla?)\(/.test(styles)
}

test('场景卡原型B视觉精修：图标徽标块 + 核心指标横幅/3行KV + 处置说明行 + 顶线操作区 + 零下拉 + 令牌样式', () => {
  const card = code(CARD)
  assert.ok(hasIconBadge(card), '缺语义图标徽标块（.scenario-card-icon-tile + cardIcon）')
  assert.ok(hasHeroKvSummary(card), '缺原型 B 核心指标横幅或固定3行键值清单')
  assert.ok(hasActionStrip(card), '缺独立处置/拦截横条（.scenario-card-action-strip）')
  assert.ok(hasFooterZone(card), '操作行须顶部细线分隔、设置 primary plain small、规则 default small')
  assert.ok(!card.includes('<el-dropdown'), '卡上不得有任何下拉菜单')
  assert.ok(cssUsesTokensOnly(card), '样式不得出现 hex/rgb 字面量，只用 var(--*) 令牌')
})

test('既有契约保留：开关、全部 emits、名称/状态/档位标签、五层槽位与运行弹框仍在', () => {
  const card = code(CARD)
  assert.ok(keepsSwitchAndEmits(card), '开关与 toggle / open-sites / open-settings / open-rules emits 必须原样保留')
  for (const cls of ['scenario-card', 'scenario-card-name']) assert.ok(card.includes(cls), `保留既有类钩子 ${cls}`)
  const tpl = card.slice(0, card.indexOf('<script'))
  for (const cls of ['scenario-card-head', 'scenario-card-summary', 'scenario-card-hero', 'scenario-card-kv-rows', 'scenario-card-runtime', 'scenario-card-actions']) {
    assert.equal(tpl.split(cls).length - 1, 1, `DS-SN-29 槽位 ${cls} 在模板内须恰好出现 1 次（含子串）`)
  }
  assert.match(card, /<StatusTag :tone="boolTone\(enabled\)"[\s\S]*?statusEnabled/)
  assert.match(card, /<StatusTag v-if="cardTag\.kind !== 'none'" :tone="cardTag\.tone" disable-transitions>\{\{ cardTag\.text \}\}<\/StatusTag>/)
  assert.match(card, /overflow-wrap:\s*anywhere;/, '场景名长名换行不截断（DS-SN-2）')
  assert.match(card, /entry\.key === 'waitingRoom' && queueRuntime/)
  assert.match(card, /entry\.key === 'autoban' && autobanRuntime/)
  assert.match(card, /globalScope/)
  assert.match(card, /proLocked/)
})

test('判别自检：变异注入下拉、破坏固定3行约束、去掉操作行顶边、裸 hex 色值均判红', () => {
  const card = code(CARD)
  const withDropdown = card.replace('</el-card>', '<el-dropdown><el-button size="small">x</el-button></el-dropdown></el-card>')
  assert.ok(withDropdown !== card, '变异须真的插入了 el-dropdown')
  assert.ok(withDropdown.includes('<el-dropdown'), '含 el-dropdown 时零下拉断言必须失败')

  const noLimit = card.replace('model.rows.slice(0, 3)', 'model.rows')
  assert.equal(hasHeroKvSummary(noLimit), false, '去掉固定3行约束必须判红')

  const noBorder = card.replace(/\.scenario-card-actions\s*\{[^}]*\}/, '.scenario-card-actions { margin-top: auto; }')
  assert.equal(hasFooterZone(noBorder), false, '去掉操作行 border-top 必须判红')

  const hexCss = card.replace('</style>', '.x { color: #111111; }\n</style>')
  assert.equal(cssUsesTokensOnly(hexCss), false, '裸 hex 色值必须判红')

  const noBadge = card.replace('class="scenario-card-icon-tile"', 'class="x"')
  assert.equal(hasIconBadge(noBadge), false, '移除图标徽标类必须判红')
})
