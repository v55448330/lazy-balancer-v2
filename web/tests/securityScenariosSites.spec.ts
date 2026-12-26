// 站点适配表守卫（DS-SN-7 + DS-TB 面）。
//
// 条款 → 断言映射：
//   DS-SN-7 四列：站点 / 规模 / 受保护 / 不支持项   → test 1
//   DS-SN-7 规模就地改手动 + 恢复自动（删意图键）   → test 2（下拉四档 + 来源标签 +
//                                                     手动时才出「恢复自动」）
//   DS-SN-7 受保护=绑定数；不支持项空=「—」，悬停列原因 → test 3
//   DS-TB-31 弹性列逐表登记                          → test 4（本表弹性列=站点；
//                                                     其余固定宽 300/96/120）
//   DS-TB-6 空态                                     → test 5（非空纯文本，禁裸 el-empty）
//
// 运行：cd web && node --test tests/securityScenariosSites.spec.ts

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code } from './_helpers.ts'
import { i18n } from '../src/i18n/index.ts'
import { SCENARIO_SCALE_KEYS, scenarioScaleLabel } from '../src/views/security/scenarios/scenarioVocabulary.ts'
import { stateTone } from '../src/utils/statusTone.ts'

const TABLE = 'src/views/security/scenarios/ScenarioSitesTable.vue'
const PAGE = 'src/views/security/SecurityScenarios.vue'

test('DS-SN-7 四列结构与列宽登记', () => {
  const table = code(TABLE)
  assert.match(table, /<el-table class="ds-table scenario-sites-table" :data="sites" stripe :empty-text="t\('app\.security\.scenarios\.sites\.empty'\)" :row-class-name="rowClass">/)
  for (const col of ['colSite', 'colScale', 'colProtected', 'colUnsupported']) {
    assert.match(table, new RegExp(`t\\('app\\.security\\.scenarios\\.sites\\.${col}'\\)`), `缺列头词条 ${col}`)
  }
  // 弹性列 = 站点（min-width 220）；参与防护/规模/受保护/不支持项固定宽（DS-TB-31 本表登记：
  // 96/300/96/120，合计 612；表头四字 84 ≤ 96）
  assert.match(table, /<el-table-column :label="t\('app\.security\.scenarios\.sites\.colScope'\)" width="96">/, '参与防护是第一列')
  assert.match(table, /<el-table-column :label="t\('app\.security\.scenarios\.sites\.colSite'\)" min-width="220" show-overflow-tooltip>/)
  assert.match(table, /:label="t\('app\.security\.scenarios\.sites\.colScale'\)" width="300">/)
  // 数值列只挂 is-num（表头与内容一律左对齐，禁 align，DS-TB-2/3 现行口径）
  assert.match(table, /class-name="is-num" :label="t\('app\.security\.scenarios\.sites\.colProtected'\)" width="96"/)
  assert.doesNotMatch(table, /align=/)
  assert.match(table, /:label="t\('app\.security\.scenarios\.sites\.colUnsupported'\)" width="120">/)
  // 判别自检：受保护列改 min-width（弹性灌宽）必须被同一判据判红
  const elasticProtected = table.replace('sites.colProtected\')" width="96"', 'sites.colProtected\')" min-width="96"')
  assert.doesNotMatch(elasticProtected, /colProtected'\)" width="96"/)
})

test('DS-SN-7 规模就地改手动：四档下拉 + 来源标签 + 恢复自动仅手动时出现', () => {
  const table = code(TABLE)
  assert.match(table, /:model-value="row\.scale"[\s\S]*?@update:model-value="emit\('scale', row as SecurityScenarioSite, String\(\$event\)\)"/)
  assert.equal(SCENARIO_SCALE_KEYS.length, 4)
  assert.match(table, /<el-option v-for="scale in SCENARIO_SCALE_KEYS"[\s\S]*?:label="scenarioScaleLabel\(scale\)" \/>/)
  assert.match(table, /<StatusTag :tone="stateTone\(row\.scale_source\)"[\s\S]*?sourceLabel\(row\.scale_source\)/)
  assert.match(table, /v-if="row\.scale_source === 'manual'"[\s\S]*?@click="emit\('scale-auto', row as SecurityScenarioSite\)"/)
  // 只读节点禁改
  assert.match(table, /:disabled="!canWrite"[\s\S]*?:aria-label="t\('app\.security\.scenarios\.sites\.colScale'\)"/)
  // 页面接线：手动指定写 intent.sites，恢复自动删键
  const page = code(PAGE)
  const setBody = page.slice(page.indexOf('const setSiteScale'), page.indexOf('// 恢复标准是服务端动作'))
  assert.match(page, /@scale="\(site, scale\) => setSiteScale\(site\.caddy_id, scale\)"/, '意图键取 caddy_id（契约）')
  assert.match(setBody, /intent\.value\.sites\[siteKey\] = \{ scale \}/)
  assert.match(setBody, /delete intent\.value\.sites\[siteKey\]/)
})

test('DS-SN-7 参与防护：默认开，关=排除名单加 caddy_id，被排除行整行弱化', () => {
  const table = code(TABLE)
  assert.match(table, /:model-value="isIncluded\(row as SecurityScenarioSite\)"[\s\S]*?@update:model-value="emit\('scope', row as SecurityScenarioSite, \$event === true\)"/)
  // 行级弱化：is-scope-excluded 只染排除行
  assert.match(table, /:row-class-name="rowClass"/)
  assert.match(table, /props\.excludedKeys\.includes\(\(row as SecurityScenarioSite\)\.caddy_id\) \? 'is-scope-excluded' : ''/)
  assert.match(table, /\.scenario-sites-table :deep\(tr\.is-scope-excluded\) \{ opacity: 0\.55; \}/)
  // 页面接线：排除名单读写用 caddy_id，scope.all 恒 true
  const page = code(PAGE)
  const scopeBody = page.slice(page.indexOf('const toggleSiteScope'), page.indexOf('// 恢复标准是服务端动作'))
  assert.match(scopeBody, /excluded\.filter\(\(key\) => key !== siteKey\)/)
  assert.match(scopeBody, /excluded\.includes\(siteKey\) \? excluded : \[\.\.\.excluded, siteKey\]/)
  assert.match(scopeBody, /intent\.value\.scope = \{ all: true, excluded: next \}/)
  assert.match(page, /:excluded-keys="intent\.scope\?\.excluded \?\? \[\]"/)
  // 判别自检：开关恒开（不读排除名单）的合成实现必须被同一判据判红
  const alwaysOn = table.replace(':model-value="isIncluded(row as SecurityScenarioSite)"', ':model-value="true"')
  assert.doesNotMatch(alwaysOn, /isIncluded\(row as SecurityScenarioSite\)/)
})

test('DS-SN-7 受保护为数值；不支持项空=—、非空=数量+悬停原因', () => {
  const table = code(TABLE)
  assert.match(table, /<template #default="\{ row \}">\{\{ row\.protected_count \}\}<\/template>/)
  assert.match(table, /<span v-if="row\.unsupported\.length === 0" class="text-secondary">—<\/span>/)
  assert.match(table, /<el-tooltip v-else[\s\S]*?:show-after="200"[\s\S]*?<StatusTag tone="info"[\s\S]*?\{\{ row\.unsupported\.length \}\}/)
  // unsupported 是场景键字符串数组（契约）：悬停逐键映射场景名词条，无原因码
  assert.match(table, /v-for="\(key, index\) in row\.unsupported"[\s\S]*?\{\{ scenarioNameLabel\(key\) \}\}/)
  assert.doesNotMatch(table, /scenarioNoticeLabel/)
})

test('DS-TB-6 空态：非空 :empty-text 纯文本，禁裸 el-empty 与 #empty 槽', () => {
  const table = code(TABLE)
  assert.match(table, /:empty-text="t\('app\.security\.scenarios\.sites\.empty'\)"/)
  assert.doesNotMatch(table, /<el-empty/)
  assert.doesNotMatch(table, /#empty/)
})

test('规模档词表与来源色调（DS-SN-9 映射面，运行期）', () => {
  assert.deepEqual(SCENARIO_SCALE_KEYS, ['personal', 'business', 'heavy', 'api'])
  assert.equal(scenarioScaleLabel('personal'), '小型')
  assert.equal(scenarioScaleLabel('heavy'), '大型')
  assert.equal(scenarioScaleLabel('futureScale'), 'futureScale', '未知规模档回落显示标识本身')
  assert.equal(i18n.global.t('app.security.scenarios.sites.source.auto'), '自动估计')
  assert.equal(stateTone('manual'), 'primary', '手动指定 → primary（DS-TG-8 manual）')
  assert.equal(stateTone('auto'), 'info', '未登记的 auto 取 info（DS-TG-8 未列出取 info）')
})
