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
//   DS-SN-12 筛选行 + 分页 + 多选批量                  → test 7/8/9（搜索 320、协议筛选、仅看未参与；
//                                                     TablePager 每页 50；首列多选 + 批量操作）
//
// 运行：cd web && node --test tests/securityScenariosSites.spec.ts

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code } from './_helpers.ts'
import { i18n } from '../src/i18n/index.ts'
import { SCENARIO_SCALE_KEYS, scenarioScaleLabel, siteDisplayScale, siteDisplaySource } from '../src/views/security/scenarios/scenarioVocabulary.ts'
import { stateTone } from '../src/utils/statusTone.ts'
import { filterScenarioSites, type ScenarioSiteFilterLike } from '../src/views/security/scenarios/scenarioVocabulary.ts'

const TABLE = 'src/views/security/scenarios/ScenarioSitesTable.vue'
const PAGE = 'src/views/security/SecurityScenarios.vue'

test('DS-SN-7 四列结构与列宽登记', () => {
  const table = code(TABLE)
  // 数据源 = 分页后的行（DS-SN-12）；多选列在首列，其后是参与防护
  assert.match(table, /<el-table class="ds-table scenario-sites-table" :data="pagedSites" stripe :empty-text="t\('app\.security\.scenarios\.sites\.empty'\)" :row-class-name="rowClass" :max-height="TABLE_HEIGHT" @selection-change="onSelectionChange">/)
  assert.match(table, /<el-table-column type="selection" width="48" \/>/, '首列多选框（定宽）')
  for (const col of ['colSite', 'colScale', 'colProtected', 'colUnsupported']) {
    assert.match(table, new RegExp(`t\\('app\\.security\\.scenarios\\.sites\\.${col}'\\)`), `缺列头词条 ${col}`)
  }
  // 弹性列 = 站点（min-width 220）；参与防护/规模/受保护/不支持项固定宽（DS-TB-31 本表登记：
  // 96/300/96/120，合计 612；表头四字 84 ≤ 96）
  assert.match(table, /<el-table-column :label="t\('app\.security\.scenarios\.sites\.colScope'\)" width="96">/, '参与防护列（多选列之后）')
  assert.match(table, /<el-table-column :label="t\('app\.security\.scenarios\.sites\.colSite'\)" min-width="220" show-overflow-tooltip>/)
  assert.match(table, /:label="t\('app\.security\.scenarios\.sites\.colScale'\)" width="340">/)
  // 数值列只挂 is-num（表头与内容一律左对齐，禁 align，DS-TB-2/3 现行口径）
  assert.match(table, /class-name="is-num" :label="t\('app\.security\.scenarios\.sites\.colProtected'\)" width="96"/)
  assert.doesNotMatch(table, /align=/)
  assert.match(table, /:label="t\('app\.security\.scenarios\.sites\.colUnsupported'\)" width="120">/)
  // 判别自检：受保护列改 min-width（弹性灌宽）必须被同一判据判红
  const elasticProtected = table.replace('sites.colProtected\')" width="96"', 'sites.colProtected\')" min-width="96"')
  assert.doesNotMatch(elasticProtected, /colProtected'\)" width="96"/)
})

test('DS-SN-33 规模列：单下拉首项「自动预估」下接四档；本地意图优先，选自动预估删 scale 键（含判别自检）', () => {
  const table = code(TABLE)
  assert.match(table, /<div class="site-scale-main">[\s\S]*?<el-select/, '规模单元格直接是下拉框（无需先点手动指定）')
  assert.doesNotMatch(table, /editingScaleKey|startManualScale|pickManualScale|cancelManualScale/, '已删除手动指定/取消两段式编辑状态')
  assert.doesNotMatch(table, /sites\.restoreAuto|sites\.manualScale/, '已删除独立的恢复自动与手动指定按钮（由下拉首项承担）')
  // 选中值本地意图优先（未应用的改动即时显示），首项 value="auto" 带预估提示
  assert.match(table, /:model-value="scaleSelectValueOf\(row as SecurityScenarioSite\)"/)
  assert.match(table, /const scaleSelectValueOf = \(site: SecurityScenarioSite\): string => siteIntentOf\(site\)\.scale \|\| SCALE_AUTO_VALUE/, '本地已有手动 scale 显示该档，无本地 scale 显示 auto')
  assert.match(table, /<el-option value="auto"[^>]*:label="t\('app\.security\.scenarios\.sites\.source\.auto'\)"[^>]*>/)
  assert.match(table, /:disabled="autotuneAllowed === false"/)
  assert.match(table, /sites\.autoCurrentHint/, '自动预估项内提示当前预估档位')
  assert.match(table, /<el-option v-for="scale in SCENARIO_WEB_SCALE_KEYS" :key="scale" :value="scale" :label="scenarioScaleLabel\(scale\)" \/>/)
  // 选 auto 走 scale-auto 删 scale 键（保留开关覆盖）；选四档走 scale 写值
  assert.match(table, /if \(value === SCALE_AUTO_VALUE\) emit\('scale-auto', site\)[\s\S]*?else emit\('scale', site, value\)/)
  assert.doesNotMatch(table, /v-if="hasLocalScale/, '不再有按条件消失的恢复按钮')
  // 本地意图优先纯函数行为保持可用
  assert.equal(siteDisplayScale('business', 'personal'), 'business', '本地已指定规模时优先显示本地值而非后端快照')
  assert.equal(siteDisplayScale(undefined, 'personal'), 'personal', '本地未指定时回落后端快照')
  assert.equal(siteDisplaySource('heavy', 'auto'), 'manual')
  assert.equal(siteDisplaySource(undefined, 'manual'), 'auto')
  // 预估流量副行保留
  assert.match(table, /trafficSummary\(row as SecurityScenarioSite\)/)
  assert.match(table, /sites\.trafficTip/)
  assert.match(table, /row\.requests_7d/)
  assert.match(table, /row\.requests_per_second/)
  // 判别自检：若把首项 value 从 auto 改成 personal 或在选 auto 时改发 scale，判据判失败
  const badOption = table.replace('<el-option value="auto"', '<el-option value="personal"')
  assert.doesNotMatch(badOption, /<el-option value="auto"/, '自检：首项 value 非 auto 应判失败')

  // 页面接线：合并写 scale 保留 enabled；恢复自动经纯函数删 scale 且不残留 undefined
  const page = code(PAGE)
  assert.match(page, /@scale="\(site, scale\) => setSiteScale\(site\.caddy_id, scale\)"/, '意图键取 caddy_id（契约）')
  const setStart = page.indexOf('const setSiteScale')
  assert.ok(setStart >= 0 && page.indexOf('const clearSiteScale') > setStart, 'setSiteScale / clearSiteScale 函数名锚点保留')
  const scaleFns = page.slice(page.indexOf('const writeSiteScale'), page.indexOf('// 恢复标准是服务端动作'))
  assert.match(scaleFns, /withSiteScale\(intent\.value\.sites\[siteKey\], scale\)/)
  assert.match(scaleFns, /delete intent\.value\.sites\[siteKey\]/)
  assert.match(scaleFns, /const setSiteScale = \(siteKey: string, scale: string\): void => writeSiteScale\(siteKey, scale\)/)
  assert.match(scaleFns, /const clearSiteScale = \(siteKey: string\): void => writeSiteScale\(siteKey\)/)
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
  assert.equal(i18n.global.t('app.security.scenarios.sites.source.auto'), '自动预估')
  assert.equal(stateTone('manual'), 'primary', '手动指定 → primary（DS-TG-8 manual）')
  assert.equal(stateTone('auto'), 'info', '未登记的 auto 取 info（DS-TG-8 未列出取 info）')
})

test('DS-SN-12 筛选行：搜索 320、协议筛选、仅看未参与；筛选只影响显示', () => {
  const table = code(TABLE)
  assert.match(table, /class="filter-bar"/, '筛选行用 .filter-bar（DS-FT-1），组件不写 flex/gap')
  assert.match(table, /<el-input v-model="search"[^>]*style="width: 320px"[^>]*clearable/, '搜索框定宽 320（DS-IN-2 中档）、可清空')
  assert.match(table, /<el-radio-group v-model="protocolFilter"/, '协议筛选')
  assert.match(table, /<el-checkbox v-model="onlyExcluded"/, '仅看未参与')
  // 纯函数过滤：按名称/域名（不分大小写）、协议、是否未参与
  const sites: ScenarioSiteFilterLike[] = [
    { caddy_id: 'a', name: 'Shop', domain: 'shop.example.com', protocol: 'http' },
    { caddy_id: 'b', name: 'Db', domain: 'db.internal', protocol: 'tcp' },
    { caddy_id: 'c', name: 'Api', domain: 'api.example.com', protocol: 'http' },
  ]
  assert.deepEqual(filterScenarioSites(sites, '', 'all', false, []).map((x) => x.caddy_id), ['a', 'b', 'c'], '无条件 = 全部')
  assert.deepEqual(filterScenarioSites(sites, 'shop', 'all', false, []).map((x) => x.caddy_id), ['a'], '按域名搜（不分大小写）')
  assert.deepEqual(filterScenarioSites(sites, 'DB', 'all', false, []).map((x) => x.caddy_id), ['b'], '按名称搜（不分大小写）')
  assert.deepEqual(filterScenarioSites(sites, '', 'tcp', false, []).map((x) => x.caddy_id), ['b'], '协议筛选')
  assert.deepEqual(filterScenarioSites(sites, '', 'all', true, ['a', 'c']).map((x) => x.caddy_id), ['a', 'c'], '仅看未参与')
  assert.deepEqual(filterScenarioSites(sites, 'nothing', 'all', false, []).length, 0, '无匹配 = 空（触发空态）')
})

test('DS-SN-12 分页：统一分页器，默认每页 20，筛选变化回第 1 页，TCP 规模下拉禁用，表体内部滚动', () => {
  const table = code(TABLE)
  assert.match(table, /<TablePager[\s\S]*?v-model:current-page="currentPage"[\s\S]*?v-model:page-size="pageSize"/, '统一分页器')
  assert.match(table, /const pageSize = ref\(20\)/, '默认每页 20')
  assert.match(table, /:disabled="!canWrite \|\| row\.protocol === 'tcp' \|\| row\.enabled === false"/, '纯 TCP 与已停用站点规模下拉禁用（规模只影响在运行的 HTTP CC 家族）')
  // 表体限高内部滚动：取全站统一档位常量（DS-TB-10），不自造动态高度
  assert.match(table, /<el-table class="ds-table scenario-sites-table" :data="pagedSites"[^>]*:max-height="TABLE_HEIGHT"/, '表体限高内部滚动')
  assert.match(table, /const TABLE_HEIGHT = 480/, '表体高度取统一档位最大档')
  // 判别自检：去掉 max-height 后该断言必须红
  const noScroll = table.replace(/ :max-height="TABLE_HEIGHT"/, '')
  assert.doesNotMatch(noScroll, /<el-table class="ds-table scenario-sites-table" :data="pagedSites"[^>]*:max-height="TABLE_HEIGHT"/, '判别自检：无表体滚动时应红')
  assert.match(table, /useClampedPagination\(/, '分页夹紧（筛选后页码不越界）')
  assert.match(table, /watch\(\[search, protocolFilter, onlyExcluded\], \(\) => \{\s*currentPage\.value = 1/, '筛选变化回第 1 页')
})

test('DS-SN-12 多选批量：选中后出现批量操作，只改本地意图的排除名单', () => {
  const table = code(TABLE)
  assert.match(table, /v-if="selectedSites\.length > 0" class="table-toolbar"|class="table-toolbar" v-if="selectedSites\.length > 0"/, '批量操作行仅在有选中时出现')
  assert.match(table, /t\('app\.security\.scenarios\.sites\.bulkInclude'\)/, '批量「参与防护」')
  assert.match(table, /t\('app\.security\.scenarios\.sites\.bulkExclude'\)/, '批量「移出防护」')
  // 批量只 emit 每行的 scope 事件（复用既有单行路径），不自己写意图、不调写接口
  const bulk = table.slice(table.indexOf('const bulkSetScope'), table.indexOf('</script>'))
  assert.match(bulk, /emit\('scope', site, on\)/, '逐行复用 scope 事件')
  assert.doesNotMatch(bulk, /applySecurityScenarios|resetSecurityScenario|await request/, '不调写接口')
})
