// 卡片绑定弹框守卫（DS-SN-17）。
//
// 条款 → 断言映射：
//   DS-SN-17 弹框结构            → test 1（DialogHeader、filter-bar 搜索 320 + 协议筛选、
//                                   TablePager 每页 50 + useClampedPagination、表体限高）
//   DS-SN-17 站点行与状态列      → test 2（名称+域名+协议徽标；色调走 statusTone 单源，
//                                   未参与/不支持两态禁用三态）
//   DS-SN-17 每站三态写意图      → test 3（跟随全局/开启/关闭 emit override；
//                                   页面 applySiteBinding 写 intent.sites、保留规模覆盖、
//                                   空条目清理；不调写接口）
//
// 每条带判别自检。
//
// 运行：cd web && node --test tests/securityScenariosBinding.spec.ts

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code } from './_helpers.ts'
import { filterScenarioSites, setScenarioSiteOverride, scenarioSiteOverrideState, type ScenarioSiteIntent } from '../src/views/security/scenarios/scenarioVocabulary.ts'

const DIALOG = 'src/views/security/scenarios/ScenarioSiteBindingDialog.vue'
const PAGE = 'src/views/security/SecurityScenarios.vue'

test('DS-SN-17（本轮修订）弹框结构：页头、生效摘要常驻、列表不折叠、范围与协议分离、每页 20 分页、表体限高', () => {
  const dialog = code(DIALOG)
  assert.match(dialog, /<el-dialog :model-value="visible" class="dlg-form scenario-binding-dialog" width="min\(880px, 94vw\)"/)
  assert.match(dialog, /<DialogHeader :icon="Connection" :title="t\('app\.security\.scenarios\.binding\.dialogTitle', \{ name: scenarioNameLabel\(scenarioKey\) \}\)"/)
  assert.match(dialog, /<div class="binding-summary" role="status">/, '摘要行常驻')
  assert.doesNotMatch(dialog, /const expanded|v-show="expanded"|binding\.expand|binding\.collapse/, '列表默认直接展示，不再有折叠开关')
  assert.match(dialog, /binding\.summaryEffective', \{ n: effectiveCount, m: inScopeCount \}/, '摘要含按当前设置预计生效数与范围内数')
  assert.match(dialog, /binding\.summaryOnline', \{ n: boundCount \}/, '摘要另列服务端线上真实生效数')
  assert.match(dialog, /const listMode = ref<'all' \| 'exceptions'>\('all'\)/, '范围默认「全部」（修复只显示 TCP）')
  assert.match(dialog, /props\.sites\.filter\(\(site\) => choiceOf\(site\) !== 'follow'\)/, '单独设置只计真正改过三态的站点，不含不支持项')
  assert.doesNotMatch(dialog, /isException/, '旧「不支持算例外」isException 已移除')
  assert.match(dialog, /class="filter-bar"/)
  assert.match(dialog, /<el-input v-model="search" style="width: 320px" clearable/)
  assert.match(dialog, /<el-select v-model="protocolFilter"/, '协议筛选为独立下拉，不与范围单选混淆')
  assert.match(dialog, /filterScenarioSites\(listMode\.value === 'all' \? props\.sites : exceptionSites\.value, search\.value, protocolFilter\.value, false, \[\]\)/)
  assert.match(dialog, /<TablePager v-model:current-page="currentPage" v-model:page-size="pageSize" :total="filteredSites\.length" small \/>/)
  assert.match(dialog, /const pageSize = ref\(20\)/)
  assert.match(dialog, /useClampedPagination\(filteredSites, currentPage, pageSize\)/)
  assert.match(dialog, /:max-height="TABLE_HEIGHT"/)
  assert.match(dialog, /const TABLE_HEIGHT = 360/)
  // 判别自检：回到旧 listMode=exceptions 或 pageSize=50 必须判红
  assert.doesNotMatch(dialog.replace("ref<'all' | 'exceptions'>('all')", "ref<'all' | 'exceptions'>('exceptions')"), /const listMode = ref<'all' \| 'exceptions'>\('all'\)/)
  assert.notEqual(dialog.replace('const pageSize = ref(20)', 'const pageSize = ref(50)'), dialog)
})

test('DS-SN-17 站点行与状态列：名称+域名+协议徽标；色调走 statusTone 单源；未参与/不支持禁用三态', () => {
  const dialog = code(DIALOG)
  // 站点行：名称 + 域名 + 协议徽标（StatusTag）
  assert.match(dialog, /<span class="binding-site-name">\{\{ row\.name \}\}<\/span>/)
  assert.match(dialog, /<StatusTag tone="info" disable-transitions>\{\{ protocolLabel\(row as SecurityScenarioSite\) \}\}<\/StatusTag>/)
  assert.match(dialog, /<span class="binding-site-domain">\{\{ row\.domain \}\}<\/span>/)
  // 状态列色调经 statusTone（DS-TG-3 单源；禁页面内三元/裸色调）
  assert.match(dialog, /:tone="stateTone\(stateToken\(row as SecurityScenarioSite\)\)"/)
  assert.match(dialog, /import \{ boolTone, stateTone \} from '@\/utils\/statusTone'/, '色调（含摘要）全部经 statusTone 单源')
  assert.doesNotMatch(dialog, /:tone="[^"]*\?[^"]*'/)
  assert.doesNotMatch(dialog, /:tone="'(?:success|warning|info|danger|primary)'"/)
  // 未参与/不支持：第三列显示 — 而不摆灰掉的误导按钮
  assert.match(dialog, /v-if="disabledOf\(row as SecurityScenarioSite\)">—<\/span>/)
  assert.match(dialog, /binding\.colOverride/)
  const disabledBody = dialog.slice(dialog.indexOf('const disabledOf'), dialog.indexOf('type BindingState'))
  assert.match(disabledBody, /props\.excludedKeys\.includes\(site\.caddy_id\)/)
  assert.match(disabledBody, /site\.unsupported\.includes\(props\.scenarioKey\)/)
  // 纯函数口径：三态读既有站点覆盖（DS-SN-13 同一存储）
  const siteIntent: ScenarioSiteIntent = { enabled: { webAttack: false } }
  assert.equal(scenarioSiteOverrideState(siteIntent, 'webAttack'), 'off')
  assert.equal(scenarioSiteOverrideState({}, 'webAttack'), 'follow')
  // 筛选纯函数仍按名称/域名与协议工作（与站点表共用）
  const sites = [
    { caddy_id: 'a', name: 'Shop', domain: 'shop.example.com', protocol: 'http' },
    { caddy_id: 'b', name: 'Db', domain: 'db.internal', protocol: 'tcp' },
  ]
  assert.deepEqual(filterScenarioSites(sites, 'db', 'all', false, []).map((s) => s.caddy_id), ['b'])
  // 判别自检：禁用条件漏掉排除名单的合成代码必须被同一判据判红
  const noScope = dialog.replace('props.excludedKeys.includes(site.caddy_id) || site.unsupported.includes(props.scenarioKey)', 'site.unsupported.includes(props.scenarioKey)')
  assert.doesNotMatch(noScope, /excludedKeys\.includes\(site\.caddy_id\) \|\| site\.unsupported/)
})

test('DS-SN-17 每站三态写意图：emit override；页面保留规模覆盖、空条目清理、不调写接口', () => {
  const dialog = code(DIALOG)
  assert.match(dialog, /@update:model-value="emit\('override', row as SecurityScenarioSite, \$event as ScenarioSiteOverrideChoice\)"/)
  // 弹框自身不写意图、不调写接口（DS-SN-3）
  const script = dialog.slice(dialog.indexOf('<script setup'))
  assert.doesNotMatch(script, /applySecurityScenarios|resetSecurityScenario|request\./)
  // 页面接线：三态写 intent.sites[caddy_id].enabled[key]（setScenarioSiteOverride 单源），保留规模覆盖
  const page = code(PAGE)
  assert.match(page, /@override="applySiteBinding"/)
  const bindingBody = page.slice(page.indexOf('const applySiteBinding'), page.indexOf('const siteConfigVisible'))
  assert.match(bindingBody, /setScenarioSiteOverride\(intent\.value\.sites\[site\.caddy_id\] \?\? \{\}, bindingKey\.value, choice\)/)
  assert.match(bindingBody, /delete intent\.value\.sites\[site\.caddy_id\]/)
  assert.doesNotMatch(bindingBody, /applySecurityScenarios|await |request\./)
  // 存储口径：follow 删键、空条目清理、scale 保留（词汇层纯函数逐例）
  const scaled: ScenarioSiteIntent = { scale: 'business', enabled: { webAttack: true } }
  const off = setScenarioSiteOverride(scaled, 'webAttack', 'off')
  assert.equal(off.enabled?.webAttack, false)
  assert.equal(off.scale, 'business')
  const follow = setScenarioSiteOverride(scaled, 'webAttack', 'follow')
  assert.equal(follow.enabled, undefined)
  assert.equal(follow.scale, 'business')
  // 判别自检：三态控件被换成两态开关联动全局的合成代码必须被同一判据判红
  const inert = dialog.replace("emit('override', row as SecurityScenarioSite, $event as ScenarioSiteOverrideChoice)", "emit('override', row as SecurityScenarioSite, $event === true ? 'on' : 'follow')")
  assert.doesNotMatch(inert, /\$event as ScenarioSiteOverrideChoice/)
})
