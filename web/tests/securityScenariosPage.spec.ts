// 场景防护页骨架守卫（DS-SN-1 + DS-SN-3 的守卫面）。
//
// 条款 → 断言映射：
//   DS-SN-1 注册点五处齐全          → test 1（pageIds / App.vue 分发 / 侧栏菜单与
//                                     NAV_ITEMS / 导航词条 zh-en / 页面词条入口）
//   DS-SN-1 页面骨架                 → test 2（PageHeader + 强度入口、四页签、
//                                     卡网格 :key 整段替换、页头下方吸顶的未应用提示条）
//   DS-SN-3 未保存守卫接线           → test 3（AppLayout.goPage 统一确认 +
//                                     beforeunload + 放弃重读不调用写接口）
//
// 每条断言带判别自检：对缺少该约定的合成代码必须红。
//
// 运行：cd web && node --test tests/securityScenariosPage.spec.ts

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code } from './_helpers.ts'
import { PAGE_IDS } from '../src/utils/pageIds.ts'
import { i18n } from '../src/i18n/index.ts'
import { SCENARIO_MODES, cloneIntent, emptyScenarioIntent, scenarioChangeCount, scenarioChangeLines, setScenarioModeOverride } from '../src/views/security/scenarios/scenarioVocabulary.ts'

const PAGE = 'src/views/security/SecurityScenarios.vue'
const LAYOUT = 'src/components/layout/AppLayout.vue'

const missingBranchSource = (sourceText: string): string => sourceText.replace("v-else-if=\"currentPage === 'security-scenarios'\"", 'v-else-if="false"')

test('DS-SN-1 注册点五处：页面键、App.vue 分发、侧栏菜单、导航词条、页面词条', () => {
  // 1) 页面键（utils/pageIds 单源）
  assert.ok((PAGE_IDS as readonly string[]).includes('security-scenarios'), 'PAGE_IDS 缺 security-scenarios')

  // 2) App.vue：异步页 + 渲染分支
  const app = code('src/App.vue')
  assert.match(app, /const SecurityScenarios = createAsyncPage\(\(\) => import\('@\/views\/security\/SecurityScenarios\.vue'\)\)/)
  assert.match(app, /<SecurityScenarios v-else-if="currentPage === 'security-scenarios'" \/>/)
  // 判别自检：分支缺失的合成代码必须被同一判据判红
  assert.doesNotMatch(missingBranchSource(app), /<SecurityScenarios v-else-if="currentPage === 'security-scenarios'" \/>/)

  // 3) 侧栏菜单项 + NAV_ITEMS 登记（面包屑与菜单文案同源）
  const layout = code(LAYOUT)
  assert.match(layout, /<el-menu-item index="security-scenarios" @click="goPage\('security-scenarios'\)">/)
  assert.match(layout, /\{ id: 'security-scenarios', label: t\('common\.app\.views\.layout\.navSecurityScenarios'\), parent: SECURITY_PARENT\.value \}/)
  assert.match(layout, /\{\{ NAV_LABELS\['security-scenarios'\] \}\}/)

  // 4) 导航词条 zh/en（运行期挂载树）
  assert.equal(i18n.global.t('common.app.views.layout.navSecurityScenarios'), '场景防护')
  const messages = i18n.global.getLocaleMessage('en') as Record<string, never>
  assert.ok(JSON.stringify(messages).includes('Scenario protection'), 'en 导航词条缺失')

  // 5) 页面词条入口：app.security.scenarios 命名空间 zh/en 成对
  assert.equal(i18n.global.t('app.security.scenarios.page.title'), '场景防护')
  assert.ok(i18n.global.t('app.security.scenarios.tab.protect') !== 'app.security.scenarios.tab.protect', 'zh 页签词条缺失')
  const enTree = i18n.global.getLocaleMessage('en') as Record<string, unknown>
  const enTitle = String(enTree).length > 0
    ? String(['app', 'security', 'scenarios', 'page', 'title'].reduce<unknown>((node, part) => (node as Record<string, unknown> | undefined)?.[part], enTree))
    : ''
  assert.equal(enTitle, 'Scenario protection')
})

test('DS-SN-1 页面骨架：页头站点范围按钮、四页签（全部场景按类型分组）、卡网格整段替换、页头下方吸顶的未应用提示条', () => {
  const page = code(PAGE)
  // 根容器与页头（DS-P 家族由 dsPageSkeleton 钉，这里只钉场景页特有形态）
  assert.match(page, /<div class="page">/)
  assert.match(page, /<PageHeader :title="t\('app\.security\.scenarios\.page\.title'\)"/)
  // 页头只剩「站点范围」按钮：强度入口退役（档位进各场景设置弹框，契约 2026-12-28）
  assert.match(page, /@click="sitesDialogVisible = true">\{\{ t\('app\.security\.scenarios\.page\.sitesScope'\) \}\}<\/el-button>/)
  assert.doesNotMatch(page, /strengthEntryLabel|strengthVisible|ScenarioStrengthDialog/, '强度弹框与页头入口已整体退役')
  // 四个页签：v-for 走 SCENARIO_TAB_IDS 单源（全部场景 + 三个分类，站点适配不再占用页签）
  assert.match(page, /<el-tab-pane v-for="tab in SCENARIO_TAB_IDS"[^>]*:label="scenarioTabLabel\(tab\)" :name="tab" \/>/)
  const vocab = code('src/views/security/scenarios/scenarioVocabulary.ts')
  assert.match(vocab, /export const SCENARIO_TAB_IDS: readonly string\[\] = \['all', 'protect', 'traffic', 'access'\]/, '页签单源 = 全部场景 + 三分类')
  assert.match(vocab, /export const SCENARIO_CARD_TAB_IDS: readonly string\[\] = \['protect', 'traffic', 'access'\]/, '全部分组的卡片顺序单源')
  // 全部场景按类型分组、带分类子标题；其余页签单组无子标题（DS-SN-1 修订）
  assert.match(page, /<div v-loading="loading" class="scenario-groups" :key="activeTab">/)
  assert.match(page, /<h3 v-if="activeTab === 'all'" class="scenario-group-title">\{\{ scenarioTabLabel\(group\.tab\) \}\}<\/h3>/)
  // 分组数据单源：全部 = 三个分类各一组；其余页签 = 该分类一组
  const groupsBody = page.slice(page.indexOf('const groupsForTab'), page.indexOf('const stateOf'))
  assert.match(groupsBody, /if \(activeTab\.value !== 'all'\) return \[\{ tab: activeTab\.value, entries: catalog\.filter\(\(entry\) => entry\.tab === activeTab\.value\) \}\]/)
  assert.match(groupsBody, /SCENARIO_CARD_TAB_IDS\.map\(\(tab\) => \(\{ tab, entries: catalog\.filter\(\(entry\) => entry\.tab === tab\) \}\)\)/)
  // 判别自检：去掉子标题条件的合成模板必须被同一判据判红
  const unconditionalTitle = page.replace("v-if=\"activeTab === 'all'\" class=\"scenario-group-title\"", 'class="scenario-group-title"')
  assert.doesNotMatch(unconditionalTitle, /<h3 v-if="activeTab === 'all'" class="scenario-group-title">/)
  // 卡网格 :key="activeTab"：切换页签整段重建，不同页签的卡不共用实例
  assert.match(page, /class="scenario-groups" :key="activeTab"/)
  // 判别自检：去掉 :key 的合成模板必须被同一判据判红
  assert.doesNotMatch(page.replace(':key="activeTab"', ''), /class="scenario-groups" :key="activeTab"/)
  // 站点范围弹框：整体复用站点表，事件原样接到页面既有的意图写入函数（DS-SN-12 修订）
  const sitesDialog = page.slice(page.indexOf('scenario-sites-dialog'), page.indexOf('<ScenarioSiteBindingDialog'))
  assert.ok(sitesDialog.includes('<ScenarioSitesTable'), '站点表整体复用在弹框内')
  assert.match(sitesDialog, /@scale="\(site, scale\) => setSiteScale\(site\.caddy_id, scale\)"/)
  assert.match(sitesDialog, /@open-config="openSiteConfig"/)
  // 判别自检：站点表不在弹框里的合成模板必须被同一判据判红
  const noTable = sitesDialog.replace(/<ScenarioSitesTable[\s\S]*?\/>/, '')
  assert.ok(!noTable.includes('<ScenarioSitesTable'), '合成模板须真的移除了站点表')
  // 未应用提示条在页头下方、页签之前（DS-SN-3），并吸顶保持可见——
  // 站点多时滚到底才看得见会漏掉。
  // 顺序判据：提示条 < 页签 < 卡网格（三者在模板中的出现位置）。
  const barBeforeTabs = (source: string): boolean => {
    const barAt = source.indexOf('class="scenario-apply-bar"')
    const tabsAt = source.indexOf('class="scenario-tabs"')
    const gridAt = source.indexOf('class="scenario-grid"')
    return barAt > 0 && tabsAt > barAt && gridAt > tabsAt
  }
  assert.ok(barBeforeTabs(page), '提示条须在页头下方、页签之前')
  // 判别自检：把提示条挪到卡网格之后的合成模板必须被同一判据判红
  const barBlock = page.slice(page.indexOf('<div v-if="changeCount > 0" class="scenario-apply-bar">'), page.indexOf('<!-- 四个页签'))
  const movedBar = page.replace(barBlock, '').replace('    <el-tabs', barBlock + '    <el-tabs')
  assert.ok(movedBar !== page, '合成模板须真的移动了提示条')
  assert.equal(barBeforeTabs(movedBar), false)
  // 吸顶：滚动容器是 el-main 且页头不固定，贴容器顶部 top:0；层级取层级令牌。
  assert.match(page, /\.scenario-apply-bar\s*\{[^}]*position:\s*sticky;[^}]*top:\s*0;[^}]*z-index:\s*var\(--z-sticky\)/, '提示条吸顶')
  // 判别自检：去掉吸顶的合成样式必须被同一判据判红
  assert.doesNotMatch(page.replace('  position: sticky;\n', ''), /\.scenario-apply-bar\s*\{[^}]*position:\s*sticky;/)
  assert.match(page, /v-if="changeCount > 0" class="scenario-apply-bar"/)
  assert.match(page, /t\('app\.security\.scenarios\.bar\.text', \{ n: changeCount \}\)/)
  assert.match(page, /t\('app\.security\.scenarios\.bar\.preview'\)/)
  assert.match(page, /t\('app\.security\.scenarios\.bar\.discard'\)/)
})

test('DS-SN-2 模式按场景覆盖：页头不再有全局两段选择，模式在设置弹框配置，确定时写 mode_overrides 且计未应用变更', () => {
  const page = code(PAGE)
  // 页头不再渲染全局模式两段选择（2026-12-28 用户裁定：档位移到各场景）
  assert.doesNotMatch(page, /scenario-mode-switch|v-model="intent\.mode"/)
  // 卡片只读拿到生效档位（覆盖 ?? 全局）；设置弹框拿到同一生效值，确定时经 applySettings 写回
  assert.match(page, /:mode="effectiveModeOf\(entry\.key\)"/)
  assert.match(page, /:mode="settingsEntry \? effectiveModeOf\(settingsEntry\.key\) : 'blocking'"/, '设置弹框拿到生效模式（四轮裁定 ③）')
  assert.match(page, /@save="applySettings"/)
  const setModeBody = page.slice(page.indexOf('const applySettings'), page.indexOf('const setSiteScale'))
  assert.match(setModeBody, /intent\.value\.mode_overrides = setScenarioModeOverride\(intent\.value\.mode_overrides, key, mode, intent\.value\.mode\)/)
  // 生效档位 = 覆盖 ?? 全局（词汇层单源）
  const vocab = code('src/views/security/scenarios/scenarioVocabulary.ts')
  assert.match(vocab, /export const scenarioEffectiveMode = \(mode: string, overrides: Record<string, string> \| undefined, key: string\): string =>\s*\n\s*overrides\?\.\[key\] \?\? mode/)
  // 取值以后端枚举为准：blocking + 既有 detection，不新增取值
  assert.deepEqual(SCENARIO_MODES, ['blocking', 'detection'])
  assert.equal(i18n.global.t('app.security.scenarios.mode.blocking'), '拦截')
  assert.equal(i18n.global.t('app.security.scenarios.mode.detection'), '仅观察')
  // 档位覆盖改动计入未应用项（DS-SN-3）
  const baseline = emptyScenarioIntent()
  const changed = cloneIntent(baseline)
  changed.mode_overrides['webAttack'] = 'detection'
  assert.equal(scenarioChangeCount(changed, baseline), 1)
  // 往返即删键：仅观察→拦截（全局档）不得留下伪待应用（回归 2026-12-28）。
  const toggled = setScenarioModeOverride(setScenarioModeOverride({}, 'webAttack', 'detection', 'blocking'), 'webAttack', 'blocking', 'blocking')
  assert.deepEqual(toggled, {})
  const roundTripIntent = cloneIntent(baseline)
  roundTripIntent.mode_overrides = toggled
  assert.equal(scenarioChangeCount(roundTripIntent, baseline), 0)
  // 判别自检：写覆盖的接线被换成写全局的合成代码必须被同一判据判红
  const inert = page.replace('intent.value.mode_overrides = setScenarioModeOverride(intent.value.mode_overrides, key, mode, intent.value.mode)', 'intent.value.mode = mode')
  assert.doesNotMatch(inert, /intent\.value\.mode_overrides = setScenarioModeOverride/)
  // 卡片不再直切模式（四轮裁定 ③）：页面上不得有卡片 set-mode 接线
  assert.doesNotMatch(page, /@set-mode=/)
  assert.doesNotMatch(page, /const setScenarioMode = /)
})

test('DS-SN-3 未保存守卫：侧栏切页统一确认、刷新/关闭拦截、放弃只重读', () => {
  // 侧栏切页：AppLayout.goPage 在设置域守卫之后调用场景页守卫
  const layout = code(LAYOUT)
  assert.match(layout, /import \{ confirmLeavingScenarioPage \} from '@\/composables\/useScenarioLeaveGuard'/)
  assert.match(layout, /if \(!\(await confirmLeavingScenarioPage\(page, currentPage\.value\)\)\) return/)
  // 判别自检：合成缺失守卫调用的 goPage 必须被同一判据判红
  assert.doesNotMatch(layout.replace(/if \(!\(await confirmLeavingScenarioPage\(page, currentPage\.value\)\)\) return\n/, ''), /confirmLeavingScenarioPage\(page, currentPage\.value\)\)\) return/)

  // 页面：脏态登记 + beforeunload + 卸载清理
  const page = code(PAGE)
  assert.match(page, /import \{ isScenarioDirty, registerScenarioDiscard, setScenarioDirty \} from '@\/composables\/useScenarioLeaveGuard'/)
  assert.match(page, /watch\(changeCount, \(count\) => \{\s*setScenarioDirty\(count > 0\)/)
  assert.match(page, /const handleBeforeUnload = \(event: BeforeUnloadEvent\): void => \{[\s\S]*?event\.preventDefault\(\)[\s\S]*?event\.returnValue = ''/)
  assert.match(page, /window\.addEventListener\('beforeunload', handleBeforeUnload\)/)
  assert.match(page, /window\.removeEventListener\('beforeunload', handleBeforeUnload\)/)

  // 放弃 = 重新读取（GET），不调用任何写接口
  const discardBody = page.slice(page.indexOf('const discardChanges'), page.indexOf('const handleBeforeUnload'))
  assert.match(discardBody, /await fetchData\(\)/)
  assert.doesNotMatch(discardBody, /applySecurityScenarios|resetSecurityScenario/)
})

test('DS-SN-3 三轮变更概要单源：待应用条 tooltip 与预览弹框共用 scenarioChangeLines', () => {
  const page = code(PAGE)
  assert.match(page, /scenarioChangeLines\(intent\.value, baseline\.value\)/)
  assert.match(page, /:summary="changeLines"/, '预览弹框吃同一份变更行')
  const dialog = code('src/views/security/scenarios/ScenarioApplyDialog.vue')
  assert.match(dialog, /apply\.changeSummary/, '预览顶部变更概要段')
  // 行为：开关变化与档位覆盖各出一行；无变化零行。
  const base = emptyScenarioIntent()
  const changed = cloneIntent(base)
  changed.enabled['cc'] = true
  changed.level_overrides['webAttack'] = 'strict'
  const lines = scenarioChangeLines(changed, base)
  assert.equal(lines.length, 2)
  assert.deepEqual(scenarioChangeLines(base, base), [])
})
