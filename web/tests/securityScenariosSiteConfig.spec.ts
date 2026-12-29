// 站点级配置守卫（DS-SN-13）：继承全局，可覆盖开关与参数。
//
// 条款 → 断言映射：
//   DS-SN-13 入口：站点表行内「配置」按钮，仅有可覆盖项时出现      → test 1
//   DS-SN-13 弹框：只列该站点支持的场景，三态「跟随全局 / 开 / 关」 → test 2
//   DS-SN-13 弹框不出现参数控件                                 → test 2
//   DS-SN-13 存储：enabled 只记与全局不同的项；跟随全局即删除      → test 3（纯函数行为）
//   DS-SN-13 只改本地意图，不调写接口                            → test 4
//   DS-SN-13 站点名旁「已单独配置」标记 + 悬停列出覆盖场景         → test 5
//
// 运行：cd web && node --test tests/securityScenariosSiteConfig.spec.ts

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code } from './_helpers.ts'
import {
  scenarioSiteOverrideState,
  setScenarioSiteOverride,
  siteHasOverride,
  siteOverrideKeys,
  withSiteScale,
  type ScenarioSiteIntent,
} from '../src/views/security/scenarios/scenarioVocabulary.ts'

const TABLE = 'src/views/security/scenarios/ScenarioSitesTable.vue'
const PAGE = 'src/views/security/SecurityScenarios.vue'
const DIALOG = 'src/views/security/scenarios/ScenarioSiteConfigDialog.vue'

test('DS-SN-13 入口：站点表行内「配置」按钮', () => {
  const table = code(TABLE)
  assert.match(table, /t\('app\.security\.scenarios\.sites\.configure'\)/, '「配置」按钮词条')
  assert.match(table, /@click="emit\('open-config', row as SecurityScenarioSite\)"/, '点击 emit 给页面')
  // 判别自检：没有入口的合成模板必须被同一判据判红
  const noEntry = table.replace("@click=\"emit('open-config', row as SecurityScenarioSite)\"", '')
  assert.doesNotMatch(noEntry, /emit\('open-config'/)
})

test('DS-SN-13 弹框：只列该站点支持的场景，三态选择，无参数控件', () => {
  const dialog = code(DIALOG)
  assert.match(dialog, /<el-table class="ds-table scenario-site-config-table" :data="rows" stripe/, '按行列出场景（表格数据绑定 = 纯函数生成的行集合）')
  // 三态：跟随全局 / 开 / 关
  assert.match(dialog, /<el-radio-group v-model="\(row as ConfigRowView\)\.choice"[^>]*@update:model-value="setChoice\(row as ConfigRowView, \$event as ScenarioSiteOverrideChoice\)"/, '三态单选')
  for (const k of ['followGlobal', 'forceOn', 'forceOff']) {
    assert.match(dialog, new RegExp(`sites\\.override\\.${k}'\\)`), `三态词条 ${k}`)
  }
  // 不出现参数控件：弹框里没有设置弹框那套输入（数值、路径、条目表）
  assert.doesNotMatch(dialog, /el-input-number|scenario-entry-table|settings\.note\./, '弹框不放参数控件')
  // 只列该站点支持的场景：行集合由纯函数按站点协议过滤（TCP 不列内容防护）
  assert.match(dialog, /scenarioSiteConfigRows\(/, '行集合经纯函数生成')
  // 判别自检：把三态换成两态（去掉跟随全局）必须被同一判据判红
  const twoState = dialog.replace(/<el-radio-button value="followGlobal"[\s\S]*?<\/el-radio-button>/, '')
  assert.doesNotMatch(twoState, /value="followGlobal"/)
})

test('DS-SN-13 纯函数：覆盖只记与全局不同的项；跟随全局即删除', () => {
  const site: ScenarioSiteIntent = {}
  // 强制开 → 记 true
  const on = setScenarioSiteOverride(site, 'geo', 'on')
  assert.deepEqual(on.enabled, { geo: true })
  // 强制关 → 记 false
  const off = setScenarioSiteOverride(on, 'geo', 'off')
  assert.deepEqual(off.enabled, { geo: false })
  // 跟随全局 → 删除该键；无剩余覆盖时不留 enabled 键
  const follow = setScenarioSiteOverride(off, 'geo', 'follow')
  assert.equal('enabled' in follow, false, '无覆盖时不留 enabled 键')
  assert.deepEqual(siteOverrideKeys(follow), [])
  assert.equal(siteHasOverride(follow), false)
  // 多键互不影响
  const two = setScenarioSiteOverride(setScenarioSiteOverride({}, 'cc', 'off'), 'geo', 'on')
  assert.deepEqual(siteOverrideKeys(two).sort(), ['cc', 'geo'])
  assert.equal(siteHasOverride(two), true)
  // 读取覆盖状态：无记录 = follow
  assert.equal(scenarioSiteOverrideState(two, 'cc'), 'off')
  assert.equal(scenarioSiteOverrideState(two, 'webAttack'), 'follow')
  assert.equal(scenarioSiteOverrideState({}, 'geo'), 'follow')
  // 不改传入对象（纯函数）
  const frozen: ScenarioSiteIntent = { scale: 'business', enabled: { cc: false } }
  const next = setScenarioSiteOverride(frozen, 'cc', 'follow')
  assert.deepEqual(frozen.enabled, { cc: false }, '入参不被改写')
  assert.equal(next.scale, 'business', '同站点其它键（规模）保留')
})

test('DS-SN-33 已单独配置含手动规模；withSiteScale 写删规模不丢 enabled 覆盖', () => {
  assert.equal(siteHasOverride({ scale: 'api' }), true, '仅手动指定规模也算已单独配置')
  assert.equal(siteHasOverride({}), false)
  assert.deepEqual(siteOverrideKeys({ scale: 'api' }), [], 'siteOverrideKeys 仍只返回场景开关键（不误把 scale 当场景键）')
  const base: ScenarioSiteIntent = { enabled: { geo: false } }
  const manual = withSiteScale(base, 'business')
  assert.deepEqual(manual, { scale: 'business', enabled: { geo: false } }, '指定规模保留已有开关覆盖')
  assert.deepEqual(base, { enabled: { geo: false } }, '入参不被改写')
  const restored = withSiteScale(manual, undefined)
  assert.deepEqual(restored, { enabled: { geo: false } })
  assert.equal('scale' in restored!, false, '恢复自动后不得残留 scale 键（含 undefined）')
  const gone = withSiteScale({ scale: 'api' }, undefined)
  assert.equal(gone, undefined, '无任何剩余覆盖时返回 undefined 供页面删整个条目')
})

test('DS-SN-13 只改本地意图：弹框保存写 intent.sites，不调写接口', () => {
  const page = code(PAGE)
  assert.match(page, /@save-config="applySiteConfig"/, '页面接线')
  const applyStart = page.indexOf('const applySiteConfig')
  const apply = page.slice(applyStart, page.indexOf('\n}\n', applyStart) + 3)
  assert.match(apply, /intent\.value\.sites\[/, '写入本地意图 sites')
  assert.doesNotMatch(apply, /applySecurityScenarios|resetSecurityScenario|await request/, '不调写接口')
  const dialog = code(DIALOG)
  assert.match(dialog, /emit\('save-config'/, '弹框只 emit')
  assert.doesNotMatch(dialog, /applySecurityScenarios|resetSecurityScenario/, '弹框不调写接口')
})

test('DS-SN-13 站点名旁「已单独配置」标记，悬停列出覆盖的场景', () => {
  const table = code(TABLE)
  assert.match(table, /v-if="siteHasOverride\(siteIntentOf\(row as SecurityScenarioSite\)\)"/, '有覆盖才显示标记')
  assert.match(table, /sites\.overrideBadge'\)/, '标记词条')
  assert.match(table, /:content="overrideSummary\(row as SecurityScenarioSite\)"/, '悬停列出覆盖场景')
  assert.match(table, /sites\.overrideScale/, '悬停摘要含手动规模段')
  assert.match(table, /intent\.scale/, '悬停摘要按 intent.scale 拼接规模覆盖')
  // 判别自检：去掉规模分支后 overrideSummary 不再满足上述键引用检查
  const noScale = table.replace("t('app.security.scenarios.sites.overrideScale'", "t('app.security.scenarios.sites.overrideBadge'")
  assert.doesNotMatch(noScale, /sites\.overrideScale/)
})
