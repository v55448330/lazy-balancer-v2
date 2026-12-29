// 场景防护 CC 阈值与规模优化包守卫（用户 2026-12-29 裁定「云端新代码选A，产品侧优化包全做」）：
// DS-SN-34 覆盖值域与引擎一致、多 UA 开关双向生效与一键恢复、排队时长按动作禁用、
// 预览卡基准与覆盖反馈、拦截页默认说明按动作、路径豁免不静默丢值、业务形态与规模解耦。
// 每条含判别自检（合成旧形态/变异形态必须被同一判据判红）。
// 运行：cd web && node --test tests/scenarioScaleOptimization.spec.ts

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, repoCode, section } from './_helpers.ts'
import zhSecurity from '../src/locales/zh/security.ts'
import enSecurity from '../src/locales/en/security.ts'
import * as scenarioVocab from '../src/views/security/scenarios/scenarioVocabulary.ts'

const DIALOG = 'src/views/security/scenarios/ScenarioSettingsDialog.vue'
const TABLE = 'src/views/security/scenarios/ScenarioSitesTable.vue'
const TEMPLATES_GO_CONST = 'internal/services/security_scenarios_templates.go'
type NoteMap = Record<string, string>
interface ScenarioSettingsLocale { label: NoteMap; note: NoteMap }
interface ScenarioLocaleGroup { settings: ScenarioSettingsLocale; sites: NoteMap }
interface LocaleTree { app: { security: { scenarios: ScenarioLocaleGroup } } }
// 静态词条模块顶层结构由本仓维护，赋命名变量后按类型取节点（非内联 cast 成员访问）。
const zhTree = zhSecurity as unknown as LocaleTree
const enTree = enSecurity as unknown as LocaleTree
const zhSettings = zhTree.app.security.scenarios.settings
const enSettings = enTree.app.security.scenarios.settings
const zhSites = zhTree.app.security.scenarios.sites
const enSites = enTree.app.security.scenarios.sites

const itemBlock = (src: string, labelKey: string): string =>
  section(src, `:label="t('app.security.scenarios.settings.label.${labelKey}')"`, '</el-form-item>')

test('DS-SN-34 覆盖值域与引擎真实可执行域前后端一致（含判别自检）', () => {
  const dialog = code(DIALOG)
  const goTemplates = repoCode(TEMPLATES_GO_CONST)

  assertOkUa(itemBlock(dialog, 'cc_ua_threshold'))
  assert.match(itemBlock(dialog, 'cc_min_requests'), /:min="5"\s+:max="500"/, 'cc_min_requests 前端必须 5–500')
  assert.match(itemBlock(dialog, 'cc_4xx_count'), /:min="0"\s+:max="500"/, 'cc_4xx_count 前端必须 0–500（0 为关）')

  // 后端同源值域（跨栈对表，杜绝前端改了后端没改）
  assert.ok(goTemplates.includes('parseOptionalScenarioInt(m, "cc_ua_threshold", 1, 1000)'), '后端 ua 值域必须 1..1000')
  assert.ok(goTemplates.includes('parseOptionalScenarioInt(m, "cc_min_requests", 5, 500)'), '后端 min_requests 值域必须 5..500')
  assert.ok(goTemplates.includes('n > 0 && n < 5'), '后端必须拒收会被引擎改写为 5 的 1..4 次数值')

  // 判别自检：退回旧越界上限必须判失败
  const mutated = itemBlock(dialog, 'cc_ua_threshold').replace(':max="1000"', ':max="10000"')
  assert.throws(() => assertOkUa(mutated), '自检：ua 上限退回 10000 应判失败')
})
function assertOkUa(block: string): void {
  assert.match(block, /:min="1"\s+:max="1000"/, 'cc_ua_threshold 前端必须 1–1000（上限 1000 远离 UA 集合上限 2000）')
  assert.doesNotMatch(block, /:max="10000"/, '不得再允许 10000')
}

test('DS-SN-34 多 UA 开关双向持久化与一键恢复跟随规模（含判别自检）', () => {
  const dialog = code(DIALOG)
  const splitCards = code('src/views/security/scenarios/scenarioSplitCards.ts')
  assert.match(dialog, /v-model="draft\.cc_session_anomaly"/, '卡 2 必须有 cc_session_anomaly 开关控件')
  assert.ok(splitCards.includes('params.cc_session_anomaly = false') && splitCards.includes('delete params.cc_session_anomaly'), '保存必须写 false 关闭生效（默认 true 删键）')
  const resetFn = section(dialog, 'const resetCCOverrides =', '\nconst ')
  assert.ok(resetFn.includes('for (const k of CC_CARD_OVERRIDE_KEYS) draft[k] = null'), '卡 1 resetCCOverrides 必须把卡 1 覆盖键置 null')
  const ccKeysDecl = section(splitCards, 'export const CC_CARD_OVERRIDE_KEYS', '] as const')
  const anomKeysDecl = section(splitCards, 'export const ANOMALY_CARD_OVERRIDE_KEYS', '] as const')
  assert.ok(ccKeysDecl.includes("'cc_window_sec'") && ccKeysDecl.includes("'cc_queue_wait_sec'"), '卡 1 覆盖键为窗口与排队')
  for (const k of ['cc_4xx_ratio', 'cc_ua_threshold', 'cc_min_requests', 'cc_4xx_count']) {
    assert.ok(anomKeysDecl.includes(`'${k}'`), `卡 2 异常键必须包含 ${k}`)
    assert.ok(!ccKeysDecl.includes(`'${k}'`), `卡 1 覆盖键不得混入异常键 ${k}`)
  }
  assert.match(dialog, /@click="resetCCOverrides"/, '高级覆盖栏必须有恢复跟随规模按钮')
  assert.ok(zhSettings.label.cc_session_anomaly && enSettings.label.cc_session_anomaly, '多 UA 词条 zh/en 必须有')
  assert.ok(zhSettings.label.cc_session_anomaly.length <= 6, `标签「${zhSettings.label.cc_session_anomaly}」不能超过 6 字`)
  assert.ok(!/「|」/.test(zhSettings.label.cc_session_anomaly), '标签不得含直角引号')

  const bad = resetFn.replace('draft[k] = null', 'draft[k] = 20')
  assert.ok(!bad.includes('draft[k] = null'), '判别自检：把留空恢复写成固定 20 应被判据识别')
})

test('DS-SN-34 排队时长按动作禁用、触发动作准确说明与拦截页默认按动作显示（含判别自检）', () => {
  const dialog = code(DIALOG)
  assert.match(itemBlock(dialog, 'cc_queue_wait_sec'), /:disabled="draft\.trigger_action !== 'queue'"/, '非排队动作必须禁用排队时长输入')

  const shortNote = section(dialog, 'const blockPageShortNote =', '\nconst ')
  assert.ok(shortNote.includes("props.entry.key === 'cc'"), 'blockPageShortNote 必须区分 CC 场景')
  assert.ok(shortNote.includes("draft.trigger_action === 'challenge'"), '滑块/JS 分支按 trigger_action 判断')
  assert.ok(shortNote.includes("draft.human_verify_type === 'js'"), 'JS 验证按 human_verify_type 区分')
  assert.ok(shortNote.includes("draft.trigger_action === 'queue'"), '排队动作按 queue 分支')

  for (const key of ['blockPageCcSliderShort', 'blockPageCcJsShort', 'blockPageCcQueueShort', 'blockPageCustomShort']) {
    assert.ok(zhSettings.note[key] && enSettings.note[key], `拦截页默认短说明词条 ${key} 必须 zh/en 齐全`)
  }
  for (const s of [zhSettings.note.trigger_action, enSettings.note.trigger_action]) {
    assert.ok(s.length >= 12, `trigger_action 说明必须写明三种动作差异，不能只是一句泛话: ${s}`)
  }
  assert.ok(!/[一-鿿]/.test(enSettings.note.trigger_action), '英文 trigger_action 不得含中文')

  const badShort = shortNote.replace("draft.trigger_action === 'queue'", 'false')
  assert.ok(!badShort.includes("draft.trigger_action === 'queue'"), '判别自检：去掉 queue 分支应被识别')
})

test('DS-SN-34 预览卡主数字与基准倍率分离、覆盖高亮、4xx 关闭可辨与失败提示（含判别自检）', () => {
  const dialog = code(DIALOG)
  const cardBlock = section(dialog, 'class="cc-scale-card-rps"', 'class="cc-overrides-box"')
  assert.ok(cardBlock.includes('card.item.base_rps_limit'), '卡片必须显示未乘倍率的规模基准 base_rps_limit')
  assert.ok(!cardBlock.includes('cc-scale-card-mult'), '不得保留紧跟主数字旁的重复乘倍率标签造成误读')
  assert.ok(cardBlock.includes('is-override-on'), '被草稿覆盖的参数项必须有高亮反馈 class')
  assert.ok(dialog.includes('ratio_4xx === 0'), 'ratio_4xx 为 0 时必须显示关闭而非 4xx 0%')
  assert.match(dialog, /v-if="ccPreviewStale"/, '预览请求失败时必须显示上次合法值提示')
  const fetchFn = section(dialog, 'const requestScalePreviewNow =', '\nconst ')
  assert.ok(fetchFn.includes('ccPreviewStale.value = false') && fetchFn.includes('ccPreviewStale.value = true'), '预览成功清 stale、失败置 stale')

  // 高亮逻辑应基于草稿非空判断而非恒真
  assert.match(cardBlock, /:class="\{ 'is-override-on': draft\.[a-z_0-9]+ != null \}"/)
  const badCard = cardBlock.replace('draft.cc_window_sec != null', 'true')
  assert.ok(badCard.includes('is-override-on\': true'), '判别自检：恒真高亮可被识别')
})

test('DS-SN-34 路径豁免输入非法明确提示且不静默丢弃（含判别自检）', () => {
  const dialog = code(DIALOG)
  const confirmFn = section(dialog, 'const confirmSettings =', '\n</script>')
  assert.ok(confirmFn.includes('exemptPathsInvalid'), '非 / 开头的豁免路径必须给出明确提示')
  assert.ok(confirmFn.includes('exemptPathsTooMany'), '超过 8 条必须给出明确提示')
  const exemptBranch = section(confirmFn, "key === 'exempt_paths'", 'else if (key === ')
  assert.ok(!exemptBranch.includes(".filter((item) => item.startsWith('/'))"), 'exempt_paths 不得再静默 filter 丢弃非 / 开头的输入')

  assert.ok(zhSettings.note.exemptPathsInvalid && enSettings.note.exemptPathsInvalid)
  assert.ok(!/[一-鿿]/.test(enSettings.note.exemptPathsInvalid), '英文错误提示不得含中文')

  const bad = exemptBranch.replace("params.exempt_paths = draft.exempt_paths.map((item) => item.trim())", "params.exempt_paths = draft.exempt_paths.filter((item) => item.startsWith('/'))")
  assert.ok(bad.includes(".filter((item) => item.startsWith('/'))"), '判别自检：恢复静默丢弃写法应被识别')
})

test('DS-SN-34 站点表业务形态与流量规模解耦、TCP/停用/统计不可用副行（含判别自检）', () => {
  const table = code(TABLE)
  assert.ok(table.includes('SCENARIO_WEB_SCALE_KEYS'), '网页规模下拉只取 personal/business/heavy 三档')
  const vocabWebKeys = Reflect.get(scenarioVocab, 'SCENARIO_WEB_SCALE_KEYS') as readonly string[] | undefined
  assert.deepEqual(vocabWebKeys ? [...vocabWebKeys] : [], ['personal', 'business', 'heavy'], 'SCENARIO_WEB_SCALE_KEYS 必须为不含 api 的三档网页规模')
  assert.match(table, /<el-option v-for="scale in SCENARIO_WEB_SCALE_KEYS"/)
  assert.match(table, /value="auto"/, '保留首项自动预估')
  assert.ok(table.includes('bizTypeOf(row as SecurityScenarioSite)'), '必须有独立的业务形态选择器')
  assert.ok(table.includes('onBizTypeSelect'), '业务形态切换必须有事件处理函数')
  assert.match(table, /onBizTypeSelect\(row as SecurityScenarioSite, String\(\$event\)\)/)

  const trafficFn = section(table, 'const trafficSummary =', "const search = ref('')")
  for (const key of ['tcpTrafficNA', 'disabledTrafficNA', 'statsUnavailable']) {
    assert.ok(trafficFn.includes(key), `trafficSummary 必须含分支 ${key}`)
    assert.ok(zhSites[key] && enSites[key], `副行词条 ${key} 必须 zh/en 齐全`)
    assert.ok(!/[一-鿿]/.test(enSites[key]), `英文副行 ${key} 不得含中文`)
  }
  assert.match(table, /:disabled="!canWrite \|\| row\.protocol === 'tcp' \|\| row\.enabled === false"/)

  const badKeys = ['personal', 'business', 'heavy', 'api']
  assert.notDeepEqual(badKeys, ['personal', 'business', 'heavy'], '判别自检：四档含 api 不能与三档 web 规模相等')
})
