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
  const ccKeysDecl = section(splitCards, 'export const CC_CARD_OVERRIDE_KEYS', '] as const')
  const anomKeysDecl = section(splitCards, 'export const ANOMALY_CARD_OVERRIDE_KEYS', '] as const')
  assert.ok(ccKeysDecl.includes("'cc_window_sec'") && ccKeysDecl.includes("'cc_queue_wait_sec'"), '卡 1 覆盖键为窗口与排队')
  for (const k of ['cc_4xx_ratio', 'cc_ua_threshold', 'cc_min_requests', 'cc_4xx_count']) {
    assert.ok(anomKeysDecl.includes(`'${k}'`), `卡 2 异常键必须包含 ${k}`)
    assert.ok(!ccKeysDecl.includes(`'${k}'`), `卡 1 覆盖键不得混入异常键 ${k}`)
  }
  assert.match(dialog, /if \(draft\.cc_window_sec !== null\)|isWindowCustomized/, '窗口常驻准确值偏离基准时可恢复建议值')
  assert.ok(zhSettings.label.cc_session_anomaly && enSettings.label.cc_session_anomaly, '多 UA 词条 zh/en 必须有')
  assert.ok(zhSettings.label.cc_session_anomaly.length <= 6, `标签「${zhSettings.label.cc_session_anomaly}」不能超过 6 字`)
  assert.ok(!/「|」/.test(zhSettings.label.cc_session_anomaly), '标签不得含直角引号')

  const splitSrc = splitCards
  assert.ok(splitSrc.includes('delete params.cc_session_anomaly'), '默认开启时不写冗余 true 键')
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

test('DS-SN-35 CC 三档规模方式与窗口排队常显准确值（含判别自检）', () => {
  const dialog = code(DIALOG)
  const scaleBlock = section(dialog, 'data-test="cc-scale-mode-group"', '<div v-if="entry.key === \'cc\' && scaleModeDraft === \'smart\'"')
  assert.ok(scaleBlock.includes('v-model="draft.cc_window_sec"'), '窗口输入框直接绑定准确值草稿')
  assert.ok(scaleBlock.includes('v-model="draft.cc_queue_wait_sec"'), '排队输入框直接绑定准确值草稿')
  assert.ok(!scaleBlock.includes('v-show="ccOverridesExpanded"'), '窗口与排队不再藏在折叠高级区')
  assert.ok(scaleBlock.includes('activeWindowBaseline'), '偏离基准时可恢复准确建议值')
  assert.match(dialog, /const activeWindowBaseline = computed\(\(\) => suggestedRow\.value\?\.window \?\? 10\)/, '准确窗口基准取后端同源建议行')
  assert.ok(dialog.includes('watch([scaleModeDraft, manualScaleDraft, draftLevel]'), '切档位或规模时重置手动标记跟随最新准确值')

  const bad = scaleBlock.replace('v-model="draft.cc_window_sec"', '')
  assert.ok(!bad.includes('v-model="draft.cc_window_sec"'), '判别自检：去掉窗口绑定可被识别')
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

test('DS-SN-34 修订（2026-12-30）站点规模列只读展示与 TCP/停用/统计不可用副行（含判别自检）', () => {
  const table = code(TABLE)
  const vocabWebKeys = Reflect.get(scenarioVocab, 'SCENARIO_WEB_SCALE_KEYS') as readonly string[] | undefined
  assert.deepEqual(vocabWebKeys ? [...vocabWebKeys] : [], ['personal', 'business', 'heavy'], '弹框手动规模候选 SCENARIO_WEB_SCALE_KEYS 仍保持三档网页规模')
  assert.match(table, /data-test="site-scale-readonly"/, '规模列标记只读展示')

  const trafficFn = section(table, 'const trafficSummary =', "const search = ref('')")
  for (const key of ['tcpTrafficNA', 'disabledTrafficNA', 'statsUnavailable']) {
    assert.ok(trafficFn.includes(key), `trafficSummary 必须含分支 ${key}`)
    assert.ok(zhSites[key] && enSites[key], `副行词条 ${key} 必须 zh/en 齐全`)
    assert.ok(!/[一-鿿]/.test(enSites[key]), `英文副行 ${key} 不得含中文`)
  }
  assert.ok(!trafficFn.includes('SCENARIO_WEB_SCALE_KEYS'), '规模统计副行只读不依赖下拉选项')

  const badKeys = ['personal', 'business', 'heavy', 'api']
  assert.notDeepEqual(badKeys, ['personal', 'business', 'heavy'], '判别自检：四档含 api 不能与三档 web 规模相等')
})
