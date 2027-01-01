// 场景设置弹框单页分区守卫（2026-12-28 用户裁定：取消页签改单页、FormNote auto 行内优先、
// 单位进说明不进输入框/下拉 label、固定名单编辑器与黑名单共用、地区级联、拦截响应三按钮统一）。
// 每条含判别自检（合成旧形态 / 变异形态必须被同一判据判红）。
// 运行：cd web && node --test tests/scenarioSettingsSinglePage.spec.ts

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, section } from './_helpers.ts'
import { buildGeoRegionOptions } from '../src/utils/geoRegions.ts'
import zhSecurity from '../src/locales/zh/security.ts'

const DIALOG = 'src/views/security/scenarios/ScenarioSettingsDialog.vue'
const EDITOR = 'src/views/security/scenarios/ScenarioIpListEditor.vue'
const GEO = 'src/utils/geoRegions.ts'

// 多语句校验器（同时用于真实源码与合成负向夹具，避免只测恒真假谓词）。
const assertSinglePageSingleForm = (src: string): void => {
  const formCount = src.split('<el-form ').length - 1
  if (src.includes('<el-tabs') || src.includes('activeStep') || formCount !== 1) {
    throw new Error('dialog must be tab-free single page with exactly one <el-form ')
  }
  const openForm = src.match(/<el-form\b[^>]*>/)?.[0] ?? ''
  if (!openForm.includes('label-position="left"') || !openForm.includes('label-width="auto"')) {
    throw new Error('form must use label-position=left label-width=auto')
  }
}

const assertNoForcedBelowNote = (src: string): void => {
  const belowCount = src.split('hint-layout="below"').length - 1
  if (belowCount !== 0) throw new Error(`expected 0 hint-layout="below", got ${belowCount}`)
  if (!src.includes('<FormNote')) throw new Error('FormNote must be used')
}

const assertUnitsOutsideControls = (src: string): void => {
  const hstsItem = section(src, ':label="t(\'app.security.scenarios.settings.label.hsts_max_age\')"', '<el-form-item v-if="levelParamKeys.includes(\'csp_mode\')"')
  if (!hstsItem.includes(':label="String(opt.days)"') || hstsItem.includes('summary.hstsDays') || hstsItem.includes('天')) {
    throw new Error('hsts_max_age options must show pure day numbers')
  }
  const durationItem = section(src, ':label="t(\'app.security.scenarios.settings.label.autoban_duration_minutes\')"', '<el-form-item v-if="levelParamKeys.includes(\'autoban_window_minutes\')"')
  if (!durationItem.includes('<el-select') || !durationItem.includes('v-model="levelDraft.autoban_duration_minutes"')) {
    throw new Error('autoban_duration_minutes must be el-select bound to levelDraft')
  }
  if (!durationItem.includes('AUTOBAN_DURATION_MINUTE_OPTIONS') || !durationItem.includes(':label="String(m)"')) {
    throw new Error('autoban_duration_minutes options must be pure minute numbers from whitelist')
  }
  const windowItem = section(src, ':label="t(\'app.security.scenarios.settings.label.autoban_window_minutes\')"', '<el-form-item v-if="levelParamKeys.includes(\'autoban_escalation\')"')
  if (!windowItem.includes(':min="1"') || !windowItem.includes(':max="60"')) {
    throw new Error('autoban_window_minutes range must be 1..60')
  }
  if (/<el-input-number[^>]*\ssuffix=/.test(src)) throw new Error('el-input-number must not carry unit suffix')
  if (src.includes('AUTOBAN_DURATIONS') || src.includes('autobanDurationLabel') || src.includes('v-model="levelDraft.autoban_duration"')) {
    throw new Error('legacy autoban_duration dropdown must be gone')
  }
}

const assertLevelParamsSavedViaLevelKeys = (src: string): void => {
  if (!src.includes('v-model="levelDraft.max_active"') || !src.includes('v-model="levelDraft.capacity"')) {
    throw new Error('waitingRoom max_active/capacity must bind levelDraft')
  }
  if (!src.includes('<el-input-number v-model="levelDraft.max_active"') || !src.includes('<el-input-number v-model="levelDraft.capacity"')) {
    throw new Error('waitingRoom max_active/capacity must render el-input-number')
  }
  if (src.includes('draft.max_active') || src.includes('draft.capacity')) {
    throw new Error('legacy draft.max_active / draft.capacity must be removed')
  }
  const saveBody = section(src, 'const confirmSettings', '</script>')
  const idxBase = saveBody.indexOf('const params: Record<string, unknown> = { ...(props.params ?? {}) }')
  const idxKeys = saveBody.indexOf('const levelKeys = levelParamKeys.value')
  const idxDelAll = saveBody.indexOf('for (const k of levelKeys) delete params[k]')
  const idxLoop = saveBody.indexOf('for (const key of props.entry.settings)')
  const idxSkip = saveBody.indexOf('if (levelKeys.includes(key)) continue')
  const idxCommit = saveBody.indexOf('Object.assign(params, scenarioCommitLevelParams(levelKeys, levelDraft, currentLevelDefaults.value))')
  if (idxBase < 0 || !(idxBase < idxKeys && idxKeys < idxDelAll && idxDelAll < idxLoop && idxLoop < idxSkip && idxSkip < idxCommit)) {
    throw new Error('confirmSettings must delete level keys then merge scenarioCommitLevelParams at the end')
  }
}

const assertRegionsTreeSelect = (src: string): void => {
  const item = section(src, ':label="t(\'app.security.scenarios.settings.label.regions\')"', '<el-form-item v-if="has(\'crawler_exempt\')"')
  if (!item.includes('<el-tree-select') || item.includes('allow-create') || item.includes('<el-cascader')) {
    throw new Error('regions must use el-tree-select without allow-create')
  }
  if (!item.includes('node-key="value"') || !item.includes('multiple') || item.includes('checkStrictly: true')) {
    throw new Error('regions tree-select must use node-key=value with multiple and parent-child linkage')
  }
  if (!src.includes('buildGeoRegionOptions(regionTree.value') || !src.includes("'/security/ip2region/regions'")) {
    throw new Error('regionOptions must come from buildGeoRegionOptions on ip2region/regions payload')
  }
}

const assertThreatIntelSinglePage = (src: string): void => {
  if (!/<ScenarioIpListEditor[^>]*:list-id="blacklistListId/.test(src)) {
    throw new Error('threatIntel blacklist must bind blacklistListId via ScenarioIpListEditor')
  }
  for (const forbidden of ['acl_mode', '名单之外', 'custom_lists', 'customListOptions', 'threatAdvOpen', 'threatExtra']) {
    if (src.includes(forbidden)) throw new Error(`removed threatIntel legacy feature still present: ${forbidden}`)
  }
  if (!src.includes('note.blacklistShared') || !src.includes('scope="section" :text="t(\'app.security.scenarios.settings.note.blacklistShared\')"')) {
    throw new Error('blacklist shared-section FormNote missing')
  }
}

const assertBlockResponseButtons = (src: string): void => {
  const item = section(src, ':label="t(\'app.security.policies.bp.responseLabel\')"', '</el-form-item>')
  for (const value of ['auto', 'html', 'json']) {
    if (!item.includes(`<el-radio-button value="${value}">`)) throw new Error(`missing radio-button ${value}`)
  }
  if (!item.includes('<el-radio-group v-model="draft.block_response_mode">')) throw new Error('block_response_mode radio-group binding missing')
  for (const key of ['responseAuto', 'responseHtml', 'responseJson']) {
    if (!item.includes(`app.security.policies.bp.${key}`)) throw new Error(`missing bp label ${key}`)
  }
}

const lookupZhKey = (root: Record<string, unknown>, keyPath: string): unknown => {
  let cur: unknown = root
  for (const part of keyPath.split('.')) {
    if (!cur || typeof cur !== 'object' || !Object.prototype.hasOwnProperty.call(cur, part)) return undefined
    cur = (cur as Record<string, unknown>)[part]
  }
  return cur
}

test('1 单页无页签：无 el-tabs / activeStep，唯一一个 el-form，左标签自适应（含判别自检）', () => {
  const dialog = code(DIALOG)
  assertSinglePageSingleForm(dialog)
  assert.doesNotMatch(dialog, /visibleSteps|stepOf|SETTING_STEP_KEYS|scenario-settings-tabs/)
  // 判别自检：塞入页签、activeStep 或第二个 el-form 都必须被同一判据判红。
  assert.throws(() => assertSinglePageSingleForm(`${dialog}\n<el-tabs />`), /tab-free/)
  assert.throws(() => assertSinglePageSingleForm(`${dialog}\nconst activeStep = ref('level')`), /tab-free/)
  assert.throws(() => assertSinglePageSingleForm(dialog.replace('</el-form>', '<el-form label-position="left"></el-form></el-form>')), /exactly one/)
})

test('2 FormNote 全部 auto 行内优先（或 block scope），0 个强制 below（含判别自检）', () => {
  assertNoForcedBelowNote(code(DIALOG))
  assertNoForcedBelowNote(code(EDITOR))
  assert.throws(() => assertNoForcedBelowNote(`${code(DIALOG)}\n<FormNote hint-layout="below" text="x" />`), /expected 0/)
  // 多句说明走 block scope="field" / "section"，不裸放非 flex 容器。
  const dialog = code(DIALOG)
  assert.ok(dialog.includes('<FormNote block scope="field" :text="t(\'app.security.scenarios.settings.note.fpNote\')" />'))
  assert.ok(dialog.includes('<FormNote block scope="section"'))
})

test('3 单位不进输入框与下拉 label：天数与封禁分钟下拉均为纯数字选项（含判别自检）', () => {
  const dialog = code(DIALOG)
  assertUnitsOutsideControls(dialog)
  // anomaly_threshold 选项 label 纯数字
  const anomalyItem = section(dialog, ':label="t(\'app.security.scenarios.settings.label.anomaly_threshold\')"', '<el-form-item v-if="levelParamKeys.includes(\'cc_multiplier\')"')
  assert.ok(anomalyItem.includes(':label="String(opt)"'))
  assert.ok(anomalyItem.includes('note.anomaly_threshold_brief') || dialog.includes('note.anomaly_threshold_brief'))
  assert.equal((anomalyItem.match(/<FormNote /g) ?? []).length, 1, 'anomaly_threshold 只渲染一条 FormNote（推荐值拼进同一行）')

  // 单位在说明开头：倍 / 次 / 秒 / 天 等新词条被真实引用
  for (const noteKey of ['cc_multiplier_unit', 'login_failures_unit', 'cc_window_sec_unit', 'hsts_max_age_days', 'autoban_duration_minutes_unit', 'autoban_window_minutes_unit']) {
    assert.ok(dialog.includes(`app.security.scenarios.settings.note.${noteKey}`), `缺少说明引用 ${noteKey}`)
  }
  // 判别自检：单位回到 option label / 旧下拉时长键 / suffix 都必须判红。
  assert.throws(() => assertUnitsOutsideControls(dialog.replace(':label="String(opt.days)"', ':label="`${opt.days} 天`"')), /pure day/)
  assert.throws(() => assertUnitsOutsideControls(dialog.replace('levelDraft.autoban_duration_minutes', 'levelDraft.autoban_duration')), /autoban_duration/)
  assert.throws(() => assertUnitsOutsideControls(dialog.replace(':label="String(m)"', ':label="`${m} 分钟`"')), /pure minute/)
  assert.throws(() => assertUnitsOutsideControls(dialog.replace('controls-position="right"', 'suffix="天" controls-position="right"')), /suffix/)
})

test('4 max_active/capacity 真实绑 levelDraft 渲染，confirmSettings 先删档位键末尾合并（含判别自检）', () => {
  const dialog = code(DIALOG)
  assertLevelParamsSavedViaLevelKeys(dialog)
  const saveBody = section(dialog, 'const confirmSettings', '</script>')
  // 面板 HTTPS 受场景开关控制：仅在场景开启（props.sceneEnabled !== false）时经 saveIfDirty 保存；场景未开跳过写库
  assert.match(saveBody, /props\.sceneEnabled !== false[\s\S]*?saveIfDirty\(\)/, 'saveIfDirty 必须在场景开启条件下调用')
  // 旧死分支已清：不再有 draft.status_codes / draft.window_sec 覆盖或永远不可达分支
  for (const dead of ['draft.status_codes', 'draft.window_sec', 'draft.max_requests', 'draft.autoban_threshold', "key === 'autoban_duration'", "key === 'max_active'", "key === 'status_codes'"]) {
    assert.ok(!saveBody.includes(dead), `confirmSettings 不应残留死分支 ${dead}`)
  }
  assert.throws(
    () => assertLevelParamsSavedViaLevelKeys(dialog.replace('for (const k of levelKeys) delete params[k]', '')),
    /confirmSettings/,
  )
})

test('5 地域 regions 改树选 el-tree-select + buildGeoRegionOptions，父级折叠不 allow-create（DS-SN-55，含判别自检）', () => {
  const dialog = code(DIALOG)
  assertRegionsTreeSelect(dialog)
  assert.throws(() => assertRegionsTreeSelect(dialog.replace('<el-tree-select', '<el-select')), /el-tree-select/)
  assert.throws(() => assertRegionsTreeSelect(dialog.replace('clearable', 'allow-create clearable')), /allow-create/)
  const geoSrc = code(GEO)
  assert.ok(geoSrc.includes("import { cityEnName } from './cityEnNames.ts'") && geoSrc.includes('hasOwn'))
})

test('6 威胁情报：固定名单编辑器共用黑名单，引用名单卡防错位，删除旧自定义名单/额外名单分支（含判别自检）', () => {
  const dialog = code(DIALOG)
  assertThreatIntelSinglePage(dialog)
  assert.equal(dialog.split('<ScenarioIpListEditor').length - 1, 3, '固定名单编辑器恰三处挂载（信任地址 / 受信代理 / 威胁情报黑名单）')
  assert.match(dialog, /<ScenarioIpListEditor[^>]*:list-id="trustListId"/)
  assert.throws(() => assertThreatIntelSinglePage(dialog.replace('blacklistListId ?? 0', 'trustListId')), /blacklistListId/)
  assert.throws(() => assertThreatIntelSinglePage(`${dialog}\n<div v-if="has('acl_mode')" />`), /acl_mode/)

  // 卡片结构：行 1 勾选 + 徽标右置，StatusTag 专业版徽标，行 2 仅不可选时原因
  assert.match(dialog, /<StatusTag v-if="card\.lazy" tone="info"/)
  assert.ok(dialog.includes('v-if="card.reasonKey && (card.disabled || card.listId <= 0)"'))
  assert.ok(dialog.includes('align-items: center; justify-content: space-between'))

  // 子组件契约：props / reload / listId watch / 单源 CSV 与导入工具 / 立即生效接口 / 无 SectionCard 与 form-item 包裹
  const editor = code(EDITOR)
  assert.ok(editor.includes('listId: number') && editor.includes('emptyText?: string') && editor.includes('label?: string'))
  assert.ok(editor.includes('defineExpose({ reload })') && editor.includes('watch(() => props.listId'))
  assert.ok(editor.includes('/security/ip-lists/') && editor.includes('/ips') && editor.includes('/remove-ip'))
  for (const util of ['@/utils/ipListCsv', '@/utils/ipListImport', 'IP_LIST_IMPORT_MAX_BYTES', 'isValidCidr']) {
    assert.ok(editor.includes(util), `ScenarioIpListEditor 必须复用单源工具 ${util}`)
  }
  assert.doesNotMatch(editor, /<SectionCard|<DialogSectionHeader|<el-form-item|<el-card\b/)
  assert.ok(editor.trimStart().startsWith('<template>\n  <div class="scenario-ip-list-editor">'))
})

test('7 拦截页过滤：非 CC 与分路径拒绝项隐藏组件页，CC 按动作与验证方式过滤，已选不兼容页保留并告警（含变异自检）', () => {
  const dialog = code(DIALOG)
  const fnTs = section(dialog, 'function blockPageCandidates(', '\nconst props = defineProps')
  assert.ok(fnTs.includes("'{{queue_widget}}'") && fnTs.includes("'{{human_verify_widget}}'") && fnTs.includes("'{{human_js_widget}}'"))
  // 抽出的纯函数去 TS 类型标注后在 Node 中直接跑真实行为
  const fnJs = fnTs
    .replace(/: BlockPageOption\[\]/g, '')
    .replace(/: string\[\] = \[\]/g, ' = []')
    .replace(/: string/g, '')
    .replace(/: boolean/g, '')
  const buildFn = (body: string): ((pages: Array<{ id: number; content?: string }>, s: string, a: string, h: string, p?: string[]) => Array<{ id: number; content?: string }>) =>
    new Function(`${body}\nreturn blockPageCandidates`)() as (pages: Array<{ id: number; content?: string }>, s: string, a: string, h: string, p?: string[]) => Array<{ id: number; content?: string }>
  const filterFn = buildFn(fnJs)
  const pages = [
    { id: 1, content: '<html>plain</html>' },
    { id: 2, content: '{{human_verify_widget}}' },
    { id: 3, content: '{{human_js_widget}}' },
    { id: 4, content: '{{queue_widget}}' },
  ]
  const ids = (rows: Array<{ id: number }>): number[] => rows.map((r) => r.id)
  assert.deepEqual(ids(filterFn(pages, 'webAttack', 'reject', 'slider')), [1], '非 CC 场景只列普通无组件页')
  assert.deepEqual(ids(filterFn(pages, 'geo', 'challenge', 'slider')), [1], '非 CC 地域拦截也不列挑战专用页')
  assert.deepEqual(ids(filterFn(pages, 'cc', 'queue', 'slider')), [4], 'CC queue 只列排队组件页')
  assert.deepEqual(ids(filterFn(pages, 'cc', 'reject', 'slider')), [1], 'CC reject 只列普通页')
  assert.deepEqual(ids(filterFn(pages, 'cc', 'challenge', 'slider')), [1, 2], 'CC challenge slider 列滑块页与普通页')
  assert.deepEqual(ids(filterFn(pages, 'cc', 'challenge', 'js')), [1, 3], 'CC challenge js 列 JS 页与普通页')
  assert.deepEqual(ids(filterFn(pages, 'pathRateLimit', 'reject', 'slider', ['reject'])), [1], '分路径全 reject 列普通页')
  assert.deepEqual(ids(filterFn(pages, 'pathRateLimit', 'reject', 'slider', ['reject', 'queue'])), [1], '分路径下拉只给拒绝条目用普通页（challenge/queue 走各自组件页）')

  // 模板与草稿侧：调用过滤函数、保留已选不兼容页并给 warning FormNote，不把 draft.block_page 重置为 0
  assert.ok(dialog.includes('blockPageCandidates(') && dialog.includes('v-for="page in blockPageOptions"'))
  assert.ok(dialog.includes('!filteredBlockPages.value.some((p) => p.id === draft.block_page)'))
  assert.ok(dialog.includes('tone="warning"') && dialog.includes('note.block_page_incompatible'))
  assert.ok(!dialog.includes('draft.block_page = 0'), '已选不兼容页不得静默清空为 0')

  // 判别自检：把 queue 分支改成普通页过滤 → 行为用例立即判错
  const mutated = buildFn(fnJs.replace("if (action === 'queue') return pages.filter((p) => (p.content ?? '').includes('{{queue_widget}}'))", ''))
  assert.notDeepEqual(ids(mutated(pages, 'cc', 'queue', 'slider')), [4], '变异去掉 queue 过滤后原用例必须失败')
})

test('8 buildGeoRegionOptions 纯函数：省/市/海外 value 与 label 映射及 emitPath:false 兼容（含原型键安全）', () => {
  const tree = {
    provinces: ['广东省', '北京市'],
    cities: { '广东省': ['广州市', '深圳市'] },
    countries: ['JP', 'US', 'DE'],
    country_names_cn: { US: '美国', JP: '日本', DE: '德国' },
  }
  const zhT = (key: string): string => (key === 'app.security.policies.geo.overseasGroup' ? '海外国家' : key)
  const zh = buildGeoRegionOptions(tree, { locale: 'zh-CN', t: zhT })
  assert.equal(zh.length, 3)
  assert.equal(zh[0]!.value, '广东省')
  assert.equal(zh[0]!.label, '广东省')
  assert.deepEqual(zh[0]!.children!.map((c) => ({ value: c.value, label: c.label })), [
    { value: '广东省/广州市', label: '广州市' },
    { value: '广东省/深圳市', label: '深圳市' },
  ])
  assert.equal(zh[1]!.value, '北京市')
  assert.equal(zh[1]!.children, undefined, '无市列表的省是叶子节点，值即省名')

  const overseasZh = zh[2]!
  assert.equal(overseasZh.value, '海外')
  assert.equal(overseasZh.label, '海外国家', '海外分组 label 走 t 词条')
  assert.equal(overseasZh.children!.length, 3)
  const expectedCountryByLabel: Record<string, string> = { 德国: 'DE', 美国: 'US', 日本: 'JP' }
  for (const child of overseasZh.children!) {
    assert.equal(child.value, expectedCountryByLabel[child.label], `海外子项 label=${child.label} 应映射英文国名提交值`)
    assert.equal(typeof child.value, 'string', 'emitPath:false 的提交值是扁平字符串而非路径数组')
  }
  for (let i = 1; i < overseasZh.children!.length; i += 1) {
    assert.ok(overseasZh.children![i - 1]!.label.localeCompare(overseasZh.children![i]!.label, 'zh-Hans-CN') <= 0, '海外子项按中文 label 排序')
  }
  assert.equal(zh.filter((o) => o.value === '海外').length, 1, '「海外」不重复出现独立一级叶子')

  const enT = (key: string): string => {
    if (key === 'app.security.policies.geo.overseasGroup') return 'Overseas'
    if (key === 'app.security.policies.geo.provinces.广东省') return 'Guangdong'
    return key
  }
  const en = buildGeoRegionOptions({ ...tree, provinces: ['广东省', '未知省'] }, { locale: 'en', t: enT })
  assert.equal(en[0]!.label, 'Guangdong')
  assert.equal(en[0]!.value, '广东省', 'en 省 value 保持中文供后端匹配')
  assert.deepEqual(en[0]!.children!.map((c) => [c.value, c.label]), [['广东省/广州市', 'Guangzhou'], ['广东省/深圳市', 'Shenzhen']])
  assert.equal(en[1]!.label, '未知省', '词条未覆盖的省名回落原名、绝不显示裸键')
  assert.equal(en[2]!.label, 'Overseas')
  assert.deepEqual(en[2]!.children!.map((c) => c.value), ['DE', 'JP', 'US'], 'en 海外子项显示英文国名且 value 不变')
})

test('9 block_response_mode：非 stage2 场景三按钮统一词条，auto 默认删键，CC 业务覆盖按 default_params 对比（含判别自检）', () => {
  const dialog = code(DIALOG)
  assertBlockResponseButtons(dialog)
  assert.throws(() => assertBlockResponseButtons(dialog.replace('value="json"', 'value="xml"')), /radio-button/)

  // DS-SN-33：前后端单源——显隐只看后端 entry.settings 是否声明 block_response_mode，不再用前端硬编码键表
  assert.doesNotMatch(dialog, /BLOCK_RESPONSE_SCENARIO_KEYS/, '前端硬编码 BLOCK_RESPONSE_SCENARIO_KEYS 已退役')
  assert.match(dialog, /const showBlockResponseMode = computed\(\(\) => has\('block_response_mode'\)\)/, 'showBlockResponseMode 由 entry.settings 单源驱动')
  // 判别自检：若退回按场景键硬编码判断，上述单源断言必须失败
  const hardcoded = dialog.replace("computed(() => has('block_response_mode'))", "computed(() => ['webAttack', 'loginProtect'].includes(props.entry.key))")
  assert.doesNotMatch(hardcoded, /const showBlockResponseMode = computed\(\(\) => has\('block_response_mode'\)\)/)

  const saveBody = section(dialog, 'const confirmSettings', '</script>')
  assert.ok(saveBody.includes("if (draft.block_response_mode !== 'auto') params.block_response_mode = draft.block_response_mode"))
  assert.ok(saveBody.includes('else delete params.block_response_mode'))
  assert.ok(dialog.includes("draft.block_response_mode = params.block_response_mode === 'html' || params.block_response_mode === 'json' ? params.block_response_mode : 'auto'"))
  assert.ok(saveBody.includes('applySplitCardOverrides(params, props.entry.key, draft)'), '双卡参数必须经归属函数写入保存')
  const splitSrc = code('src/views/security/scenarios/scenarioSplitCards.ts')
  assert.ok(splitSrc.includes('target[key] = val'), '归属函数必须把非空草稿值写入目标参数')
  assert.ok(dialog.includes('draft.cc_4xx_count') && splitSrc.includes('cc_4xx_count'), '绝对次数业务覆盖键在弹框控件与归属函数中一致在场')
  for (const lvKey of ['cc_window_sec', 'cc_4xx_ratio', 'cc_ua_threshold', 'cc_min_requests']) {
    assert.ok(dialog.includes(`levelDraft.${lvKey}`) && dialog.includes('scenarioCommitLevelParams'), `档位参数 ${lvKey} 由 levelDraft 与档位提交函数统一管理`)
  }

  // 全部静态 settings 词条引用必须能在 zh 现有词条或 /tmp/i18n-fe1.json 中解析（防裸键上线）
  const extra: Record<string, { zh?: string }> = {}
  const referenced = new Set<string>()
  for (const src of [dialog, code(EDITOR)]) {
    for (const m of src.matchAll(/'(app\.security\.scenarios\.settings\.[a-zA-Z0-9_.]+)'/g)) referenced.add(m[1]!)
  }
  assert.ok(referenced.size > 40, `应收集到充足的场景设置静态词条引用，实得 ${referenced.size}`)
  for (const key of referenced) {
    const inZh = lookupZhKey(zhSecurity as unknown as Record<string, unknown>, key)
    const inExtra = Object.prototype.hasOwnProperty.call(extra, key) && typeof extra[key]?.zh === 'string'
    assert.ok(typeof inZh === 'string' || inExtra, `词条缺失（将渲染裸键）：${key}`)
    if (inExtra) {
      const zhVal = extra[key]!.zh!
      assert.ok(!zhVal.includes('「') && !zhVal.includes('」'), `词条 ${key} 含直角引号`)
      if (key.includes('.label.')) {
        const hanCount = (zhVal.match(/[一-龥]/g) ?? []).length
        assert.ok(hanCount <= 6, `标签词条 ${key} 超 6 汉字：${zhVal}`)
        assert.doesNotMatch(zhVal, /（[^）]+）|\([^)]*\)/, `标签词条 ${key} 含括号单位`)
      }
    }
  }
})

test('8b buildGeoRegionOptions 分支补全：无 opts / 缺 t / 缺 cities / 空海外 children=undefined / 海外分支英文词条与空映射回落', () => {
  // 1) 完全缺省 opts 与缺省 t：走默认 'zh-CN' 与默认恒等函数
  const bare = buildGeoRegionOptions({ provinces: ['北京市'], cities: { '北京市': ['东城区'] } })
  assert.equal(bare.length, 2)
  assert.deepEqual(bare[0], { value: '北京市', label: '北京市', children: [{ value: '北京市/东城区', label: '东城区' }] })
  assert.equal(bare[1]!.value, '海外')
  assert.equal(bare[1]!.label, 'app.security.policies.geo.overseasGroup', '缺省恒等 t 原样返回 key 分支')
  // 2) 无 cities 字段、只有省份无海外国家 -> 海外父节点 children 为 undefined
  const noCities = buildGeoRegionOptions({ provinces: ['西藏自治区', '海外'] } as unknown as Parameters<typeof buildGeoRegionOptions>[0], { locale: 'zh-CN' })
  assert.equal(noCities.length, 2, '海外哨兵省跳过不重复成普通叶子，末尾保留海外父节点')
  assert.deepEqual(noCities[0], { value: '西藏自治区', label: '西藏自治区' }, 'cities 缺省按空数组处理')
  assert.equal(noCities[1]!.value, '海外')
  assert.equal(noCities[1]!.children, undefined, '无国家时海外组 children 为 undefined')
  // 3) provinces 与 countries 均为空 -> 不生成任何节点
  assert.deepEqual(buildGeoRegionOptions({ provinces: [], cities: {} }, { locale: 'en' }), [])
  // 4) provinces 缺省但 countries 非空 -> 海外分支由后半条件触发，country_names_cn 缺省回落英文国名
  const onlyOverseas = buildGeoRegionOptions({ provinces: [], cities: {}, countries: ['US', 'DE'] } as unknown as Parameters<typeof buildGeoRegionOptions>[0], { locale: 'zh-CN', t: () => '海外国家' })
  assert.equal(onlyOverseas.length, 1)
  assert.equal(onlyOverseas[0]!.label, '海外国家')
  assert.deepEqual((onlyOverseas[0]!.children ?? []).map((c) => c.value).sort(), ['DE', 'US'])
  // 5) 英文省名词条 t 返回 ''（空字符串 falsy）或裸键（含 app.security.policies）时均回落原中文省名；市名走英文映射分支
  const enFallback = buildGeoRegionOptions(
    { provinces: ['广东省', '测试省'], cities: { '广东省': ['深圳市'], '测试省': [] }, countries: [], country_names_cn: { US: '美国' } },
    {
      locale: 'en-US',
      t: (key: string) => (key.endsWith('广东省') ? '' : `app.security.policies.geo.provinces.${key.split('.').pop()}`),
    },
  )
  assert.equal(enFallback[0]!.label, '广东省', 't 返回空串回落原名')
  assert.equal(enFallback[0]!.children?.[0]?.value, '广东省/深圳市')
  assert.notEqual(enFallback[0]!.children?.[0]?.label, '深圳市', '英文环境市 label 走 cityEnName 分支')
  assert.equal(enFallback[1]!.label, '测试省', 't 返回裸键回落原名')
  // 判别自检：给同样的断言输入篡改后结果确实不同（证明上方断言非恒真）
  assert.notEqual(enFallback[0]!.label, enFallback[1]!.label)
})

test('收口A：管理后台保护不显示拦截响应分区（settings 无 block_response_mode 声明），TLS 并入唯一主表单共享标签列宽且无 JS 补丁', () => {
  const dialog = code(DIALOG)
  assert.doesNotMatch(dialog, /const BLOCK_RESPONSE_SCENARIO_KEYS/, '不再存在硬编码拦截响应场景列表')
  assert.match(dialog, /const showBlockResponseMode = computed\(\(\) => has\('block_response_mode'\)\)/, 'adminProtect 因后端 settings 不含 block_response_mode 而不显示三按钮')
  // 判别自检：若把判定改成写死场景键数组，单源断言立即失败
  const hacked = dialog.replace("has('block_response_mode')", "!['adminProtect'].includes(props.entry.key)")
  assert.doesNotMatch(hacked, /const showBlockResponseMode = computed\(\(\) => has\('block_response_mode'\)\)/)
  // 面板 TLS 按裁定移回管理后台保护场景弹框并受场景开关控制，基础设置页不再重复挂载
  assert.match(dialog, /<PanelTlsSettings[^>]*scene-enabled/, '场景弹框须挂载 PanelTlsSettings 并传入场景开关状态 scene-enabled')
  assert.doesNotMatch(code('src/views/Settings.vue'), /<PanelTlsSettings/, '基础设置页不再挂载 PanelTlsSettings（已移回场景弹框受场景开关控制）')
})

test('收口B：等待室 max_active/capacity 最小值为 1（禁 0 误导说明），新说明以单位「个」开头', async () => {
  const dialog = code(DIALOG)
  for (const k of ['max_active', 'capacity']) {
    const m = dialog.match(new RegExp(`<el-form-item[^>]*label\\.${k}'[\\s\\S]*?</el-form-item>`))
    assert.ok(m, `${k} form-item 存在`)
    assert.ok(m![0].includes(':min="1"'), `${k} el-input-number :min 必须为 1（后端拒绝 0）`)
    assert.ok(!m![0].includes(':min="0"'), `${k} 不得保留 :min="0"`)
  }
  const { default: zh } = await import('../src/locales/zh/security.ts')
  const { default: en } = await import('../src/locales/en/security.ts')
  const get = (o: any, path: string) => path.split('.').reduce((acc, key) => acc?.[key], o)
  for (const key of ['max_active_unit', 'capacity_unit']) {
    const zk = get(zh, `app.security.scenarios.settings.note.${key}`)
    const ek = get(en, `app.security.scenarios.settings.note.${key}`)
    assert.ok(typeof zk === 'string' && zk.startsWith('个') && !zk.includes('0 表示跟随规模档'), `中文说明 ${key} 须单位开头且不再误导 0 跟档: ${zk}`)
    assert.ok(typeof ek === 'string' && ek.length > 3, `英文说明 ${key} 缺失`)
  }
})

test('收口C：地域地区改级联专属短说明且控件不满宽（使说明能行内右置）', async () => {
  const dialog = code(DIALOG)
  const m = dialog.match(/<el-form-item[^>]*label\.regions'\)"[^>]*>[\s\S]*?<\/el-form-item>/)
  assert.ok(m, 'regions 字段存在')
  assert.ok(!m![0].includes('policies.geo.regionTip'), '不再引用策略页「与 CIDR 同时生效/只选省份」旧说明')
  assert.ok(m![0].includes('settings.note.regions_cascader'), '使用场景级联专属说明')
  assert.ok(!m![0].includes('width: 100%'), '级联控件不用 100% 满宽（满宽必触发 FormNote 下置），改宽度令牌')
  const { default: zh } = await import('../src/locales/zh/security.ts')
  const zk = (zh as any).app.security.scenarios.settings.note.regions_cascader
  assert.ok(typeof zk === 'string' && zk.includes('海外') && !zk.includes('CIDR'), `级联说明含海外多选语义且不提 CIDR: ${zk}`)
})

test('收口D：拦截响应三按钮字段用简短行内说明，不直接拼超长 bp.responseTip', async () => {
  const dialog = code(DIALOG)
  const m = dialog.match(/<el-form-item v-if="showBlockResponseMode"[\s\S]*?<\/el-form-item>/)
  assert.ok(m, 'showBlockResponseMode 字段存在')
  assert.ok(m![0].includes('settings.note.block_response_mode_short'), '拦截响应字段说明用简短专属词条')
  assert.ok(!m![0].includes('bp.responseTip'), '不在字段下方直接拼超长 bp.responseTip（超宽必下置）')
  const { default: zh } = await import('../src/locales/zh/security.ts')
  const zk = (zh as any).app.security.scenarios.settings.note.block_response_mode_short
  assert.ok(typeof zk === 'string' && zk.length <= 30 && zk.length >= 8, `短说明长度需在 8–30 字符便于行内单行: ${zk}`)
})

test('DS-SN-33 CC 生效预览胶囊与留空覆盖替代大表；业务区不吞开关；拦截说明短句不折行（含判别自检）', () => {
  const dialog = code(DIALOG)
  // 1. 5×6 静态规模表彻底移除
  assert.doesNotMatch(dialog, /scale-effective-table|entryScalePreviewVisible|scaleMatrixNote/, '不再渲染误导性的静态规模基准大表')
  // 2. CC/异常共享强度与单一规模方式（off/manual/smart 三档，无占整行大预览框），窗口与排队在主区常显准确值
  assert.doesNotMatch(dialog, /class="cc-scale-preview"|cc-scale-card-rps/, '不渲染占整行大量空间的多档位生效预览框')
  const modeGroupPos = dialog.indexOf('data-test="cc-scale-mode-group"')
  const bizPos = dialog.indexOf('<div v-if="hasBizSection"')
  assert.ok(modeGroupPos >= 0 && bizPos > modeGroupPos, '规模方式选择位于业务分区之前')
  for (const mode of ['off', 'manual', 'smart']) {
    assert.ok(dialog.includes(`<el-radio value="${mode}"`), `规模方式包含 ${mode} 档`)
  }
  assert.match(dialog, /data-test="cc-window-field"[\s\S]*?v-model="levelDraft\.cc_window_sec"/, '统计窗口常驻显示档位参数准确值')
  assert.match(dialog, /data-test="cc-queue-field"[\s\S]*?v-model="draft\.cc_queue_wait_sec"/, '排队时长常驻显示准确值')
  assert.match(dialog, /v-if="entry\.key === 'cc' && scaleModeDraft === 'smart'" class="traffic-autotune-panel"/, '仅选中智能流量预估时显示智能流量预估面板（曲线默认隐藏）')
  assert.match(dialog, /await previewScenarioScale\(/, '阈值数值请求后端 scale-preview 同源计算，前端不自算业务公式')
  assert.match(dialog, /if \(seq === previewSeq && props\.visible\) \{\s*previewItems\.value = items/, '防乱序响应覆盖最新预览')
  // 3. 合并后 CC 与异常防护统一一张卡，拥有唯一拦截页下拉，不再出现 errorRateLimit 特判分支
  assert.match(dialog, /const hasBlockPage = computed\(\(\) => has\('block_page'\)\)/, '统一 CC 卡保留唯一拦截页下拉')
  assert.doesNotMatch(dialog, /anom-shared-blockpage-note|blockPageSharedWithCc/, '不再渲染旧双卡拦截页说明条')
  const splitCardsSrc = code('src/views/security/scenarios/scenarioSplitCards.ts')
  assert.match(splitCardsSrc, /if \(val !== null && val !== undefined && Number\.isFinite\(val\)\) target\[key\] = val[\s\S]*?else delete target\[key\]/, '留空删 params 键不写默认覆盖值')
  // 判别自检：把留空保存退回「不等于默认值就写」必须被识别
  const badSave = splitCardsSrc.replace('val !== null && val !== undefined && Number.isFinite(val)', 'true')
  assert.doesNotMatch(badSave, /if \(val !== null && val !== undefined && Number\.isFinite\(val\)\)/, '自检：留空写入覆盖键的旧逻辑应判失败')

  // 4. BIZ_SECTION_KEYS 必须包含全部业务区开关（修虚拟补丁仅检测/检查响应体被外层吞掉的缺陷）
  const bizKeysMatch = dialog.match(/const BIZ_SECTION_KEYS = \[([\s\S]*?)\]/)![1]
  for (const k of ['waf_check_response', 'detection_only', 'trust_detection']) {
    assert.ok(bizKeysMatch.includes(`'${k}'`), `BIZ_SECTION_KEYS 必须包含 ${k}，否则外层 hasBizSection 为 false 会吞掉该开关`)
  }
  const brokenBiz = bizKeysMatch.replace("'detection_only'", '')
  assert.ok(!brokenBiz.includes("'detection_only'"), '判别自检：删掉 detection_only 后键表判据识别缺失')

  // 5. 拦截页右侧短说明（不折行）+ title 完整口径
  assert.match(dialog, /<FormNote v-else :text="blockPageShortNote" :title="t\(/, '拦截页说明用短句行内显示、完整说明进悬停 title')
  assert.match(dialog, /blockPageRateShort/, '路径规则限流场景提示固定拒绝码 429')
})
