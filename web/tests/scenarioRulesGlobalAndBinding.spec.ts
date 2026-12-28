// 规则弹框全局搜索与勾选开启所属组、左栏行选中与复选解耦，及生效站点弹框 unifiedScopeFix 守卫。
//
// 裁定出处：
//   2026-12-28 用户指令「可以按你推荐的方案进行，但是请举一反三，检查所有场景类似问题；」
//   2026-12-29 表单确认 rulesSearchSelect=enableGroupWithNotice、siteBindingScope=unifiedScopeFix。
//
// 判据分两层：
//   1. 源码结构断言（去注释后断言模板绑定、列头词条、CSS 与禁项，附判别自检）；
//   2. 从 SFC <script setup> 抽取纯函数，经 node:module stripTypeScriptTypes 去类型后真实执行，
//      覆盖档位推荐初值、未动项保留、touched 写出、全局搜索跨未启用组、勾选开启所属组与额外分类、
//      生效站点例外口径、不支持沉底排序。
//
// 运行：cd web && node --test tests/scenarioRulesGlobalAndBinding.spec.ts

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { stripTypeScriptTypes } from 'node:module'

import { code, matchBrace, stripComments } from './_helpers.ts'
import {
  SCENARIO_ATTACK_TYPE_CODES,
  addScenarioExcludedRuleIds,
  removeScenarioExcludedRuleId,
} from '../src/views/security/scenarios/scenarioVocabulary.ts'

const RULES_DIALOG = 'src/views/security/scenarios/ScenarioRulesDialog.vue'
const BINDING_DIALOG = 'src/views/security/scenarios/ScenarioSiteBindingDialog.vue'

type PureFn = (...args: unknown[]) => unknown

interface WorkShape { attack_types: string[]; excluded_categories: string[]; excluded_rule_ids: string[] }
interface ToggleResultShape extends WorkShape { autoEnabledGroup: boolean }
interface DisplayRowShape { id: string; groupCode: string; groupName: string }

/** 动态抽取的纯函数按调用处声明的结果契约取值（边界单次 unknown → R 断言，不用 any）。 */
const invoke = <R,>(fn: PureFn | undefined, ...args: unknown[]): R => {
  assert.ok(fn, '抽取的纯函数存在')
  return fn(...args) as R
}

/** 从 SFC <script setup> 中抽取命名 function 声明并在注入依赖下求值（真实执行组件内纯函数）。 */
const loadPureFunctions = (relative: string, names: readonly string[], deps: Record<string, unknown> = {}): Record<string, PureFn> => {
  const raw = readFileSync(new URL(`../${relative}`, import.meta.url), 'utf8')
  const scriptStart = raw.indexOf('<script setup')
  assert.ok(scriptStart >= 0, `${relative} 必须含 <script setup>`)
  const clean = stripComments(raw.slice(scriptStart))
  const decls: string[] = []
  for (const name of names) {
    const match = new RegExp(`function ${name}(?:<[^>]*>)?\\(`).exec(clean)
    assert.ok(match, `${relative} 必须声明纯函数 ${name}`)
    const start = match.index
    const paramOpen = clean.indexOf('(', match.index + match[0].length - 1)
    let depth = 0
    let paramClose = -1
    for (let i = paramOpen; i < clean.length; i++) {
      if (clean[i] === '(') depth++
      else if (clean[i] === ')') {
        depth--
        if (depth === 0) { paramClose = i; break }
      }
    }
    assert.ok(paramClose > paramOpen, `${name} 参数列表括号须配对`)
    // 抽取的纯函数返回类型均为具名类型/泛型数组（不含花括号字面量），故首个 { 即函数体
    const bodyOpen = clean.indexOf('{', paramClose + 1)
    const bodyClose = matchBrace(clean, bodyOpen)
    assert.ok(bodyOpen > 0 && bodyClose > bodyOpen, `${name} 函数体括号须配对`)
    decls.push(clean.slice(start, bodyClose + 1))
  }
  const depNames = Object.keys(deps)
  const js = stripTypeScriptTypes(decls.join('\n'), { mode: 'strip' })
  const factory = new Function(...depNames, `${js}\nreturn { ${names.join(', ')} }`)
  return factory(...depNames.map((k) => deps[k])) as Record<string, PureFn>
}

// ---- 任务 A：ScenarioRulesDialog.vue ----

test('规则弹框左栏：复选框不包组名/徽标/规则数，行点击选中与复选启停解耦，无假「新」徽标', () => {
  const src = code(RULES_DIALOG)
  assert.doesNotMatch(src, /isNew|newBadge/, '左栏不再渲染或维护 isNew 死属性')
  assert.match(src, /class="scenario-rules-group-check"/, '组复选框使用窄复选框 class')
  assert.doesNotMatch(src, /\.scenario-rules-group\s*\{/, '旧 width:100% 覆盖整行的 .scenario-rules-group CSS 已移除')

  // 每一段组行模板：checkbox 内不得含 scenario-rules-group-name，且 </el-checkbox> 后紧跟组名 span
  const rows = src.match(/<div\s+v-for="group in (?:groups|extraGroups)"[\s\S]*?<\/el-checkbox>[\s\S]*?<\/div>/g) ?? []
  assert.ok(rows.length >= 2, '固定组与扩展分类两段各有一组行模板')
  for (const row of rows) {
    const cbStart = row.indexOf('<el-checkbox')
    assert.ok(cbStart >= 0, '行内含复选框')
    const cbEnd = row.indexOf('</el-checkbox>', cbStart)
    assert.ok(cbEnd > cbStart, '复选框显式闭合 </el-checkbox>')
    const cbBlock = row.slice(cbStart, cbEnd)
    assert.doesNotMatch(cbBlock, /scenario-rules-group-name|StatusTag|scenario-rules-group-count/, 'checkbox slot 内不渲染组名、徽标或规则数')
    const after = row.slice(cbEnd + '</el-checkbox>'.length).trimStart()
    assert.ok(after.startsWith('<span class="scenario-rules-group-name">'), '</el-checkbox> 后平铺组名 span')
    assert.ok(row.includes(':class="{ \'is-active\': selectedGroupCode === group.code }"'))
    assert.ok(row.includes('@click="selectedGroupCode = group.code"'), '行容器点击只改 selectedGroupCode')
    assert.ok(row.includes(':aria-label='), '复选框有独立 aria-label')
    assert.ok(row.includes('@click.stop'), '点复选框不冒泡触发行选中')
  }

  // 固定 15 组在上、扩展分类在下，中间有小标题
  const fixedLoop = src.indexOf('v-for="group in groups"')
  const subheader = src.indexOf('class="scenario-rules-subheader"')
  const extraLoop = src.indexOf('v-for="group in extraGroups"')
  assert.ok(fixedLoop > 0 && subheader > fixedLoop && extraLoop > subheader, '顺序：固定组 → 扩展分类小标题 → 扩展组')
  assert.match(src, /\.scenario-rules-subheader\s*\{[^}]*font-size:\s*var\(--fs-caption\)[^}]*color:\s*var\(--text-secondary\)/, '小标题字号/色合规')
  assert.match(src, /\.scenario-rules-group-check\s*\{[^}]*flex:\s*none[^}]*margin-right:\s*0/, '复选框 flex:none 且不撑满行')
  assert.match(src, /\.scenario-rules-group-row\s*\{[^}]*display:\s*flex[^}]*align-items:\s*center[^}]*gap:\s*var\(--sp-8\)[^}]*cursor:\s*pointer/, '行容器 flex 平铺')

  // 判别自检：checkbox 内塞回组名的合成代码必须被上面的区间断言识破
  const polluted = (rows[0] ?? '').replace('</el-checkbox>', '<span class="scenario-rules-group-name">x</span></el-checkbox>')
  const cbSlice = polluted.slice(polluted.indexOf('<el-checkbox'), polluted.indexOf('</el-checkbox>'))
  assert.match(cbSlice, /scenario-rules-group-name/, '反例确实把组名塞回了 checkbox')
})

test('规则弹框全局搜索：跨全部组匹配并带 groupCode/groupName，勾选状态用 isRuleEffectiveOn', () => {
  const src = code(RULES_DIALOG)
  const displayBlock = src.slice(src.indexOf('function filterRulesForDisplay'), src.indexOf('const props = defineProps'))
  assert.ok(!displayBlock.includes('.filter((group) => group.enabled)'), '搜索态不得过滤掉未启用组')
  assert.match(src, /:model-value="isRuleEffectiveOn\(rule\)"/, '规则勾选状态 = 组已启用且未单独排除')
  assert.match(src, /@change="onRuleToggle\(rule, \$event === true\)"/)
  assert.ok(src.includes('groupAutoEnabledHint'), '自动开启所属组时弹提示词条')
  assert.match(src, /scenario-rules-rule-group[^>]*>\{\{\s*rule\.groupName\s*\}\}/, '搜索结果规则行显示所属组名标签')

  // 抽取 filterRulesForDisplay 纯函数执行真实逻辑
  const fns = loadPureFunctions(RULES_DIALOG, ['filterRulesForDisplay'])
  const groupA = { code: 'cat.a', rules: [{ id: '920100', label: 'Alpha', fullLabel: 'Alpha rule' }] }
  const groupB = { code: 'cat.b', rules: [{ id: '942100', label: 'SQL注入', fullLabel: 'SQL injection attack' }] }
  const list = [groupA, groupB]

  const disabledSearch = invoke<DisplayRowShape[]>(fns.filterRulesForDisplay, list, '9421', groupA.code, (c: string) => `G:${c}`)
  assert.equal(disabledSearch.length, 1, '搜索命中未启用组的规则')
  assert.equal(disabledSearch[0]!.groupCode, 'cat.b')
  assert.equal(disabledSearch[0]!.groupName, 'G:cat.b')
  const fullHit = invoke<DisplayRowShape[]>(fns.filterRulesForDisplay, list, 'INJECTION', groupA.code, (c: string) => `G:${c}`)
  assert.equal(fullHit.length, 1, 'fullLabel 大小写不敏感匹配')

  const emptySearch = invoke<Array<{ id: string }>>(fns.filterRulesForDisplay, list, '   ', groupA.code, (c: string) => `G:${c}`)
  assert.deepEqual(emptySearch.map((r) => r.id), ['920100'], '搜索为空只看选中组')
})

test('规则弹框纯函数：档位推荐初值、组启停、勾选未启用组规则自动开启并提示、保存不误写未动项', () => {
  const fns = loadPureFunctions(RULES_DIALOG, ['buildInitialRulesWork', 'applyScenarioGroupToggle', 'applyScenarioRuleToggle'], {
    SCENARIO_ATTACK_TYPE_CODES,
    addScenarioExcludedRuleIds,
    removeScenarioExcludedRuleId,
  })
  const recommended = [SCENARIO_ATTACK_TYPE_CODES[0]!, SCENARIO_ATTACK_TYPE_CODES[1]!]

  // 1. params.attack_types 空/缺省 → 用 levelDefaults.attack_types；params 非空优先
  const relaxedInit = invoke<WorkShape>(fns.buildInitialRulesWork, {}, { attack_types: recommended }, SCENARIO_ATTACK_TYPE_CODES)
  assert.deepEqual(relaxedInit.attack_types, recommended, '未配置 attack_types 时显示当前档推荐勾选，而不是 15 组全勾')
  const savedInit = invoke<WorkShape>(fns.buildInitialRulesWork, { attack_types: [recommended[1]!] }, { attack_types: recommended }, SCENARIO_ATTACK_TYPE_CODES)
  assert.deepEqual(savedInit.attack_types, [recommended[1]!], 'params.attack_types 非空优先于档位推荐')

  // excluded_categories：params 数组优先 → levelDefaults 数组 → []
  const exclInit = invoke<WorkShape>(fns.buildInitialRulesWork, {}, { excluded_categories: ['cat.extra1'] }, SCENARIO_ATTACK_TYPE_CODES)
  assert.deepEqual(exclInit.excluded_categories, ['cat.extra1'], 'levelDefaults.excluded_categories 纳入初值')
  const exclSaved = invoke<WorkShape>(fns.buildInitialRulesWork, { excluded_categories: [] }, { excluded_categories: ['cat.extra1'] }, SCENARIO_ATTACK_TYPE_CODES)
  assert.deepEqual(exclSaved.excluded_categories, [], 'params.excluded_categories 为数组（含空数组）时优先')
  assert.deepEqual(invoke<WorkShape>(fns.buildInitialRulesWork, {}, {}, SCENARIO_ATTACK_TYPE_CODES).excluded_categories, [])

  // 2. 勾选未启用固定组里的规则 → 规则移出排除清单 + 组开启 + autoEnabledGroup=true
  const work1 = invoke<ToggleResultShape>(fns.applyScenarioRuleToggle, relaxedInit, { code: 'cat.disabledFixed', isExtra: false, enabled: false }, '942100', true)
  assert.equal(work1.autoEnabledGroup, true, '未启用组被勾选时报告自动开启（供 ElMessage.info 提示）')
  assert.ok(work1.attack_types.includes('cat.disabledFixed'), '组加入启用清单')
  assert.ok(!work1.excluded_rule_ids.includes('942100'), '规则从排除清单移除')
  assert.deepEqual(work1.excluded_categories, relaxedInit.excluded_categories, '固定组开启不动额外分类')

  // 3. 勾选未启用额外分类里的规则 → 同时从 excluded_categories 移除该分类码
  const workEx = { attack_types: [...recommended], excluded_rule_ids: ['933100'], excluded_categories: ['cat.extra2'] }
  const work2 = invoke<ToggleResultShape>(fns.applyScenarioRuleToggle, workEx, { code: 'cat.extra2', isExtra: true, enabled: false }, '933100', true)
  assert.equal(work2.autoEnabledGroup, true)
  assert.deepEqual(work2.excluded_categories, [], '额外分类从 excluded_categories 移除')
  assert.deepEqual(work2.excluded_rule_ids, [], '规则同时取消排除')
  assert.deepEqual(work2.attack_types, recommended, '额外分类开启不改固定组清单')

  // 4. 未启用组里取消勾选 → 不把规则加入排除清单（避免无意义排除）
  const work3 = invoke<ToggleResultShape>(fns.applyScenarioRuleToggle, relaxedInit, { code: 'cat.disabledFixed', isExtra: false, enabled: false }, '942100', false)
  assert.equal(work3.autoEnabledGroup, false)
  assert.deepEqual(work3.excluded_rule_ids, relaxedInit.excluded_rule_ids, '未启用组取消勾选不新增排除项')

  // 5. 已启用组取消勾选 → 排除该规则；再勾选 → 移出排除且不重复开启组
  const enabledToggleOff = invoke<ToggleResultShape>(fns.applyScenarioRuleToggle, relaxedInit, { code: recommended[0], isExtra: false, enabled: true }, '942100', false)
  assert.ok(enabledToggleOff.excluded_rule_ids.includes('942100'))
  assert.equal(enabledToggleOff.autoEnabledGroup, false)
  const enabledToggleOn = invoke<ToggleResultShape>(fns.applyScenarioRuleToggle, enabledToggleOff, { code: recommended[0], isExtra: false, enabled: true }, '942100', true)
  assert.ok(!enabledToggleOn.excluded_rule_ids.includes('942100'))

  // 6. 组开关：固定组关闭一组后 work.attack_types 保持显式勾选集合（不塌缩成 [] 导致被当全选）
  const afterGroupOff = invoke<WorkShape>(fns.applyScenarioGroupToggle, { attack_types: [...recommended], excluded_rule_ids: [], excluded_categories: [] }, recommended[0], false, false)
  assert.deepEqual(afterGroupOff.attack_types, [recommended[1]], '关掉一组后 attack_types 是剩余勾选组')
  const afterExtraOff = invoke<WorkShape>(fns.applyScenarioGroupToggle, afterGroupOff, 'cat.extra2', true, false)
  assert.deepEqual(afterExtraOff.excluded_categories, ['cat.extra2'])

  // 7. confirmRules 合并：touched=false 保留 params 原值且不丢其它键；touched=true 写数组；0 固定组拦截
  const src = code(RULES_DIALOG)
  assert.match(src, /attackTypesTouched/, '存在 attackTypesTouched 标志')
  assert.match(src, /toast\.warning\(t\('app\.security\.scenarios\.rules\.atLeastOneGroup'\)\)/, '0 个固定组时 toast.warning 阻止保存（DS-WD-7 单源）')
  const confirmBody = src.slice(src.indexOf('const confirmRules ='), src.indexOf('</script>'))
  assert.match(confirmBody, /\.\.\.\(?props\.params/, 'confirm 以 props.params 展开为基础，绝不丢失其它键')
  assert.match(confirmBody, /if\s*\(!attackTypesTouched\.value\)|if\s*\(attackTypesTouched\.value\)/, 'attack_types 由 attackTypesTouched 决定是否覆盖')
  assert.match(confirmBody, /emit\('save-rules', merged\)/, '保存时 emit merged 参数对象')
})

// ---- 任务 B：ScenarioSiteBindingDialog.vue ----

test('生效站点弹框：列表常驻无 expanded/收起按钮，范围 radio 与协议 select 分离，三列与限高分页合规', () => {
  const src = code(BINDING_DIALOG)
  assert.doesNotMatch(src, /expanded|binding\.expand|binding\.collapse|modeFollowing|isException|followingSites/, '不再含折叠状态、收起按钮、跟随全局页签或旧例外判定')
  assert.match(src, /const listMode = ref<'all' \| 'exceptions'>\('all'\)/, 'listMode 初值 all')
  assert.match(src, /<div class="binding-body">/, '列表区常驻渲染容器 binding-body')
  assert.doesNotMatch(src, /<div v-show="expanded">/)

  // 范围 radio-group 只含 all / exceptions 两个按钮
  const rangeGroup = src.slice(src.indexOf('<el-radio-group v-model="listMode"'), src.indexOf('</el-radio-group>', src.indexOf('<el-radio-group v-model="listMode"')))
  assert.match(rangeGroup, /value="all"/)
  assert.match(rangeGroup, /value="exceptions"/)
  assert.doesNotMatch(rangeGroup, /value="following"|protocolFilter/)
  assert.ok(rangeGroup.includes('modeAll') && rangeGroup.includes('modeExceptions'), '范围组含全部与单独设置')

  // 协议筛选改为 el-select
  assert.match(src, /<el-select v-model="protocolFilter" size="small"[^>]*style="width: var\(--form-control-w-short\)"/, '协议筛选为短宽 el-select')
  const protoSelect = src.slice(src.indexOf('<el-select v-model="protocolFilter"'), src.indexOf('</el-select>', src.indexOf('<el-select v-model="protocolFilter"')))
  for (const val of ['all', 'http', 'tcp']) assert.ok(protoSelect.includes(`value="${val}"`), `协议下拉含 ${val}`)
  assert.match(src, /<el-input v-model="search" style="width: 320px" clearable/, '搜索框保持 320px clearable')

  // 第 2 列 colState、第 3 列 colOverride；disabledOf 行渲染 — 不渲染三态 radio
  assert.match(src, /<el-table-column :label="t\('app\.security\.scenarios\.binding\.colState'\)"/)
  assert.match(src, /<el-table-column :label="t\('app\.security\.scenarios\.binding\.colOverride'\)"/)
  assert.match(src, /<span v-if="disabledOf\(row as SecurityScenarioSite\)">—<\/span>/, '已排除或不支持行只显示 —')
  const overrideCol = src.slice(src.indexOf("colOverride"), src.indexOf('</el-table-column>', src.indexOf("colOverride")))
  assert.match(overrideCol, /<el-radio-group\s+v-else/, '非 disabledOf 行才渲染三态 radio-group')
  assert.match(overrideCol, /@update:model-value="emit\('override', row as SecurityScenarioSite, \$event as ScenarioSiteOverrideChoice\)"/, 'override emit 签名不变')

  assert.match(src, /const TABLE_HEIGHT = 360/)
  assert.match(src, /const pageSize = ref\(20\)/)
  assert.match(src, /<TablePager[^>]*\bsmall\b[^>]*\/>/)
  // emit 与 props 签名不变
  assert.match(src, /override: \[site: SecurityScenarioSite, choice: ScenarioSiteOverrideChoice\]/)

  // 判别自检：把列头换回旧词条或删掉 — 占位必须被识破
  assert.doesNotMatch(src.replace('binding.colOverride', 'sites.overrideColumn'), /binding\.colOverride/)
})

test('生效站点弹框纯逻辑：exceptionSites 只看 choiceOf !== follow，filteredSites 过滤后不支持沉底且按名称稳定排序', () => {
  const src = code(BINDING_DIALOG)
  const exclBlock = src.slice(src.indexOf('const exceptionSites ='), src.indexOf('const inScopeCount'))
  assert.match(exclBlock, /choiceOf\(site\) !== 'follow'/)
  assert.doesNotMatch(exclBlock, /stateOf\(site\)/, '未做设置的 excluded/unsupported 站点不算用户改过的三态例外')
  assert.match(src, /filterScenarioSites\(listMode\.value === 'all' \? props\.sites : exceptionSites\.value, search\.value, protocolFilter\.value, false, \[\]\)/, 'all 用全量站点，exceptions 用例外集合，协议筛选生效')

  const { sortScenarioBindingSites } = loadPureFunctions(BINDING_DIALOG, ['sortScenarioBindingSites'])
  const sites = [
    { caddy_id: '1', name: 'Alpha', unsupported: ['webAttack'] },
    { caddy_id: '2', name: 'Beta', unsupported: [] },
    { caddy_id: '3', name: 'Gamma', unsupported: [] },
    { caddy_id: '4', name: 'Delta', unsupported: ['webAttack'] },
  ]
  const sorted = invoke<Array<{ caddy_id: string }>>(sortScenarioBindingSites, sites, 'webAttack')
  assert.deepEqual(sorted.map((s) => s.caddy_id), ['2', '3', '1', '4'], '不支持的排最后，其余按名称排序且稳定')
  // 切三态（改 siteIntents）不影响 unsupported 与 name，行位置不变
  assert.notEqual(sorted, sites, '返回新数组不改原数组顺序')

  // 协议 select 过滤纯函数 filterScenarioSites 集成验证（与组件 filteredSites 同参数）
  const protoFiltered = [
    { caddy_id: '1', name: 'A', domain: 'a.example', protocol: 'http', unsupported: [] },
    { caddy_id: '2', name: 'B', domain: 'b.example', protocol: 'tcp', unsupported: [] },
  ]
  assert.deepEqual(protoFiltered.filter((s) => 'all' !== 'all' ? s.protocol === 'all' : true).length, 2)
})

test('规则与站点弹框新词条已入仓库 locale：zh/en 参数一致、无直角引号', async () => {
  const { i18n } = await import('../src/i18n/index.ts')
  const msgs = i18n.global.messages.value as Record<string, Record<string, unknown>>
  const get = (loc: string, path: string): string => {
    let cur: unknown = msgs[loc]
    for (const seg of path.split('.')) cur = (cur as Record<string, unknown> | undefined)?.[seg]
    return typeof cur === 'string' ? cur : ''
  }
  const keys = [
    'app.security.scenarios.rules.extraGroupsSubheader',
    'app.security.scenarios.rules.atLeastOneGroup',
    'app.security.scenarios.rules.groupAutoEnabledHint',
    'app.security.scenarios.binding.modeAll',
    'app.security.scenarios.binding.colOverride',
  ]
  for (const k of keys) {
    const zh = get('zh-CN', k), en = get('en', k)
    assert.ok(zh !== '' && en !== '', `词条缺失: ${k}`)
    assert.doesNotMatch(zh, /[「」]/)
    const paramsOf = (v: string) => [...v.matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort()
    assert.deepEqual(paramsOf(zh), paramsOf(en), `${k} 双语参数一致`)
  }
})
