// 场景防护页面词汇与意图工具（DS-SN-2…9）。
//
// 后端只下发语言无关的稳定键（场景键 / 页签键 / 设置项键 / 动作码 / 原因码 /
// 强度与规模档键），展示文案归前端词条；词表读取一律过 hasOwn（I18N §2.1，
// 原型键不命中），未知标识回落显示标识本身并 console.warn（fail-visible，
// DS-SN-9 / I18N §2.2）。场景名单源 = 策略页已建的
// app.security.policies.managed.scenario.*（16 键，zh/en 成对）。

import { tSafe } from '../../../i18n/tSafe.ts'
import { isInitRuleId } from '../../../utils/crsGroups.ts'
import type { SecurityScenarioIntent, SecurityScenarioStrengthLevel } from '../../../api/securityScenarios.ts'

const NS = 'app.security.scenarios'

/** 稳定键 → 词条；未登记的键回落显示键本身并告警（DS-SN-9）。 */
export const scenarioWord = (keyPath: string, fallback: string): string => {
  const label = tSafe(keyPath)
  if (label === keyPath) {
    console.warn(`[scenarios] 词条缺失，回落显示稳定标识：${keyPath}`)
    return fallback
  }
  return label
}

/** 场景名（单源：策略页 managed.scenario.*，DS-SN-9）。 */
export const scenarioNameLabel = (key: string): string => scenarioWord(`app.security.policies.managed.scenario.${key}`, key)

/** 页签名（tab 稳定键 protect/traffic/access）。 */
export const scenarioTabLabel = (tab: string): string => scenarioWord(`${NS}.tab.${tab}`, tab)

/** 场景页四页签顺序：全部场景 + 三个分类（目录按 tab 分组渲染，DS-SN-1 修订）。 */
export const SCENARIO_TAB_IDS: readonly string[] = ['all', 'protect', 'traffic', 'access']

/** 「全部场景」页签里卡片的分组顺序（子标题 = 页签词条）。 */
export const SCENARIO_CARD_TAB_IDS: readonly string[] = ['protect', 'traffic', 'access']

/** 强度档名（relaxed/lenient/standard/strict/tightest）。 */
export const strengthLevelLabel = (level: string): string => scenarioWord(`${NS}.strength.levelNames.${level}`, level)

/** 请求方向规则组三档（internal/services SecurityScenarioRequestGroups*）。 */
export const requestGroupsLabel = (value: string): string => scenarioWord(`${NS}.strength.requestGroups.${value}`, value)

/** 自动封禁档（宽松档 enabled=false → 显示「关闭」）。 */
export const autobanProfileLabel = (enabled: boolean, profile: string): string => {
  const key = enabled ? profile : 'off'
  return scenarioWord(`${NS}.strength.autobanProfile.${key}`, key)
}

/** 规模档名（personal/business/heavy/api）。 */
export const scenarioScaleLabel = (scale: string): string => scenarioWord(`${NS}.scale.${scale}`, scale)

/** 处置模式两段（internal/models SecurityScenarioModeBlocking + 既有 detection；
 * 不新增取值）。 */
export const SCENARIO_MODES: readonly string[] = ['blocking', 'detection']

/** 模式名（blocking=拦截 / detection=仅观察）。 */
export const scenarioModeLabel = (mode: string): string => scenarioWord(`${NS}.mode.${mode}`, mode)

/** 场景生效档位 = 每场景覆盖 ?? 全局模式（DS-SN-2 修订）。 */
export const scenarioEffectiveMode = (mode: string, overrides: Record<string, string> | undefined, key: string): string =>
  overrides?.[key] ?? mode

/** 写某场景的档位覆盖；返回新对象（不改入参）。 */
export const setScenarioModeOverride = (overrides: Record<string, string> | undefined, key: string, mode: string): Record<string, string> => ({
  ...(overrides ?? {}),
  [key]: mode,
})

/** 内置信任名单稳定码（defaultPresetIPListKey 产出；DS-SN-18：引用名单多选要排除它自己）。 */
export const SCENARIO_TRUST_LIST_NAME_KEY = 'default_preset.trustList'

/** 爬虫豁免引擎注册表（geoipnames 单源镜像，与安全策略页 GeoIP 豁免同源；ID 稳定——后端白名单校验）。
 * nameKey 走策略页既有词条；name 为拉丁字面量（无中文，不需要词条）。 */
export interface ScenarioCrawlerEngineOption {
  id: string
  nameKey?: string
  name?: string
}

export const SCENARIO_CRAWLER_ENGINE_OPTIONS: readonly ScenarioCrawlerEngineOption[] = [
  { id: 'googlebot', name: 'Google' },
  { id: 'bingbot', name: 'Bing' },
  { id: 'baiduspider', nameKey: 'app.security.policies.crawler.baidu' },
  { id: 'sogouspider', nameKey: 'app.security.policies.crawler.sogou' },
  { id: 'so360spider', name: '360' },
  { id: 'yisouspider', nameKey: 'app.security.policies.crawler.yisou' },
  { id: 'petalbot', nameKey: 'app.security.policies.crawler.petal' },
  { id: 'duckduckbot', name: 'DuckDuckGo' },
  { id: 'yandexbot', name: 'Yandex' },
  { id: 'gptbot', nameKey: 'app.security.policies.crawler.gpt' },
  { id: 'deepseekbot', nameKey: 'app.security.policies.crawler.deepseek' },
  { id: 'claudebot', name: 'Anthropic Claude' },
  { id: 'perplexitybot', name: 'Perplexity' },
  { id: 'kimisearchbot', nameKey: 'app.security.policies.crawler.kimi' },
  { id: 'bytespider', nameKey: 'app.security.policies.crawler.bytespider' },
]

/** 引擎选项显示名（词条优先，拉丁字面量兜底；未知 ID 回落显示 ID）。 */
export const crawlerEngineOptionLabel = (option: ScenarioCrawlerEngineOption): string =>
  option.nameKey !== undefined ? scenarioWord(option.nameKey, option.id) : (option.name ?? option.id)

/** 应用动作码 → 词条。 */
export const scenarioActionLabel = (op: string): string => scenarioWord(`${NS}.actions.${op}`, op)

/** 提示/原因码 → 词条；未知码回落显示码本身。 */
export const scenarioNoticeLabel = (code: string): string => scenarioWord(`${NS}.notices.${code}`, code)

/** 场景设置项标签与说明（键 = 目录 settings 稳定键）。 */
export const scenarioSettingLabel = (key: string): string => scenarioWord(`${NS}.settings.label.${key}`, key)
export const scenarioSettingNote = (key: string): string => scenarioWord(`${NS}.settings.note.${key}`, key)

/** webAttack 攻击类型选项：请求方向 15 组的 CRS 分类稳定码（组号序；
 * 单源 internal/services/security_scenarios_strength.go scenarioRequestGroupsAllCodes
 * 经 CategorizeCRSFile 归类）。 */
export const SCENARIO_ATTACK_TYPE_CODES: readonly string[] = [
  'ruleset.genericAnomalies',
  'ruleset.methodRestrictions',
  'ruleset.crawlerDetection',
  'ruleset.protocolAnomalies',
  'ruleset.protocolAttacks',
  'ruleset.multipartAbuse',
  'ruleset.lfi',
  'ruleset.rfi',
  'ruleset.rce',
  'ruleset.phpAttacks',
  'ruleset.genericAttacks',
  'ruleset.xss',
  'ruleset.sqli',
  'ruleset.sessionFixation',
  'ruleset.javaAttacks',
]

/** HTTP 方法枚举（CustomRuleConditionOptions().Methods 同域）。 */
export const SCENARIO_HTTP_METHODS: readonly string[] = ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS']

/** 处置动作枚举（scenarioValidActions）。 */
export const SCENARIO_ACTIONS: readonly string[] = ['challenge', 'queue', 'reject']

/** 状态码多选预设（400–499 内常用值；允许手输）。 */
export const SCENARIO_STATUS_CODE_OPTIONS: readonly number[] = [400, 401, 403, 404, 405, 408, 414, 429, 431]

/** 规模四档（models SecurityScenarioScale* 同序）。 */
export const SCENARIO_SCALE_KEYS: readonly string[] = ['personal', 'business', 'heavy', 'api']

/** 强度对照表行。param 是行判别；overrideKey 非空 = 可数值微调（写
 * intent.strength_overrides），min/max/step 为取值域（internal/services
 * strength 覆盖值域：阈值上界 20、倍率 (0,10]、失败次数 [1,100000]）。 */
export interface StrengthParamRow {
  param: 'wafThreshold' | 'requestGroups' | 'autoban' | 'ccMultiplier' | 'loginFailures' | 'waitingRoom'
  overrideKey: 'waf_anomaly_threshold' | 'cc_multiplier' | 'login_failures' | 'waiting_room_multiplier' | null
  labelKey: string
  min?: number
  max?: number
  step?: number
}

export const STRENGTH_PARAM_ROWS: readonly StrengthParamRow[] = [
  { param: 'wafThreshold', overrideKey: 'waf_anomaly_threshold', labelKey: `${NS}.strength.param.waf_anomaly_threshold`, min: 1, max: 20, step: 1 },
  { param: 'requestGroups', overrideKey: null, labelKey: `${NS}.strength.param.request_groups` },
  { param: 'autoban', overrideKey: null, labelKey: `${NS}.strength.param.autoban` },
  { param: 'ccMultiplier', overrideKey: 'cc_multiplier', labelKey: `${NS}.strength.param.cc_multiplier`, min: 0.1, max: 10, step: 0.05 },
  { param: 'loginFailures', overrideKey: 'login_failures', labelKey: `${NS}.strength.param.login_failures`, min: 1, max: 100000, step: 1 },
  { param: 'waitingRoom', overrideKey: 'waiting_room_multiplier', labelKey: `${NS}.strength.param.waiting_room_multiplier`, min: 0.1, max: 10, step: 0.05 },
]

/** 对照表数值格状态：value=该格应显示的取值（该档基准值；仅当前档且有微调时
 * 为微调值）、editable=仅当前档列的可数值参数可编辑、overridden=当前档微调生效。
 * 纯函数：组件只消费它，绑定错档在 node --test 行为用例里逐格暴露。 */
export interface StrengthCellState {
  value: number
  editable: boolean
  overridden: boolean
}

export const strengthCellState = (
  row: StrengthParamRow,
  columnLevel: Partial<SecurityScenarioStrengthLevel>,
  workLevel: string,
  overrides: Record<string, number>,
): StrengthCellState => {
  const base = row.overrideKey === null ? undefined : (columnLevel as Record<string, unknown>)[row.overrideKey]
  const isCurrentColumn = columnLevel.level === workLevel && row.overrideKey !== null
  const override = isCurrentColumn ? overrides[row.overrideKey ?? ''] : undefined
  return {
    value: typeof override === 'number' ? override : (typeof base === 'number' ? base : 0),
    editable: isCurrentColumn,
    overridden: typeof override === 'number',
  }
}

/** 对照表单元格文本：数值参数显示数值（倍率带 × 前缀），枚举参数显示档名；
 * 未知档键回落显示键本身（DS-SN-9）。 */
export const strengthCellText = (row: StrengthParamRow, level: Partial<SecurityScenarioStrengthLevel>): string => {
  const value = row.overrideKey === null ? undefined : (level as Record<string, unknown>)[row.overrideKey]
  switch (row.param) {
    case 'requestGroups':
      return requestGroupsLabel(String(level.request_groups ?? ''))
    case 'autoban':
      return autobanProfileLabel(level.autoban_enabled === true, String(level.autoban_profile ?? ''))
    case 'ccMultiplier':
    case 'waitingRoom':
      return typeof value === 'number' ? `×${value}` : '—'
    default:
      return typeof value === 'number' ? String(value) : '—'
  }
}

const sameRecordJson = (a: unknown, b: unknown): boolean => JSON.stringify(a ?? null) === JSON.stringify(b ?? null)

const keyedDiffCount = (left: Record<string, unknown>, right: Record<string, unknown>, same: (a: unknown, b: unknown) => boolean): number => {
  const keys = new Set([...Object.keys(left ?? {}), ...Object.keys(right ?? {})])
  let count = 0
  for (const key of keys) if (!same((left ?? {})[key], (right ?? {})[key])) count++
  return count
}

/** 本地意图相对服务端基线的变更项数（DS-SN-3 底部提示条）：strength /
 * strength_overrides / mode / scope 各计 1 项；enabled / customize_allowed /
 * params / sites 按键计数（增、删、改都算）。 */
export const scenarioChangeCount = (intent: SecurityScenarioIntent, baseline: SecurityScenarioIntent): number => {
  let count = 0
  if (intent.strength !== baseline.strength) count++
  if (!sameRecordJson(intent.strength_overrides, baseline.strength_overrides)) count++
  if (intent.mode !== baseline.mode) count++
  if (!sameRecordJson(intent.scope, baseline.scope)) count++
  count += keyedDiffCount(intent.mode_overrides ?? {}, baseline.mode_overrides ?? {}, (a, b) => a === b)
  count += keyedDiffCount(intent.enabled ?? {}, baseline.enabled ?? {}, (a, b) => a === b)
  count += keyedDiffCount(intent.customize_allowed ?? {}, baseline.customize_allowed ?? {}, (a, b) => a === b)
  count += keyedDiffCount(intent.params ?? {}, baseline.params ?? {}, sameRecordJson)
  count += keyedDiffCount(intent.sites ?? {}, baseline.sites ?? {}, sameRecordJson)
  return count
}

/** 意图深拷贝（本地可编辑副本的建立与放弃恢复共用）。 */
export const cloneIntent = (intent: SecurityScenarioIntent): SecurityScenarioIntent => JSON.parse(JSON.stringify(intent)) as SecurityScenarioIntent

// ---- 卡片配置摘要（DS-SN-2 修订）----
//
// 词汇层纯函数：从场景 params 与当前强度档生成一行「标签 值」段（「 · 」连接）。
// 阈值只以摘要形式出现在这一行；没有可显示项返回空串（卡片不渲染该行）。

export interface ScenarioSummaryLevel {
  autoban_enabled?: boolean
  autoban_profile?: string
  waf_anomaly_threshold?: number
  login_failures?: number
}

const summaryText = (key: string, params?: Record<string, unknown>): string => tSafe(`${NS}.summary.${key}`, params ?? {})

/** 摘要段计算（导出便于逐段钉测；段序 = 通用参数段 → 地域段 → 强度段）。 */
export const scenarioConfigSummaryParts = (key: string, params: Record<string, unknown> | undefined, level: ScenarioSummaryLevel | undefined): string[] => {
  const p = params ?? {}
  const parts: string[] = []
  const countOf = (name: string): number => (Array.isArray(p[name]) ? p[name].length : 0)
  const action = p.trigger_action
  if (typeof action === 'string' && action !== '') parts.push(`${summaryText('triggerAction')} ${scenarioWord(`${NS}.settings.action.${action}`, action)}`)
  const entries = countOf('entries')
  if (entries > 0) parts.push(summaryText('rateEntries', { n: entries }))
  const windowSec = p.window_sec
  const maxRequests = p.max_requests
  if (typeof windowSec === 'number' && typeof maxRequests === 'number') parts.push(summaryText('rateWindow', { window: windowSec, count: maxRequests }))
  const loginPaths = countOf('login_paths')
  if (loginPaths > 0) parts.push(summaryText('paths', { n: loginPaths }))
  const exemptPaths = countOf('exempt_paths')
  if (exemptPaths > 0) parts.push(summaryText('exemptPaths', { n: exemptPaths }))
  const codes = countOf('status_codes')
  if (codes > 0) parts.push(summaryText('codes', { n: codes }))
  const extensions = countOf('protected_extensions')
  if (extensions > 0) parts.push(summaryText('types', { n: extensions }))
  const origins = countOf('allowed_origins')
  if (origins > 0) parts.push(summaryText('origins', { n: origins }))
  const methods = countOf('methods')
  if (methods > 0) parts.push(summaryText('methods', { n: methods }))
  if (p.crawler_exempt === true) {
    const engines = countOf('crawler_engines')
    parts.push(engines === 0 ? summaryText('crawlerAll') : summaryText('crawlerEngines', { n: engines }))
  }
  const refs = countOf('trust_list_refs')
  if (refs > 0) parts.push(summaryText('refs', { n: refs }))
  const quota = p.max_active
  if (typeof quota === 'number') parts.push(summaryText('quota', { n: quota }))
  const queue = p.capacity
  if (typeof queue === 'number') parts.push(summaryText('queue', { n: queue }))
  // 地域段：模式 + 地区数（DS-SN-14 摘要短文案，控件词条在设置弹框）。
  const regions = countOf('regions')
  if (regions > 0 || p.geo_mode === 'allow' || p.geo_mode === 'deny') {
    const modeText = p.geo_mode === 'allow' ? summaryText('geoAllow') : summaryText('geoDeny')
    const seg = regions > 0 ? `${modeText} · ${summaryText('regions', { n: regions })}` : modeText
    parts.push(seg)
  }
  // 强度段：只取与该场景直接对应的阈值（来自当前档，DS-SN-2 修订）。
  if (key === 'webAttack' && typeof level?.waf_anomaly_threshold === 'number') parts.push(summaryText('threshold', { v: level.waf_anomaly_threshold }))
  if (key === 'loginProtect' && typeof level?.login_failures === 'number') parts.push(summaryText('thresholdTimes', { v: level.login_failures }))
  if (key === 'autoban') parts.push(autobanProfileLabel(level?.autoban_enabled === true, String(level?.autoban_profile ?? '')))
  return parts
}

/** 卡片摘要整行（无段 = 空串，卡片不渲染）。 */
export const scenarioConfigSummary = (key: string, params: Record<string, unknown> | undefined, level: ScenarioSummaryLevel | undefined): string =>
  scenarioConfigSummaryParts(key, params, level).join(' · ')

// ---- 场景关联规则（DS-SN-10）----
//
// 场景是主线，规则挂在场景下面。存储语义是「只记关掉的」：attack_types 记仍启用的
// 攻击类型（缺省或空 = 全部启用，与后端 scenarioDisabledAttackTypeGroups 同口径），
// excluded_rule_ids 记被单条排除的规则 ID（缺省 = 无排除）。未出现在任何关闭清单里的
// 组与规则自动视为选中——规则库升级新增的条目不需要迁移就是选中的。

/** 带「规则」入口与场景规则弹框的场景（DS-SN-10）：模板真的消费规则选择的场景。
 * 目前只有 Web 攻击防护。信息防泄漏的响应方向 WAF 是整组生效（模板不消费按组/按条
 * 选择），自定义规则类场景（敏感文件防护、管理后台保护、站点规则）每条内嵌规则有
 * 自己的启用开关——这些都不给入口，免得「看起来能选、应用后不生效」。 */
export const SCENARIO_RULE_LIBRARY_SCENARIOS: readonly string[] = ['webAttack']

/** 规则索引条目里选择计算用到的字段：规则 ID 与所属规则组分类。规则索引单例的
 * 选项视图（useCrsRuleIndex().options）与接口原始条目都满足这个形状。 */
export interface ScenarioRuleIndexEntry {
  readonly id: string
  readonly category: string
}

/** 场景规则设置项（intent.params[场景键] 里与规则选择相关的两个键）。 */
export interface ScenarioRuleParams {
  /** 仍启用的攻击类型稳定码（= 规则组分类）；缺省或空 = 全部启用 */
  attack_types?: string[]
  /** 被单条排除的规则 ID */
  excluded_rule_ids?: string[]
}

export interface ScenarioRuleSelection {
  groups: { total: number; enabled: string[]; disabled: string[] }
  rules: { total: number; enabledCount: number; excluded: string[] }
}

/** 可评估规则：初始化规则（901xxx）不计入组数与条数（后端硬拒排除，也不是评估规则）。 */
const evaluableRules = (index: readonly ScenarioRuleIndexEntry[]): ScenarioRuleIndexEntry[] => index.filter((rule) => !isInitRuleId(rule.id))

/**
 * 解析规则选择（纯函数）。params 里未登记的键忽略；index 为空时各组各条为 0。
 * 组的归属取规则的 category（与攻击类型稳定码同一词表）；不在攻击类型词表里的
 * category（例如初始化、评估类）不计入组数。
 */
export const scenarioRuleSelection = (params: ScenarioRuleParams, index: readonly ScenarioRuleIndexEntry[]): ScenarioRuleSelection => {
  const rules = evaluableRules(index)
  const attackTypes = params.attack_types ?? []
  const excluded = new Set(params.excluded_rule_ids ?? [])
  const enabledTypes = new Set(attackTypes)
  const enabled: string[] = []
  const disabled: string[] = []
  let enabledCount = 0
  for (const code of SCENARIO_ATTACK_TYPE_CODES) {
    const groupRules = rules.filter((rule) => rule.category === code)
    if (groupRules.length === 0) continue
    const on = attackTypes.length === 0 || enabledTypes.has(code)
    ;(on ? enabled : disabled).push(code)
    if (on) enabledCount += groupRules.filter((rule) => !excluded.has(rule.id)).length
  }
  return {
    groups: { total: enabled.length + disabled.length, enabled, disabled },
    rules: { total: rules.length, enabledCount, excluded: [...excluded] },
  }
}

/** 卡片摘要「规则 N 组 · N 条」的数字（DS-SN-10）：整组关掉的不计组，单条排除的不计条。 */
export const scenarioRulesSummary = (params: ScenarioRuleParams | undefined, index: readonly ScenarioRuleIndexEntry[]): { groups: number; rules: number } => {
  const sel = scenarioRuleSelection(params ?? {}, index)
  return { groups: sel.groups.enabled.length, rules: sel.rules.enabledCount }
}

/** 排除清单加入规则 ID：去空白、丢弃空项与初始化规则、去重、保持首次出现顺序。 */
export const addScenarioExcludedRuleIds = (current: readonly string[], additions: readonly string[]): string[] => {
  const out = [...current]
  for (const raw of additions) {
    const id = raw.trim()
    if (id === '' || isInitRuleId(id) || out.includes(id)) continue
    out.push(id)
  }
  return out
}

/** 排除清单移除一个规则 ID；不存在时原样返回。 */
export const removeScenarioExcludedRuleId = (current: readonly string[], id: string): string[] => current.filter((v) => v !== id)

// ---- 站点适配表的筛选（DS-SN-12）----
//
// 筛选只影响显示，不改意图：按站点名或域名（不分大小写）、协议（all / http / tcp）、
// 是否未参与（excludedKeys = intent.scope.excluded）。

export interface ScenarioSiteFilterLike {
  caddy_id: string
  name: string
  domain: string
  protocol: string
}

export const filterScenarioSites = <T extends ScenarioSiteFilterLike>(
  sites: readonly T[],
  search: string,
  protocol: string,
  onlyExcluded: boolean,
  excludedKeys: readonly string[],
): T[] => {
  const q = search.trim().toLowerCase()
  const excluded = new Set(excludedKeys)
  return sites.filter((site) => {
    if (protocol !== 'all' && site.protocol !== protocol) return false
    if (onlyExcluded && !excluded.has(site.caddy_id)) return false
    if (q !== '' && !site.name.toLowerCase().includes(q) && !site.domain.toLowerCase().includes(q)) return false
    return true
  })
}

// ---- 站点级配置（DS-SN-13）----
//
// 继承全局、可覆盖开关：intent.sites[站点] = { scale?, enabled? }。enabled 只记与全局
// 不同的项（不写 = 跟随全局）；选回「跟随全局」即删除该键。弹框里只出现开关，不出现参数。

/** intent.sites[站点] 的条目形状（与后端 scenarioSiteParams 同形）。 */
export interface ScenarioSiteIntent {
  scale?: string
  enabled?: Record<string, boolean>
}

export type ScenarioSiteOverrideChoice = 'follow' | 'on' | 'off'

/** 该站点某个场景的覆盖状态；无记录 = 跟随全局。 */
export const scenarioSiteOverrideState = (site: ScenarioSiteIntent, scenarioKey: string): ScenarioSiteOverrideChoice => {
  const v = site.enabled?.[scenarioKey]
  return v === undefined ? 'follow' : v ? 'on' : 'off'
}

/** 返回新的站点条目（不改入参）：设置某场景的覆盖；follow = 删除该键，无剩余覆盖时不留 enabled。 */
export const setScenarioSiteOverride = (site: ScenarioSiteIntent, scenarioKey: string, choice: ScenarioSiteOverrideChoice): ScenarioSiteIntent => {
  const enabled: Record<string, boolean> = { ...(site.enabled ?? {}) }
  if (choice === 'follow') delete enabled[scenarioKey]
  else enabled[scenarioKey] = choice === 'on'
  const next: ScenarioSiteIntent = { ...site }
  if (Object.keys(enabled).length === 0) delete next.enabled
  else next.enabled = enabled
  return next
}

/** 覆盖的场景键（按对象键序）。 */
export const siteOverrideKeys = (site: ScenarioSiteIntent): string[] => Object.keys(site.enabled ?? {})

/** 该站点是否有任何覆盖。 */
export const siteHasOverride = (site: ScenarioSiteIntent): boolean => siteOverrideKeys(site).length > 0

/** 目录里与站点级配置有关的三个事实（与后端目录同源）：有卡片的场景、是否支持 TCP。
 * 自动封禁是全局配置（没有站点绑定），不进站点级弹框。 */
export const SCENARIO_CATALOG_PROPS: readonly { key: string; has_card: boolean; supports_tcp: boolean }[] = [
  { key: 'webAttack', has_card: true, supports_tcp: false },
  { key: 'dataLeak', has_card: true, supports_tcp: false },
  { key: 'responseHeaders', has_card: true, supports_tcp: false },
  { key: 'sensitiveFiles', has_card: true, supports_tcp: false },
  { key: 'hotlink', has_card: true, supports_tcp: false },
  { key: 'csrf', has_card: true, supports_tcp: false },
  { key: 'falsePositive', has_card: true, supports_tcp: false },
  { key: 'cc', has_card: true, supports_tcp: false },
  { key: 'pathRateLimit', has_card: true, supports_tcp: false },
  { key: 'loginProtect', has_card: true, supports_tcp: false },
  { key: 'errorRateLimit', has_card: true, supports_tcp: false },
  { key: 'waitingRoom', has_card: true, supports_tcp: false },
  { key: 'autoban', has_card: true, supports_tcp: true },
  { key: 'threatIntel', has_card: true, supports_tcp: true },
  { key: 'geo', has_card: true, supports_tcp: true },
  { key: 'trustSources', has_card: true, supports_tcp: true },
  { key: 'adminProtect', has_card: true, supports_tcp: false },
  { key: 'virtualPatch', has_card: true, supports_tcp: false },
]

/** 弹框行：该站点支持的每个场景一行（TCP 站点不列内容防护类）；has_card=false 的场景不列。 */
export interface ScenarioSiteConfigRow {
  key: string
  supported: boolean
  choice: ScenarioSiteOverrideChoice
}

export const scenarioSiteConfigRows = (
  catalog: readonly { key: string; has_card: boolean; supports_tcp: boolean }[],
  site: { protocol: string },
  siteIntent: ScenarioSiteIntent,
): ScenarioSiteConfigRow[] =>
  catalog
    .filter((entry) => entry.has_card && (site.protocol !== 'tcp' || entry.supports_tcp))
    .map((entry) => ({ key: entry.key, supported: true, choice: scenarioSiteOverrideState(siteIntent, entry.key) }))

/** 零值意图（internal/models DefaultSecurityScenarioIntent 同形）：标准强度、
 * 拦截模式、全站范围，集合为空。首屏数据未返回时页面以它承载骨架。 */
export const emptyScenarioIntent = (): SecurityScenarioIntent => ({
  strength: 'standard',
  strength_overrides: {},
  mode: 'blocking',
  mode_overrides: {},
  scope: { all: true, excluded: [] },
  enabled: {},
  customize_allowed: {},
  params: {},
  sites: {},
})

// —— 虚拟补丁场景（DS-SN-15）：一张卡片管理全部已安装的 Lazy 规则库 ——
// 规则分两类，由所属的库决定：普通 WAF 规则在「商业 WAF 规则集」，虚拟补丁在
// 「虚拟补丁库」；不另设类型字段。只记关掉的（空 = 全选），与 Web 攻击防护的规则
// 选择同一存储口径。

export const SCENARIO_RULE_PACK_SCENARIO = 'virtualPatch' as const

/** 弹框里库的顺序：虚拟补丁库在前，其余按目录顺序。 */
export const SCENARIO_RULE_PACK_ORDER: readonly string[] = ['pack-cve-virtual-patches', 'pack-commercial-crs-pro']

export interface ScenarioRulePackRuleLike {
  rule_id: string
  name_zh: string
  name_en: string
  severity: string
  cve_ids: readonly string[]
  status?: string
}

export interface ScenarioRulePackLike {
  pack_id: string
  name_zh: string
  name_en: string
  version?: string
  rule_count?: number
  rules: readonly ScenarioRulePackRuleLike[]
}

/** 虚拟补丁场景的参数：只记关掉的。 */
export interface ScenarioRulePackParams {
  disabled_packs: string[]
  excluded_rules: Record<string, string[]>
}

export interface ScenarioRulePackEntry {
  pack: ScenarioRulePackLike
  enabled: boolean
  excludedRuleIds: string[]
  rules: readonly ScenarioRulePackRuleLike[]
}

export interface ScenarioRulePackSelection {
  packs: ScenarioRulePackEntry[]
}

const emptyRulePackParams = (): ScenarioRulePackParams => ({ disabled_packs: [], excluded_rules: {} })

/** 从意图参数解出「关掉的」清单；缺键或畸形按零值（全选）处理。 */
export const scenarioRulePackParams = (raw: unknown): ScenarioRulePackParams => {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return emptyRulePackParams()
  const r = raw as Record<string, unknown>
  const disabled = Array.isArray(r.disabled_packs) ? r.disabled_packs.filter((v): v is string => typeof v === 'string') : []
  const excluded: Record<string, string[]> = {}
  if (r.excluded_rules && typeof r.excluded_rules === 'object' && !Array.isArray(r.excluded_rules)) {
    for (const [packId, ids] of Object.entries(r.excluded_rules as Record<string, unknown>)) {
      if (Array.isArray(ids)) excluded[packId] = ids.filter((v): v is string => typeof v === 'string')
    }
  }
  return { disabled_packs: disabled, excluded_rules: excluded }
}

/** 把已安装的库目录与「关掉的」清单合成弹框的工作副本；虚拟补丁库在前。 */
export const scenarioRulePackSelection = (raw: unknown, catalog: readonly ScenarioRulePackLike[]): ScenarioRulePackSelection => {
  const params = scenarioRulePackParams(raw)
  const disabled = new Set(params.disabled_packs)
  const ordered = [...catalog].sort((a, b) => {
    const ia = SCENARIO_RULE_PACK_ORDER.indexOf(a.pack_id)
    const ib = SCENARIO_RULE_PACK_ORDER.indexOf(b.pack_id)
    return (ia < 0 ? SCENARIO_RULE_PACK_ORDER.length : ia) - (ib < 0 ? SCENARIO_RULE_PACK_ORDER.length : ib)
  })
  return {
    packs: ordered.map((pack) => {
      const excluded = new Set(params.excluded_rules[pack.pack_id] ?? [])
      return {
        pack,
        enabled: !disabled.has(pack.pack_id),
        excludedRuleIds: [...excluded],
        rules: pack.rules,
      }
    }),
  }
}

/** 从工作副本回写「关掉的」清单（只记关掉的：全选时为空）。 */
export const scenarioRulePackParamsFromSelection = (sel: ScenarioRulePackSelection): ScenarioRulePackParams => {
  const params = emptyRulePackParams()
  for (const entry of sel.packs) {
    if (!entry.enabled) {
      params.disabled_packs.push(entry.pack.pack_id)
      continue
    }
    if (entry.excludedRuleIds.length > 0) params.excluded_rules[entry.pack.pack_id] = [...entry.excludedRuleIds]
  }
  return params
}

/** 卡片摘要：{ 总数, 启用数 }；没有安装任何库时返回 null（界面显示需要专业版）。 */
export const scenarioRulePackSummary = (
  raw: unknown,
  catalog: readonly ScenarioRulePackLike[],
): { total: number; enabled: number } | null => {
  if (catalog.length === 0) return null
  const sel = scenarioRulePackSelection(raw, catalog)
  let total = 0
  let enabled = 0
  for (const entry of sel.packs) {
    total += entry.rules.length
    if (entry.enabled) enabled += entry.rules.length - new Set(entry.excludedRuleIds).size
  }
  return { total, enabled }
}
