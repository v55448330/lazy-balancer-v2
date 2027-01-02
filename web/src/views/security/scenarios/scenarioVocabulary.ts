// 场景防护页面词汇与意图工具（DS-SN-2…9）。
//
// 后端只下发语言无关的稳定键（场景键 / 页签键 / 设置项键 / 动作码 / 原因码 /
// 强度与规模档键），展示文案归前端词条；词表读取一律过 hasOwn（I18N §2.1，
// 原型键不命中），未知标识回落显示标识本身并 console.warn（fail-visible，
// DS-SN-9 / I18N §2.2）。场景名单源 = 策略页已建的
// app.security.policies.managed.scenario.*（16 键，zh/en 成对）。

import { ccPageCompatible } from '../../../utils/policyPayload.ts'
import { builtinBlockPageLabel } from '../../../utils/builtinBlockPages.ts'
import { tSafe } from '../../../i18n/tSafe.ts'
import { isInitRuleId } from '../../../utils/crsGroups.ts'
import type { SecurityScenarioIntent, SecurityScenarioScaleEffective, SecurityScenarioStrengthLevel, ScenarioThreatListOption } from '../../../api/securityScenarios.ts'
import { autobanDurationLabel } from '../../../utils/autobanStatus.ts'
import { hasOwn } from '../../../utils/hasOwn.ts'
import { OVERSEAS_SENTINEL } from '../../../utils/geoRegions.ts'

/** 视图强度条目别名（档位参数块入参；字段见 api 层定义）。 */
export type ScenarioStrengthLevelItem = SecurityScenarioStrengthLevel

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


/** 规模档名（personal/business/heavy/api）。 */
export const scenarioScaleLabel = (scale: string): string => scenarioWord(`${NS}.scale.${scale}`, scale)

/** 规模档生效参数行（设置弹框「档位参数」块用）：label = 规模档名，text = 该档
 * 在本场景生效强度下的推荐值串。值直取后端 scenarios[].scale_effective（与模板
 * 同一缩放函数产出），前端只拼文案不算数。 */
export interface ScenarioScaleEffectiveRow {
  scaleKey: string
  labelKey: string
  text: string
}

/** 视图 scales[] 条目里本函数消费的子集（键序与 scale_effective[] 一致）。 */
export interface ScenarioScaleKeyItem {
  key: string
}

/** 视图 scenarios[].scale_effective[] 条目（复用 api 层声明，字段单源）。 */
export type ScenarioScaleEffectiveItem = SecurityScenarioScaleEffective

/**
 * 按规模档产出 CC 的生效参数行：每档一行「规模名」+「速率 / 窗口 / 4xx 比例 /
 * 4xx 次数 / UA 次数」。scales 与 effective 必须等长且非空，否则零行（后端缺档
 * 时不渲染 undefined）；不消费规模档的场景 effective 为空即零行。
 */
export const scenarioScaleEffectiveRows = (
  scales: ReadonlyArray<ScenarioScaleKeyItem>,
  effective: ReadonlyArray<ScenarioScaleEffectiveItem>,
  /** 改档中的显示层预览倍率（新档倍率 ÷ 已存档倍率）；缺省 = 不预览。 */
  preview?: { cc: number; wait: number } | null,
  /** 场景键：等待室显示自己的名额 / 队列 / 时限；其余（CC）显示速率 / 窗口 / 4xx / UA。 */
  scenarioKey: string = 'cc',
): ScenarioScaleEffectiveRow[] => {
  if (effective.length === 0 || scales.length !== effective.length) return []
  const lp = `${NS}.settings.levelParam`
  const scaleValue = (value: number, ratio: number | undefined): number =>
    ratio === undefined || ratio === 1 ? value : Math.max(1, Math.ceil(value * ratio))
  // 4xx 比例 / 4xx 次数为 0 = 不按该项判定（治理缺省即 0），显示「不限」而不是 0。
  const unlimited = scenarioWord(`${lp}.unlimited`, 'unlimited')
  return scales.map((scale, index) => {
    const item = effective[index]
    const word = (suffix: string): string => scenarioWord(`${lp}.${suffix}`, suffix)
    // 排队等待室写入的是名额 / 队列 / 排队时限三列，不是 CC 的速率判定——行里只显示它真正决定的值。
    if (scenarioKey === 'waitingRoom') {
      return { scaleKey: scale.key, labelKey: `${NS}.scale.${scale.key}`, text: [
        `${word('maxActive')} ${scaleValue(item.max_active, preview?.wait)}`,
        `${word('queueCapacity')} ${item.queue_capacity > 0 ? item.queue_capacity : unlimited}`,
        `${word('queueTtl')} ${item.queue_ttl_minutes > 0 ? item.queue_ttl_minutes : unlimited}`,
      ].join(' · ') }
    }
    const text = [
      `${word('rpsLimit')} ${scaleValue(item.rps_limit, preview?.cc)}`,
      `${word('windowSec')} ${item.window}`,
      `${word('ratio4xx')} ${item.ratio_4xx > 0 ? `${item.ratio_4xx}%` : unlimited}`,
      `${word('count4xx')} ${item.count_4xx > 0 ? item.count_4xx : unlimited}`,
      `${word('uaThreshold')} ${item.ua_threshold}`,
    ].join(' · ')
    return { scaleKey: scale.key, labelKey: `${NS}.scale.${scale.key}`, text }
  })
}

/** 视图 notices / conflicts 条目。 */
export interface ScenarioNoticeItem {
  code: string
  scenario: string
  site_id: number
  policy_id: number
  detail?: string
}

/** 预览 / 结果清单的「需要注意」行：unsupported_site 按站点聚合，其它 notice 原样。 */
export interface ScenarioNoticeRow extends ScenarioNoticeItem {
  /** 聚合行里该站点不支持的的场景键（仅 unsupported_site 聚合行非空）。 */
  scenarios: string[]
}

/**
 * 聚合 unsupported_site：一个 TCP 站点对 10 个 HTTP 类场景会产生 10 条「站点不支持」，
 * 按站点收成一行并带场景清单。其它 notice 不聚合、顺序不变；首次出现位置即聚合行位置。
 */
export const scenarioGroupNotices = (notices: ReadonlyArray<ScenarioNoticeItem>): ScenarioNoticeRow[] => {
  const out: ScenarioNoticeRow[] = []
  const grouped = new Map<number, ScenarioNoticeRow>()
  for (const n of notices) {
    if (n.code !== 'unsupported_site') {
      out.push({ ...n, scenarios: [] })
      continue
    }
    const existing = grouped.get(n.site_id)
    if (existing) {
      if (!existing.scenarios.includes(n.scenario)) existing.scenarios.push(n.scenario)
      continue
    }
    const row: ScenarioNoticeRow = { ...n, scenarios: [n.scenario] }
    grouped.set(n.site_id, row)
    out.push(row)
  }
  return out
}

/** 站点类型三选一（响应安全头）：决定内容安全策略模板。键 = 后端 site_type 取值。 */
export const SCENARIO_SITE_TYPES: readonly string[] = ['general', 'static', 'api']

/** 站点类型名（general / static / api）。 */
export const scenarioSiteTypeLabel = (siteType: string): string => scenarioWord(`${NS}.siteType.${siteType}`, siteType)

/** 站点类型选项（下拉 / 单选用）。 */
export const scenarioSiteTypeOptions = SCENARIO_SITE_TYPES.map((key) => ({ value: key, label: scenarioSiteTypeLabel(key) }))

/** 视图 scenarios[].headers_effective 条目。 */
export interface ScenarioHeadersEffectiveItem {
  hsts_enabled: boolean
  hsts_max_age: number
  csp_mode: string
  csp_template: string
  frame_ancestors: string
  hide_server_tokens?: boolean
}

/**
 * 响应安全头「生效参数」行：每行 [词条键, 已本地化的值]，值直取后端
 * headers_effective（档位 → HSTS / CSP 的映射只在后端）。HSTS 有效期按天显示。
 */
export const scenarioHeadersEffectiveRows = (item: ScenarioHeadersEffectiveItem): Array<[string, string]> => {
  const lp = `${NS}.settings.levelParam`
  const word = (suffix: string): string => scenarioWord(`${lp}.${suffix}`, suffix)
  const day = Math.round(item.hsts_max_age / 86400)
  const hsts = item.hsts_enabled
    ? scenarioWord(`${lp}.hstsDays`, `###`).replace('###', String(day))
    : scenarioWord(`${lp}.off`, 'off')
  const cspMode = item.csp_mode === 'off' ? scenarioWord(`${lp}.off`, 'off') : scenarioWord(`${NS}.headersMode.${item.csp_mode}`, item.csp_mode)
  const csp = item.csp_mode === 'off' ? cspMode : `${scenarioWord(`${NS}.siteType.${item.csp_template === 'custom' ? 'general' : item.csp_template}`, item.csp_template)} · ${cspMode}`
  return [
    [word('hsts'), hsts],
    [word('csp'), csp],
    [word('frameAncestors'), scenarioWord(`${NS}.frameAncestors.${item.frame_ancestors}`, item.frame_ancestors)],
  ]
}

/** 处置模式两段（internal/models SecurityScenarioModeBlocking + 既有 detection；
 * 不新增取值）。 */
export const SCENARIO_MODES: readonly string[] = ['blocking', 'detection']

/** 模式名（blocking=拦截 / detection=仅观察）。 */
export const scenarioModeLabel = (mode: string): string => scenarioWord(`${NS}.mode.${mode}`, mode)

/** 场景生效档位 = 每场景覆盖 ?? 全局模式（DS-SN-2 修订）。 */
export const scenarioEffectiveMode = (mode: string, overrides: Record<string, string> | undefined, key: string): string =>
  overrides?.[key] ?? mode

/** 写某场景的档位覆盖；返回新对象（不改入参）。 */
export const setScenarioModeOverride = (overrides: Record<string, string> | undefined, key: string, mode: string, globalMode: string): Record<string, string> => {
  const next = { ...(overrides ?? {}) }
  // 与全局一致即删键：改回原值不产生伪待应用。
  if (mode === globalMode) delete next[key]
  else next[key] = mode
  return next
}

// ---- 每场景强度档（契约 2026-12-28）----
// 「哪些场景带档位 / 处置」不再在前端维护名单：读后端目录条目的能力标志
// has_strength / has_mode / has_trigger_action（单一事实源）。前端名单曾与
// 模板真实消费面漂移（把不消费档位的场景也列进去）。

/** 五档稳定键（internal/services scenarioStrengthLevels 同序）。 */
export const SCENARIO_STRENGTH_LEVELS: readonly string[] = ['relaxed', 'lenient', 'standard', 'strict', 'tightest']

/** 场景生效强度档 = 每场景覆盖 ?? 全局。 */
export const scenarioEffectiveLevel = (strength: string, overrides: Record<string, string> | undefined, key: string): string =>
  overrides?.[key] || strength || 'standard'

/** 写某场景的强度档覆盖；返回新对象（不改入参）。 */
export const setScenarioLevelOverride = (overrides: Record<string, string> | undefined, key: string, level: string): Record<string, string> =>
  ({ ...(overrides ?? {}), [key]: level })

/** CC 人机验证方式（challenge 子参数；与安全策略页同枚举）。 */
export const SCENARIO_HUMAN_VERIFY_TYPES: readonly string[] = ['slider', 'js']

/** 档位参数行：当前档实际改变的配置（配置弹框只读展示）。 */
export interface ScenarioLevelParamRow {
  labelKey: string
  text: string
}

const REQUEST_GROUP_LABEL_KEYS: Record<string, string> = {
  injection_rce: 'app.security.scenarios.settings.levelParam.groupsInjectionRce',
  plus_protocol: 'app.security.scenarios.settings.levelParam.groupsPlusProtocol',
  all: 'app.security.scenarios.settings.levelParam.groupsAll',
}

/** 各场景档位参数行（labelKey=词条键；text=已本地化的当前值）。 */
export const scenarioLevelParamRows = (key: string, item: ScenarioStrengthLevelItem): ScenarioLevelParamRow[] => {
  const lp = 'app.security.scenarios.settings.levelParam'
  switch (key) {
    case 'webAttack':
    case 'dataLeak':
      return [
        { labelKey: `${lp}.wafThreshold`, text: String(item.waf_anomaly_threshold) },
        { labelKey: `${lp}.requestGroups`, text: scenarioWord(hasOwn(REQUEST_GROUP_LABEL_KEYS, item.request_groups) ? REQUEST_GROUP_LABEL_KEYS[item.request_groups] : '', item.request_groups) },
      ]
    case 'cc':
      return [
        { labelKey: `${lp}.ccMultiplier`, text: `×${item.cc_multiplier}` },
        { labelKey: `${lp}.errorRateCodes`, text: (item.error_rate_codes ?? []).join(' ') },
        { labelKey: `${lp}.errorRateCount`, text: String(item.error_rate_count ?? '') },
      ]
    case 'loginProtect':
      return [{ labelKey: `${lp}.loginFailures`, text: String(item.login_failures) }]
    case 'waitingRoom':
      return [{ labelKey: `${lp}.waitingRoomMultiplier`, text: `×${item.waiting_room_multiplier}` }]
    // 自动封禁：报该档真实改变的四项（阈值 / 封禁时长 / 升级策略 / 计数方式），
    // 取值来自后端档位表；词条复用自动封禁设置页，不另写一份。
    case 'autoban': {
      // 取值词条复用事件页/自动封禁既有单源（app.security.events.*）：时长走
      // autobanDurationLabel，升级与计数按取值映射到既有平铺键。
      const ev = 'app.security.events.'
      const cap = (v: string): string => v.charAt(0).toUpperCase() + v.slice(1)
      return [
        { labelKey: `${lp}.autobanThreshold`, text: String(item.autoban_threshold) },
        { labelKey: `${lp}.autobanDuration`, text: autobanDurationLabel(item.autoban_duration) },
        { labelKey: `${lp}.autobanEscalation`, text: scenarioWord(`${ev}escalation${cap(item.autoban_escalation)}`, item.autoban_escalation) },
        { labelKey: `${lp}.autobanCounting`, text: scenarioWord(`${ev}counting${cap(item.autoban_counting)}`, item.autoban_counting) },
      ]
    }
    default:
      return []
  }
}

/** 拦截页兼容过滤（与安全策略页 ccStage2PageOptions 同逻辑）：challenge 要
 * 人机组件页（按验证方式）、queue 要排队组件页、reject 任意页。 */
export const scenarioCCPageOptions = <T extends { id: number; content?: string }>(
  pages: ReadonlyArray<T>,
  action: string,
  humanVerifyType: string,
): T[] => pages.filter((page) => ccPageCompatible(page, action, humanVerifyType))

/** 某动作 / 验证方式要求的页面组件占位符；reject 不要求。 */
export const scenarioPageRequiredPlaceholder = (action: string, humanVerifyType: string): string => {
  if (action === 'reject') return ''
  if (action === 'queue') return '{{queue_widget}}'
  return humanVerifyType === 'js' ? '{{human_js_widget}}' : '{{human_verify_widget}}'
}

/**
 * 拦截页兼容性标注（不剔除）：每页带 compatible 与缺的组件占位符名。不兼容页在下拉里
 * 禁用并标注「需 XX 组件」，而不是静默消失——用户看得见为什么选不了。
 */
export const scenarioPageCompat = <T extends { content?: string }>(
  pages: ReadonlyArray<T>,
  action: string,
  humanVerifyType: string,
): Array<{ page: T; compatible: boolean; missing: string }> => {
  const placeholder = scenarioPageRequiredPlaceholder(action, humanVerifyType)
  return pages.map((page) => {
    const compatible = placeholder === '' || (page.content ?? '').includes(placeholder)
    // 标注用组件名（human_verify_widget），不带模板花括号。
    return { page, compatible, missing: compatible ? '' : placeholder.replace(/[{}]/g, '') }
  })
}

/** 分路径限流条目动作集合的页面过滤：reject 不约束，其余动作的组件要求取并集。 */
export const scenarioPathRatePageOptions = <T extends { id: number; content?: string }>(
  pages: ReadonlyArray<T>,
  entries: readonly { action: string }[],
): T[] => {
  const actions = [...new Set(entries.map((entry) => entry.action))].filter((action) => action !== 'reject')
  return pages.filter((page) => actions.every((action) => ccPageCompatible(page, action, 'slider')))
}

/** 内置信任名单稳定码（defaultPresetIPListKey 产出；DS-SN-18：引用名单多选要排除它自己）。 */
export const SCENARIO_TRUST_LIST_NAME_KEY = 'default_preset.trustList'
/** 场景拥有的固定名单的显示键（与后端预置身份清单同源）：信任地址 / 受信代理。 */
export const SCENARIO_OWNED_LIST_NAME_KEYS: Record<string, string> = {
  trustSources: SCENARIO_TRUST_LIST_NAME_KEY,
  trustedProxy: 'default_preset.trustedProxyList',
  threatIntel: 'default_preset.threatExtraList',
}

/** 场景条目编辑器词条前缀后缀（弹框内 `${settings}.${prefix}`）：信任地址 / 受信代理 / 威胁情报额外地址。 */
/** Lazy 名单不可用原因码（后端 ScenarioThreatListOption.reason）→ 既有原因词条键（与安全策略页同源）。 */
export const SCENARIO_LAZY_REASON_KEYS: Record<string, string> = {
  unlicensed: 'app.security.policies.lazyAddressRefs.optionUnlicensed',
  cloud_services_off: 'app.security.policies.lazyAddressRefs.optionCloudServicesOff',
  ram_disk_missing: 'app.security.policies.lazyAddressRefs.optionRamDiskMissing',
  not_installed: 'app.security.policies.lazyAddressRefs.optionNotInstalled',
}

export interface ScenarioThreatListCard {
  listId: number
  nameKey: string
  count: number
  lazy: boolean
  disabled: boolean
  reasonKey: string
}

/** 威胁情报名单卡片模型：可勾选性完全消费后端 selectable/list_id，原因码过 hasOwn 映射（原型键不穿透）。 */
export const scenarioThreatListCards = (options: readonly ScenarioThreatListOption[]): ScenarioThreatListCard[] =>
  options.map((o) => {
    const disabled = o.lazy ? !o.selectable || o.list_id <= 0 : o.list_id <= 0
    const reasonKey = o.reason === '' ? '' : hasOwn(SCENARIO_LAZY_REASON_KEYS, o.reason) ? SCENARIO_LAZY_REASON_KEYS[o.reason] : SCENARIO_LAZY_REASON_KEYS.not_installed
    return { listId: o.list_id, nameKey: o.name_key, count: o.entry_count, lazy: o.lazy, disabled, reasonKey }
  })

/** 勾选态初值/归一：参数未给（非数组）时取全部社区威胁名单 id；显式给出时只保留去重后的正整数 id。 */
export const scenarioThreatDefaultRefs = (options: readonly ScenarioThreatListOption[], raw?: unknown): number[] => {
  if (!Array.isArray(raw)) return options.filter((o) => !o.lazy && o.list_id > 0).map((o) => o.list_id)
  const seen = new Set<number>()
  const out: number[] = []
  for (const v of raw) {
    const id = typeof v === 'number' ? v : Number.NaN
    if (Number.isInteger(id) && id > 0 && !seen.has(id)) { seen.add(id); out.push(id) }
  }
  return out
}

/** 所选名单是否等于目录默认（4 个社区名单全选）——集合相等与顺序无关。 */
export const scenarioThreatSelectionIsDefault = (selected: readonly number[], options: readonly ScenarioThreatListOption[]): boolean => {
  const def = [...scenarioThreatDefaultRefs(options)].sort((a, b) => a - b)
  const cur = [...new Set(selected)].sort((a, b) => a - b)
  return cur.length === def.length && cur.every((v, i) => v === def[i])
}

/** 意图 list_refs 值：等于默认返回 null（回退=删键），否则返回所选数字 id 数组（含显式空数组）。 */
export const scenarioThreatSelectionParam = (selected: readonly number[], options: readonly ScenarioThreatListOption[]): number[] | null =>
  scenarioThreatSelectionIsDefault(selected, options) ? null : scenarioThreatDefaultRefs(options, selected)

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

/** 流量规模档位只有小型/中型/大型三档；API 属业务形态（网页 / API 接口），不作为规模档位。 */
export const SCENARIO_SCALE_KEYS: readonly string[] = ['personal', 'business', 'heavy']
/** 网页业务形态下的三档流量规模（api 是业务形态不是流量大小档，DS-SN-34）。 */
export const SCENARIO_WEB_SCALE_KEYS: readonly string[] = ['personal', 'business', 'heavy']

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
  count += keyedDiffCount(intent.level_overrides ?? {}, baseline.level_overrides ?? {}, (a, b) => a === b)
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

// 摘要用的强度行 = API 完整档位条目（可选字段，便于夹具按需构造）。与档位参数行
// 同一形状，自动封禁摘要才能与档位参数同源产出。
export type ScenarioSummaryLevel = Partial<SecurityScenarioStrengthLevel>

const summaryText = (key: string, params?: Record<string, unknown>): string => tSafe(`${NS}.summary.${key}`, params ?? {})

/** 档位行是否带齐自动封禁四值（类型守卫：收窄为完整档位行）。 */
const hasAutobanProfile = (level: ScenarioSummaryLevel | undefined): level is SecurityScenarioStrengthLevel =>
  !!level &&
  typeof level.autoban_threshold === 'number' && typeof level.autoban_duration === 'string' &&
  typeof level.autoban_escalation === 'string' && typeof level.autoban_counting === 'string'

// 与后端 autobanDurationMinutesToString 白名单一一对应（0=permanent）。
const AUTOBAN_DURATION_BY_MINUTES = new Map<number, string>([
  [0, 'permanent'], [10, '10m'], [30, '30m'], [60, '1h'], [360, '6h'], [720, '12h'], [1440, '24h'],
])

/** 摘要段计算（导出便于逐段钉测；段序 = 通用参数段 → 地域段 → 强度段）。 */
export const scenarioConfigSummaryParts = (key: string, params: Record<string, unknown> | undefined, level: ScenarioSummaryLevel | undefined, opts?: { hstsDays?: number; trustEntryCount?: number }): string[] => {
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
  // 受信代理：网段是场景拥有的名单条目（不进意图，与信任地址同形）；摘要只报模式。
  if (key === 'trustedProxy') {
    if (typeof opts?.trustEntryCount === 'number' && opts.trustEntryCount > 0) parts.push(summaryText('tpEntries', { n: opts.trustEntryCount }))
    parts.push(p.strict === true ? summaryText('tpStrict') : summaryText('tpNoStrict'))
  }
  if (key === 'trustSources' && typeof opts?.trustEntryCount === 'number') parts.push(summaryText('trustAddrCount', { n: opts.trustEntryCount }))
  if (key === 'adminProtect') {
    const addrs = countOf('allowed_addresses')
    parts.push(addrs > 0 ? summaryText('allowedAddrs', { n: addrs }) : summaryText('adminProtectBase'))
  }
  const quota = p.max_active
  if (key === 'waitingRoom' && quota === 0) parts.push(summaryText('scaleFollow'))
  else if (typeof quota === 'number') parts.push(summaryText('quota', { n: quota }))
  const queue = p.capacity
  if (!(key === 'waitingRoom' && quota === 0) && typeof queue === 'number') parts.push(summaryText('queue', { n: queue }))
  // 地域段：模式 + 地区数（DS-SN-14 摘要短文案，控件词条在设置弹框）。
  const regions = countOf('regions')
  const geoMode = typeof p.mode === 'string' && p.mode !== '' ? p.mode : p.geo_mode
  if (regions > 0 || geoMode === 'allow' || geoMode === 'deny') {
    const modeText = geoMode === 'allow' ? summaryText('geoAllow') : summaryText('geoDeny')
    const seg = regions > 0 ? `${modeText} · ${summaryText('regions', { n: regions })}` : modeText
    parts.push(seg)
  }
  // 强度段：只取与该场景直接对应的阈值（来自当前档，DS-SN-2 修订）。
  if ((key === 'webAttack' || key === 'dataLeak') && (typeof p.anomaly_threshold === 'number' || typeof level?.waf_anomaly_threshold === 'number')) parts.push(summaryText('threshold', { v: (typeof p.anomaly_threshold === 'number' ? p.anomaly_threshold : level?.waf_anomaly_threshold) as number }))
  if (key === 'loginProtect' && (typeof p.login_failures === 'number' || typeof level?.login_failures === 'number')) parts.push(summaryText('thresholdTimes', { v: (typeof p.login_failures === 'number' ? p.login_failures : level?.login_failures) as number }))
  // 名单选择（威胁情报 list_refs）、误报/敏感文件类别数、响应安全头档位推荐摘要：
  // 值来自调用方合并的「默认参数 + 现状参数 + 意图覆盖」（前端只计数/拼接，不算阈值）。
  if (key === 'threatIntel') {
    const listCount = countOf('list_refs')
    if (listCount > 0) parts.push(summaryText('threatLists', { n: listCount }))
  }
  if (key === 'falsePositive' && Array.isArray(p.categories)) {
    parts.push(summaryText('fpCats', { n: p.categories.length }))
  }
  if (key === 'sensitiveFiles' && Array.isArray(p.categories)) {
    parts.push(summaryText('sfCats', { n: p.categories.length }))
  }
  if (key === 'responseHeaders') {
    const hstsSeg = p.hsts_enabled === true ? (opts?.hstsDays ? summaryText('hstsDays', { days: opts.hstsDays }) : 'HSTS') : summaryText('hstsOff')
    const modeKey = p.csp_mode === 'enforce' || p.csp_mode === 'report-only' ? `cspMode.${p.csp_mode}` : 'cspMode.off'
    const xfo = typeof p.x_frame_options === 'string' && p.x_frame_options !== '' ? p.x_frame_options : ''
    parts.push(`${hstsSeg} · ${scenarioWord(`${NS}.settings.${modeKey}`, String(p.csp_mode ?? ''))}` + (xfo !== '' ? ` · ${xfo}` : ''))
  }
  // 自动封禁摘要与档位参数同源（同一函数产出，卡片摘要即「这一档改了什么」的紧凑形式）。
  // 自动封禁摘要与档位参数同源（同一函数产出，卡片摘要即「这一档改了什么」的紧凑形式）。
  // 类型层收窄：档位行四值齐全才产出（生产路径恒齐全；残缺行不出摘要，不靠断言掩盖）。
  if (key === 'autoban' && hasAutobanProfile(level)) {
    const minsToDur: Record<number, string> = { 0: 'permanent', 10: '10m', 30: '30m', 60: '1h', 360: '6h', 720: '12h', 1440: '24h' }
    const mins = typeof p.autoban_duration_minutes === 'number' ? p.autoban_duration_minutes : NaN
    const durKey = hasOwn(minsToDur, mins) ? minsToDur[mins] : level.autoban_duration
    const mergedLevel: ScenarioSummaryLevel = {
      ...level,
      autoban_threshold: typeof p.autoban_threshold === 'number' ? p.autoban_threshold : level.autoban_threshold,
      autoban_duration: durKey,
      autoban_escalation: typeof p.autoban_escalation === 'string' && p.autoban_escalation !== '' ? p.autoban_escalation : level.autoban_escalation,
    }
    parts.push(scenarioLevelParamRows('autoban', mergedLevel as Parameters<typeof scenarioLevelParamRows>[1]).map((row) => `${scenarioWord(row.labelKey, '')} ${row.text}`.trim()).join(' · '))
  }
  return parts
}

/** 视图 scenarios[].panel_guard 条目（管理后台保护卡并入显示的三项事实）。 */
export interface ScenarioPanelGuardItem {
  mfa_write_guard: boolean
  mfa_lockout_enabled: boolean
  admin_tls_enabled: boolean
}

/**
 * 管理后台保护卡的「配套状态」只读行：三项各一条 [词条键, 开/关]，事实直取后端 panel_guard。
 */
export const scenarioPanelGuardRows = (item: ScenarioPanelGuardItem | undefined): Array<{ label: string; on: boolean }> => {
  if (!item) return []
  return [
    { label: scenarioWord(`${NS}.panelGuard.mfaWriteGuard`, ''), on: item.mfa_write_guard === true },
    { label: scenarioWord(`${NS}.panelGuard.mfaLockout`, ''), on: item.mfa_lockout_enabled === true },
    { label: scenarioWord(`${NS}.panelGuard.adminTls`, ''), on: item.admin_tls_enabled === true },
  ]
}

/** 视图 scenarios[].block_page 条目。 */
export interface ScenarioBlockPageItem {
  id: number
  name: string
  name_key?: string
  content_type: string
  response_mode: string
}

/**
 * 卡片摘要的拦截页段：「拦截页 {名} · {自适应 | HTML | JSON}」。零值（无拦截行为 /
 * 未生效）不出段；响应方式文案走词条（auto → 自适应）。
 */
export const scenarioBlockPagePart = (item: ScenarioBlockPageItem | undefined): string => {
  if (!item || item.id === 0) return ''
  const mode = scenarioWord(`${NS}.blockMode.${item.response_mode}`, item.response_mode)
  const pageName = builtinBlockPageLabel(item, 'name', (key: string) => tSafe(key))
  return `${scenarioWord(`${NS}.summary.blockPage`, 'blockPage')} ${pageName} · ${mode}`
}

/** 卡片摘要整行（无段 = 空串，卡片不渲染）。 */
export const scenarioConfigSummary = (key: string, params: Record<string, unknown> | undefined, level: ScenarioSummaryLevel | undefined, opts?: { hstsDays?: number; trustEntryCount?: number }): string =>
  scenarioConfigSummaryParts(key, params, level, opts).join(' · ')


// ---- 场景卡原型 B：核心指标横幅 + 固定 3 行键值摘要（结构化产出，不按分隔符切分） ----
export interface ScenarioHeroModel {
  num: string
  unit: string
  caption: string
  sideValue: string
  sideLabel: string
}

export interface ScenarioCardSummaryModel {
  hero: ScenarioHeroModel
  rows: Array<{ label: string; value: string }>
}

export interface ScenarioHeroKvOpts {
  enabled?: boolean
  levelLabel?: string
  modeLabel?: string
  triggerActionLabel?: string
  blockPageName?: string
  ruleSummary?: { groups: number; rules: number }
  rulePackSummary?: { total: number; enabled: number } | null
  hstsDays?: number
  trustEntryCount?: number
  hideTokensEffective?: boolean
  scaleItem?: ScenarioScaleEffectiveItem | null
  scaleSourceText?: string
  sharedTriggerAction?: string
}

const hkText = (name: string, args?: Record<string, string | number>): string =>
  tSafe(`${NS}.card.hk.${name}`, args as Record<string, unknown> | undefined)

const labelOfSetting = (key: string): string => scenarioWord(`${NS}.settings.label.${key}`, key)

/**
 * 原型 B 卡片摘要纯函数：为每个场景产出 1 个核心指标横幅 + 恰好 3 行键值清单。
 * 所有行值均来自已合并参数（档位默认 + 现状 + 本地草稿）与真实名单/规则统计。
 */
export const scenarioHeroKvSummary = (
  key: string,
  params: Record<string, unknown> | undefined,
  level: ScenarioSummaryLevel | undefined,
  opts: ScenarioHeroKvOpts = {},
): ScenarioCardSummaryModel => {
  const p = params ?? {}
  const count = (name: string): number => (Array.isArray(p[name]) ? (p[name] as unknown[]).length : 0)
  const onOff = (b: boolean): string => scenarioWord(`${NS}.card.${b ? 'onShort' : 'offShort'}`, '')
  const code = typeof p.block_status_code === 'number' && p.block_status_code > 0 ? String(p.block_status_code) : '403'
  const page = opts.blockPageName || hkText('defaultPageName')
  const num = (v: unknown, fallback = 0): string => (typeof v === 'number' && Number.isFinite(v) ? String(v) : String(fallback))
  const hero = (numV: string, unit: string, caption: string, sideValue: string, sideLabel: string): ScenarioHeroModel =>
    ({ num: numV, unit, caption, sideValue, sideLabel })
  const pack = (h: ScenarioHeroModel, r1: [string, string], r2: [string, string], r3: [string, string], r4?: [string, string]): ScenarioCardSummaryModel => ({
    hero: h,
    rows: r4
      ? [{ label: r1[0], value: r1[1] }, { label: r2[0], value: r2[1] }, { label: r3[0], value: r3[1] }, { label: r4[0], value: r4[1] }]
      : [{ label: r1[0], value: r1[1] }, { label: r2[0], value: r2[1] }, { label: r3[0], value: r3[1] }],
  })
  const lvlLabel = opts.levelLabel || ''
  const mode = opts.modeLabel || hkText('ruleActionBlock')
  const bpLabel = labelOfSetting('block_page') || hkText('lHttpCode')

  switch (key) {
    case 'webAttack':
      return pack(
        hero(num(p.anomaly_threshold, typeof level?.waf_anomaly_threshold === 'number' ? level.waf_anomaly_threshold : 0), hkText('uThresh'), lvlLabel || (opts.enabled ? hkText('onCap') : hkText('offCap')), hkText('nRulesGroup', { g: opts.ruleSummary?.groups ?? 0, r: opts.ruleSummary?.rules ?? 0 }), hkText('lRulesScale')),
        [hkText('actionMode'), mode],
        [labelOfSetting('waf_check_response'), onOff(p.waf_check_response === true)],
        [hkText('lHttpCode'), code],
        [bpLabel, page]
      )
    case 'dataLeak': {
      const hideOn = opts.enabled === true && (opts.hideTokensEffective ?? p.hide_server_tokens === true)
      return pack(
        hero(num(p.anomaly_threshold, typeof level?.waf_anomaly_threshold === 'number' ? level.waf_anomaly_threshold : 5), hkText('uRespThresh'), opts.enabled ? hkText('onCap') : hkText('offCap'), onOff(hideOn), hkText('lHideTokens')),
        [hkText('lHttpCode'), hkText('respOnly')],
        [hkText('actionMode'), mode],
        [bpLabel, page],
        [labelOfSetting('waf_check_response'), onOff(p.waf_check_response === true)]
      )
    }
    case 'responseHeaders':
      return pack(
        hero(p.hsts_enabled === true ? num(opts.hstsDays, 180) : '—', hkText('uDaysHsts'), p.hsts_enabled === true ? lvlLabel : onOff(false), scenarioWord(`${NS}.settings.cspMode.${p.csp_mode === 'enforce' || p.csp_mode === 'report-only' ? p.csp_mode : 'off'}`, String(p.csp_mode ?? '')), hkText('lCsp')),
        ['X-Frame-Options', String(p.x_frame_options || 'SAMEORIGIN')],
        ['Referrer-Policy', String(p.referrer_policy || 'strict-origin-when-cross-origin')],
        ['X-Content-Type-Options', String(p.x_content_type_options || 'nosniff')],
        [labelOfSetting('hsts_max_age'), `${num(opts.hstsDays, 180)} ${hkText('uDaysHsts')}`]
      )
    case 'sensitiveFiles':
      return pack(
        hero(num(count('categories')), hkText('uCatsFile'), opts.enabled ? hkText('onCap') : hkText('offCap'), code, hkText('lHttpCode')),
        [hkText('actionMode'), mode],
        [hkText('lProtectedTargets'), hkText('fileTargets')],
        [bpLabel, page],
        [labelOfSetting('block_status_code'), code]
      )
    case 'hotlink': {
      const orig = count('allowed_origins')
      return pack(
        hero(num(count('protected_extensions')), hkText('uExt'), opts.enabled ? hkText('onCap') : hkText('offCap'), orig > 0 ? hkText('customOrigin', { n: orig }) : hkText('sameOrigin'), hkText('lTrustOrigin')),
        [hkText('lTrustOrigin'), orig > 0 ? hkText('customOrigin', { n: orig }) : hkText('sameOrigin')],
        [hkText('lHttpCode'), code],
        [bpLabel, page]
      )
    }
    case 'csrf':
      return pack(
        hero(num(count('methods')), hkText('uMethods'), opts.enabled ? hkText('onCap') : hkText('offCap'), hkText('sameOrigin'), hkText('lOriginCheck')),
        [hkText('lTrustOrigin'), count('allowed_origins') > 0 ? hkText('customOrigin', { n: count('allowed_origins') }) : hkText('originSameSite')],
        [hkText('lHttpCode'), code],
        [bpLabel, page]
      )
    case 'falsePositive':
      return pack(
        hero(num(count('categories')), hkText('uFpCats'), opts.enabled ? hkText('onCap') : hkText('offCap'), hkText('byRuleExclude'), hkText('lEffectWay')),
        [hkText('lEffectWay'), hkText('nCats', { n: count('categories') })],
        ['CRS', hkText('byRuleExclude')],
        [labelOfSetting('block_page'), hkText('noBlockPage')]
      )
    case 'cc': {
      const mult = typeof p.cc_multiplier === 'number' ? p.cc_multiplier : (typeof level?.cc_multiplier === 'number' ? level.cc_multiplier : 1)
      const winSec = typeof p.cc_window_sec === 'number' && p.cc_window_sec > 0 ? p.cc_window_sec : (opts.scaleItem?.window ?? 10)
      const rps = opts.scaleItem && typeof opts.scaleItem.rps_limit === 'number' ? opts.scaleItem.rps_limit : 0
      const trig = typeof p.trigger_action === 'string' && p.trigger_action ? p.trigger_action : 'challenge'
      const action = opts.triggerActionLabel || scenarioWord(`${NS}.settings.action.${trig}`, trig)
      const queueSec = typeof p.cc_queue_wait_sec === 'number' && p.cc_queue_wait_sec > 0 ? p.cc_queue_wait_sec : (opts.scaleItem?.queue_wait_sec || winSec)
      const actionDetail = trig === 'challenge'
        ? `${action} · ${scenarioWord(p.human_verify_type === 'js' ? 'app.security.policies.human.typeJs' : 'app.security.policies.human.typeSlider', p.human_verify_type === 'js' ? 'JS' : 'Slider')}`
        : trig === 'queue' ? `${action} · ${queueSec}s` : action
      const ratio = typeof p.cc_4xx_ratio === 'number' ? p.cc_4xx_ratio : (opts.scaleItem && typeof opts.scaleItem.ratio_4xx === 'number' ? opts.scaleItem.ratio_4xx : 80)
      const minReq = typeof p.cc_min_requests === 'number' ? p.cc_min_requests : (opts.scaleItem && typeof opts.scaleItem.min_requests === 'number' ? opts.scaleItem.min_requests : 20)
      const cnt = typeof p.cc_4xx_count === 'number' && p.cc_4xx_count > 0 ? p.cc_4xx_count : (opts.scaleItem && typeof opts.scaleItem.count_4xx === 'number' ? opts.scaleItem.count_4xx : 0)
      const checkText = ratio > 0
        ? hkText('ccJudgeRatioMin', { r: ratio, n: minReq })
        : cnt > 0 ? hkText('ccJudgeCountOnly', { c: cnt }) : hkText('ccJudgeMinOnly', { n: minReq })
      return pack(
        rps > 0
          ? hero(String(rps), 'RPS', action, hkText('winSecFmt', { n: winSec }), hkText('lWinSec'))
          : hero(String(mult), hkText('uMult'), action, hkText('winSecFmt', { n: winSec }), hkText('lWinSec')),
        [hkText('lRateThreshold'), `${rps} RPS · ${winSec}s`],
        [labelOfSetting('trigger_action'), actionDetail],
        [hkText('lCheckThresholds'), checkText],
        [bpLabel, page]
      )
    }
    case 'pathRateLimit':
      return pack(
        hero(num(count('entries')), hkText('uPathRules'), opts.enabled ? hkText('onCap') : hkText('offCap'), code, hkText('lHttpCode')),
        [hkText('lPathRules'), hkText('nEntries', { n: count('entries') })],
        [hkText('lBlockMode'), hkText('ruleActionLimit')],
        [bpLabel, page]
      )
    case 'loginProtect':
      return pack(
        hero(num(p.login_failures, typeof level?.login_failures === 'number' ? level.login_failures : 5), hkText('uFailTimes'), opts.enabled ? hkText('onCap') : hkText('offCap'), hkText('nEntries', { n: count('login_paths') }), hkText('lLoginPaths')),
        [labelOfSetting('login_paths'), hkText('nEntries', { n: count('login_paths') })],
        [hkText('lHttpCode'), code],
        [bpLabel, page]
      )
    case 'waitingRoom':
      return pack(
        hero(num(p.max_active), hkText('uSlots'), opts.enabled ? hkText('onCap') : hkText('offCap'), num(p.capacity), hkText('lQueueCap')),
        [labelOfSetting('max_active'), num(p.max_active)],
        [labelOfSetting('capacity'), num(p.capacity)],
        [hkText('lHttpCode'), hkText('ruleActionLimit')]
      )
    case 'autoban': {
      // 与后端 scenarioLevelParamsEffective 同口径：消费已合并档位默认与覆盖的 p
      // （autoban_duration_minutes 优先于旧 autoban_duration 字符串），不读旧 profile 档位表。
      const threshold = num(p.autoban_threshold, typeof level?.autoban_threshold === 'number' ? level.autoban_threshold : 0)
      const durMin = typeof p.autoban_duration_minutes === 'number' ? p.autoban_duration_minutes : undefined
      const durFallback = typeof p.autoban_duration === 'string' && p.autoban_duration
        ? p.autoban_duration
        : (typeof level?.autoban_duration === 'string' ? level.autoban_duration : '')
      const durationText = durMin !== undefined
        ? (AUTOBAN_DURATION_BY_MINUTES.has(durMin)
          ? autobanDurationLabel(AUTOBAN_DURATION_BY_MINUTES.get(durMin) as string)
          : tSafe(`${NS}.card.hk.winMinFmt`, { n: durMin }))
        : autobanDurationLabel(durFallback)
      const esc = typeof p.autoban_escalation === 'string' && p.autoban_escalation
        ? p.autoban_escalation
        : (typeof level?.autoban_escalation === 'string' ? level.autoban_escalation : '')
      const cap = esc.charAt(0).toUpperCase() + esc.slice(1)
      const escLabel = esc ? scenarioWord(`app.security.overview.autoban.escalation${cap}Short`, esc) : '—'
      const durLabel = labelOfSetting('autoban_duration_minutes')
      const winMin = typeof p.autoban_window_minutes === 'number' && Number.isFinite(p.autoban_window_minutes) ? p.autoban_window_minutes : 10
      return pack(
        hero(threshold, hkText('uBanHits'), opts.enabled ? hkText('onCap') : hkText('offCap'), durationText, durLabel),
        [durLabel, durationText],
        [labelOfSetting('autoban_escalation'), escLabel],
        [labelOfSetting('autoban_window_minutes'), tSafe(`${NS}.card.hk.winMinFmt`, { n: winMin })]
      )
    }
    case 'threatIntel':
      return pack(
        hero(num(count('list_refs')), hkText('uLists'), opts.enabled ? hkText('onCap') : hkText('offCap'), mode || hkText('ruleActionBlock'), hkText('lBlockMode')),
        [labelOfSetting('list_refs'), hkText('nEntries', { n: count('list_refs') })],
        [hkText('lHttpCode'), code],
        [bpLabel, page],
        [labelOfSetting('block_response_mode'), mode]
      )
    case 'geo': {
      const isAllow = p.mode === 'allow'
      const regs = count('regions')
      const hasOversea = Array.isArray(p.regions) && (p.regions as unknown[]).includes(OVERSEAS_SENTINEL)
      const crawler = p.crawler_exempt === true ? (count('crawler_engines') > 0 ? hkText('crawlerN', { n: count('crawler_engines') }) : hkText('crawlerAll')) : hkText('crawlerOff')
      return pack(
        hero(num(regs), hkText('uRegions'), hasOversea ? hkText('overseaIncluded') : hkText('countryList'), isAllow ? hkText('allowOnly') : hkText('denySelected'), hkText('lGeoMode')),
        [hkText('lGeoMode'), isAllow ? hkText('geoAllowMode') : hkText('geoDenyMode')],
        [labelOfSetting('crawler_exempt'), crawler],
        [bpLabel, page]
      )
    }
    case 'adminProtect': {
      const isOn = opts.enabled === true
      const mw = isOn && (typeof p.mfa_write_guard === 'boolean' ? p.mfa_write_guard : (opts as { panelMfaWrite?: boolean }).panelMfaWrite === true || p.mfa_write_guard !== false)
      const ml = isOn && (p.mfa_lockout_enabled === true)
      return pack(
        hero(num(count('allowed_addresses')), hkText('uAddrs'), isOn ? hkText('onCap') : hkText('offCap'), isOn ? onOff(mw) : onOff(false), hkText('lMfaWrite')),
        [hkText('allowAddrs'), hkText('nItems', { n: count('allowed_addresses') })],
        [hkText('lMfaWrite'), isOn ? onOff(mw) : onOff(false)],
        [hkText('loginLock'), isOn ? onOff(ml) : onOff(false)]
      )
    }
    case 'trustSources':
      return pack(
        hero(num(opts.trustEntryCount, count('trust_entries')), hkText('uTrust'), opts.enabled ? hkText('onCap') : hkText('offCap'), p.trust_detection === true ? hkText('logOnly') : hkText('passThrough'), hkText('lTrustAct')),
        [labelOfSetting('trust_detection'), onOff(p.trust_detection === true)],
        [hkText('lBypass'), hkText('preflightPass')],
        [hkText('actionMode'), mode || hkText('passThrough')]
      )
    case 'trustedProxy':
      return pack(
        hero(num(opts.trustEntryCount), hkText('uCidrs'), opts.enabled ? hkText('onCap') : hkText('offCap'), p.strict === false ? 'standard' : 'strict', hkText('lTpMode')),
        [labelOfSetting('tp_strict'), onOff(p.strict !== false)],
        [hkText('lDetectHeader'), Array.isArray(p.tp_headers) && p.tp_headers.length > 0 ? hkText('nHeaders', { n: p.tp_headers.length }) : hkText('defaultHeader')],
        [hkText('lChain'), hkText('preflightPass')]
      )
    case 'virtualPatch': {
      const rp = opts.rulePackSummary
      return pack(
        hero(rp ? String(rp.enabled) : '—', hkText('uRulesSel'), rp ? hkText('nItems', { n: rp.total }) : hkText('proRequired'), p.detection_only === true ? hkText('logOnly') : hkText('ruleActionBlock'), hkText('lVpMode')),
        [hkText('lPackAvail'), rp ? hkText('nRuleSel', { enabled: rp.enabled, total: rp.total }) : hkText('proRequired')],
        [hkText('lVpMode'), p.detection_only === true ? hkText('logOnly') : hkText('ruleActionBlock')],
        [bpLabel, page]
      )
    }
    default:
      return pack(
        hero('—', '', opts.enabled ? hkText('onCap') : hkText('offCap'), mode, hkText('lGeoMode')),
        [hkText('lHttpCode'), code],
        ['—', '—'],
        [bpLabel, page]
      )
  }
}

// ---- 变更概要单源（DS-SN-3 三轮 2026-12-28「全部执行」）----
// 待应用条 tooltip 与预览弹框共用同一份「改了什么」行；与卡片摘要同出词汇层，
// 杜绝三处口径漂移。
export const scenarioChangeLines = (intent: SecurityScenarioIntent, baseline: SecurityScenarioIntent): string[] => {
  const lines: string[] = []
  const keys = new Set<string>([
    ...Object.keys(intent.enabled ?? {}),
    ...Object.keys(baseline.enabled ?? {}),
    ...Object.keys(intent.mode_overrides ?? {}),
    ...Object.keys(baseline.mode_overrides ?? {}),
    ...Object.keys(intent.level_overrides ?? {}),
    ...Object.keys(baseline.level_overrides ?? {}),
    ...Object.keys(intent.customize_allowed ?? {}),
    ...Object.keys(baseline.customize_allowed ?? {}),
    ...Object.keys(intent.strength_overrides ?? {}),
    ...Object.keys(baseline.strength_overrides ?? {}),
    ...Object.keys(intent.params ?? {}),
    ...Object.keys(baseline.params ?? {}),
  ])
  const inheritText = scenarioWord(`${NS}.settings.change.inherit`, 'follow global')
  const modeLabel = scenarioWord(`${NS}.page.modeLabel`, 'mode')
  const strengthLabel = scenarioWord(`${NS}.settings.change.strength`, 'strength')
  const levelLabel = scenarioWord(`${NS}.settings.change.level`, 'level')

  for (const key of keys) {
    const parts: string[] = []
    const enabledNow = intent.enabled?.[key]
    const enabledBase = baseline.enabled?.[key]
    if (enabledNow !== enabledBase) {
      parts.push(enabledNow !== undefined
        ? scenarioWord(`app.security.scenarios.settings.change.enabled.${enabledNow ? 'on' : 'off'}`, enabledNow ? 'on' : 'off')
        : `${scenarioWord(`${NS}.settings.change.toggle`, 'toggle')} ${inheritText}`)
    }
    const modeNow = intent.mode_overrides?.[key]
    const modeBase = baseline.mode_overrides?.[key]
    if (modeNow !== modeBase) {
      parts.push(modeNow !== undefined ? `${modeLabel} ${scenarioModeLabel(modeNow)}` : `${modeLabel} ${inheritText}`)
    }
    const levelNow = intent.level_overrides?.[key]
    const levelBase = baseline.level_overrides?.[key]
    if (levelNow !== levelBase) {
      parts.push(levelNow !== undefined ? strengthLevelLabel(levelNow) : `${levelLabel} ${inheritText}`)
    }
    const strengthNow = intent.strength_overrides?.[key]
    const strengthBase = baseline.strength_overrides?.[key]
    if (strengthNow !== strengthBase) parts.push(`${strengthLabel} ${strengthNow ?? inheritText}`)
    const customizeNow = intent.customize_allowed?.[key]
    const customizeBase = baseline.customize_allowed?.[key]
    if (customizeNow !== customizeBase) {
      parts.push(`${scenarioWord(`${NS}.settings.change.customize`, 'allow customization')} ${
        customizeNow === undefined ? inheritText : scenarioWord(`${NS}.common.${customizeNow ? 'on' : 'off'}`, customizeNow ? 'on' : 'off')
      }`)
    }
    if (!sameRecordJson(intent.params?.[key], baseline.params?.[key])) {
      parts.push(scenarioWord(`${NS}.settings.change.params`, 'params'))
    }
    if (parts.length > 0) lines.push(`${scenarioNameLabel(key)}：${parts.join('、')}`)
  }

  if (intent.strength !== baseline.strength) {
    lines.push(`${strengthLabel}：${strengthLevelLabel(baseline.strength)} → ${strengthLevelLabel(intent.strength)}`)
  }
  if (intent.mode !== baseline.mode) {
    lines.push(`${modeLabel}：${scenarioModeLabel(baseline.mode)} → ${scenarioModeLabel(intent.mode)}`)
  }
  if (!sameRecordJson(intent.scope, baseline.scope)) {
    const scopeText = (s: SecurityScenarioIntent['scope'] | undefined): string => {
      if (!s) return inheritText
      const excluded = (s.excluded ?? []).join(', ')
      const baseLabel = s.all === false
        ? scenarioWord(`${NS}.settings.change.customSites`, 'selected sites')
        : scenarioWord(`${NS}.settings.change.allSites`, 'all sites')
      return `${baseLabel}${excluded ? ` · ${excluded}` : ''}`
    }
    const scopeLabel = scenarioWord(`${NS}.settings.change.scope`, 'scope')
    lines.push(`${scopeLabel}：${scopeText(baseline.scope)} → ${scopeText(intent.scope)}`)
  }
  const siteKeys = new Set([...Object.keys(intent.sites ?? {}), ...Object.keys(baseline.sites ?? {})])
  const sitesLabel = scenarioWord(`${NS}.page.sitesScope`, 'sites')
  for (const site of siteKeys) {
    const nowSite = intent.sites?.[site]
    const baseSite = baseline.sites?.[site]
    if (sameRecordJson(nowSite, baseSite)) continue
    const siteText = (s: SecurityScenarioIntent['sites'][string] | undefined): string =>
      s === undefined ? inheritText : (s.scale ? scenarioScaleLabel(s.scale) : '') || JSON.stringify(s)
    lines.push(`${sitesLabel} ${site}：${siteText(baseSite)} → ${siteText(nowSite)}`)
  }
  return lines
}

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
  /** 被关闭的额外攻击分类（固定 15 组以外的新分类；缺省空 = 参与防护） */
  excluded_categories?: string[]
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
export const scenarioRulesSummary = (
  params: ScenarioRuleParams | undefined,
  index: readonly ScenarioRuleIndexEntry[],
  levelDefaults?: Record<string, unknown>,
): { groups: number; rules: number } => {
  const p = params ?? {}
  if (!levelDefaults) {
    const sel = scenarioRuleSelection(p, index)
    return { groups: sel.groups.enabled.length, rules: sel.rules.enabledCount }
  }
  // 与后端模板同口径：显式非空 attack_types 优先，否则用当前档推荐组；excluded_categories
  // 显式给出（含空数组）优先，否则用当前档推荐排除分类。
  const pAtk = Array.isArray(p.attack_types) && p.attack_types.length > 0 ? p.attack_types : null
  const ldAtk = Array.isArray(levelDefaults.attack_types) && (levelDefaults.attack_types as unknown[]).length > 0
    ? (levelDefaults.attack_types as string[]) : null
  const fixedEnabled = new Set<string>(pAtk ?? ldAtk ?? SCENARIO_ATTACK_TYPE_CODES)
  const excludedCats = new Set<string>(
    Array.isArray((p as Record<string, unknown>).excluded_categories)
      ? ((p as Record<string, unknown>).excluded_categories as string[])
      : (Array.isArray(levelDefaults.excluded_categories) ? (levelDefaults.excluded_categories as string[]) : []),
  )
  const excludedIds = new Set(p.excluded_rule_ids ?? [])
  const rules = evaluableRules(index)
  const fixedCats = new Set<string>(SCENARIO_ATTACK_TYPE_CODES)
  const activeCats = new Set<string>()
  for (const code of fixedCats) {
    if (fixedEnabled.has(code) && rules.some((r) => r.category === code)) activeCats.add(code)
  }
  for (const rule of rules) {
    if (!fixedCats.has(rule.category) && !excludedCats.has(rule.category)) activeCats.add(rule.category)
  }
  let enabledCount = 0
  for (const rule of rules) {
    if (activeCats.has(rule.category) && !excludedIds.has(rule.id)) enabledCount += 1
  }
  return { groups: activeCats.size, rules: enabledCount }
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

/** 该站点是否有任何覆盖（手动规模或场景开关覆盖）。 */
export const siteHasOverride = (site: ScenarioSiteIntent): boolean => Boolean(site.scale) || siteOverrideKeys(site).length > 0

/** 写或清除站点规模覆盖（scale 传 undefined = 恢复自动），保留已有 enabled 覆盖；无剩余覆盖时返回 undefined。 */
export const withSiteScale = (site: ScenarioSiteIntent | undefined, scale?: string): ScenarioSiteIntent | undefined => {
  const next: ScenarioSiteIntent = { ...(site ?? {}) }
  if (scale === undefined) delete next.scale
  else next.scale = scale
  if (!next.scale && Object.keys(next.enabled ?? {}).length === 0) return undefined
  return next
}

/** 规模列显示档位：本地意图指定了手动 scale 时优先显示本地值（未应用变更立即反馈），否则用快照值。 */
export const siteDisplayScale = (intentScale: string | undefined, snapshotScale: string): string =>
  intentScale !== undefined && intentScale !== '' ? intentScale : snapshotScale

/** 规模来源标签：本地意图带 scale 即手动指定；本地无 scale（含点「恢复自动」删键后）立即显示自动估计。 */
export const siteDisplaySource = (intentScale: string | undefined, _snapshotSource: string): 'auto' | 'manual' =>
  intentScale !== undefined && intentScale !== '' ? 'manual' : 'auto'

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
  { key: 'waitingRoom', has_card: true, supports_tcp: false },
  { key: 'autoban', has_card: true, supports_tcp: true },
  { key: 'threatIntel', has_card: true, supports_tcp: true },
  { key: 'geo', has_card: true, supports_tcp: true },
  { key: 'trustSources', has_card: true, supports_tcp: true },
  { key: 'trustedProxy', has_card: true, supports_tcp: true },
  { key: 'adminProtect', has_card: true, supports_tcp: false },
  { key: 'virtualPatch', has_card: true, supports_tcp: false },
]

/** 弹框行：该站点支持的每个场景一行（TCP 站点不列内容防护类）；has_card=false 的场景不列。 */
export interface ScenarioSiteConfigRow {
  key: string
  supported: boolean
  choice: ScenarioSiteOverrideChoice
}

export const GLOBAL_ONLY_SCENARIO_KEYS: readonly string[] = ['autoban', 'trustedProxy', 'adminProtect']

export const isGlobalOnlyScenarioKey = (key: string, globalOnly?: boolean): boolean =>
  globalOnly ?? GLOBAL_ONLY_SCENARIO_KEYS.includes(key)

export const scenarioSiteConfigRows = (
  catalog: readonly { key: string; has_card: boolean; supports_tcp: boolean; global_only?: boolean }[],
  site: { protocol: string },
  siteIntent: ScenarioSiteIntent,
): ScenarioSiteConfigRow[] =>
  catalog
    .filter((entry) => entry.has_card && !isGlobalOnlyScenarioKey(entry.key, entry.global_only) && (site.protocol !== 'tcp' || entry.supports_tcp))
    .map((entry) => ({ key: entry.key, supported: true, choice: scenarioSiteOverrideState(siteIntent, entry.key) }))

/** 零值意图（internal/models DefaultSecurityScenarioIntent 同形）：标准强度、
 * 拦截模式、全站范围，集合为空。首屏数据未返回时页面以它承载骨架。 */
export const emptyScenarioIntent = (): SecurityScenarioIntent => ({
  strength: 'standard',
  strength_overrides: {},
  mode: 'blocking',
  mode_overrides: {},
  level_overrides: {},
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

/** 卡片合并标签（跟档显示档位名、偏离显示「自定义」、无档位默认不显示）。 */
export interface ScenarioNextCardTag {
  kind: 'custom' | 'level' | 'none'
  text: string
  tone: 'warning' | 'info'
}
export const scenarioNextCardTag = (state: { params_customized?: boolean } | undefined, hasStrength: boolean, level: string): ScenarioNextCardTag => {
  if (state?.params_customized === true) return { kind: 'custom', text: scenarioWord(`${NS}.card.statusCustomized`, 'Custom'), tone: 'warning' }
  if (hasStrength) return { kind: 'level', text: strengthLevelLabel(level), tone: 'info' }
  return { kind: 'none', text: '', tone: 'info' }
}

const cloneParamValue = <T>(v: T): T => (v === undefined ? v : (JSON.parse(JSON.stringify(v)) as T))

/** 参数值规范化比较键：数组元素排序（规则组、状态码等集合语义与勾选顺序无关），对象键序固定。 */
const paramCanonical = (v: unknown): string => {
  if (Array.isArray(v)) return `[${v.map(paramCanonical).sort().join(',')}]`
  if (v && typeof v === 'object') return `{${Object.keys(v as Record<string, unknown>).sort().map((k) => `${JSON.stringify(k)}:${paramCanonical((v as Record<string, unknown>)[k])}`).join(',')}}`
  return JSON.stringify(v)
}

/** 档位参数草稿初值：已存覆盖键优先，缺省取当前档推荐值。 */
export const scenarioInitialLevelParams = (
  keys: string[],
  saved: Record<string, unknown>,
  defaults: Record<string, unknown>,
): Record<string, unknown> => {
  const out: Record<string, unknown> = {}
  for (const k of keys) out[k] = cloneParamValue(hasOwn(saved, k) ? saved[k] : defaults[k])
  return out
}

/** 切档重置：只按当前档推荐值重置档位参数键，非档位业务参数不在 keys 里因此不受影响。 */
export const scenarioResetLevelParams = (keys: string[], defaults: Record<string, unknown>): Record<string, unknown> => {
  const out: Record<string, unknown> = {}
  for (const k of keys) out[k] = cloneParamValue(defaults[k])
  return out
}

/** CC 弹框 7 个准确值阈值参数键（含非档位键 cc_rps_limit）；DS-SN-39。 */
export const CC_ACCURATE_PARAM_KEYS = [
  'cc_rps_limit', 'cc_window_sec', 'cc_4xx_ratio', 'cc_4xx_count',
  'cc_min_requests', 'cc_session_anomaly', 'cc_ua_threshold',
] as const

export const isCcAccurateParamKey = (key: string): boolean =>
  (CC_ACCURATE_PARAM_KEYS as readonly string[]).includes(key)

const CC_ACCURATE_ROW_FIELD: Record<string, string> = {
  cc_rps_limit: 'rps_limit',
  cc_window_sec: 'window',
  cc_4xx_ratio: 'ratio_4xx',
  cc_4xx_count: 'count_4xx',
  cc_min_requests: 'min_requests',
  cc_session_anomaly: 'session_anomaly',
  cc_ua_threshold: 'ua_threshold',
}

/** 从后端 scale_effective 行取某 CC 阈值参数对应的后端准确值。 */
export const ccAccurateRowValue = (row: Record<string, unknown> | null | undefined, paramKey: string): unknown => {
  if (!row || !isCcAccurateParamKey(paramKey)) return undefined
  const field = hasOwn(CC_ACCURATE_ROW_FIELD, paramKey) ? CC_ACCURATE_ROW_FIELD[paramKey] : ''
  if (!field || !hasOwn(row, field)) return undefined
  return row[field]
}

/** 把当前规模行准确值回填到未手改（dirty[k] !== true）的 CC 输入草稿；同时记录无覆盖默认准确值 cleanValues。 */
export const applyCCAccurateRowToDraft = (
  row: Record<string, unknown> | null | undefined,
  dirty: Record<string, boolean>,
  draft: Record<string, unknown>,
  cleanValues: Record<string, unknown>,
): void => {
  if (!row) return
  for (const k of CC_ACCURATE_PARAM_KEYS) {
    const v = ccAccurateRowValue(row, k)
    if (v === undefined || v === null) continue
    if (dirty[k] !== true) {
      cleanValues[k] = v
      if (draft[k] !== v) draft[k] = v
    }
  }
}

/** 是否存在手改覆盖且偏离后端无覆盖默认准确值；清空 ccDirty 后立即为 false。 */
export const hasCCAccurateCustom = (
  dirty: Record<string, boolean>,
  draft: Record<string, unknown>,
  cleanValues: Record<string, unknown>,
): boolean =>
  CC_ACCURATE_PARAM_KEYS.some((k) => {
    if (dirty[k] !== true) return false
    if (!hasOwn(cleanValues, k) || cleanValues[k] === undefined) return true
    return draft[k] !== cleanValues[k]
  })

/** 保存时把输入框当前 7 个准确值整体写成显式参数（count4xx 由调用方先归一校验）。 */
export const ccAccurateCommitParams = (draft: Record<string, unknown>, count4xx: number): Record<string, unknown> => ({
  cc_rps_limit: Number(draft.cc_rps_limit),
  cc_window_sec: Number(draft.cc_window_sec),
  cc_4xx_ratio: Number(draft.cc_4xx_ratio),
  cc_4xx_count: count4xx,
  cc_min_requests: Number(draft.cc_min_requests),
  cc_session_anomaly: draft.cc_session_anomaly === true,
  cc_ua_threshold: Number(draft.cc_ua_threshold),
})

/** 档位参数提交：只写与当前档推荐值不相等的键（等于推荐值 → 不写覆盖键，自动跟档）。 */
export const scenarioCommitLevelParams = (
  keys: string[],
  draft: Record<string, unknown>,
  defaults: Record<string, unknown>,
): Record<string, unknown> => {
  const out: Record<string, unknown> = {}
  for (const k of keys) {
    const dv = draft[k]
    const def = defaults[k]
    if (dv === undefined) continue
    if (paramCanonical(dv) !== paramCanonical(def)) out[k] = cloneParamValue(dv)
  }
  return out
}

/** 规则弹框新分类：索引分类中不在固定 15 组 SCENARIO_ATTACK_TYPE_CODES 里的分类码（去重保序，忽略空值）。 */
export const scenarioExtraCategoryCodes = (categories: string[]): string[] => {
  const seen = new Set<string>(SCENARIO_ATTACK_TYPE_CODES)
  const out: string[] = []
  for (const c of categories) {
    if (typeof c !== 'string' || c === '' || seen.has(c)) continue
    seen.add(c)
    out.push(c)
  }
  return out
}

/** 规则列表过滤（按规则 ID 或显示标题包含匹配，大小写不敏感；空串返回全部）。 */
export const scenarioFilterVisibleRules = <T extends { id: string; label: string }>(rules: T[], query: string): T[] => {
  const q = query.trim().toLowerCase()
  if (q === '') return rules
  return rules.filter((r) => r.id.toLowerCase().includes(q) || r.label.toLowerCase().includes(q))
}

/** 威胁情报自定义名单合并：保留当前已选的内置威胁名单 id，用 nextCustom 替换自定义部分（正整数去重）。 */

const localCanon = (v: unknown): string => {
  if (Array.isArray(v)) return `[${v.map(localCanon).join(',')}]`
  if (v && typeof v === 'object') return `{${Object.keys(v as Record<string, unknown>).sort().map((k) => `${JSON.stringify(k)}:${localCanon((v as Record<string, unknown>)[k])}`).join(',')}}`
  return JSON.stringify(v)
}

/** 本地意图参数自定义判定（与后端 params_customized 同语义）：档位键偏离当前档推荐值或非档位业务键偏离默认即 true。 */
export const scenarioParamsCustomizedLocal = (
  params: Record<string, unknown>,
  levelDefaults: Record<string, unknown>,
  _defaultParams?: Record<string, unknown>,
  levelKeys: string[] = [],
): boolean => {
  // 仅档位参数偏离当前档推荐值判「自定义」：改拦截页/路径/名单等业务项不顶掉档位徽标，
  // 与后端 scenarioParamsCustomized 同口径。
  if (levelKeys.length === 0) return false
  return Object.keys(scenarioCommitLevelParams(levelKeys, params ?? {}, levelDefaults ?? {})).length > 0
}

/** 单站有效开关预估（与后端 scenarioSiteEnabledFor 单场景口径一致）：无覆盖跟随全局，有覆盖取覆盖。 */
export function scenarioEffectiveEnabledForSite(globalOn: boolean, override: boolean | undefined): boolean {
  return override === undefined ? globalOn : override
}
