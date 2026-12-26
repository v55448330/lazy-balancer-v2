// 安全策略保存载荷组装（单源纯函数）。
//
// 载荷组装原先内联在 SecurityPolicies.handleSave，只能靠源码文本钉；
// 字段语义（阶段外字段裁剪、引用列表随开关释放、stage0 信任恒启用、空名单保留）
// 都是后端契约，抽成纯函数后由 policyPayload.spec.ts 行为钉住。
//
// 契约要点（与 internal/models/security.go UpdateSecurityPolicyRequest 对齐）：
//  - 显式 policy_type 提交后服务端把阶段外字段归一为零值；mixed 不显式提交
//  （兼容组仅存量可编辑，省略=后端按内容推断）。
//  - ip_acl_list_refs / ip_whitelist_refs 与内联名单同口径保留（开关关闭不释放）
//    ——关闭开关只影响生效判定，再打开不丢配置；唯一释放路径=用户在引用选择器
//    里显式清空。引用保留期间该名单在列表页仍计为被引用（删除守卫按启用的策略
//    计），用户可先解除引用再删除。
//  - geoip_enabled 是编辑器本地派生开关，后端无此字段，不下发；geoip_mode 关闭时
//    提交 'off'（后端零发射）。
//  - 空名单不清空（关闭开关再打开不丢配置）。

import type { ResponseHeadersPolicyValues } from '../types/index.ts'

export interface PolicyPayloadInput {
  name: string
  description: string
  enabled: boolean
  mode: string
  anomalyThreshold: number
  ipAclEnabled: boolean
  ipAclMode: string
  ipAclList: readonly string[]
  ipAclListRefs: readonly number[]
  ipWhitelist: readonly string[]
  ipWhitelistRefs: readonly number[]
  /** 编辑器三态开关（stage0 恒启用——见 policyType 分支） */
  ipWhitelistEnabled: boolean
  crsRuleGroups: readonly string[]
  /** 已归一（去空行/去重/按 scope 剥离残留）的排除规则对象数组 */
  crsExcludedRules: readonly unknown[]
  customRuleIds: readonly number[]
  blockPageId: number
  blockStatusCode: number
  /** 拦截响应方式：auto=按请求头自动，html=仅 HTML，json=仅 JSON */
  blockResponseMode: string
  geoipCountries: readonly string[]
  geoipEnabled: boolean
  /** geoip_enabled 为真时提交的生效模式（deny/allow；'off' 归一为 deny） */
  geoipMode: string
  geoipCrawlerExempt: boolean
  geoipCrawlerEngines: readonly string[]
  wafCheckResponse: boolean
  logRequestBody: boolean
  trustDetection: boolean
  /** 编辑器类型（mixed 不显式提交） */
  policyType: string
  // —— 阶段 2 CC 防护人机验证（2026-11-12）——
  /** off/auto/force；仅 stage2/mixed 类型提交非 off 值，其余类型强制 off */
  humanVerifyMode: string
  /** slider/js */
  humanVerifyType: string
  /** 通过有效期（分钟） */
  humanVerifyTtl: number
  /** 豁免路径（前缀/通配），JSON 数组文本下发。IP 级放行唯一入口=阶段 0 信任名单 */
  humanExemptPaths: readonly string[]
  // —— 挑战页 CC 触发（同一阶段 2 CC 防护节点）——
  ccDetectEnabled: boolean
  ccRpsLimit: number
  ccRpsWindow: number
  cc4xxRatio: number
  /** 窗口最小请求数（4xx 比例与会话异常共用样本下限；缺省 20） */
  ccMinRequests?: number
  /** 窗口内 4xx 次数阈值（0=关） */
  cc4xxCount?: number
  ccSessionAnomaly: boolean
  ccSessionUaThreshold: number
  ccTriggerAction?: string
  ccQueueWaitSec?: number
  responseHeaders?: ResponseHeadersPolicyValues
}

interface PolicyPayload extends Partial<ResponseHeadersPolicyValues> {
  name: string
  description: string
  enabled: boolean
  mode: string
  anomaly_threshold: number
  ip_acl_enabled: boolean
  ip_acl_mode: string
  ip_acl_list: string
  ip_whitelist: string
  ip_whitelist_enabled: boolean
  ip_acl_list_refs: string
  ip_whitelist_refs: string
  crs_rule_groups: string
  crs_excluded_rules: string
  custom_rules: string
  block_page_id: number
  block_status_code: number
  block_response_mode: string
  geoip_countries: string
  geoip_mode: string
  geoip_crawler_exempt: boolean
  geoip_crawler_engines: string
  waf_check_response: boolean
  log_request_body: boolean
  trust_detection: boolean
  policy_type?: string
  // 人机/CC 族：仅 stage2（CC 防护）与 mixed（按内容推断）承载；stage0/1/3/4
  // 按后端归零矩阵不下发（省略=后端落零值），故为可选键。
  human_verify_mode?: string
  human_verify_type?: string
  human_verify_ttl?: number
  human_exempt_paths?: string
  // 场景防护（仅详情下发，列表摘要不带）：路径限流规则 / 等待室配置 / 内置规则集
  // 检查方向。前两者是 JSON 文本字符串（同 human_exempt_paths 契约）。
  cc_path_rules?: string
  queue_config?: string
  crs_direction?: string
  cc_detect_enabled?: boolean
  cc_rps_limit?: number
  cc_rps_window?: number
  cc_4xx_ratio?: number
  cc_min_requests?: number
  cc_4xx_count?: number
  cc_session_anomaly?: boolean
  cc_session_ua_threshold?: number
  cc_trigger_action?: string
  cc_queue_wait_sec?: number
}

/**
 * 信任名单生效判定（编辑器口径单源）：阶段 0 恒启用（名单非空即生效），其余类型
 * 按三态开关。保存载荷、向导冲突告警与阶段预览必须共用本谓词——告警/预览各自
 * 读取开关会在「新建阶段 0」时把恒启用的信任条目判成零生效（ipWhitelistEnabled
 * 初值 false 且向导内无开关控件）。
 */
export const trustEnabledForPolicyType = (policyType: string, ipWhitelistEnabled: boolean): boolean =>
  policyType === 'stage0' || ipWhitelistEnabled

export const buildPolicyPayload = (input: PolicyPayloadInput): PolicyPayload => {
  const trustEnabled = trustEnabledForPolicyType(input.policyType, input.ipWhitelistEnabled)
  // 人机/CC 族按后端归零矩阵（outOfStageZeroFamilies）裁剪：stage0/1/3 与旧编号
  // stage4（读侧已归一 stage3）该族恒落零值——前端不下发（省略=后端落零），不再
  // 提交一份后端必然丢弃的值并谎称「与后端矩阵同口径」。stage2（CC 防护）与
  // mixed（不显式提交类型、后端按内容推断、不归零）承载全字段。
  const carriesHuman = input.policyType === 'stage2' || input.policyType === 'mixed'
  // CC 防护模式归一（单源）：界面三档（关闭/始终验证/智能触发）⇒落库 human_verify_mode
  // + cc_detect_enabled 一致。消除「界面显示智能触发但 cc_detect_enabled=false→引擎
  // 检测静默失效」分叉（新建默认 auto+检测关、radio 纯展示点击已选中项不 emit）。
  const ccNorm = ccFormFromIntervention(ccInterventionFromForm({ humanVerifyMode: input.humanVerifyMode, ccDetectEnabled: input.ccDetectEnabled }))
  const humanFields = carriesHuman ? {
    human_verify_mode: ccNorm.human_verify_mode,
    human_verify_type: input.humanVerifyType,
    human_verify_ttl: input.humanVerifyTtl,
    human_exempt_paths: JSON.stringify(input.humanExemptPaths),
    cc_detect_enabled: ccNorm.cc_detect_enabled,
    cc_rps_limit: input.ccRpsLimit,
    cc_rps_window: input.ccRpsWindow,
    cc_4xx_ratio: input.cc4xxRatio,
    cc_min_requests: input.ccMinRequests ?? 20,
    cc_4xx_count: input.cc4xxCount ?? 0,
    cc_session_anomaly: input.ccSessionAnomaly,
    cc_session_ua_threshold: input.ccSessionUaThreshold,
    cc_trigger_action: input.ccTriggerAction,
    cc_queue_wait_sec: input.ccQueueWaitSec,
  } : {}
  return {
    name: input.name,
    description: input.description,
    enabled: input.enabled,
    mode: input.mode,
    anomaly_threshold: input.anomalyThreshold,
    ip_acl_enabled: input.ipAclEnabled,
    ip_acl_mode: input.ipAclMode,
    ip_acl_list: JSON.stringify(input.ipAclList),
    ip_whitelist: JSON.stringify(input.ipWhitelist),
    // 阶段 0 信任名单策略：名单非空即生效（恒启用）；其余类型按开关三态语义
    ip_whitelist_enabled: trustEnabled,
    // 引用列表与内联名单同口径保留：开关关闭只影响生效判定（后端按启用位决定
    // 是否消费），不得静默释放已配置的引用——否则「关掉开关再打开」丢配置。
    // 唯一释放路径=用户在引用选择器里显式清空（此时入参已是空数组）。
    ip_acl_list_refs: JSON.stringify(input.ipAclListRefs),
    ip_whitelist_refs: JSON.stringify(input.ipWhitelistRefs),
    crs_rule_groups: JSON.stringify(input.crsRuleGroups),
    crs_excluded_rules: JSON.stringify(input.crsExcludedRules),
    custom_rules: JSON.stringify(input.customRuleIds),
    block_page_id: input.blockPageId,
    block_status_code: input.blockStatusCode,
    block_response_mode: input.blockResponseMode,
    geoip_countries: JSON.stringify(input.geoipCountries),
    // geoip_enabled=false → 'off'（后端零发射）；开启但模式为 off 的中间态归一为 deny
    geoip_mode: input.geoipEnabled ? (input.geoipMode === 'off' ? 'deny' : input.geoipMode) : 'off',
    geoip_crawler_exempt: input.geoipEnabled && input.geoipCrawlerExempt,
    geoip_crawler_engines: JSON.stringify(input.geoipCrawlerEngines),
    waf_check_response: input.wafCheckResponse,
    log_request_body: input.logRequestBody,
    // 阶段 0：保留检测记录开关（false=直通上游零安全事件；true=事件动作=检测）
    trust_detection: input.trustDetection,
    // mixed 不允许显式提交（省略=后端按内容推断）
    policy_type: input.policyType === 'mixed' ? undefined : input.policyType,
    // 人机/CC 族：仅 stage2/mixed 承载（见上方 carriesHuman 裁剪注释）。
    ...humanFields,
    ...(input.policyType === 'response_headers' && input.responseHeaders ? input.responseHeaders : {}),
  }
}

/**
 * 爬虫豁免「空引擎」守卫。
 *
 * 后端渲染器 `crawlerEngineSelected` 对空集返回 true（空集 = 全部引擎，为兼容
 * 存量不允许改语义：internal/services/caddy.go）；而 UI 复选框「全不选」的直觉
 * 语义是「不豁免任何引擎」。两者相反——豁免开启且未勾选任何引擎时必须阻断保存，
 * 否则用户以为已收紧、实际放宽到全部 15 个引擎。
 *
 * 返回 true 表示该形态不可保存。
 */
export const crawlerExemptionNeedsEngines = (state: {
  geoipEnabled: boolean
  crawlerExempt: boolean
  engines: readonly string[]
}): boolean => state.geoipEnabled && state.crawlerExempt && state.engines.length === 0

/**
 * CC 检测开启但人机验证关闭 → 非阻断保存警告谓词。
 *
 * CC 异常检测（突刺/4xx/多UA）只在挑战页上判定攻击性行为：人机验证关闭时
 * 永不发起挑战，CC 阈值形同虚设（与 ccEnabledTip「仅在人机验证开启时生效」
 * 同口径）。保存照常放行（警告不阻断），由调用方就近提示用户。
 *
 * 入参 ccDetectEnabled 取**表单侧**值；保存期警告类型门仅 stage2（CC 防护）。
 * mixed 虽承载全量 CC 字段（carriesHuman 含 mixed），但其 CC-无-人机提示由表单内联
 * 警告覆盖（SecurityPolicies 无类型门），保存期不重复警告——故本谓词不含 mixed。
 */
export const ccDetectWithoutHumanWarning = (state: {
  policyType: string
  ccDetectEnabled: boolean
  humanVerifyMode: string
}): boolean => state.policyType === 'stage2' && state.ccDetectEnabled && state.humanVerifyMode === 'off'

/**
 * 阶段 2 挑战页组件占位符校验（保存门与提示线共用单源）。
 *
 * 后端 block_page_id=0 = 内置挑战页（一等路径，lbhuman 按验证方式自动选用
 * 滑块/JS 内置页）——不判缺占位符，放行保存。仅对 >0 的真实页校验：页面必须
 * 含当前验证方式的组件占位符（JS={{human_js_widget}}，滑块={{human_verify_widget}}），
 * 缺失或页面已删除 → true（阻断保存并提示插入组件）。非阶段 2 策略恒 false。
 */
export const challengePageMissingWidget = (state: {
  policyType: string
  blockPageId: number
  blockPages: ReadonlyArray<{ id: number; content?: string }>
  humanVerifyType: string
  ccTriggerAction?: string
}): boolean => {
  if (state.policyType !== 'stage2') return false
  if (state.blockPageId <= 0) return false
  // CC 触发动作三态占位符：queue=排队组件；reject=纯拦截页（无占位符要求，
  // 任何页均可作拒绝页）；challenge=按验证方式的人机组件。
  if (state.ccTriggerAction === 'reject') return false
  const placeholder = state.ccTriggerAction === 'queue'
    ? '{{queue_widget}}'
    : state.humanVerifyType === 'js' ? '{{human_js_widget}}' : '{{human_verify_widget}}'
  const page = state.blockPages.find((p) => p.id === state.blockPageId)
  return !page || !(page.content ?? '').includes(placeholder)
}

/**
 * CC 防护交互重组（何时介入 × 怎么处置 两个正交问题，纯前端 UI 映射）。
 * 数据模型零破坏：human_verify_mode/cc_detect_enabled/cc_trigger_action 全保留。
 */
export type CCIntervention = 'none' | 'always' | 'anomaly'

/** 表单 → 何时介入三档。auto+检测关（历史装饰态）归一 anomaly——保存即启用
 *  检测，消除「智能触发但永不触发」矛盾态。 */
export const ccInterventionFromForm = (state: { humanVerifyMode: string; ccDetectEnabled: boolean }): CCIntervention => {
  if (state.humanVerifyMode === 'force') return 'always'
  if (state.humanVerifyMode === 'auto') return 'anomaly'
  return 'none'
}

/** 何时介入三档 → 表单字段。none=off；always=force（恒挑战，检测关）；
 *  anomaly=auto+检测开（阈值触发）。 */
export const ccFormFromIntervention = (v: CCIntervention): { human_verify_mode: string; cc_detect_enabled: boolean } => {
  if (v === 'always') return { human_verify_mode: 'force', cc_detect_enabled: false }
  if (v === 'anomaly') return { human_verify_mode: 'auto', cc_detect_enabled: true }
  return { human_verify_mode: 'off', cc_detect_enabled: false }
}

/** 有效处置动作：force 恒 challenge（后端 lbhuman force 不经动作分流，
 *  queue/reject 仅 auto+CC 触发时生效）；auto/off 透传存储值。 */
export const ccEffectiveAction = (humanVerifyMode: string, ccTriggerAction: string): string =>
  humanVerifyMode === 'force' ? 'challenge' : ccTriggerAction

/** 页面是否兼容当前处置动作（占位符要求）：challenge 按验证方式要人机
 *  组件；queue 要排队组件；reject 任何页均可（纯拦截页）。 */
export const ccPageCompatible = (
  page: { content?: string },
  action: string,
  humanVerifyType: string,
): boolean => {
  if (action === 'reject') return true
  const placeholder = action === 'queue'
    ? '{{queue_widget}}'
    : humanVerifyType === 'js' ? '{{human_js_widget}}' : '{{human_verify_widget}}'
  return (page.content ?? '').includes(placeholder)
}

/** 拦截页步 stage2 页面下拉过滤：仅 stage2 按动作过滤兼容页；mixed/stage3
 *  不过滤——单 block_page_id 兼 WAF 拦截页，硬过滤会破坏阶段3页选择。 */
export const ccStage2PageOptions = <T extends { id: number; content?: string }>(
  pages: ReadonlyArray<T>,
  policyType: string,
  action: string,
  humanVerifyType: string,
): T[] => policyType === 'stage2' ? pages.filter((p) => ccPageCompatible(p, action, humanVerifyType)) : [...pages]
