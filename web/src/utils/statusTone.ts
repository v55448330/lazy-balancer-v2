// 状态 → 语义色调的唯一入口（设计规范 DS-TG-3；口径表见 DS-TG-8 附表）。
//
// 约束（守卫 tests/dsTag.spec.ts 逐条钉住）：
//   · 全站标签只经 components/common/StatusTag.vue 渲染，tone 只接受 5 值：
//     primary / success / warning / danger / info；
//   · 模板里的 `:tone` 动态实参必须是**本模块导出的函数调用**，禁止页面内
//     三元表达式与裸色调字面量（2026-11-26 前有 90 处 / 80 种写法，同一「停用」
//     在不同页面呈灰/橙/红三种颜色）；
//   · 同一枚举值只映射一个 tone（规范口径表见 STATE_TONES，与 DS-TG-8 附表一致）。
//
// 域内已有单源（审计动作词 / 证书任务 / 规则健康 / 库状态 / 投递状态）继续在各自
// utils 内维护映射表，本模块只做转出——标签消费面统一从这里 import，页面不再
// 各写一套。

import type { CertJobStatus } from '../types/index.ts'
import type { ClusterNodeUpgradeActivity } from './clusterNodeUpgrade.ts'
import { actionTagType } from './auditActionTone.ts'
import { hasOwn } from './hasOwn.ts'
import { suggestionBand } from './autobanStatus.ts'
import { type ChannelHealthState } from './channelHealth.ts'
import { certJobStatusTone } from './certJobStatus.ts'
import { channelStatusTagType } from './deliveryLog.ts'
import { eventActionTone } from './eventAction.ts'
import { RULE_HEALTH_TAG_TYPE, ruleHealthLevel, type RuleHealthLevel, type RuleHealthSummary } from './ruleHealth.ts'
import { libraryStatusTagType } from './securityLibraries.ts'

export type Tone = 'primary' | 'success' | 'warning' | 'danger' | 'info'

export { eventActionTone }

/** 规范口径表（DS-TG-8 附表）：状态族 → tone（同一枚举值只能命中一个 tone）。 */
const STATE_TONES: Record<string, Tone> = {
  // 正常/生效
  enabled: 'success',
  active: 'success',
  running: 'success',
  online: 'success',
  healthy: 'success',
  success: 'success',
  sent: 'success',
  valid: 'success',
  connected: 'success',
  ready: 'success',
  issued: 'success',
  // 中性/未知/停用
  disabled: 'info',
  idle: 'info',
  offline: 'info',
  unknown: 'info',
  unset: 'info',
  readonly: 'info',
  builtin: 'info',
  skipped: 'info',
  cancelled: 'info',
  none: 'info',
  'not-applicable': 'info',
  'not-installed': 'info',
  never: 'info',
  // 风险/降级/临界
  warning: 'warning',
  degraded: 'warning',
  pending: 'warning',
  partial: 'warning',
  expiring: 'warning',
  'dry-run': 'warning',
  detected: 'warning',
  unverified: 'warning',
  // 失败/阻断/过期
  failed: 'danger',
  error: 'danger',
  expired: 'danger',
  blocked: 'danger',
  banned: 'danger',
  invalid: 'danger',
  timeout: 'danger',
  mismatch: 'danger',
  stopped: 'danger',
  'link-down': 'danger',
  // 新建/手动/选中
  new: 'primary',
  manual: 'primary',
  custom: 'primary',
  selected: 'primary',
  master: 'primary',
  slave: 'primary',
}

/** 规范枚举查询（未知值一律 info——不得猜测成成功/失败）。 */
export const stateTone = (state: string | null | undefined): Tone => {
  if (!state) return 'info'
  // 词表读取过 hasOwn：后端异常值（constructor/toString 等）不得命中原型链函数。
  return hasOwn(STATE_TONES, state) ? STATE_TONES[state] : 'info'
}

/** 布尔开关：开=success、关=info（唯一的布尔口径）。 */
export const boolTone = (on: boolean | null | undefined, onTone: Tone = 'success', offTone: Tone = 'info'): Tone =>
  (on ? onTone : offTone)

/** 判据成立=success，否则 danger（用于「导入行成功/失败」这类二元结果）。 */
export const successOrDangerTone = (ok: boolean): Tone => (ok ? 'success' : 'danger')

/** HTTP 状态码口径：<400 success，其余 danger。 */
export const codeTone = (code: number): Tone => (code < 400 ? 'success' : 'danger')

/** 规则协议：tcp=warning；TLS=success；明文=primary。 */
export const protocolTone = (protocol: string | null | undefined, tls: boolean): Tone => {
  if (protocol === 'tcp') return 'warning'
  return tls ? 'success' : 'primary'
}

/** 上游协议徽标：https/tls=warning（加密链路单独提示），其余 primary。 */
export const upstreamProtocolTone = (protocol: string | null | undefined): Tone =>
  (protocol === 'https' || protocol === 'tls' ? 'warning' : 'primary')

/** 节点模式：master=success、slave=warning、unknown=info。 */
export const nodeModeTone = (mode: string | null | undefined): Tone => {
  if (mode === 'master') return 'success'
  if (mode === 'slave') return 'warning'
  return 'info'
}

/** 用户角色：admin=danger（高权限需醒目）、其余 info。 */
export const userRoleTone = (role: string | null | undefined): Tone => (role === 'admin' ? 'danger' : 'info')

/** 认证来源：OIDC=warning（外部身份）、本地=info。 */
export const authSourceTone = (isOidc: boolean): Tone => (isOidc ? 'warning' : 'info')

/** MFA：已启用=success、未启用=info。 */
export const mfaTone = (enabled: boolean): Tone => boolTone(enabled)

/** API/MCP 密钥读写口径：只读=warning、读写=success、协议关闭=info。 */
export const featureTone = (enabled: boolean, readOnly: boolean): Tone =>
  (enabled ? (readOnly ? 'warning' : 'success') : 'info')

/** 只读态徽标：只读=success（安全）、可写=warning（需谨慎）。 */
export const readOnlyTone = (readOnly: boolean): Tone => (readOnly ? 'success' : 'warning')

/** 密钥过期：无过期=success、即将过期=warning、已过期=danger、非法日期=info。 */
export const keyExpiryTone = (expiresAt: string | null | undefined, now = Date.now()): Tone => {
  if (!expiresAt) return 'success'
  const at = new Date(expiresAt).getTime()
  if (!Number.isFinite(at)) return 'info'
  if (at < now) return 'danger'
  if (at - now < 7 * 24 * 3600 * 1000) return 'warning'
  return 'success'
}

/** 证书剩余天数：已过期=danger、预警窗=warning、其余 success。 */
export const certExpiryTone = (daysUntilExpiry: number | string, warning: boolean | string): Tone =>
  (Number(daysUntilExpiry) < 0 ? 'danger' : warning ? 'warning' : 'success')

/** 动态 DNS：启用=primary（策略开关态）、关闭=success（静态地址可用）。 */
export const dynamicDnsTone = (on: boolean): Tone => (on ? 'primary' : 'success')

/** 证书来源：手动=primary、自动签发的有效证书=success。 */
export const certSourceTone = (source: string | null | undefined): Tone => (source === 'manual' ? 'primary' : 'success')

/** 规则健康级别（utils/ruleHealth 单一判定表）。 */
export const ruleHealthTone = (level: RuleHealthLevel): Tone => RULE_HEALTH_TAG_TYPE[level]

/** 规则健康汇总 → tone（列表/仪表盘/流程弹框三面同口径）。 */
export const ruleHealthSummaryTone = (summary: RuleHealthSummary): Tone => ruleHealthTone(ruleHealthLevel(summary))

/** 上游健康快照：停用=info、未观测=info、降级=warning、健康=success、不健康=danger。 */
export const upstreamStateTone = (
  enabled: boolean,
  snapshot?: { unknown?: boolean; degraded?: boolean; healthy?: boolean } | null,
): Tone => {
  if (!enabled) return 'info'
  if (!snapshot || snapshot.unknown) return 'info'
  if (snapshot.degraded) return 'warning'
  return snapshot.healthy ? 'success' : 'danger'
}

/** 证书任务是否在跑（CA 限流冷却 waiting_ca 不算活动态，对齐后端）。 */
const certJobActive = (status?: CertJobStatus): boolean =>
  !!status && !['issued', 'failed', 'disabled', 'waiting_ca'].includes(status)

/** 规则列表 TLS 列：加载失败=danger；签发中=warning；已过期=danger；将过期=warning；
 *  有效=success；自动签发任务态按阶段（issued=success、failed=danger、disabled=info、
 *  其余在途=warning）；手动/未签发=primary。 */
export const tlsTone = (input: {
  tlsSource?: string | null
  certStatus?: string | null
  hasCertInfo: boolean
  certInfoError: boolean
  jobStatus?: CertJobStatus
}): Tone => {
  if (input.certInfoError && !input.hasCertInfo) return 'danger'
  const active = certJobActive(input.jobStatus) || input.jobStatus === 'waiting_ca'
  if (input.tlsSource === 'acme_dns' && input.jobStatus && active) return 'warning'
  if (input.certStatus === 'expired') return 'danger'
  if (input.certStatus === 'expiring') return 'warning'
  if (input.certStatus === 'valid') return 'success'
  if (input.tlsSource === 'acme_dns') {
    if (input.jobStatus === 'issued') return 'success'
    if (input.jobStatus === 'failed') return 'danger'
    if (input.jobStatus === 'disabled') return 'info'
    if (input.jobStatus) return 'warning'
    return 'info'
  }
  return 'primary'
}

/** 证书任务状态（utils/certJobStatus 单一词表）。 */
export const certJobTone = (status: CertJobStatus | undefined): Tone => (status ? certJobStatusTone(status) : 'info')

/** 投递通道状态（utils/deliveryLog 单一词表）。 */
export const channelStatusTone = (status: string): Tone => channelStatusTagType(status)

/** 通道健康复合态（disabled/link-down/unverified/test-failed/ready）。 */
export const channelHealthTone = (state: ChannelHealthState): Tone => {
  switch (state) {
    case 'disabled': return 'info'
    case 'link_down': return 'danger'
    case 'unverified': return 'info'
    case 'test_failed': return 'danger'
    default: return 'success'
  }
}

/** 投递记录状态：pending=info、sent=success、partial=warning、failed/dead=danger。 */
export const deliveryStatusTone = (status: string): Tone => {
  if (status === 'sent') return 'success'
  if (status === 'partial') return 'warning'
  if (status === 'failed' || status === 'dead') return 'danger'
  return 'info'
}

/** 投递事件级别：info/warn/critical。 */
export const deliveryLevelTone = (level: string): Tone => {
  if (level === 'critical') return 'danger'
  if (level === 'warn') return 'warning'
  return 'info'
}

/** 单通道投递结果：success=success、failed=danger、其余 info。 */
export const sessionSentTone = (status: string): Tone => (status === 'sent' ? 'success' : 'danger')

/** 规则库更新状态（utils/securityLibraries 单一词表）。 */
export const libraryTone = (status: string | null | undefined): Tone => libraryStatusTagType(status ?? '')

/** 审计动作词（utils/auditActionTone 派生表）。 */
export const auditTone = (action: string): Tone => actionTagType(action)

/** 授权版本：专业版且授权有效 = success；社区版 / 授权失效 = info。 */
export const licenseEditionTone = (edition: string | null | undefined, active: boolean): Tone =>
  (edition === 'pro' && active ? 'success' : 'info')

/** 云连接：online=success，degraded=warning，unauthorized=danger，其余中性。 */
export const cloudConnectionTone = (state: string | null | undefined): Tone => {
  if (state === 'online') return 'success'
  if (state === 'degraded') return 'warning'
  if (state === 'unauthorized' || state === 'rejected') return 'danger'
  return 'info'
}

/** 云服务开关（系统维护行）：已开启 = success；有云端能力但未开启 = primary；授权不含云端能力 = info。 */
export const cloudServiceTone = (licensed: boolean, on: boolean, stale = false): Tone => (!licensed ? 'info' : stale ? 'warning' : on ? 'success' : 'primary')

/** 升级状态行：随升级任务状态取色（卡片不再携带「有新版本」结论，DS-UP-1）。 */
export const upgradeActivityTone = (state: string): Tone => stateTone(state)

/** 版本检查行：尚未检查 = info、已是最新版本 = success、发现新版本 = warning（DS-UP-1 家族）。 */
export const upgradeCheckTone = (state: 'none' | 'latest' | 'available'): Tone =>
  (state === 'available' ? 'warning' : state === 'latest' ? 'success' : 'info')

/** 发布通道标签：测试版 = warning，正式版 = success（检查升级弹框的页签标签单源）。 */
export const releaseChannelTone = (channel: string | null | undefined): Tone => (channel === 'beta' ? 'warning' : 'success')

/** 节点列表里从节点升级状态的标签色（DS-UP-4）：在途 = warning；失败 / 已回滚 = danger；已取消 = info。 */
export const clusterNodeUpgradeTone = (activity: ClusterNodeUpgradeActivity | null): Tone => {
  if (!activity) return 'info'
  return activity.kind === 'active' ? 'warning' : activity.kind === 'canceled' ? 'info' : 'danger'
}

/** 拦截页内容类型：html=primary、json=success、xml=warning、其余 info。 */
export const contentTypeTone = (ct?: string): Tone => {
  if (!ct || ct.includes('html')) return 'primary'
  if (ct.includes('json')) return 'success'
  if (ct.includes('xml')) return 'warning'
  return 'info'
}

/** 规则库规则的严重程度（RuleMeta.severity）：critical=danger、high=warning、medium=primary、其余 info。 */
export const ruleSeverityTone = (severity: string | null | undefined): Tone => {
  switch (severity) {
    case 'critical': return 'danger'
    case 'high': return 'warning'
    case 'medium': return 'primary'
    default: return 'info'
  }
}

/** 自动封禁建议强度：high=danger、mid=warning、其余 info（band 判定单源 utils/autobanStatus）。 */
export const autobanSuggestionTone = (count: number, threshold: number): Tone => {
  const band = suggestionBand(count, threshold)
  return band === 'high' ? 'danger' : band === 'mid' ? 'warning' : 'info'
}

/** 人机验证会话状态：passed=success、failed=danger、expired=info、等待=primary。 */
export const challengeTone = (status: string): Tone => {
  if (status === 'passed') return 'success'
  if (status === 'failed') return 'danger'
  if (status === 'expired') return 'info'
  return 'primary'
}

/** 策略迁移子类型勾选：选中=primary、未选=info。 */
export const migrateChildTone = (included: boolean): Tone => (included ? 'primary' : 'info')

/** 策略类型：mixed=warning（混合需注意）、其余 primary。 */
export const policyTypeTone = (type: string): Tone => (type === 'mixed' ? 'warning' : 'primary')

/** 条件逻辑：or=warning（任一命中面更大）、and=info。 */
export const logicTone = (logic: string): Tone => (logic === 'or' ? 'warning' : 'info')

/** ip2region 数据源更新状态：success=success、failed=danger、cancelled/skipped=warning、其余 info。 */
export const ip2regionSourceTone = (status: string): Tone => {
  if (status === 'success') return 'success'
  if (status === 'failed') return 'danger'
  if (status === 'cancelled' || status === 'skipped') return 'warning'
  return 'info'
}

/** 规则库来源表标签：行自带色调（各库自己的来源状态语义，如 IP 地理库的已取消 / 已跳过）
 *  优先，否则按库状态键取色。 */
export const librarySourceTone = (row: { status?: string; statusTone?: Tone }): Tone => row.statusTone ?? libraryTone(row.status)

/** 自定义 CRS 规则动作：block=danger、log=info、pass=warning、未知=info。 */
export const customActionTone = (action: string): Tone => {
  if (action === 'block') return 'danger'
  if (action === 'pass') return 'warning'
  return 'info'
}

/** 事件命中来源：geo=warning、crawler=info、waf-crs/acl/custom=danger、trust=success、其余 info。 */
export const sourceTone = (kind: string): Tone => {
  if (kind === 'geo') return 'warning'
  if (kind === 'crawler') return 'info'
  if (kind === 'waf-crs' || kind === 'waf-custom' || kind === 'acl') return 'danger'
  if (kind === 'trust') return 'success'
  return 'info'
}

/** 任务类型：scheduled=primary、daemon=success、periodic=info、其余（一次性/触发）=warning。 */
export const taskKindTone = (kind: string): Tone => {
  if (kind === 'scheduled') return 'primary'
  if (kind === 'daemon') return 'success'
  if (kind === 'periodic') return 'info'
  return 'warning'
}

/** 任务分类：安全防护=primary、证书=success、备份=warning、其余 info。 */
export const taskCategoryTone = (category: string): Tone => {
  if (category === '安全防护') return 'primary'
  if (category === '证书') return 'success'
  if (category === '备份') return 'warning'
  return 'info'
}

/** 任务执行结果：success=success、failed=danger、cancelled=warning、其余 info。 */
export const taskResultTone = (result: string): Tone => {
  if (result === 'success') return 'success'
  if (result === 'failed') return 'danger'
  if (result === 'cancelled') return 'warning'
  return 'info'
}

/** 集群节点连接：online=success、pending=warning、其余 info。 */
export const clusterNodeTone = (status: string): Tone => {
  if (status === 'online') return 'success'
  if (status === 'pending') return 'warning'
  return 'info'
}

/** 集群活跃：启用=success、未启用=warning。 */
export const clusterActiveTone = (active: boolean): Tone => (active ? 'success' : 'warning')

/** 服务在线态：online=success、其余 info。 */
export const serviceLiveTone = (status: string): Tone => (status === 'online' ? 'success' : 'info')

/** 证书队列：加载失败=danger、忙碌=primary、空闲=success。 */
export const certQueueTone = (error: boolean, busy: boolean): Tone => (error ? 'danger' : busy ? 'primary' : 'success')

/** 任务角色范围：any=success（全体）、限定=info。 */
export const roleScopeTone = (scope: string): Tone => (scope === 'any' ? 'success' : 'info')

/** 循环任务开关：开=success、关=warning。 */
export const loopTone = (on: boolean | null | undefined): Tone => (on ? 'success' : 'warning')

/** 导入校验版本：v1=warning（旧格式）、其余 success。 */
export const importVersionTone = (version: string | undefined): Tone => (version === 'v1' ? 'warning' : 'success')

/** 自动封禁来源：自动=warning、手动=info。 */
export const automaticBanSourceTone = (automatic: boolean): Tone => (automatic ? 'warning' : 'info')

/** Caddy 运行态：running=success、stopped=danger、其余 info。 */
export const caddyStatusTone = (status: string): Tone => {
  if (status === 'running') return 'success'
  if (status === 'stopped') return 'danger'
  return 'info'
}

/** 绑定开关的「启用态」徽标：启用=primary、关闭=info。 */
export const bindingEnabledTone = (enabled: boolean): Tone => (enabled ? 'primary' : 'info')

/** 自动封禁运行态（事件页口径）：加载失败=info（状态未知不冒充危险）、关闭=info、演练=warning、生效=success。 */
export const autobanStatusTone = (error: boolean, enabled: boolean, dryRun: boolean): Tone => {
  if (error || !enabled) return 'info'
  return dryRun ? 'warning' : 'success'
}

/** 自动封禁运行态（总览页口径）：加载失败=danger（告警面需要显性失败）、关闭=info、演练=warning、生效=success。 */
export const autobanRuntimeTone = (error: boolean, enabled: boolean, dryRun: boolean): Tone => {
  if (error) return 'danger'
  if (!enabled) return 'info'
  return dryRun ? 'warning' : 'success'
}

/** 安全策略测试结果：被拦截 / 请求失败=danger，命中未中断 / 无法确认=warning，通过 / 信任=success，其余=info */
export const securityTestOutcomeTone = (outcome: string): Tone => {
  switch (outcome) {
    case 'blocked':
    case 'error':
      return 'danger'
    case 'detected':
    case 'inconclusive':
      return 'warning'
    case 'passed':
    case 'trusted':
    case 'will_set':
      return 'success'
    default:
      return 'info'
  }
}

/** 安全策略测试的策略状态：命中并中断=danger，命中未中断 / 放行=warning，未命中=success，未执行到=info */
export const securityTestStatusTone = (status: string): Tone => {
  switch (status) {
    case 'hit':
      return 'danger'
    case 'detected':
    case 'allowed':
      return 'warning'
    case 'miss':
    case 'will_set':
    case 'observed':
      return 'success'
    case 'not_observed':
      return 'warning'
    default:
      return 'info'
  }
}

/** 安全策略测试的条件命中：命中=danger，未命中=info */
export const securityTestCondTone = (hit: boolean): Tone => (hit ? 'danger' : 'info')
