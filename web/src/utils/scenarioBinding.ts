/**
 * 场景防护与站点规则页的衔接（DS-SN-11）。
 *
 * 托管策略 = `scenario_key` 非空的策略，由场景防护页建立与解除绑定。站点规则页的
 * 绑定弹框（规则模式）是全量替换语义：提交的选择集就是这个站点的全部绑定。所以
 * 托管策略在这里的处理是——已绑定的保留在选项里呈选中态但禁选（取消不了），未绑定的
 * 禁选（新增不了），提交前再把已绑定的并回选择集兜底。
 */

import { tSafe } from '../i18n/tSafe.ts'

/** 场景名：词条按稳定键映射，未知键回落显示键本身（不报错不空白）。策略页与绑定弹框共用。 */
export const scenarioLabel = (key: string): string => {
  const path = `app.security.policies.managed.scenario.${key}`
  const label = tSafe(path)
  return label === path ? key : label
}

interface PolicyScenarioCarrier {
  scenario_key?: string
  scenario_keys?: string[]
}

/** DS-SN-40 策略行实际承载的场景键列表：优先 scenario_keys（去重保序），回落 scenario_key。 */
export const policyScenarioKeys = (policy: PolicyScenarioCarrier): string[] => {
  const out: string[] = []
  for (const k of policy.scenario_keys ?? []) {
    const key = (k ?? '').trim()
    if (key !== '' && !out.includes(key)) out.push(key)
  }
  if (out.length > 0) return out
  const single = (policy.scenario_key ?? '').trim()
  return single ? [single] : []
}

/** DS-SN-40 承载场景提示文本：全部承载场景名以斜杠连接（词条映射，未知键回落键本身）。 */
export const policyScenarioTooltip = (policy: PolicyScenarioCarrier): string =>
  policyScenarioKeys(policy).map(scenarioLabel).join(' / ')

/** DS-SN-40 除主 scenario_key 外的额外承载场景键：在列表名称旁以小标签直接标出来源场景。 */
export const policyExtraScenarioKeys = (policy: PolicyScenarioCarrier): string[] => {
  const primary = (policy.scenario_key ?? '').trim()
  return policyScenarioKeys(policy).filter((k) => k !== primary)
}

export interface BindablePolicy {
  id: number
  name: string
  enabled: boolean
  scenario_key?: string
}

/** 某站点已绑定的托管策略 id（按传入绑定序）。 */
export const managedPolicyIdsBoundTo = (policies: readonly BindablePolicy[], boundPolicyIds: readonly number[]): number[] => {
  const managedIds = new Set(policies.filter((p) => (p.scenario_key ?? '') !== '').map((p) => p.id))
  return boundPolicyIds.filter((id) => managedIds.has(id))
}

/** 规则行「受 N 项场景保护」的 N：该站点已绑定的托管策略数。 */
export const managedBoundCount = (policies: readonly BindablePolicy[], boundPolicyIds: readonly number[]): number =>
  managedPolicyIdsBoundTo(policies, boundPolicyIds).length

/** 托管策略在绑定弹框里一律禁选：已绑定的取消不了，未绑定的新增不了。 */
export const isManagedLocked = (policy: BindablePolicy): boolean => (policy.scenario_key ?? '') !== ''

/**
 * 提交前的兜底：把该站点已绑定的托管策略并回选择集（UI 已禁选，正常不会丢；
 * 这里保证全量替换不会因任何原因把场景页建立的绑定替换掉）。保持「原有顺序在前、
 * 补回的在后」，不改变用户在弹框里的选择顺序。
 */
export const withManagedBound = (policies: readonly BindablePolicy[], boundPolicyIds: readonly number[], selectedIds: readonly number[]): number[] => {
  const selected = new Set(selectedIds)
  const missing = managedPolicyIdsBoundTo(policies, boundPolicyIds).filter((id) => !selected.has(id))
  return missing.length === 0 ? [...selectedIds] : [...selectedIds, ...missing]
}
