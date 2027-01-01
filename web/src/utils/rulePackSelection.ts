// 商业规则包选择 ↔ 策略向导级联值的换算（纯函数，node --test 可直接求值）。
//
// 后端契约（security_policies.rule_pack_refs 的每一项）：
//   selected_groups / selected_rules 都为空 = 包内全部规则；否则 = 分组并集 ∪ 单条规则。
// 向导的级联值是叶子路径 [分组, 规则号]（父子联动：勾选分组即全选该组）。
// 两条不变量：全选与全不选在契约里同义（都归一成空数组）；整组全选进 selected_groups，
// 零散叶子进 selected_rules。换算结果 JSON 形态稳定（键序固定、空值键不出现），
// 供「选择是否变化」的脏判逐字比对。

import type { RuleExclusion, RulePackInfo, RulePackSelection } from '@/types/license'
import type { CrsExcludedRow } from '@/composables/useCrsRuleIndex'
import { isValidCidr } from './ipAddress.ts'

/** 级联节点（与 element-plus 的 CascaderOption 同形：带索引签名）。 */
export interface RulePackGroupNode {
  [key: string]: unknown
  value: string
  label: string
  children?: RulePackGroupNode[]
}

type RuleMeta = RulePackInfo['rules'][number]

const text = (zh: boolean, primary: string | undefined, secondary: string | undefined, fallback: string): string =>
  (zh ? primary : secondary) || primary || secondary || fallback

/** 规则包显示名：按界面语言取名，两份名字都空时回落 slug / 包标识。 */
export const rulePackDisplayName = (pack: RulePackInfo, zh: boolean): string =>
  text(zh, pack.name_zh, pack.name_en, pack.slug || pack.pack_id)

export const rulePackRuleDisplayName = (meta: RuleMeta, zh: boolean): string => text(zh, meta.name_zh, meta.name_en, meta.summary_en)

/** 分组 → 规则（保持目录顺序）。 */
const rulePackGroups = (pack: RulePackInfo, zh: boolean): Array<{ group: string; label: string; rules: RuleMeta[] }> => {
  const groups = new Map<string, { label: string; rules: RuleMeta[] }>()
  for (const meta of pack.rules ?? []) {
    const current = groups.get(meta.group_code)
    if (current) current.rules.push(meta)
    else groups.set(meta.group_code, { label: text(zh, meta.group_name_zh, meta.group_name_en, meta.group_code), rules: [meta] })
  }
  return [...groups.entries()].map(([group, value]) => ({ group, label: value.label, rules: value.rules }))
}

/** 级联选项：一级分组、二级规则（「规则号 — 名称」）。 */
export const rulePackCascaderOptions = (pack: RulePackInfo, zh: boolean): RulePackGroupNode[] =>
  rulePackGroups(pack, zh).map((group) => ({
    value: group.group,
    label: group.label,
    children: group.rules.map((meta) => ({ value: meta.rule_id, label: `${meta.rule_id} — ${rulePackRuleDisplayName(meta, zh)}` })),
  }))

const leafPath = (group: string, ruleId: string): string => `${group}/${ruleId}`

/** 契约选择 → 级联叶子路径。 */
export const rulePackPathsFromSelection = (pack: RulePackInfo, selection: RulePackSelection, zh: boolean): string[] => {
  const groups = new Set(selection.selected_groups ?? [])
  const rules = new Set(selection.selected_rules ?? [])
  const whole = (selection.selected_groups ?? []).length === 0 && (selection.selected_rules ?? []).length === 0
  const paths: string[] = []
  for (const group of rulePackGroups(pack, zh)) {
    for (const meta of group.rules) {
      if (whole || groups.has(group.group) || rules.has(meta.rule_id)) paths.push(leafPath(group.group, meta.rule_id))
    }
  }
  return paths
}

/** 级联值 → 契约选择（含仅检测与排除）。兼容级联 emitPath 的 [组, 规则] 路径数组与扁平 group/ruleId 字符串。 */
export const rulePackSelectionFromPaths = (
  pack: RulePackInfo,
  paths: ReadonlyArray<string | readonly string[]>,
  zh: boolean,
  detectionOnly: boolean,
  exclusions: RuleExclusion[],
): RulePackSelection => {
  const picked = new Set<string>()
  for (const entry of paths) {
    if (typeof entry === 'string') picked.add(entry)
    else if (entry.length >= 2) picked.add(leafPath(String(entry[0]), String(entry[entry.length - 1])))
  }
  const selectedGroups: string[] = []
  const selectedRules: string[] = []
  let pickedCount = 0
  let totalCount = 0
  for (const group of rulePackGroups(pack, zh)) {
    const hits = group.rules.filter((meta) => picked.has(leafPath(group.group, meta.rule_id)))
    totalCount += group.rules.length
    pickedCount += hits.length
    if (hits.length === group.rules.length) selectedGroups.push(group.group)
    else for (const meta of hits) selectedRules.push(meta.rule_id)
  }
  const whole = pickedCount === 0 || pickedCount === totalCount
  return {
    pack_id: pack.pack_id,
    selected_groups: whole ? [] : selectedGroups,
    selected_rules: whole ? [] : selectedRules,
    excluded_rules: exclusions.filter((row) => row.rule_id !== '').map(normalizeExclusion),
    detection_only: detectionOnly,
  }
}

/** 后端商业排除行 → 与 CRS 共用的编辑器行。 */
export const ruleExclusionToEditorRow = (row: RuleExclusion): CrsExcludedRow => {
  const listRefs = (row.listRefs ?? []).filter((id) => Number.isInteger(id) && id > 0)
  const ips = (row.client_ip ?? '').split(',').map((ip) => ip.trim()).filter((ip) => ip !== '')
  const path = row.path_prefix ?? ''
  if (path && listRefs.length > 0) return { target: row.rule_id, scope: 'path_list', ips: [], listRefs, path }
  if (path && ips.length > 0) return { target: row.rule_id, scope: 'path_ip', ips, listRefs: [], path }
  if (listRefs.length > 0) return { target: row.rule_id, scope: 'list', ips: [], listRefs, path: '' }
  if (path) return { target: row.rule_id, scope: 'path', ips: [], listRefs: [], path }
  if (ips.length > 0) return { target: row.rule_id, scope: 'ip', ips, listRefs: [], path: '' }
  return { target: row.rule_id, scope: 'all', ips: [], listRefs: [], path: '' }
}

/** 共用编辑器行 → 商业排除契约；组合路径作用域同时保留来源条件。 */
export const editorRowToRuleExclusion = (row: CrsExcludedRow): RuleExclusion => ({
  rule_id: row.target,
  ...((row.scope === 'path' || row.scope === 'path_ip' || row.scope === 'path_list') && row.path ? { path_prefix: row.path } : {}),
  ...((row.scope === 'ip' || row.scope === 'path_ip') && row.ips.length > 0 ? { client_ip: row.ips.join(',') } : {}),
  ...((row.scope === 'list' || row.scope === 'path_list') && row.listRefs.length > 0 ? { listRefs: [...row.listRefs] } : {}),
})

interface ManagedExclusionIssue {
  kind: 'target' | 'ip' | 'list' | 'path' | 'pathSlash' | 'pathChars' | 'invalidIp'
  entry?: string
}

/** 托管排除保存校验：显式作用域缺值不得归一成全局排除；逗号分隔地址逐项校验。 */
export const managedExclusionIssue = (row: CrsExcludedRow): ManagedExclusionIssue | null => {
  const path = row.path.trim()
  if (row.target.trim() === '' && row.scope === 'all' && row.ips.length === 0 && row.listRefs.length === 0 && path === '') return null
  if (row.target.trim() === '') return { kind: 'target' }
  if (row.scope === 'path' || row.scope === 'path_ip' || row.scope === 'path_list') {
    if (path === '') return { kind: 'path' }
    if (!path.startsWith('/')) return { kind: 'pathSlash' }
    if (path.length > 256 || /[\s"'\\]/.test(path) || /[\u0000-\u0008\u000e-\u001f\u007f]/.test(path)) return { kind: 'pathChars' }
  }
  if (row.scope === 'ip' || row.scope === 'path_ip') {
    if (row.ips.length === 0) return { kind: 'ip' }
    const invalid = row.ips.find((entry) => !isValidCidr(entry))
    if (invalid !== undefined) return { kind: 'invalidIp', entry: invalid }
  }
  if ((row.scope === 'list' || row.scope === 'path_list') && row.listRefs.length === 0) return { kind: 'list' }
  return null
}

/** 排除项归一：空路径 / 空来源 / 空名单不出现（后端以「缺省=无条件」判定）。 */
const normalizeExclusion = (row: RuleExclusion): RuleExclusion => ({
  rule_id: row.rule_id,
  ...(row.path_prefix ? { path_prefix: row.path_prefix } : {}),
  ...(row.client_ip ? { client_ip: row.client_ip } : {}),
  ...(row.listRefs && row.listRefs.length > 0 ? { listRefs: [...row.listRefs] } : {}),
})

/** 详情回带的选择归一成稳定形态（缺省键补空数组、排除项去空值），作为脏判基线。 */
export const canonicalRulePackSelections = (selections: RulePackSelection[] | undefined): RulePackSelection[] =>
  (selections ?? []).map((selection) => ({
    pack_id: selection.pack_id,
    selected_groups: selection.selected_groups ?? [],
    selected_rules: selection.selected_rules ?? [],
    excluded_rules: (selection.excluded_rules ?? []).map(normalizeExclusion),
    detection_only: selection.detection_only === true,
  }))
