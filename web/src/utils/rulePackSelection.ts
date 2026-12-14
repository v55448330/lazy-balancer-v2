// 商业规则包选择 ↔ 策略向导级联值的换算（纯函数，node --test 可直接求值）。
//
// 后端契约（security_policies.rule_pack_refs 的每一项）：
//   selected_groups / selected_rules 都为空 = 包内全部规则；否则 = 分组并集 ∪ 单条规则。
// 向导的级联值是叶子路径 [分组, 规则号]（父子联动：勾选分组即全选该组）。
// 两条不变量：全选与全不选在契约里同义（都归一成空数组）；整组全选进 selected_groups，
// 零散叶子进 selected_rules。换算结果 JSON 形态稳定（键序固定、空值键不出现），
// 供「选择是否变化」的脏判逐字比对。

import type { RuleExclusion, RulePackInfo, RulePackSelection } from '@/types/license'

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

/** 级联叶子路径 → 契约选择（含仅检测与排除）。 */
export const rulePackSelectionFromPaths = (
  pack: RulePackInfo,
  paths: string[],
  zh: boolean,
  detectionOnly: boolean,
  exclusions: RuleExclusion[],
): RulePackSelection => {
  const picked = new Set(paths)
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

/** 排除项归一：空路径 / 空来源不出现（后端以「缺省=无条件」判定）。 */
const normalizeExclusion = (row: RuleExclusion): RuleExclusion => ({
  rule_id: row.rule_id,
  ...(row.path_prefix ? { path_prefix: row.path_prefix } : {}),
  ...(row.client_ip ? { client_ip: row.client_ip } : {}),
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
