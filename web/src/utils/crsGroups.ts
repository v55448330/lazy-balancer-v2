/**
 * CRS 规则组选择面的取值口径（安全策略编辑器 / 冲突视图 / peer 视图共用）。
 *
 * 存储形态是混合的（两位组号 ∪ 6 位规则 ID ∪ 历史文件名前缀），归一口径必须在
 * 一处：后端 Include 以两位组代码为键，历史文件前缀（REQUEST-9<code>-*.conf）
 * 折算成组号；系统基础组（01/49/59，后端强制加载）与基础设施规则 ID
 * （901/949/959）按后端写入面同语义剥离。
 *
 * 关键语义（不可识别的形态**保留**）：三字符组码、区间遗留（942100-942200）、
 * 任意残留文本一律原样返回——编辑器打开即归一，丢弃这些值会让任意一次保存
 * 静默裁短用户配置；而当归一后整组为空时，渲染语义会从「只评估指定组」变成
 * 「加载全部 CRS 规则」，WAF 评估面被无声扩大。保留值由选择器侧的 ghost 标签
 * 给出可读说明与删除入口。
 */

import { parseCrsFilename } from './securityStages.ts'

/** 系统基础组（初始化 901 / 请求评估 949 / 响应评估 959 的两位组码）。 */
export const CRS_INFRA_GROUP_CODES: readonly string[] = ['01', '49', '59']

/** 规则组选择不提供、但存储回读时给专属说明的隐藏组码（99 = 通用误报豁免）。 */
export const CRS_HIDDEN_GROUP_CODES: readonly string[] = ['99']

/** crs_rule_groups 条目上限（与后端 services.CRSRuleGroupsMaxEntries 保持一致）。 */
export const CRS_RULE_GROUPS_MAX_ENTRIES = 200

/** 基础设施规则 ID 前缀（901 初始化 / 949 请求评估 / 959 响应评估）。 */
const CRS_INFRA_ID_PREFIXES = ['901', '949', '959']

export const isInfraRuleId = (id: string): boolean => CRS_INFRA_ID_PREFIXES.some((prefix) => id.startsWith(prefix))

/** 初始化规则 ID（901xxx）：排除目标不得提供（后端硬拒，提供即必现 400） */
export const isInitRuleId = (id: string): boolean => id.startsWith('901')

/**
 * 归一已存/已选值：可识别形态折算成组号，不可识别形态原样保留（见文件头）。
 * 结果去重且保持首次出现顺序。
 */
export const normalizeCrsGroups = (values: readonly string[]): string[] => {
  const normalized = values.map((value) => {
    if (/^\d{2}$/.test(value)) return value
    if (/^\d{6}$/.test(value)) return isInfraRuleId(value) ? '' : value
    return parseCrsFilename(value)?.code ?? value
  }).filter((code) => code !== '' && !CRS_INFRA_GROUP_CODES.includes(code))
  return [...new Set(normalized)]
}

export interface CrsGroupMeta {
  readonly value: string
  readonly label: string
}

export interface CrsRuleLeafMeta {
  readonly id: string
  readonly label: string
  readonly file: string
  readonly category: string
  readonly fullLabel: string
}

/** CRS 规则组二级级联选项节点（与 Element Plus CascaderOption 结构兼容，不引入运行时重依赖）。 */
export interface CrsCascaderNode {
  [key: string]: unknown
  value: string
  label: string
  isRule?: boolean
  file?: string
  category?: string
  fullLabel?: string
  children?: CrsCascaderNode[]
}

interface CrsFilterableNode {
  readonly text?: string
  readonly pathLabels?: readonly string[]
  readonly data?: Record<string, unknown>
}

/**
 * 构造 CRS 规则组二级选项树（一级组节点 → 二级规则叶）：
 * 索引按文件名两位组号一次分桶（O(N)），剔除基础设施规则 ID（901/949/959）。
 * 某组无匹配索引规则（如索引加载失败或未就绪）时不挂 children，组节点自动作为可选叶子，
 * 避免整组选择被阻塞。
 */
export const buildCrsCascaderOptions = (
  groups: readonly CrsGroupMeta[],
  indexRules: readonly CrsRuleLeafMeta[],
): CrsCascaderNode[] => {
  const byGroup = new Map<string, CrsRuleLeafMeta[]>()
  for (const rule of indexRules) {
    if (isInfraRuleId(rule.id)) continue
    const code = parseCrsFilename(rule.file)?.code ?? ''
    if (code === '') continue
    const bucket = byGroup.get(code)
    if (bucket) bucket.push(rule)
    else byGroup.set(code, [rule])
  }
  return groups.map((group): CrsCascaderNode => {
    const rules = byGroup.get(group.value)
    if (!rules || rules.length === 0) {
      return { value: group.value, label: group.label }
    }
    return {
      value: group.value,
      label: group.label,
      children: rules.map((r): CrsCascaderNode => ({
        value: r.id,
        label: `${r.id} — ${r.label}`,
        isRule: true,
        file: r.file,
        category: r.category,
        fullLabel: r.fullLabel,
      })),
    }
  })
}

interface CrsOptionIndex {
  readonly groupChildIds: Map<string, string[]>
  readonly leafGroups: Set<string>
  readonly ruleToGroup: Map<string, string>
}

const indexCrsCascaderOptions = (options: readonly CrsCascaderNode[]): CrsOptionIndex => {
  const groupChildIds = new Map<string, string[]>()
  const leafGroups = new Set<string>()
  const ruleToGroup = new Map<string, string>()
  for (const group of options) {
    if (group.children && group.children.length > 0) {
      const ids: string[] = []
      for (const child of group.children) {
        ids.push(child.value)
        ruleToGroup.set(child.value, group.value)
      }
      groupChildIds.set(group.value, ids)
    } else {
      leafGroups.add(group.value)
    }
  }
  return { groupChildIds, leafGroups, ruleToGroup }
}

const isMappedCrsValue = (value: string, idx: CrsOptionIndex): boolean => {
  const v = value.trim()
  if (/^\d{2}$/.test(v)) return idx.groupChildIds.has(v) || idx.leafGroups.has(v)
  if (/^\d{6}$/.test(v)) return idx.ruleToGroup.has(v)
  return false
}

/**
 * 读侧桥接（存储值 → Element Plus 标准父子联动级联叶路径）：
 * 两位组号有子规则时展开为全部子叶路径（Element Plus 自动将父组置全选且右侧二级全勾）；
 * 无子规则时退化为单段叶路径 [组号]；混合旧数据（组号与子 ID 共存）自动去重；
 * 不可映射值不产出路径（由 ghost 标签承载）。
 */
export const crsGroupsToCascaderPaths = (
  storedValues: readonly string[],
  options: readonly CrsCascaderNode[],
): string[][] => {
  const idx = indexCrsCascaderOptions(options)
  const paths: string[][] = []
  const seen = new Set<string>()
  const pushUnique = (path: string[]): void => {
    const key = path.join('/')
    if (seen.has(key)) return
    seen.add(key)
    paths.push(path)
  }
  for (const raw of storedValues) {
    const v = raw.trim()
    if (/^\d{2}$/.test(v)) {
      const children = idx.groupChildIds.get(v)
      if (children) {
        for (const id of children) pushUnique([v, id])
      } else if (idx.leafGroups.has(v)) {
        pushUnique([v])
      }
    } else if (/^\d{6}$/.test(v)) {
      const groupCode = idx.ruleToGroup.get(v)
      if (groupCode !== undefined) pushUnique([groupCode, v])
    }
  }
  return paths
}

/**
 * 写侧桥接（级联叶路径 → 存储值）：
 * 某组下全部二级规则均被勾选时自动折叠为两位组号，保持存储形态与渲染契约不变；
 * 仅勾选部分子规则时保留 6 位规则 ID（按组内规则顺序确定性输出）；
 * 现有存储中无法映射到当前选项树的 ghost 值（含索引未就绪时的 6 位 ID）原样保留。
 */
export const cascaderPathsToCrsGroups = (
  paths: readonly (readonly string[])[],
  options: readonly CrsCascaderNode[],
  currentStored: readonly string[],
): string[] => {
  const idx = indexCrsCascaderOptions(options)
  const groupOrder: string[] = []
  const seenGroups = new Set<string>()
  const selectedLeafGroups = new Set<string>()
  const selectedByGroup = new Map<string, Set<string>>()

  for (const path of paths) {
    if (path.length === 0) continue
    const groupCode = (path[0] ?? '').trim()
    if (groupCode === '') continue
    if (!seenGroups.has(groupCode)) {
      seenGroups.add(groupCode)
      groupOrder.push(groupCode)
    }
    if (path.length === 1) {
      selectedLeafGroups.add(groupCode)
      continue
    }
    const ruleId = (path[path.length - 1] ?? '').trim()
    if (ruleId === '') continue
    let picked = selectedByGroup.get(groupCode)
    if (!picked) {
      picked = new Set<string>()
      selectedByGroup.set(groupCode, picked)
    }
    picked.add(ruleId)
  }

  const out: string[] = []
  for (const code of groupOrder) {
    if (selectedLeafGroups.has(code)) {
      out.push(code)
      continue
    }
    const allIds = idx.groupChildIds.get(code)
    const picked = selectedByGroup.get(code)
    if (!picked || picked.size === 0) continue
    if (allIds && allIds.length > 0 && allIds.every((id) => picked.has(id))) {
      out.push(code)
    } else if (allIds) {
      for (const id of allIds) {
        if (picked.has(id)) out.push(id)
      }
    } else {
      for (const id of picked) out.push(id)
    }
  }

  const ghosts = currentStored.filter((v) => !isMappedCrsValue(v, idx))
  return [...new Set([...out, ...ghosts])]
}

/** 大小写无关检索：同时匹配规则 ID、截断与完整描述、所属组名、文件名与分类。 */
export const matchesCrsCascaderFilter = (node: CrsFilterableNode, keyword: string): boolean => {
  const q = keyword.trim().toLowerCase()
  if (q === '') return true
  const data = node.data
  const candidates: unknown[] = [
    node.text,
    ...(node.pathLabels ?? []),
    data?.value,
    data?.file,
    data?.fullLabel,
    data?.category,
  ]
  return candidates.some((s) => typeof s === 'string' && s.toLowerCase().includes(q))
}
