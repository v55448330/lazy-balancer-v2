// 应用预览纯函数：直接变更与托管状态同步分层、提示合并（无 Vue / i18n 依赖，便于行为直测）。
export interface PreviewActionLike {
  op: string
  scenario: string
  name?: string
  policy_id?: number
  site_id?: number
  direct?: boolean
}

export interface NoticeLike {
  code: string
  scenario: string
  site_id: number
  policy_id: number
  detail?: string
}

export interface GroupedPreviewNotice {
  kind: 'unsupported' | 'customized' | 'other'
  code: string
  /** 原始 notice 条数（聚合前）。 */
  count: number
  scenarios: string[]
  siteIds: number[]
  siteNames: string[]
  policyIds: number[]
  detail: string
  siteId: number
  scenario: string
}

/** 直接变更 / 托管状态同步分组；旧后端未下发 direct 字段时全部进 direct，避免全部折进折叠区。 */
export const partitionPreviewActions = <T extends PreviewActionLike>(actions: readonly T[]): { direct: T[]; sync: T[] } => {
  if (actions.length === 0) return { direct: [], sync: [] }
  if (actions.every((action) => action.direct === undefined)) return { direct: [...actions], sync: [] }
  return {
    direct: actions.filter((action) => action.direct !== false),
    sync: actions.filter((action) => action.direct === false),
  }
}

const pushSiteId = (ids: number[], id: number): void => {
  if (id > 0 && !ids.includes(id)) ids.push(id)
}

/** unsupported_site 全量合并一行；customized_overwritten 按场景聚合；其余逐条保留。 */
export const groupPreviewNotices = (notices: readonly NoticeLike[], opts?: { siteName?: (id: number) => string }): GroupedPreviewNotice[] => {
  const out: GroupedPreviewNotice[] = []
  let unsupported: GroupedPreviewNotice | null = null
  const customizedByScenario = new Map<string, GroupedPreviewNotice>()

  for (const n of notices) {
    if (n.code === 'unsupported_site') {
      if (!unsupported) {
        unsupported = { kind: 'unsupported', code: n.code, count: 0, scenarios: [], siteIds: [], siteNames: [], policyIds: [], detail: '', siteId: 0, scenario: '' }
        out.push(unsupported)
      }
      unsupported.count += 1
      if (n.scenario && !unsupported.scenarios.includes(n.scenario)) unsupported.scenarios.push(n.scenario)
      pushSiteId(unsupported.siteIds, n.site_id)
      continue
    }
    if (n.code === 'customized_overwritten') {
      const key = n.scenario || ''
      let row = customizedByScenario.get(key)
      if (!row) {
        row = { kind: 'customized', code: n.code, count: 0, scenarios: key ? [key] : [], siteIds: [], siteNames: [], policyIds: [], detail: n.detail ?? '', siteId: 0, scenario: key }
        customizedByScenario.set(key, row)
        out.push(row)
      }
      row.count += 1
      pushSiteId(row.siteIds, n.site_id)
      if (n.policy_id > 0 && !row.policyIds.includes(n.policy_id) && row.policyIds.length < 50) row.policyIds.push(n.policy_id)
      continue
    }
    out.push({
      kind: 'other',
      code: n.code,
      count: 1,
      scenarios: n.scenario ? [n.scenario] : [],
      siteIds: n.site_id > 0 ? [n.site_id] : [],
      siteNames: opts?.siteName && n.site_id > 0 ? [opts.siteName(n.site_id)] : [],
      policyIds: n.policy_id > 0 ? [n.policy_id] : [],
      detail: n.detail ?? '',
      siteId: n.site_id > 0 ? n.site_id : 0,
      scenario: n.scenario || '',
    })
  }

  if (unsupported) {
    unsupported.siteNames = opts?.siteName ? unsupported.siteIds.map(opts.siteName) : []
    unsupported.siteId = unsupported.siteIds[0] ?? 0
    unsupported.scenario = unsupported.scenarios[0] ?? ''
  }
  for (const row of customizedByScenario.values()) {
    row.siteNames = opts?.siteName ? Array.from(new Set(row.siteIds.map(opts.siteName))) : []
    row.siteId = row.siteIds[0] ?? 0
  }
  return out
}
