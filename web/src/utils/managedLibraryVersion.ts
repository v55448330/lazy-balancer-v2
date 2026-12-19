import type { LicenseOverview } from '@/types/license'

/** Lazy 威胁库在规则库表与安全总览里的版本：两类内容日期的最大值（形如 2026.12.14），与威胁情报库
 *  「取各源最新版本」同一口径。规则包版本形如 cve@2026.12.14，地址库版本形如 2026.12.14.0900，
 *  都取其中的日期；没有任何可识别日期时返回空串，由调用方决定兜底。 */
export const managedLibraryContentDate = (
  overview: Pick<LicenseOverview, 'rule_packs' | 'managed_defense'> | null | undefined,
): string => {
  if (!overview) return ''
  const versions = [
    ...overview.rule_packs.map((pack) => pack.version ?? ''),
    overview.managed_defense?.rule_packs?.version ?? '',
    overview.managed_defense?.ip_feed?.version ?? '',
  ]
  return versions.map((version) => version.match(/\d{4}\.\d{2}\.\d{2}/)?.[0] ?? '').filter(Boolean).sort().pop() ?? ''
}

/** Lazy 威胁库版本短摘要：日期取前 10 位、内容摘要取 mds- 后 8 位。
 *  不是这两种形态的值（「—」「未安装」、已是短版本）原样返回。 */
export const compactManagedVersion = (raw: string): string => {
  const date = raw.match(/^(\d{4}\.\d{2}\.\d{2})/)
  if (date) return date[1]
  if (raw.startsWith('mds-') && raw.length > 12) return `mds-${raw.slice(4, 12)}`
  return raw
}
