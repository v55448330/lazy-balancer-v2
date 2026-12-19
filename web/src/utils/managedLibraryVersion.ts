/** Lazy 威胁库版本短摘要：日期取前 10 位、内容摘要取 mds- 后 8 位。
 *  不是这两种形态的值（「—」「未安装」、已是短版本）原样返回。 */
export const compactManagedVersion = (raw: string): string => {
  const date = raw.match(/^(\d{4}\.\d{2}\.\d{2})/)
  if (date) return date[1]
  if (raw.startsWith('mds-') && raw.length > 12) return `mds-${raw.slice(4, 12)}`
  return raw
}
