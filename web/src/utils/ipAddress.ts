// IP / CIDR 解析单源：v4 八位组、v6 十六进制组、CIDR 判据与长整/大整折算。
//
// 此前四个消费点各写一份（ruleValidation 的写侧判据、trustedProxyRanges 的
// 网段并集键、securityStages 的事件匹配、upstreamKeys 的上游归一键），边界
// 判据已经分叉：前导零、%zone、`::` 展开各按各的宽容度。口径统一在此实现，
// 差异一律由显式参数表达——写侧预校验不得因为共享实现而放松，事件匹配侧也
// 不应因为「统一」而被收紧到丢匹配。
//
// - allowLeadingZeros=false：拒 `01` 这类前导零（后端 netip / WHATWG 同口径），
//   写侧判据必须用这个；true 保留历史宽容（事件匹配侧按十进制数值收）。
// - allowZone=false：拒 `fe80::1%eth0`（写侧 SNI/网段非法）；true 时丢弃 zone
//   再解析（引擎上报的链路本地地址带 zone，匹配侧必须能收）。

/** IPv4 八位组解析选项。 */
interface IPv4OctetOptions {
  readonly allowLeadingZeros: boolean
}

/** IPv6 组解析选项。 */
interface IPv6GroupOptions {
  readonly allowZone: boolean
}

const OCTET_PATTERN = /^\d{1,3}$/
const GROUP_PATTERN = /^[0-9a-fA-F]{1,4}$/

/**
 * IPv4 点分十进制 → 4 个八位组；无法解析返回 null。
 * 只接受纯数字段（不收空格与指数写法——那类字符串在后端必然是非法地址）。
 */
export const parseIPv4Octets = (
  address: string,
  options: IPv4OctetOptions,
): readonly number[] | null => {
  const parts = address.split('.')
  if (parts.length !== 4) return null
  const octets: number[] = []
  for (const part of parts) {
    if (!OCTET_PATTERN.test(part)) return null
    const octet = Number(part)
    if (octet > 255) return null
    // 往返比对：`String(octet) === part` 只在无前导零时成立。
    if (!options.allowLeadingZeros && String(octet) !== part) return null
    octets.push(octet)
  }
  return octets
}

/**
 * IPv6 地址 → 8 个十六进制组；无法解析返回 null。
 *
 * 支持 `::` 压缩（必须代表至少一个被压缩的组）与嵌入 IPv4 尾
 * （`::ffff:1.2.3.4` 按 32 位折算成两组，使同一地址的不同书写形态落到同一
 * 结果上）。不做 trim：带首尾空格的形态是非法地址，写侧判据必须拒（调用方
 * 需要宽容时自己先 trim）。
 */
export const parseIPv6Groups = (
  address: string,
  options: IPv6GroupOptions,
): readonly number[] | null => {
  let text = address
  const zone = text.indexOf('%')
  if (zone >= 0) {
    if (!options.allowZone) return null
    text = text.slice(0, zone)
  }
  const body = text
  if (!body.includes(':') || body.includes('[') || body.includes(']')) return null

  const parseGroups = (segment: string, allowEmbeddedV4: boolean): readonly number[] | null => {
    const parts = segment.split(':')
    const out: number[] = []
    for (let i = 0; i < parts.length; i++) {
      const part = parts[i]
      if (part === '') return null
      if (part.includes('.')) {
        // 嵌入 IPv4 只允许出现在整条地址的最后 32 位（`::` 左侧的段不算末尾）
        if (!allowEmbeddedV4 || i !== parts.length - 1) return null
        // 内嵌 IPv4 的前导零严格度与外层 zone 口径绑同一开关：写侧（allowZone=false）
        // 必须拒 `::ffff:01.2.3.4`——后端 netip.parseIPv4Fields 对前导零必拒
        // （netip.go "IPv4 field has octet with leading zero"）；事件匹配侧
        // （allowZone=true）按数值宽容收，与 toV6BigInt 的链路本地宽容同口径。
        const octets = parseIPv4Octets(part, { allowLeadingZeros: options.allowZone })
        if (!octets) return null
        out.push((octets[0] << 8) | octets[1])
        out.push((octets[2] << 8) | octets[3])
        continue
      }
      if (!GROUP_PATTERN.test(part)) return null
      out.push(Number.parseInt(part, 16))
    }
    return out
  }

  const halves = body.split('::')
  if (halves.length > 2) return null
  if (halves.length === 2) {
    const headText = halves[0]
    const tailText = halves[1]
    const head = headText === '' ? [] : parseGroups(headText, false)
    const tail = tailText === '' ? [] : parseGroups(tailText, true)
    if (head === null || tail === null) return null
    const missing = 8 - head.length - tail.length
    if (missing < 1) return null
    return [...head, ...Array.from({ length: missing }, () => 0), ...tail]
  }
  const groups = parseGroups(body, true)
  return groups !== null && groups.length === 8 ? groups : null
}

/**
 * RFC 5952 压缩写法：最长零组折叠、同长取最前、单零组不折叠、小写。
 * 与 WHATWG / netip 的 IPv6 序列化同形（`::` 折叠形态逐例一致），故不必借道
 * 平台解析器——避免「能过判据却归一失败」的不可达防御分支。
 */
const compressV6Groups = (groups: readonly number[]): string => {
  let bestStart = -1
  let bestLength = 0
  for (let i = 0; i < groups.length; i++) {
    if (groups[i] !== 0) continue
    let end = i
    while (end < groups.length && groups[end] === 0) end++
    if (end - i > bestLength) {
      bestStart = i
      bestLength = end - i
    }
    i = end - 1
  }
  const hex = groups.map((group) => group.toString(16))
  if (bestLength < 2) return hex.join(':')
  const head = hex.slice(0, bestStart).join(':')
  const tail = hex.slice(bestStart + bestLength).join(':')
  return `${head}::${tail}`
}

/**
 * IPv6 字面量的压缩规范形态（小写、去方括号）；非 IPv6 / 非法返回 null。
 * 判据与归一形态同源（同一地址的任何等价写法落到同一串）。
 */
export const canonicalV6Text = (value: string): string | null => {
  const groups = parseIPv6Groups(value, { allowZone: false })
  return groups === null ? null : compressV6Groups(groups)
}

/**
 * IPv4-mapped IPv6（::ffff:a.b.c.d）→ 等价 IPv4 点分串；非 mapped 形态返回 null。
 * 与后端 netip.Addr.Unmap() 同口径：仅 ::ffff:0:0/96 映射族折叠，普通 IPv6
 * （含 ::ffff:0:1.2.3.4 之外的兼容族）不折。判据复用 parseIPv6Groups 的解析结果，
 * 不另写一份地址语法（上游判重单源 upstreamKeys 消费）。
 */
export const unmapV4Text = (value: string): string | null => {
  const groups = parseIPv6Groups(value, { allowZone: false })
  if (!groups) return null
  if (!(groups[0] === 0 && groups[1] === 0 && groups[2] === 0 && groups[3] === 0 && groups[4] === 0 && groups[5] === 0xffff)) return null
  return `${groups[6] >> 8}.${groups[6] & 0xff}.${groups[7] >> 8}.${groups[7] & 0xff}`
}

/** 事件侧宽容 IPv4 解析单源（toV4Long 的实现基座）。
 *  既定口径（与 toV6BigInt 同族，事件匹配侧不收紧——securityStages 事件匹配
 *  消费引擎上报形态）：首尾空白容忍、`%zone` 丢弃、前导零按十进制数值收。
 *  与 split+Number 的历史写法的本质差异：空段/空白段/非十进制形态（`0x1`、
 *  `1e2`、`+1`）一律拒绝——Number('')===0 会把 `1.2.3.`、`1. .2.3` 放行为
 *  0 段，制造从未存在于引擎上报中的地址。写侧预校验不得用本函数（用
 *  parseIPv4Octets({allowLeadingZeros:false})）。模块私有——唯一消费方是
 *  同文件的 toV4Long（exportSurface 守卫禁止零外部消费的导出）。 */
const parseIPv4Lenient = (address: string): readonly number[] | null => {
  const text = address.trim()
  const zone = text.indexOf('%')
  const body = zone >= 0 ? text.slice(0, zone) : text
  if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(body)) return null
  const octets = body.split('.').map((part) => Number(part))
  if (octets.some((octet) => octet > 255)) return null
  return octets
}

/** IPv4 → 32 位无符号整数；无法解析返回 -1（调用方以此为非法哨兵）。
 *  走事件侧宽容单源 parseIPv4Lenient（zone 宽容 + 前导零按数值 + 空段拒绝）。 */
export const toV4Long = (address: string): number => {
  const octets = parseIPv4Lenient(address)
  if (!octets) return -1
  return (((octets[0]! << 24) | (octets[1]! << 16) | (octets[2]! << 8) | octets[3]!) >>> 0)
}

/** IPv6 → 128 位无符号整数；无法解析返回 null。`%zone` 丢弃（引擎上报的
 *  链路本地地址带 zone，匹配侧必须能收；首尾空白同属历史宽容口径）。 */
export const toV6BigInt = (address: string): bigint | null => {
  const groups = parseIPv6Groups(address.trim(), { allowZone: true })
  if (!groups) return null
  let out = 0n
  for (const group of groups) out = (out << 16n) | BigInt(group)
  return out
}

/** 裸地址（非 CIDR）数值相等：同一 IPv6 的大写/非压缩写法落到同一 128 位值；
 *  CIDR、非法地址或跨地址族均返回 false。用于快捷名单精确项判定与移除过滤，
 *  与引擎 netip 二进制匹配语义一致。 */
export const sameBareIpAddress = (left: string, right: string): boolean => {
  const a = left.trim()
  const b = right.trim()
  if (!a || !b || a.includes('/') || b.includes('/')) return false
  const v6a = toV6BigInt(a)
  const v6b = toV6BigInt(b)
  if (v6a !== null && v6b !== null) return v6a === v6b
  if (v6a !== null || v6b !== null) return false
  const v4a = toV4Long(a)
  const v4b = toV4Long(b)
  return v4a >= 0 && v4b >= 0 && v4a === v4b
}

/** 严格 IPv4 判据（写侧预校验：拒前导零）。 */
export const isValidV4 = (value: string): boolean => parseIPv4Octets(value, { allowLeadingZeros: false }) !== null

/** 严格 IPv6 判据（写侧预校验：拒 %zone，不做 trim）。 */
export const isValidV6 = (value: string): boolean => parseIPv6Groups(value, { allowZone: false }) !== null

/**
 * IP 或 CIDR 判据（写侧预校验）：裸 IP 与 `地址/前缀长度` 两种形态。
 * 与后端 parseTrustedProxyPrefix / 规则 IP 条件的写侧门同口径——前端只在
 * 后端**必然拒绝**的形态上拦，故这里严格按地址语法判定。
 */
export const isValidCidr = (rawValue: string): boolean => {
  const value = rawValue.trim()
  if (!value) return false
  const parts = value.split('/')
  if (parts.length > 2) return false

  const address = parts[0] ?? ''
  const isV4 = isValidV4(address)
  const isV6 = !isV4 && isValidV6(address)
  if (!isV4 && !isV6) return false
  if (parts.length === 1) return true

  const prefixText = parts[1] ?? ''
  if (!/^\d+$/.test(prefixText)) return false
  // 前缀位前导零：后端 netip.ParsePrefix 对 len>1 且首字符非 '1'-'9' 的位串必拒
  // （netip.go "bad bits after slash"，strconv.Atoi 虽收前导零但 netip 显式拦）。
  // 单个 '0' 合法（/0 全族）；'00'/'08'/'032' 必拒。前端写侧同口径前置拦截。
  if (prefixText.length > 1 && prefixText[0] === '0') return false
  const prefix = Number(prefixText)
  return prefix >= 0 && prefix <= (isV4 ? 32 : 128)
}

/**
 * CIDR/裸 IP 条目是否包含某 IP（地址列表「CIDR 匹配查询」判定单源）。
 * 同族匹配：v4 条目只匹配 v4 地址，v6 条目只匹配 v6 地址；v4-mapped v6
 * 形态（::ffff:a.b.c.d[/len]）折算为等价 v4 参与匹配；非法输入安全返回
 * false。前缀 0 = 匹配全族地址。
 */
export const cidrContains = (cidr: string, ip: string): boolean => {
  const toNum = (address: string): { num: bigint; bits: number; is4: boolean; mappedPrefix?: number } | null => {
    const octets = parseIPv4Octets(address, { allowLeadingZeros: false })
    if (octets) {
      let num = 0n
      for (const o of octets) num = (num << 8n) | BigInt(o)
      return { num, bits: 32, is4: true }
    }
    const groups = parseIPv6Groups(address, { allowZone: false })
    if (!groups) return null
    // v4-mapped（::ffff:a.b.c.d）：折算为等价 v4
    if (groups.slice(0, 5).every((g) => g === 0) && groups[5] === 0xffff) {
      let num = 0n
      for (const g of groups.slice(6)) num = (num << 16n) | BigInt(g)
      return { num, bits: 32, is4: true, mappedPrefix: 96 }
    }
    let num = 0n
    for (const g of groups) num = (num << 16n) | BigInt(g)
    return { num, bits: 128, is4: false }
  }
  const cidrParts = cidr.trim().split('/')
  // 多斜杠形态非法（与 isValidCidr 同判据）：不得把首段当地址静默命中。
  if (cidrParts.length > 2) return false
  const [cidrAddr, cidrPrefixText] = cidrParts
  const entry = toNum(cidrAddr ?? '')
  const probe = toNum(ip.trim())
  if (!entry || !probe) return false
  // v4-mapped CIDR 折算后与裸 v4 条目等价
  if (entry.is4 !== probe.is4) return false
  let prefix: number
  if (cidrPrefixText === undefined) {
    // 裸 IP（含 mapped 裸 IP，已折算为 32 位）= 精确主机匹配
    prefix = entry.bits
  } else {
    // 前缀过 isValidCidr 同一白名单（纯数字/拒前导零/上界按族）：空前缀
    // Number('') === 0 曾按 /0 命中全族；上界由下方 prefix > entry.bits 复核
    // （mapped 折算后的 32 位口径）。
    if (!/^\d+$/.test(cidrPrefixText)) return false
    if (cidrPrefixText.length > 1 && cidrPrefixText[0] === '0') return false
    prefix = Number(cidrPrefixText)
    // mapped v6 前缀折算：/120 ≡ v4 /24；前缀不足 96 的 mapped 形态无法折算
    if (entry.mappedPrefix === 96) {
      prefix -= entry.mappedPrefix
      if (prefix < 0) return false
    }
  }
  if (prefix > entry.bits) return false
  const shift = BigInt(entry.bits - prefix)
  return entry.num >> shift === probe.num >> shift
}
