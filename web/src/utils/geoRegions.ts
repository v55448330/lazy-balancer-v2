// 地区两级级联 options 纯函数（与策略页 regionCascaderOptions 同构）：
// value 保持中文省名 / 省/市 / 英文国名 / 「海外」哨兵，供后端 regions 匹配；
// label 按语言本地化（zh 中文，en 省名词条 + cityEnName + 英文国名）。
import { cityEnName } from './cityEnNames.ts'
import { hasOwn } from './hasOwn.ts'

// 后端 GeoIP regions 协议哨兵值（与策略页 regionCascaderOptions 同源），非界面展示文案。
const OVERSEAS_PROTOCOL_VALUE = '海外'

export interface GeoRegionTree {
  provinces: string[]
  cities: Record<string, string[]>
  countries?: string[]
  country_names_cn?: Record<string, string>
}

interface GeoRegionOption {
  value: string
  label: string
  children?: GeoRegionOption[]
  [key: string]: unknown
}

export const buildGeoRegionOptions = (
  tree: GeoRegionTree,
  opts?: { locale?: string; t?: (key: string) => string },
): GeoRegionOption[] => {
  const isZh = (opts?.locale ?? 'zh-CN').startsWith('zh')
  const t = opts?.t ?? ((key: string): string => key)
  const options: GeoRegionOption[] = []
  for (const prov of tree.provinces ?? []) {
    if (prov === OVERSEAS_PROTOCOL_VALUE) continue
    const cities = hasOwn(tree.cities ?? {}, prov) ? (tree.cities[prov] ?? []) : []
    let provLabel = prov
    if (!isZh) {
      const mapped = t(`app.security.policies.geo.provinces.${prov}`)
      if (mapped && !mapped.includes('app.security.policies')) provLabel = mapped
    }
    if (cities.length === 0) {
      options.push({ value: prov, label: provLabel })
      continue
    }
    options.push({
      value: prov,
      label: provLabel,
      children: cities.map((city) => ({ value: `${prov}/${city}`, label: isZh ? city : cityEnName(city) })),
    })
  }
  const overseas = tree.countries ?? []
  if ((tree.provinces?.length ?? 0) > 0 || overseas.length > 0) {
    const zhNames = tree.country_names_cn ?? {}
    const children: GeoRegionOption[] = overseas
      .map((country) => ({
        value: country,
        label: isZh ? ((hasOwn(zhNames, country) ? zhNames[country] : undefined) || country) : country,
      }))
      .sort((a, b) => a.label.localeCompare(b.label, 'zh-Hans-CN'))
    options.push({
      value: OVERSEAS_PROTOCOL_VALUE,
      label: t('app.security.policies.geo.overseasGroup'),
      children: children.length > 0 ? children : undefined,
    })
  }
  return options
}


/** 协议海外哨兵值（后端兼容展开为全部海外国家 + 未识别哨兵）。 */
export const OVERSEAS_SENTINEL = OVERSEAS_PROTOCOL_VALUE

/**
 * 存储地域值 -> 父子联动级联 v-model：含 '海外' 哨兵时展开为全部具体海外国家，
 * 使用户在级联面板看到全部海外子节点被勾选（与后端「全部海外」生效语义一致）。
 */
export const toGeoCascaderModel = (saved: readonly string[] | undefined | null, countries: readonly string[]): string[] => {
  const list = (saved ?? []).map((x) => String(x).trim()).filter(Boolean)
  const totalCountries = countries.filter(Boolean)
  if (!list.includes(OVERSEAS_PROTOCOL_VALUE)) {
    return Array.from(new Set(list))
  }
  const nonSentinel = list.filter((x) => x !== OVERSEAS_PROTOCOL_VALUE)
  if (totalCountries.length === 0) return Array.from(new Set(list))
  return Array.from(new Set([...nonSentinel, ...totalCountries]))
}

/**
 * 父子联动级联 v-model -> 存储地域值：选中全部海外国家时归一为紧凑哨兵 '海外'
 * （未来地址库新增国家自动覆盖）；只选部分国家（如取消某一国）时存具体国家列表，
 * 确保被取消的国家不会被 '海外' 哨兵重新带回拦截集。
 */
export const fromGeoCascaderModel = (model: readonly string[] | undefined | null, countries: readonly string[]): string[] => {
  const list = (model ?? []).map((x) => String(x).trim()).filter(Boolean)
  const countrySet = new Set(countries.filter(Boolean))
  const domestic = list.filter((x) => x !== OVERSEAS_PROTOCOL_VALUE && !countrySet.has(x))
  const selectedCountries = list.filter((x) => countrySet.has(x))
  const overseasOut: string[] = []
  if (countrySet.size > 0 && new Set(selectedCountries).size >= countrySet.size) {
    overseasOut.push(OVERSEAS_PROTOCOL_VALUE)
  } else {
    // 若树尚未加载但用户模型里仍只有哨兵，保留哨兵不丢语义。
    if (selectedCountries.length === 0 && list.includes(OVERSEAS_PROTOCOL_VALUE)) overseasOut.push(OVERSEAS_PROTOCOL_VALUE)
    else overseasOut.push(...selectedCountries)
  }
  return Array.from(new Set([...domestic, ...overseasOut]))
}
