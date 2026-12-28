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
