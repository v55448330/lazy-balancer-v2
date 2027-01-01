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


/** 协议海外哨兵值（后端 geoipLocOperator 原生展开为全部海外国家 + 未识别哨兵）。 */
export const OVERSEAS_SENTINEL = OVERSEAS_PROTOCOL_VALUE

// 父级折叠核心：集合里含 '海外' 或某省父值（树已全选该父节点）时只保留父级值并剔除其下级项；
// 父级不在集合中（用户取消了部分子项使父级变为半选）时保留集合里的具体子项，绝不重新带回父级全集。
const foldGeoSelection = (values: Iterable<string>, tree: GeoRegionTree): string[] => {
  const present = new Set(Array.from(values).map((x) => String(x).trim()).filter(Boolean))
  const out: string[] = []
  const emitted = new Set<string>()
  const pushOrdered = (v: string): void => { if (!emitted.has(v)) { emitted.add(v); out.push(v) } }
  const overseasSelected = present.has(OVERSEAS_PROTOCOL_VALUE)
  const provinceFolded = new Set<string>()
  for (const prov of tree.provinces ?? []) {
    if (prov === OVERSEAS_PROTOCOL_VALUE) continue
    const cities = (tree.cities ?? {})[prov] ?? []
    const cityKeys = cities.map((c) => `${prov}/${c}`)
    if (present.has(prov) || (cityKeys.length > 0 && cityKeys.every((k) => present.has(k)))) {
      provinceFolded.add(prov)
    }
  }

  // 遍历顺序：先按 tree.provinces / countries 顺序输出折叠父级或保留子项，再兜底未在树中的值
  for (const prov of tree.provinces ?? []) {
    if (prov === OVERSEAS_PROTOCOL_VALUE) continue
    if (provinceFolded.has(prov)) pushOrdered(prov)
  }
  if (overseasSelected) pushOrdered(OVERSEAS_PROTOCOL_VALUE)

  for (const v of present) {
    if (v === OVERSEAS_PROTOCOL_VALUE) continue
    if (provinceFolded.has(v)) continue
    // 已被折叠父省覆盖的城市子项剔除
    const slash = v.indexOf('/')
    if (slash > 0 && provinceFolded.has(v.slice(0, slash))) continue
    // 已折叠为海外哨兵的具体国家子项剔除
    if (overseasSelected && (tree.countries ?? []).includes(v)) continue
    pushOrdered(v)
  }
  return out
}

/** 存储地域值 -> el-tree-select v-model（父级折叠显示，不展开成几百个子项 tag）。 */
export const toGeoTreeModel = (saved: readonly string[] | undefined | null, tree: GeoRegionTree): string[] =>
  foldGeoSelection((saved ?? []).map((x) => String(x)), tree)

/** el-tree-select 用户勾选后取树 getCheckedKeys 全量勾选键 -> 折叠为父级或保留差集子项。 */
export const collapseGeoTreeChecked = (checkedKeys: readonly string[], tree: GeoRegionTree): string[] =>
  foldGeoSelection(checkedKeys, tree)

/** el-tree-select v-model -> 后端存储地域值（'海外' 哨兵与省名原样写入，后端原生覆盖全部下级与未来新增）。 */
export const fromGeoTreeModel = (model: readonly string[] | undefined | null, tree: GeoRegionTree): string[] => {
  const list = (model ?? []).map((x) => String(x).trim()).filter(Boolean)
  const cleaned = Array.from(new Set(list))
  if (cleaned.includes(OVERSEAS_SENTINEL)) {
    // 显式含 '海外' 父级时剔除冗余具体国名（父级已覆盖）
    return foldGeoSelection(cleaned, tree)
  }
  return cleaned
}
