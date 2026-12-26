/**
 * 预置内容名称的多语言渲染单源（策略/名单行按后端下发的 name_key 键化显示）。
 *
 * 后端的预置身份=库存中文名，清单见 internal/models/default_presets.go 的
 * DefaultCatalogPresetIdentities；列表/策略行下发 name_key（`default_preset.<后缀>`），
 * 界面文案由前端词条按码渲染——码去掉 `default_preset.` 前缀即
 * app.security.policies.defaults.presets.<后缀> 的 name/desc。
 *
 * 库内中文名只作身份判据与审计母本，不作展示依据；未登记的行（用户自建/未来新增
 * 未登记）name_key 为空，显示后端原文。
 *
 * 未知码 fail-visible：原样显示码本身并 console.warn（后端新增预置而前端词条
 * 未跟上时界面直接暴露缺词条的码，便于定位），不做静默回落。
 */
const PRESET_PREFIX = 'default_preset.'

type DefaultPresetField = 'name' | 'desc'

/** 预置行最小时需要的最小形状（目录行与 apply 结果项共用）。 */
interface DefaultPresetLike {
  name: string
  name_key?: string
}

/**
 * 预置行的显示文案：`t` 由调用方注入（vue-i18n 组合式 t），按 name_key 查词条；
 * 无 name_key 返回后端原文。
 */
export const defaultPresetLabel = (
  nameKey: string | undefined,
  field: DefaultPresetField,
  t: (key: string) => string,
  fallback: string,
): string => {
  const code = nameKey ?? ''
  if (!code) return fallback
  if (!code.startsWith(PRESET_PREFIX)) {
    console.warn(`[defaultPreset] name_key 不是稳定码（期望 ${PRESET_PREFIX}*）：${code}`)
    return code
  }
  const path = `app.security.policies.defaults.presets.${code.slice(PRESET_PREFIX.length)}.${field}`
  const translated = t(path)
  if (translated === path) {
    console.warn(`[defaultPreset] 预置稳定码缺少词条：${code}`)
    return code
  }
  return translated
}

/** 预置行按行取字段文案（name/desc 共用同一 name_key）。 */
export const defaultPresetRowLabel = (
  row: DefaultPresetLike & { desc?: string },
  field: DefaultPresetField,
  t: (key: string) => string,
): string => {
  const fallback = field === 'name' ? row.name : (row.desc ?? '')
  return defaultPresetLabel(row.name_key, field, t, fallback)
}

