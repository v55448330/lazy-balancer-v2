/**
 * 默认策略目录（「默认策略」预览弹框）预置名称的多语言单源。
 *
 * 后端的预置身份=库存中文名（列表按 name+system=0、策略按 name+is_default_policy=1
 * 认行），清单见 internal/models/default_presets.go 的
 * DefaultCatalogPresetIdentities；目录接口为预置行下发 name_key（`default_preset.<后缀>`），
 * 界面文案由前端词条按码渲染——码去掉 `default_preset.` 前缀即
 * app.security.policies.defaults.presets.<后缀> 的 name/desc/content。
 *
 * 库内中文名只作身份判据与审计母本，不作展示依据；未登记的行（用户自建/未来新增
 * 未登记）name_key 为空，显示后端原文。
 *
 * 未知码 fail-visible：原样显示码本身并 console.warn（后端新增预置而前端词条
 * 未跟上时界面直接暴露缺词条的码，便于定位），不做静默回落。
 */
const PRESET_PREFIX = 'default_preset.'

type DefaultPresetField = 'name' | 'desc' | 'content'

/** 预置行最小时需要的最小形状（目录行与 apply 结果项共用）。 */
interface DefaultPresetLike {
  name: string
  name_key?: string
}

/** 内置系统名单的身份（目录 system_lists；name 是策略 refs 的匹配键）。 */
interface DefaultPresetSystemListLike {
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

/** 预置行按行取字段文案（name/desc/content 共用同一 name_key）。 */
export const defaultPresetRowLabel = (
  row: DefaultPresetLike & { desc?: string; content?: string },
  field: DefaultPresetField,
  t: (key: string) => string,
): string => {
  const fallback = field === 'name' ? row.name : field === 'desc' ? (row.desc ?? '') : (row.content ?? '')
  return defaultPresetLabel(row.name_key, field, t, fallback)
}

/**
 * 策略引用的内置系统名单名：按目录 system_lists 的 name→name_key 映射渲染；
 * 查不到（旧后端未下发该表）回落后端原文。
 */
export const defaultPresetSystemListLabel = (
  name: string,
  systemLists: ReadonlyArray<DefaultPresetSystemListLike> | undefined,
  t: (key: string) => string,
): string => {
  const key = systemLists?.find((item) => item.name === name)?.name_key
  return defaultPresetLabel(key, 'name', t, name)
}
