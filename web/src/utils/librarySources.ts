/**
 * 规则库内置源（威胁情报库/爬虫地址库）展示名的多语言渲染单源。
 *
 * 后端的源身份=注册名（ustc/firehol_l1/et_compromised/googlebot/gptbot/
 * bingbot/so360spider），展示名稳定码由端点按注册名派生（单源
 * internal/models/default_presets.go 的 DefaultCatalogPresetIdentities；爬虫
 * 源展示名与内置名单名同一事实源，复用名单键）。界面文案由前端词条渲染，
 * 库内 display_name 只作无键行（带外未知名源）的原文回落。
 *
 * 未知码 fail-visible：码格式不对或缺词条时原样显示码并 console.warn，不静默
 * 回落中文（回落会让「后端加了源、前端没加词条」在英文界面无声漏译）。
 */
import { defaultPresetLabel } from './defaultPresets.ts'

interface LibrarySourceLike {
  name: string
  display_name?: string
  name_key?: string
}

/** 源行展示名：按 name_key 查词条；无键（未登记源/旧后端）显示后端原文。 */
export const librarySourceLabel = (
  row: LibrarySourceLike,
  t: (key: string) => string,
): string => defaultPresetLabel(row.name_key, 'name', t, row.display_name || row.name)
