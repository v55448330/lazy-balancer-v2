// 应用升级检查/启动失败的稳定键解析（纯函数：不依赖 i18n，规格可直接加载）。后端把稳定键放在信封的 data 层：
//   { code, message, message_key, data: { error_key } }
// message_key 与 error_key 不在同一层——message_key 是通用的请求/服务端结论，
// error_key 才是升级域的稳定键（upgrade.noNewerVersion、upgrade.updaterUnavailable…）。
// 读错层会把每一种失败都显示成同一个兜底文案。

export const APP_UPGRADE_ERROR_FALLBACK = 'upgrade.unavailable'

/** 从错误信封取升级域稳定键；形态不符一律回落兜底键。 */
export function appUpgradeErrorKeyOf(envelope: unknown): string {
  if (typeof envelope !== 'object' || envelope === null || !('data' in envelope)) return APP_UPGRADE_ERROR_FALLBACK
  const payload = envelope.data
  if (typeof payload !== 'object' || payload === null || !('error_key' in payload)) return APP_UPGRADE_ERROR_FALLBACK
  const value = payload.error_key
  return typeof value === 'string' && value ? value : APP_UPGRADE_ERROR_FALLBACK
}
