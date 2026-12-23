// 应用升级检查/启动失败的稳定键解析（纯函数：不依赖 i18n，规格可直接加载）。后端把稳定键放在信封的 data 层：
//   { code, message, message_key, data: { error_key } }
// 升级域当前让 message_key 与 data.error_key 携带同一个稳定键
//（upgrade.noNewerVersion、upgrade.updaterUnavailable…）：全局信封渲染读
// message_key，界面域分类（本 helper）读 data.error_key——两者各司其职。只带
// message_key（或键不在 data 层）的信封不得冒充 error_key：读错层会把每一种
// 失败都显示成同一个兜底文案，防错用例见 web/tests/appUpgradeApi.spec.ts。

export const APP_UPGRADE_ERROR_FALLBACK = 'upgrade.unavailable'

/** 从错误信封取升级域稳定键；形态不符一律回落兜底键。 */
export function appUpgradeErrorKeyOf(envelope: unknown): string {
  if (typeof envelope !== 'object' || envelope === null || !('data' in envelope)) return APP_UPGRADE_ERROR_FALLBACK
  const payload = envelope.data
  if (typeof payload !== 'object' || payload === null || !('error_key' in payload)) return APP_UPGRADE_ERROR_FALLBACK
  const value = payload.error_key
  return typeof value === 'string' && value ? value : APP_UPGRADE_ERROR_FALLBACK
}
