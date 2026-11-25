// 库值消息（message + message_key/message_params）的渲染入口。
//
// 任务消息（cert_jobs.message，或任务监控下发的同名三元组）落库时同时写中文母本
// 与稳定键 + 参数（后端 2026-11-25 裁定：只下发键与参数）。前端在展示点统一走本
// 助手：有键且当前语言有词条、参数齐 → 渲染；否则回落后端原文（历史行/未键化的
// 阶段细节没有键，回落是预期形态，不是错误）。渲染逻辑与响应信封同源
// utils/apiMessage 的 apiMessageText），不另写一份槽位填充。
import { i18n } from '@/i18n/index'
import { apiMessageText, type ApiMessageLocale } from '@/utils/apiMessage'

/** 后端库值消息的三字段（snake_case，与 wire 形态一致）。 */
interface StoredKeyedMessage {
  message?: string | null
  message_key?: string | null
  message_params?: readonly string[] | null
}

/** 库值消息 → 当前界面语言文字；渲染不出时回落后端 message 原文。 */
export const storedMessageText = (item: StoredKeyedMessage | null | undefined): string => {
  if (!item) return ''
  const rendered = apiMessageText(item, i18n.global.locale.value as ApiMessageLocale)
  return rendered ?? (item.message ?? '')
}
