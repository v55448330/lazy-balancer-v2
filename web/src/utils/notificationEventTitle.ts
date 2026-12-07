import { hasOwn } from './hasOwn.ts'

/**
 * 事件可读标题多语言（通知中心规则浮层、概览「按事件」分布图、投递记录共用）。
 *
 * 命中当前语言的 eventTitles 即返回（tm 原始对象索引——事件键含点号，不走 t 的
 * 路径解析）；否则回退后端标题，再回退事件键。后端标题是中文母本或裸事件键，
 * 不得直出。
 */
export const notificationEventTitle = (
  tm: (key: string) => unknown,
  eventType: string,
  fallback: string,
): string => {
  const m = (tm('app.notification.eventTitles') || {}) as Record<string, string>
  if (hasOwn(m, eventType)) return m[eventType]
  return fallback || eventType
}
