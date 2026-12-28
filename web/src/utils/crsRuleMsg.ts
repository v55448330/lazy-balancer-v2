// CRS 规则英文 msg → 中文标题（方案 a：前端翻译表，英文原样、缺键回落原文）。
// 键与值统一经 cleanCrsRuleMsg 折叠空白：索引原始 msg 偶含换行缩进，先清洗再查表才命中。
import { ref } from 'vue'
import { i18n } from '../i18n/index.ts'
import { hasOwn } from './hasOwn.ts'
import { CRS_RULE_MSG_ZH } from '../locales/zh/crsRuleMsg.ts'

export const cleanCrsRuleMsg = (msg: string): string => msg.replace(/[\r\n\t]+/g, ' ').replace(/\s+/g, ' ').trim()

/** 按当前（或指定）语言返回规则标题：中文且命中翻译表 → 中文标题；其余一律返回清洗后的原文。 */
const remoteCrsMsgZh = ref<Record<string, string>>({})

/** 合并远端拉取的中文标题映射（逐条校验非空、无控制字符与直角引号，原型键安全）。 */
const applyRemoteCrsRuleMsgZh = (incoming: unknown): number => {
  if (!incoming || typeof incoming !== 'object' || Array.isArray(incoming)) return 0
  const next: Record<string, string> = {}
  for (const [rawK, rawV] of Object.entries(incoming as Record<string, unknown>)) {
    const k = cleanCrsRuleMsg(rawK)
    const v = typeof rawV === 'string' ? cleanCrsRuleMsg(rawV) : ''
    if (k !== '' && k !== '__proto__' && v !== '' && v.length <= 200 && !/「|」/.test(v)) {
      Object.defineProperty(next, k, { value: v, enumerable: true, writable: true, configurable: true })
    }
  }
  if (Object.keys(next).length === 0) return 0
  remoteCrsMsgZh.value = { ...remoteCrsMsgZh.value, ...next }
  return Object.keys(next).length
}

let refreshInflight: Promise<void> | null = null
let lastRefreshAt = 0

/** 从节点后端拉取已同步缓存的云端中文标题快照（失败静默保留内置表）。 */
export const refreshCrsRuleMsgZh = (force = false): Promise<void> => {
  if (refreshInflight) return refreshInflight
  if (!force && Date.now() - lastRefreshAt < 60_000) return Promise.resolve()
  lastRefreshAt = Date.now()
  refreshInflight = import('@/utils/api')
    .then(({ request }) => request.get<{ code: number; data?: { messages?: Record<string, unknown> } }>('/security/crs/msg-zh', { silent: true } as Record<string, unknown>))
    .then((res) => {
      applyRemoteCrsRuleMsgZh(res?.data?.messages)
    })
    .catch(() => {})
    .finally(() => {
      refreshInflight = null
    })
  return refreshInflight
}

/** 按当前（或指定）语言返回规则标题：中文优先查同步快照、再查内置翻译表；其余回落清洗后原文。 */
export const crsRuleMsgDisplay = (msg: string, locale?: string): string => {
  const cleaned = cleanCrsRuleMsg(msg ?? '')
  const loc = locale ?? String(i18n.global.locale.value ?? '')
  if (!loc.startsWith('zh') || cleaned === '') return cleaned
  if (hasOwn(remoteCrsMsgZh.value, cleaned)) return remoteCrsMsgZh.value[cleaned]
  return hasOwn(CRS_RULE_MSG_ZH, cleaned) ? CRS_RULE_MSG_ZH[cleaned] : cleaned
}
