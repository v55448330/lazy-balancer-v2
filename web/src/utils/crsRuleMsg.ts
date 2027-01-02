// CRS 规则英文 msg → 中文标题（方案 a：前端翻译表，英文原样、缺键回落原文）。
// 键与值统一经 cleanCrsRuleMsg 折叠空白：索引原始 msg 偶含换行缩进，先清洗再查表才命中。
import { ref } from 'vue'
import { i18n } from '../i18n/index.ts'
import { hasOwn } from './hasOwn.ts'
import { CRS_RULE_MSG_ZH, CRS_RULE_MSG_FALLBACK_ZH } from '../locales/zh/crsRuleMsg.ts'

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

const escapeRegExp = (s: string): string => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')

// 预编译含宏英文模板键的正则：目录未展开模板与运行时展开后的 msg 都能命中对应中文规则标题。
const macroTemplatesZh: { key: string; re: RegExp; zh: string }[] = Object.entries(CRS_RULE_MSG_ZH)
  .filter(([k]) => k.includes('%{'))
  .map(([k, zh]) => {
    const parts = k.split(/%\{[^}]+\}/)
    return { key: k, re: new RegExp('^' + parts.map(escapeRegExp).join('(.+?)') + '$'), zh }
  })

/** 渲染含宏中文模板：捕获值为具体运行时值（非宏）时代入；否则剥离参数槽，保证永不输出裸 %{ 宏。 */
const renderMacroTemplateZh = (enKey: string, zhTpl: string, caps: string[] | null): string => {
  if (caps && caps.length > 0 && caps.every((c) => { const s = c.trim(); return s !== '' && s.indexOf('%{') === -1 })) {
    let i = 0
    const filled = cleanCrsRuleMsg(zhTpl.replace(/%\{[^}]+\}/g, () => cleanCrsRuleMsg(caps[i++] ?? '')))
    if (!filled.includes('%{') && !/（\s*）|\(\s*\)/.test(filled)) return filled
  }
  if (enKey.startsWith('Anomaly Scores:')) return CRS_RULE_MSG_FALLBACK_ZH.anomalyDetail
  const stripped = zhTpl
    .replace(/（[^（）]*%\{[^}]*\}[^（）]*）/g, '')
    .replace(/\([^()]*%\{[^}]*\}[^()]*\)/g, '')
    .replace(/%\{[^}]*\}/g, '')
    .replace(/\s{2,}/g, ' ')
    .replace(/([一-龥])\s+([一-龥])/g, '$1$2')
    .replace(/[\s:：\-—]+$/g, '')
    .trim()
  return stripped || CRS_RULE_MSG_FALLBACK_ZH.generic
}

/** 按当前（或指定）语言返回规则标题：中文优先查同步快照、再查内置翻译表与宏模板；其余回落清洗后原文。 */
export const crsRuleMsgDisplay = (msg: string, locale?: string): string => {
  const cleaned = cleanCrsRuleMsg(msg ?? '')
  const loc = locale ?? String(i18n.global.locale.value ?? '')
  if (!loc.startsWith('zh') || cleaned === '') return cleaned
  if (hasOwn(remoteCrsMsgZh.value, cleaned)) {
    const remote = remoteCrsMsgZh.value[cleaned]
    if (!remote.includes('%{')) return remote
  }
  const zh = hasOwn(CRS_RULE_MSG_ZH, cleaned) ? CRS_RULE_MSG_ZH[cleaned] : ''
  if (zh !== '') {
    if (!zh.includes('%{')) return zh
    return renderMacroTemplateZh(cleaned, zh, null)
  }
  for (const entry of macroTemplatesZh) {
    const m = entry.re.exec(cleaned)
    if (m) return renderMacroTemplateZh(entry.key, entry.zh, m.slice(1))
  }
  if (cleaned.includes('%{')) {
    return cleaned
      .replace(/（[^（）]*%\{[^}]*\}[^（）]*）/g, '')
      .replace(/\([^()]*%\{[^}]*\}[^()]*\)/g, '')
      .replace(/%\{[^}]*\}/g, '')
      .replace(/[\s:：\-—]+$/g, '')
      .trim() || CRS_RULE_MSG_FALLBACK_ZH.generic
  }
  return cleaned
}
