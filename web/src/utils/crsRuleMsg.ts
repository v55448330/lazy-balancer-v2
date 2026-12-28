// CRS 规则英文 msg → 中文标题（方案 a：前端翻译表，英文原样、缺键回落原文）。
// 键与值统一经 cleanCrsRuleMsg 折叠空白：索引原始 msg 偶含换行缩进，先清洗再查表才命中。
import { i18n } from '../i18n/index.ts'
import { hasOwn } from './hasOwn.ts'
import { CRS_RULE_MSG_ZH } from '../locales/zh/crsRuleMsg.ts'

export const cleanCrsRuleMsg = (msg: string): string => msg.replace(/[\r\n\t]+/g, ' ').replace(/\s+/g, ' ').trim()

/** 按当前（或指定）语言返回规则标题：中文且命中翻译表 → 中文标题；其余一律返回清洗后的原文。 */
export const crsRuleMsgDisplay = (msg: string, locale?: string): string => {
  const cleaned = cleanCrsRuleMsg(msg ?? '')
  const loc = locale ?? String(i18n.global.locale.value ?? '')
  if (!loc.startsWith('zh') || cleaned === '') return cleaned
  return hasOwn(CRS_RULE_MSG_ZH, cleaned) ? CRS_RULE_MSG_ZH[cleaned] : cleaned
}
