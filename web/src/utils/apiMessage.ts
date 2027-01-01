// 响应消息按键渲染（设计规范 §25-8）。
//
// 后端响应信封带 message_key（语义键）与 message_params（模板参数，按占位符顺序、
// 一律是字符串——就是后端填进 message 的那段文本）时，前端用自己的词条按当前语言
// 渲染提示文字；后端 message 整句只在渲染不出时作回落。apiMessageText 是响应拦截器
// 取「要显示的文字」的唯一入口（utils/api.ts），零 Vue/Element 依赖，node --test
// 可直接求值。
//
// 渲染逐字复现后端 apimsg.Tf 的槽位规则（不是标准 fmt）：%s/%d/%v/%q 各消费一个
// 参数、原样填入，%q 在两侧加引号；%% 输出一个 %；槽以外的写法原样保留、不消费
// 参数；参数用完后占位符原样留下，多出的参数忽略。这样切换文案来源时用户看到的
// 文字不变。拿不准的输入（参数缺失、不是字符串数组）一律回落后端原文——比拼出
// 一句错话安全。tests/apiMessagesParity.spec.ts 与 Go 侧共享夹具钉住两侧逐字相同。

import { API_MESSAGE_EN, API_MESSAGE_ZH } from '../i18n/apiMessages.ts'

/** zh-CN 取中文母本，en 取英文译文（与 i18n 的 Locale 同值域）。 */
export type ApiMessageLocale = 'zh-CN' | 'en'

/** 响应信封里与提示文字有关的字段；未知形态一律按缺失处理。 */
interface ApiMessageEnvelope {
  readonly message?: unknown
  readonly message_key?: unknown
  readonly message_params?: unknown
}

// 模板里的占位符（与后端 Tf 同集合）：%s / %d / %v / %q 各占一槽，%% 是字面百分号。
const VERB = /%[sdvq%]/g

/** 模板里占参数的占位符动词，按出现顺序（%% 不计）。 */
export const templateVerbs = (template: string): string[] =>
  [...template.matchAll(VERB)].map((match) => match[0]).filter((verb) => verb !== '%%').map((verb) => verb[1] as string)

/**
 * 按模板与参数渲染（逐字复现后端 apimsg.Tf）。
 * params 是后端渲染进 message 的那段文本，按占位符顺序排列。
 */
export const formatApiMessage = (template: string, params: readonly string[]): string => {
  let out = ''
  let next = 0
  for (let i = 0; i < template.length; i++) {
    const ch = template[i] as string
    if (ch !== '%') {
      out += ch
      continue
    }
    const code = template[i + 1]
    if (code === '%') {
      out += '%'
      i++
      continue
    }
    if (code === 's' || code === 'd' || code === 'v' || code === 'q') {
      const text = params[next]
      if (text === undefined) {
        out += ch + code // 参数用完了：占位符原样留下（与 Tf 同口径）
      } else {
        out += code === 'q' ? `"${text}"` : text
        next++
      }
      i++
      continue
    }
    out += ch // 槽以外的写法原样保留，不消费参数
  }
  return out
}

/**
 * 响应信封 → 当前语言的提示文字。
 * 有键、词条里有、参数齐 → 渲染结果；其余一律 null（调用方回落后端 message）。
 */
export const apiMessageText = (envelope: unknown, locale: ApiMessageLocale): string | null => {
  // 接受任意输入（axios 的 response.data 是 unknown）：不是对象就按无键处理。
  if (envelope === null || typeof envelope !== 'object') return null
  const { message_key: key, message_params: params } = envelope as ApiMessageEnvelope
  if (typeof key !== 'string' || !key) return null
  // 键来自后端，是外部字符串：读取必须过 hasOwn——'constructor' 这类原型属性名不是词条。
  const template = locale === 'en'
    ? (Object.prototype.hasOwnProperty.call(API_MESSAGE_EN, key) ? API_MESSAGE_EN[key] : undefined)
    : (Object.prototype.hasOwnProperty.call(API_MESSAGE_ZH, key) ? API_MESSAGE_ZH[key] : undefined)
  if (template === undefined) return null
  if (params === undefined) {
    // 没有参数：模板必须不带占位符，否则会渲染出字面 %s——回落后端原文。
    return templateVerbs(template).length === 0 ? template : null
  }
  if (!Array.isArray(params) || !params.every((param) => typeof param === 'string')) return null
  const tokenMap = Object.prototype.hasOwnProperty.call(PARAM_TOKEN_LABELS, key)
    ? PARAM_TOKEN_LABELS[key]
    : undefined
  if (!tokenMap) return formatApiMessage(template, params as string[])
  // 参数值为逗号分隔的稳定枚举键（如 username,display_name）：逐键查当前语言的字段名，
  // 连接符随语言取（en 逗号空格、zh 顿号）。任一令牌未登记则放弃渲染（返回 null 回落），
  // 不把未识别的代码键原样塞进界面句子。
  const localized: string[] = []
  for (const param of params as string[]) {
    const labels: string[] = []
    for (const token of param.split(',')) {
      const label = Object.prototype.hasOwnProperty.call(tokenMap, token) ? tokenMap[token] : undefined
      if (label === undefined) return null
      labels.push(locale === 'en' ? label.en : label['zh-CN'])
    }
    localized.push(labels.join(locale === 'en' ? ', ' : '、'))
  }
  return formatApiMessage(template, localized)
}

// PARAM_TOKEN_LABELS 按词条键登记的「参数枚举令牌 → 各语言字段名」映射：
// 后端只下发语言无关的稳定字段键（不传中文展示文案），界面展示词由前端词条负责。
const PARAM_TOKEN_LABELS: Readonly<Record<string, Readonly<Record<string, { readonly 'zh-CN': string; readonly en: string }>>>> = {
  'user.oidcManagedFieldsReadOnly': {
    username: { 'zh-CN': '用户名', en: 'username' },
    display_name: { 'zh-CN': '显示名', en: 'display name' },
    password: { 'zh-CN': '密码', en: 'password' },
  },
}

// ---------------------------------------------------------------------------
// 结构化文案节点（data.notices / data.rule_warnings / data.restored）
// ---------------------------------------------------------------------------
//
// 导入/还原结果不再把一条中文汇总句交给界面解析：后端下发「词条键 + 结构化
// 参数」的节点树，前端按当前界面语言逐层渲染（多语言标准第 0 节）。
// 节点三形态（与 Go 侧 i18n.Node 的 MarshalJSON 一一对应）：
//   - 字符串：数据文本（规则名、域名、错误原文），原样展示；
//   - {key, params}：词条节点，params 依次填槽，参数本身也可以是节点（嵌套词条）；
//   - {parts, sep}：拼接节点，子节点按 sep 连接（多词条组合句）。

/** 数据文本参数（规则名/域名/错误原文等，原样展示）。 */
type MessageTextNode = string
/** 词条节点：键 + 槽位参数。 */
interface MessageKeyNode {
  readonly key: string
  readonly params?: readonly MessageNode[]
}
/** 拼接节点：子节点按 sep 连接（sep 缺省=直接相接）。 */
interface MessagePartsNode {
  readonly parts: readonly MessageNode[]
  readonly sep?: string
}
/** 结构化文案节点。 */
export type MessageNode = MessageTextNode | MessageKeyNode | MessagePartsNode

/** 英文界面的拼接符：中文母本的分句/列举符号在英文句子里换成 ASCII 形态。 */
const EN_SEPARATORS: Readonly<Record<string, string>> = { '；': '; ', '、': ', ' }

/** 按界面语言取拼接符（中文逐字沿用母本）。 */
const messageSeparator = (sep: string, locale: ApiMessageLocale): string => {
  if (locale !== 'en') return sep
  // 键来自后端（外部字符串）：必须过 hasOwn——'constructor' 这类原型属性名不是拼接符。
  return Object.prototype.hasOwnProperty.call(EN_SEPARATORS, sep) ? (EN_SEPARATORS[sep] as string) : sep
}

const isMessageKeyNode = (node: unknown): node is MessageKeyNode =>
  typeof node === 'object' && node !== null && typeof (node as { key?: unknown }).key === 'string'

const isMessagePartsNode = (node: unknown): node is MessagePartsNode =>
  typeof node === 'object' && node !== null && Array.isArray((node as { parts?: unknown }).parts)

/**
 * 节点 → 当前语言的文字。渲染不出（未登记的词条 / 参数与模板槽位不符 / 形态
 * 不认识）返回 null：调用方必须显性暴露（显示键本身 + console.warn），不得
 * 静默回落到中文母本——那正是英文界面夹中文的来源。
 */
export const renderMessageNode = (node: MessageNode, locale: ApiMessageLocale): string | null => {
  if (typeof node === 'string') return node
  if (isMessagePartsNode(node)) {
    const rendered: string[] = []
    for (const part of node.parts) {
      const text = renderMessageNode(part, locale)
      if (text === null) return null
      rendered.push(text)
    }
    return rendered.join(messageSeparator(node.sep ?? '', locale))
  }
  if (isMessageKeyNode(node)) {
    const dictionary = locale === 'en' ? API_MESSAGE_EN : API_MESSAGE_ZH
    if (!Object.prototype.hasOwnProperty.call(dictionary, node.key)) return null
    const template = dictionary[node.key] as string
    const params = node.params
    if (params === undefined) {
      return templateVerbs(template).length === 0 ? template : null
    }
    const rendered: string[] = []
    for (const param of params) {
      const text = renderMessageNode(param, locale)
      if (text === null) return null
      rendered.push(text)
    }
    // 槽位对账与 Tf 同口径：参数少于槽位 → 会露出 %s（渲染不出，显性失败）；
    // 参数多于槽位 → 多余参数忽略（与 Tf 一致）。
    if (rendered.length < templateVerbs(template).length) return null
    return formatApiMessage(template, rendered)
  }
  return null
}
