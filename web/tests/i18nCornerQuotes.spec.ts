// 界面中文文案不得出现直角引号「」（2026-11-30 用户裁定：引用一律用中文双引号“”）。
//
// 扫描面 = 运行期实际挂载的 zh 词条树（i18n/index.ts 深合并后的树）+ 接口消息中文
// 母本 API_MESSAGE_ZH（后端 message_key 的中文渲染源，由 scripts/gen-api-messages.ts
// 从后端目录生成）。两者都是用户在中文界面上读到的文字；任何字符串值含「或」即红。
// 代码注释不在扫描面（不是界面文本）。
//
// 运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { i18n } from '../src/i18n/index.ts'
import { API_MESSAGE_ZH } from '../src/i18n/apiMessages.ts'

type LocaleTree = { [key: string]: unknown }

const CORNER = /[「」]/

/** 逐叶子收集含直角引号的键路径；返回 `路径 = 值` 列表。 */
const cornerQuoteOffenders = (node: unknown, prefix = ''): string[] => {
  const out: string[] = []
  for (const [key, value] of Object.entries(node as LocaleTree)) {
    const path = prefix ? `${prefix}.${key}` : key
    if (value !== null && typeof value === 'object') {
      out.push(...cornerQuoteOffenders(value, path))
      continue
    }
    if (typeof value === 'string' && CORNER.test(value)) out.push(`${path} = ${value}`)
  }
  return out
}

test('中文词条与接口消息母本不得出现直角引号「」', () => {
  const messages = i18n.global.messages.value as Record<string, LocaleTree>
  const zh = messages['zh-CN']?.app
  assert.ok(zh, 'i18n 实例必须挂载 zh 的 app 词条树')

  const localeOffenders = cornerQuoteOffenders(zh)
  const apiOffenders = Object.entries(API_MESSAGE_ZH)
    .filter(([, value]) => CORNER.test(value))
    .map(([key, value]) => `${key} = ${value}`)
  assert.ok(Object.keys(API_MESSAGE_ZH).length > 1000, `扫描面异常：接口消息母本只有 ${Object.keys(API_MESSAGE_ZH).length} 条，守卫会假绿`)
  assert.deepEqual(localeOffenders, [], `中文词条有 ${localeOffenders.length} 条含直角引号——改成中文双引号“”`)
  assert.deepEqual(apiOffenders, [], `接口消息母本有 ${apiOffenders.length} 条含直角引号——改后端目录的中文字面量后运行 npm run gen:api-messages`)

  // R-1 判别自测：成对的、落单的直角引号都必须被抓到；中文双引号与英文引号不得误报。
  assert.deepEqual(cornerQuoteOffenders({ a: '点击「立即刷新」', b: { c: '落单「引号', d: '正常“引用”与 "quote"' } }), ['a = 点击「立即刷新」', 'b.c = 落单「引号'])
})
