// 仪表盘「负载均衡规则」表列宽预算钉（DS-TB-21 列宽分配法，2026-12-01 用户裁定：
// 「仪表盘页出现了折行和省略号，可以占用规则名称列宽解决」）：
//   短列按语言补足内容预算（负载策略 zh 88 / en 144「Least connections」、处理中 76/92、
//   健康状态 88/96、状态 70/100「Enabled」、协议 85/92「Protocol」），等额从规则名称列 min-width 让出，
//   **两语言静态列宽合计恒等 1425**——任何单侧改动即红。
//   判别自检：把名称列改回 300 → en 合计断言必红。
//
// 运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, openTags } from './_helpers.ts'

const page = code('src/views/Dashboard.vue')

const columnTag = (key: string): string => {
  const tag = openTags(page, 'el-table-column').find((t) => t.includes(`t('common.app.dashboard.${key}')`))
  assert.ok(tag, `找不到列 dashboard.${key}`)
  return tag
}
/** 语言分档宽度：`isEn ? N : M` 取 N（en）/ M（zh）；无分档取固定值。 */
const widthOf = (tag: string, attr: ':width' | ':min-width', lang: 'en' | 'zh'): number => {
  const bare = attr.slice(1)
  const m = tag.match(new RegExp(`(?:${attr}="(?:\\(isEn \\? (\\d+) : (\\d+)\\)|isEn \\? (\\d+) : (\\d+))"|${bare}="(\\d+)")`))
  assert.ok(m, `列宽表达式形态不符：${tag}`)
  if (m[5] !== undefined) return Number(m[5])
  return Number(lang === 'en' ? (m[1] ?? m[3]) : (m[2] ?? m[4]))
}

const COLUMNS: ReadonlyArray<readonly [string, ':width' | ':min-width']> = [
  ['ruleName', ':min-width'],
  ['protocol', ':width'],
  ['port', ':width'],
  ['strategy', ':width'],
  ['status', ':width'],
  ['requestsCol', ':width'],
  ['statusCodes', ':width'],
  ['inboundCol', ':width'],
  ['outboundCol', ':width'],
  ['inFlightCol', ':width'],
  ['health', ':width'],
]

const totalOf = (text: string, lang: 'en' | 'zh'): number => {
  const tags = openTags(text, 'el-table-column')
  return COLUMNS.reduce((sum, [key, attr]) => {
    const tag = tags.find((t) => t.includes(`t('common.app.dashboard.${key}')`)) ?? ''
    return sum + widthOf(tag, attr, lang)
  }, 0)
}

test('仪表盘规则表：短列按语言补足内容预算，静态合计两语言恒等 1425', () => {
  const en = totalOf(page, 'en')
  const zh = totalOf(page, 'zh')
  assert.equal(en, 1425, `en 合计=${en}`)
  assert.equal(zh, 1425, `zh 合计=${zh}`)
  assert.equal(widthOf(columnTag('ruleName'), ':min-width', 'zh'), 278, 'zh 名称列让出 22')
  assert.equal(widthOf(columnTag('ruleName'), ':min-width', 'en'), 161, 'en 名称列让出 139')
  assert.equal(widthOf(columnTag('strategy'), ':width', 'en'), 144, 'Least connections 单行')
  assert.equal(widthOf(columnTag('strategy'), ':width', 'zh'), 88, '负载策略/最少连接 单行')
  // 判别自检：名称列改回 300 → en 合计必红
  const mutated = page.replace(':min-width="isEn ? 161 : 278"', ':min-width="isEn ? 300 : 300"')
  assert.notEqual(mutated, page)
  assert.equal(totalOf(mutated, 'en'), 1564)
  assert.equal(totalOf(mutated, 'zh'), 1447)
})
