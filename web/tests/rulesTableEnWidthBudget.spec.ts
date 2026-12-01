// 规则表英文列宽预算钉（2026-12-01 用户裁定，方案 B + Health 列同族修正）：
//   1568 视口零横滚预算（commit 5af54c6c）不变的前提下修英文态折行/裁切——
//   定宽列英文加宽（Upstream type 116 / TLS 88 / Policy 100 / Updated by 92 / Health 96）
//   由域名列 min-width 220→140 等额让出；TLS 临期文案缩为 Expiring（不再裁成「Expiring soo」）。
//   断言：① 各列英文宽度钉值；② 静态列宽合计恒等 1188（与零横滚批同值——任何一侧
//   单独加/减都会让 1568 出横滚或留白）；③ 域名 en min-width 140；④ en 词条 Expiring。
//   判别自检：把域名 min-width 改回 220 → 合计断言必红。
// 运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, openTags } from './_helpers.ts'

const page = code('src/views/Rules.vue')
const enRules = code('src/locales/en/rules.ts')

const columnTag = (labelAttr: string): string => {
  const tag = openTags(page, 'el-table-column').find((t) => t.includes(labelAttr))
  assert.ok(tag, `找不到列 ${labelAttr}`)
  return tag
}
/** 非窄表模式下英文宽度：`isEn ? N : M` 取 N；无 isEn 分支取固定值。 */
const enWidth = (tag: string, attr: ':width' | ':min-width'): number => {
  const bare = attr.slice(1)
  const m = tag.match(new RegExp(`(?:${attr}="(?:narrowTable \\? \\d+ : )?(?:\\(?isEn \\? (\\d+) : \\d+\\)?|(\\d+))"|${bare}="(\\d+)")`))
  assert.ok(m, `列宽表达式形态不符：${tag}`)
  return Number(m[1] ?? m[2] ?? m[3])
}

const STATIC_COLUMNS: ReadonlyArray<readonly [string, ':width' | ':min-width', number]> = [
  [":label=\"t('common.app.rules.common.ruleName')\"", ':min-width', 96],
  [":label=\"t('common.app.rules.common.domain')\"", ':min-width', 140],
  [":label=\"t('common.app.rules.common.protocol')\"", ':width', 84],
  [":label=\"t('common.app.rules.common.lbPolicy')\"", ':width', 100],
  [":label=\"t('common.app.rules.common.port')\"", ':width', 52],
  [":label=\"t('common.app.rules.common.upstreamType')\"", ':width', 116],
  ['label="TLS"', ':width', 88],
  [":label=\"t('common.app.rules.common.health')\"", ':width', 96],
  [":label=\"t('common.app.rules.list.updatedBy')\"", ':width', 92],
  [":label=\"t('common.app.rules.common.status')\"", ':width', 72],
  [":label=\"t('common.app.rules.common.actions')\"", ':width', 252],
]

test('规则表英文静态列宽钉值（表头单行、临期徽标不裁切）', () => {
  for (const [labelAttr, attr, want] of STATIC_COLUMNS) {
    const got = enWidth(columnTag(labelAttr), attr)
    assert.equal(got, want, `${labelAttr} 英文${attr}=${got}, want ${want}`)
  }
})

test('规则表英文静态列宽合计恒等 1188（1568 零横滚预算；域名列让出 80 给五个定宽列）', () => {
  const total = STATIC_COLUMNS.reduce((sum, [labelAttr, attr]) => sum + enWidth(columnTag(labelAttr), attr), 0)
  assert.equal(total, 1188, `静态列宽合计=${total}`)
  // 判别自检：解析器必须真的在量列宽——把域名列改回 220 时合计断言必红。
  const mutated = page.replace(':min-width="narrowTable ? 128 : (isEn ? 140 : 220)"', ':min-width="narrowTable ? 128 : (isEn ? 220 : 220)"')
  assert.notEqual(mutated, page, '变异未生效：域名列表达式形态变了')
  const mutatedTotal = [...STATIC_COLUMNS].reduce((sum, [labelAttr, attr]) => {
    const tag = openTags(mutated, 'el-table-column').find((t) => t.includes(labelAttr)) ?? ''
    return sum + enWidth(tag, attr)
  }, 0)
  assert.equal(mutatedTotal, 1268, `变异后合计=${mutatedTotal}（应为 1188+80）`)
})

test('TLS 临期徽标英文文案缩为 Expiring（88 列宽内单行）', () => {
  assert.match(enRules, /certExpiringBadge:\s*'Expiring'/)
})

test('窄档断点按语言分档：低于宽档列宽合计能放下的视口就必须收列（否则 fixed 操作列盖住 Status）', () => {
  // en 宽档合计 1188 + 更新时间 144 = 1332，容器 = 视口 − 326 → 1658 起放得下；zh 1248 → 1574。
  assert.match(page, /const narrowTable = computed\(\(\) => viewportWidth\.value < \(isEn\.value \? 1660 : 1580\)\)/)
})
