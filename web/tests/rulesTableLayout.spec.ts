// 规则表列宽预算钉（三档 × 两语言；DESIGN_SPEC §27.41 DS-TB-26）。
// 单源 = src/utils/rulesTableLayout.ts。本 spec 钉三件事：
//   ① 模板逐列绑定单源（列 ⇄ 标签键），规则表列上不得再出现列宽字面量或语言/档位三元；
//   ② 每档「列宽合计 + 时间列」≤ 该档最小视口的容器宽（1568 / 1280 零横滚、固定操作列不盖邻列，
//      DS-TB-21-4）——合计由单源算出，改值自动跟随；
//   ③ 档内不变量：档位越窄列宽不增；中档的操作 / 更新者列与宽档同宽（操作列单行、表头不裁）；
//      域名:名称最小宽之比 ≥ 8:5（剩余宽度按最小宽等比分配，域名分到 ≥61.5%，留出 TB-23「≥60%」的余量）；
//      宽档像素表按 2026-12-01 方案 B 钉值（溯源用，DS-TB-21-5）。
// 判别自检：把 en 紧凑档域名最小宽改回 128 → 合计 976 > 954，② 必红。
// 运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, openTags } from './_helpers.ts'
import {
  RULES_TABLE_COLUMNS,
  RULES_TABLE_OUTSET,
  RULES_TABLE_TIER_VIEWPORT,
  rulesTableTier,
  rulesTableTierTotal,
  type RulesTableColumnId,
  type RulesTableLang,
  type RulesTableTier,
} from '../src/utils/rulesTableLayout.ts'

const page = code('src/views/Rules.vue')
const enRules = code('src/locales/en/rules.ts')
const TIERS: readonly RulesTableTier[] = ['wide', 'mid', 'compact']
const LANGS: readonly RulesTableLang[] = ['zh', 'en']
const byId = Object.fromEntries(RULES_TABLE_COLUMNS.map((col) => [col.id, col])) as Record<
  RulesTableColumnId,
  (typeof RULES_TABLE_COLUMNS)[number]
>

const columnTag = (labelKey: string): string => {
  const attr = labelKey.includes('.') ? `:label="t('${labelKey}')"` : `label="${labelKey}"`
  const tag = openTags(page, 'el-table-column').find((t) => t.includes(attr))
  assert.ok(tag, `规则表找不到列 ${attr}`)
  return tag
}

test('规则表列宽只来自单源：各列绑定 colW.<列>，列标签上不再写列宽字面量或三元', () => {
  assert.equal(RULES_TABLE_COLUMNS.length, 11)
  for (const col of RULES_TABLE_COLUMNS) {
    const tag = columnTag(col.labelKey)
    const attr = col.kind === 'content' ? ':min-width' : ':width'
    assert.ok(tag.includes(`${attr}="colW.${col.id}"`), `${col.labelKey} 应绑定 ${attr}="colW.${col.id}"：${tag}`)
    assert.doesNotMatch(tag, /:(?:min-)?width="(?:\d+|[^"]*\?)/, `${col.labelKey} 不得再写列宽字面量或三元：${tag}`)
  }
  // 时间列按内容自适应（TB-23），不进预算表。
  assert.match(columnTag('common.app.rules.list.updatedAt'), /class-name="is-time" :width="updatedAtColumnWidth"/)
  // 档位由视口与语言取，列宽随档位取；旧的两档布尔不再存在。
  assert.match(page, /const tableTier = computed\(\(\) => rulesTableTier\(viewportWidth\.value, isEn\.value\)\)/)
  assert.match(page, /const colW = computed\(\(\) => rulesTableColumnWidths\(tableTier\.value, isEn\.value\)\)/)
  assert.doesNotMatch(page, /narrowTable/)
})

test('时间列先于更新者列：几何判据按「更新时间/Updated」表头取首个匹配列（en「Updated by」也命中）', () => {
  // check:layout TB-23 用 /更新时间|Updated/ 在表头里找时间列并量「列宽 − 文本 − 内边距」。
  // en 的更新者表头是「Updated by」，排在时间列之前会被误量——更新者列按内容定宽，
  // 用户名超宽时读出「时间列被压缩（文本溢出）」的假违例。与安全策略 / 拦截页两表
  // （更新时间列在更新者列之前）同序。
  const timeAt = page.indexOf("t('common.app.rules.list.updatedAt')")
  const byAt = page.indexOf("t('common.app.rules.list.updatedBy')")
  assert.ok(timeAt >= 0, '规则表缺更新时间列')
  assert.ok(byAt >= 0, '规则表缺更新者列')
  assert.ok(timeAt < byAt, `更新时间列必须排在更新者列之前（时间列 idx ${timeAt}，更新者 idx ${byAt}）`)
})

test('三档合计均放得下：列宽合计 + 时间列 ≤ 该档最小视口的容器宽（1568 / 1280 零横滚）', () => {
  for (const lang of LANGS) {
    for (const tier of TIERS) {
      const total = rulesTableTierTotal(RULES_TABLE_COLUMNS, tier, lang === 'en')
      const viewport = RULES_TABLE_TIER_VIEWPORT[tier][lang]
      assert.ok(total + RULES_TABLE_OUTSET <= viewport, `${lang} ${tier} 档：合计 ${total} + 容器外 ${RULES_TABLE_OUTSET} > 视口 ${viewport}`)
    }
  }
  // 判别自检：旧紧凑档 en 域名最小宽 128（修前 1280 视口实测横滚 38px）合计 976，超 1280 容器 954。
  const stale = RULES_TABLE_COLUMNS.map((col) => (col.id === 'domain' ? { ...col, en: { ...col.en, compact: 128 } } : col))
  assert.equal(rulesTableTierTotal(stale, 'compact', true), 976)
  assert.ok(976 + RULES_TABLE_OUTSET > RULES_TABLE_TIER_VIEWPORT.compact.en)
})

test('断点按语言分档：zh 1479/1480/1579/1580、en 1599/1600/1659/1660 各落在哪一档', () => {
  assert.equal(rulesTableTier(1479, false), 'compact')
  assert.equal(rulesTableTier(1480, false), 'mid')
  assert.equal(rulesTableTier(1579, false), 'mid')
  assert.equal(rulesTableTier(1580, false), 'wide')
  assert.equal(rulesTableTier(1599, true), 'compact')
  assert.equal(rulesTableTier(1600, true), 'mid')
  assert.equal(rulesTableTier(1659, true), 'mid')
  assert.equal(rulesTableTier(1660, true), 'wide')
})

test('档内不变量：档位越窄列宽不增；中档操作/更新者列与宽档同宽；域名:名称最小宽 ≥ 8:5', () => {
  for (const col of RULES_TABLE_COLUMNS) {
    for (const lang of LANGS) {
      const w = col[lang]
      assert.ok(w.wide >= w.mid && w.mid >= w.compact, `${col.id}(${lang}) 列宽应随档位变窄不增：${w.wide}/${w.mid}/${w.compact}`)
    }
  }
  // 中档的取舍：名称/域名让出宽度，换操作列单行与「更新者」表头不裁（与宽档同宽）。
  for (const lang of LANGS) {
    assert.equal(byId.actions[lang].mid, byId.actions[lang].wide, `actions(${lang}) 中档应与宽档同宽`)
    assert.equal(byId.updatedBy[lang].mid, byId.updatedBy[lang].wide, `updatedBy(${lang}) 中档应与宽档同宽`)
    assert.ok(byId.actions[lang].compact < byId.actions[lang].mid, `actions(${lang}) 只有紧凑档才收窄（按钮两行）`)
    for (const tier of ['mid', 'compact'] as const) {
      const ratio = byId.domain[lang][tier] / byId.name[lang][tier]
      assert.ok(ratio >= 8 / 5, `${lang} ${tier} 档域名:名称最小宽 = ${ratio.toFixed(2)}，域名分不到剩余宽的 61.5%`)
    }
  }
})

test('宽档像素表按 2026-12-01 方案 B 钉值（zh 合计 1248 / en 1332，含时间列）', () => {
  const widePins: Record<RulesTableLang, readonly number[]> = {
    zh: [96, 220, 84, 84, 52, 76, 76, 76, 68, 72, 200],
    en: [96, 140, 84, 100, 52, 116, 88, 96, 92, 72, 252],
  }
  for (const lang of LANGS) {
    assert.deepEqual(RULES_TABLE_COLUMNS.map((col) => col[lang].wide), widePins[lang], `${lang} 宽档像素表变了（改值须走 DS-TB-21-2/3 并经用户裁定）`)
  }
  assert.equal(rulesTableTierTotal(RULES_TABLE_COLUMNS, 'wide', false), 1248)
  assert.equal(rulesTableTierTotal(RULES_TABLE_COLUMNS, 'wide', true), 1332)
})

test('TLS 临期徽标英文文案缩为 Expiring（80 列宽内单行）', () => {
  assert.match(enRules, /certExpiringBadge:\s*'Expiring'/)
})
