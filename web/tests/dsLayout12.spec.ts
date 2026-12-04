// 实测 12 组问题的标准补条守卫（DESIGN_SPEC §27.28，2026-11-26）。
//
// 条款 → 断言映射（本文件只做静态判据；几何判据在 scripts/check-layout-standards.mjs
// 用真实 Chromium 复跑：表头/单元格对齐与省略、弹框留白与说明左缘、表单行中线、
// 筛选行行数与卡片等高）：
//   DS-TB-18 表头与内容一律左对齐      → dsTable.spec（header-align = 0 / 禁 align）
//   DS-TB-19 操作列左对齐不压缩        → dsTable.spec（row-actions 列无 align）+ 本文件
//   DS-TB-22 时间/日期列禁止截断       → dsTable.spec（is-time + 宽度预算）
//   DS-TB-20 列宽预算与表格铺满        → 本文件（语义列宽预算表 + 事件表总宽不溢出）
//   DS-DG-2/3 说明归属 / 弹框留白      → 本文件（三段留白 + 左缘对齐规则）
//   DS-FM-1/2 表单行中线对齐           → 本文件（align-items 单源，无 baseline）
//   DS-FM-5 多列必有标签               → 本文件（两列网格无裸控件）
//   DS-FT-9/10 筛选行槽位与整行填满     → dsPatterns.spec（槽位令牌/按钮组右吸附）
//   DS-DG-5 分组说明归属               → 本文件（口径两列 + 字段级说明块）
//   DS-C-6 同排卡片等高                → 本文件（equal-height-row 消费 + 拉伸规则）
//   DS-P-8 页头单源                    → 本文件（无嵌套 .page；一级页必有 PageHeader）
//   DS-COL-4 文字对比度 AA             → 本文件（令牌与背景的 WCAG 比值）
//
// 运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, cssDeclarations, webFiles } from './_helpers.ts'

const VUE = webFiles('src', ['.vue'])

// ── 对比度（DS-COL-4） ─────────────────────────────────────────────

const hexToRgb = (hex: string): [number, number, number] => {
  const raw = hex.replace('#', '')
  assert.equal(raw.length, 6, `只支持 6 位 hex：${hex}`)
  return [0, 2, 4].map((i) => Number.parseInt(raw.slice(i, i + 2), 16)) as [number, number, number]
}

/** WCAG 2.1 相对亮度。 */
const luminance = (hex: string): number => {
  const [r, g, b] = hexToRgb(hex).map((v) => {
    const c = v / 255
    return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4
  })
  return 0.2126 * r + 0.7152 * g + 0.0722 * b
}

/** 两色的对比度（1–21）。 */
const contrast = (a: string, b: string): number => {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x)
  return (hi + 0.05) / (lo + 0.05)
}

const cssHex = (css: string, name: string): string => {
  const m = new RegExp(`--${name}:\\s*(#[0-9a-fA-F]{6})`).exec(css)
  assert.ok(m, `缺少 color 令牌 --${name}（6 位 hex）`)
  return m[1]!
}

test('DS-COL-4：正文/次要文字对全部浅色面 ≥4.5:1，禁用态 ≥3:1', () => {
  // R-1 变异自检：旧 muted #9ca3af 必须被判红，纯黑/白必须过。
  assert.equal(contrast('#000000', '#ffffff').toFixed(0), '21')
  assert.ok(contrast('#9ca3af', '#ffffff') < 4.5, '旧 --text-muted 应不达 AA（变异锚点）')
  assert.ok(contrast('#6b7280', '#ffffff') >= 4.5)

  const css = code('src/styles/main.css')
  const fg = ['text-primary', 'text-regular', 'text-secondary', 'text-muted']
  const bg = ['bg-primary', 'bg-secondary', 'surface-head', 'surface-note']
  const failures: string[] = []
  for (const f of fg) {
    for (const b of bg) {
      const ratio = contrast(cssHex(css, f), cssHex(css, b))
      if (ratio < 4.5) failures.push(`--${f} on --${b} = ${ratio.toFixed(2)}:1`)
    }
  }
  assert.deepEqual(failures, [], `文字令牌必须达 WCAG AA（≥4.5:1）：\n${failures.join('\n')}`)

  // 禁用态：EP 禁用文字映射到 muted，白底 ≥3:1。
  assert.equal(cssDeclarations(css, ':root').get('--el-text-color-disabled'), 'var(--text-muted)')
  assert.ok(contrast(cssHex(css, 'text-muted'), cssHex(css, 'bg-primary')) >= 3)
})

test('DS-COL-4：JS 侧令牌与 CSS 同步（图表文字不得回退到浅灰）', () => {
  const ts = code('src/designTokens.ts')
  assert.match(ts, /textSecondary:\s*'#4b5563'/)
  assert.match(ts, /textMuted:\s*'#6b7280'/)
})

// ── 弹框留白与说明归属（DS-DG-2/3） ────────────────────────────────

test('DS-DG-3：弹框正文上下留白 ≥16，页脚上距 8（正文→页脚 24）', () => {
  const css = code('src/styles/main.css')
  assert.equal(cssDeclarations(css, '.el-dialog__body').get('padding'), 'var(--dlg-body-pad-y) var(--dlg-inset) var(--dlg-body-pad-bottom)')
  assert.equal(cssDeclarations(css, '.el-dialog__footer').get('padding'), 'var(--form-note-gap) var(--dlg-inset) var(--dlg-footer-pad-y)')
  const token = (name: string): string => {
    const m = new RegExp(`--${name}:\\s*([^;]+);`).exec(css)
    assert.ok(m, `缺少令牌 --${name}`)
    return m[1]!.trim()
  }
  assert.equal(token('dlg-body-pad-y'), '16px')
  assert.equal(token('dlg-body-pad-bottom'), '16px')
})

test('DS-DG-2：弹框说明两档作用域（分区级=正文内缘整宽 / 字段级=控件列）', () => {
  const css = code('src/styles/main.css')
  // 用户裁定（2026-11-26）：按标签宽整体左缩进的旧规则已删除（右移 + 横向溢出）。
  assert.doesNotMatch(css, /margin-left:\s*var\(--dlg-label-w/, '说明不得再按标签宽左缩进')
  // 分区级说明块：整宽、左缘=正文内缘（无额外缩进）、正文禁横向溢出。
  const section = /\.form-note-block\.is-section\s*\{([^}]*)\}/.exec(css)?.[1] ?? ''
  assert.match(section, /margin-left:\s*0/, '分区级说明左缘 = 正文内缘')
  assert.match(css, /\.el-dialog__body\s*\{\s*overflow-x:\s*hidden/, '弹框正文必须禁横向溢出')
  assert.match(css, /\.el-dialog__body\s*>\s*\*\s*\{[^}]*max-width:\s*100%/, '正文直接子级 max-width:100%')
  // 字段级说明块位于控件列内（宽度由内容列决定），并有 scope 类名可判。
  assert.match(css, /\.form-note-block\.is-field\s*\{/)
  // §27.32（2026-11-26 第四轮用户裁定）：70ch 可读行宽上限废止——说明块用满内容宽
  // （它让长说明提前折行，实测「像被截断」）。
  assert.doesNotMatch(css, /max-width:\s*70ch/, '说明块不得再有 70ch 行宽上限')
})

// ── 表单行中线对齐（DS-FM-1/2） ─────────────────────────────────────

test('DS-FM-1：控件/开关/单选/行内说明中线对齐（32px 行高带单源，无 baseline）', () => {
  const css = code('src/styles/main.css')
  const content = cssDeclarations(css, '.el-form-item__content')
  assert.equal(content.get('align-items'), 'center')
  assert.equal(content.get('min-height'), '32px')
  // 首行行高带载体：零宽 32px 伪元素（否则 20px 开关贴内容区顶边，偏上 6px）。
  assert.match(css, /\.el-form-item > \.el-form-item__content::before\s*\{[^}]*height:\s*32px/)
  // 标签盒 32 高 + flex 居中：旧 height:var(--control-h)=28 让开关偏上 4px。
  const label = cssDeclarations(css, ':is(.el-form-item > .el-form-item__label, .el-form-item > .el-form-item__label-wrap > .el-form-item__label)')
  assert.equal(label.get('min-height'), '32px')
  assert.equal(label.get('align-items'), 'center')
  assert.notEqual(label.get('height'), 'var(--control-h)')
  // 多行字段例外：textarea / 代码编辑器 / 表格内容顶对齐。
  const exception = /\.el-form-item__content:has\(> \.el-textarea\)[\s\S]*?\{([^}]*)\}/.exec(css)?.[1] ?? ''
  assert.match(exception, /align-items:\s*flex-start/)
  assert.doesNotMatch(css, /\.el-form-item__content[^{]*\{[^}]*baseline/)
})

test('DS-FM-2：行内说明空间不足时换行占满控件列（不再 shrink 成窄柱）', () => {
  const css = code('src/styles/main.css')
  assert.match(css, /\.el-form-item__content:has\(> \.form-hint-inline\)\s*\{[^}]*flex-wrap:\s*wrap/)
  assert.match(css, /\.form-hint-inline\s*\{[^}]*min-width:\s*3em/)
})

// ── 多列字段必有标签（DS-FM-5） ─────────────────────────────────────

const formItemOpens = (text: string): string[] =>
  [...text.matchAll(/<el-form-item(?=[\s>])(?:[^>"']|"[^"]*"|'[^']*')*>/g)].map((m) => m[0])

/** 两列网格（.autoban-grid）里无标签且未跨列的弹框行（裸第二列）。 */
const bareGridItems = (text: string): string[] => {
  const start = text.indexOf('<div class="autoban-grid">')
  if (start < 0) return []
  const end = text.indexOf('</el-collapse-item>', start)
  const region = text.slice(start, end > start ? end : undefined)
  const bare: string[] = []
  for (const m of region.matchAll(/<el-form-item(?=[\s>])(?:[^>"']|"[^"]*"|'[^']*')*>/g)) {
    const tag = m[0]
    const body = region.slice(m.index!, region.indexOf('</el-form-item>', m.index!))
    if (/\s(?::label|label)=/.test(tag)) continue
    if (/<template\s+#label\b/.test(body)) continue
    if (/autoban-grid-full/.test(tag)) continue
    bare.push(tag)
  }
  return bare
}

test('DS-FM-5：两列网格每个控件必须带标签或整行跨列（不得出现裸第二列）', () => {
  // R-1 变异自检：裸行命中、带标签/跨列不命中。
  assert.equal(bareGridItems('<div class="autoban-grid"><el-form-item><el-input /></el-form-item></div>').length, 1)
  assert.equal(bareGridItems('<div class="autoban-grid"><el-form-item :label="x"><el-input /></el-form-item></div>').length, 0)
  assert.equal(bareGridItems('<div class="autoban-grid"><el-form-item class="autoban-grid-full"><el-input /></el-form-item></div>').length, 0)
  assert.equal(bareGridItems('<div class="autoban-grid"><el-form-item><template #label><span>x</span></template><el-input /></el-form-item></div>').length, 0)

  const events = code('src/views/security/SecurityEvents.vue')
  assert.deepEqual(bareGridItems(events), [], '自动封禁两列网格存在无标签的裸控件')

  // 代理超时字段：每个字段都必须带 label（字段是 v-for 单模板，标签由 :label 提供）。
  const proxy = code('src/components/rules/ProxyTimeoutFields.vue')
  const items = formItemOpens(proxy)
  assert.ok(items.length >= 1, '代理超时字段扫描面失效')
  assert.deepEqual(items.filter((tag) => !/\s:label=/.test(tag)), [], '代理超时字段必须有标签')
})

// ── 分组说明归属（DS-DG-5） ─────────────────────────────────────────

/** 组字段 → 选项组 → 本字段的字段级口径说明，三者同在一个 el-form-item 内（按说明键锚定）。 */
const scopeFieldNoteOf = (events: string, group: string, hint: string): boolean =>
  new RegExp(`<el-form-item :label="t\\('app\\.security\\.events\\.${group}'\\)">\\s*<el-checkbox-group v-model="autobanForm\\.scope">[\\s\\S]*?</el-checkbox-group>\\s*<FormNote block scope="field"><p>\\{\\{ t\\('app\\.security\\.events\\.${hint}'\\) \\}\\}</p></FormNote>\\s*</el-form-item>`).test(events)

test('DS-DG-5：自动封禁口径两组各为左标签字段，口径说明归各自字段（字段级块），不跨列共享', () => {
  // 每组的口径说明是该字段的字段级说明块（左缘 = 控件列、控件下 4），跟在选项组之后。
  // 2026-12-04 用户实测：跨两列的共享说明左缘落在标签列、离上一行远离下一行近，
  // 「看不出描述哪个配置项」——说明归属回到字段（DS-DESC-2 字段级 = 控件左缘）。
  const events = code('src/views/security/SecurityEvents.vue')
  assert.ok(scopeFieldNoteOf(events, 'scopeGroupConfirmed', 'scopeHintConfirmed'), '「确认攻击」字段内缺字段级口径说明')
  assert.ok(scopeFieldNoteOf(events, 'scopeGroupSuspicion', 'scopeHintSuspicion'), '「可疑行为」字段内缺字段级口径说明')
  // 顶部说明只保留一段（sectionBanDesc），不得出现第二段独立描述。
  assert.equal((events.match(/class="autoban-section-desc"/g) ?? []).length, 1)
  // R-1 判别：说明挪到字段外（跨列共享块）必须判红，字段内形态判绿。
  const perField = `<el-form-item :label="t('app.security.events.scopeGroupConfirmed')">\n  <el-checkbox-group v-model="autobanForm.scope"><el-checkbox value="blocked" /></el-checkbox-group>\n  <FormNote block scope="field"><p>{{ t('app.security.events.scopeHintConfirmed') }}</p></FormNote>\n</el-form-item>`
  assert.equal(scopeFieldNoteOf(perField, 'scopeGroupConfirmed', 'scopeHintConfirmed'), true)
  const shared = `<el-form-item :label="t('app.security.events.scopeGroupConfirmed')">\n  <el-checkbox-group v-model="autobanForm.scope"><el-checkbox value="blocked" /></el-checkbox-group>\n</el-form-item>\n<FormNote block class="autoban-grid-full"><p>{{ t('app.security.events.scopeHintConfirmed') }}</p></FormNote>`
  assert.equal(scopeFieldNoteOf(shared, 'scopeGroupConfirmed', 'scopeHintConfirmed'), false)
})

// ── 键值详情长串不撑破弹框（DS-DG-8） ─────────────────────────────────

const descriptionsWrapAnywhere = (text: string): boolean =>
  /(^|\n)\.el-descriptions__content\s*\{\s*overflow-wrap:\s*anywhere;?\s*\}/.test(text)

test('DS-DG-8：descriptions 值单元格长串任意处折行（全局规则，不靠容器裁切）', () => {
  // R-1 判别：break-word / word-break / 缺规则都判红——break-word 不计入最小内容宽，
  // 表格自动布局仍会被长 URI 撑到 2200px 再被 overflow:hidden 裁掉（右列值缺失）。
  assert.ok(descriptionsWrapAnywhere('.el-descriptions__content { overflow-wrap: anywhere; }'))
  assert.equal(descriptionsWrapAnywhere('.el-descriptions__content { overflow-wrap: break-word; }'), false)
  assert.equal(descriptionsWrapAnywhere('.el-descriptions__content { word-break: break-word; }'), false)
  assert.ok(descriptionsWrapAnywhere(code('src/styles/main.css')), 'main.css 缺 .el-descriptions__content { overflow-wrap: anywhere }')
})

// ── 同排卡片等高（DS-C-6） ─────────────────────────────────────────

test('DS-C-6：接入方式两卡等高（equal-height-row 消费 + 卡片填满列高）', () => {
  const keys = code('src/views/Keys.vue')
  assert.match(keys, /<el-row[^>]*class="keys-mcp-block equal-height-row"/)
  const css = code('src/styles/main.css')
  const row = cssDeclarations(css, '.equal-height-row')
  assert.equal(row.get('align-items'), 'stretch')
  // 两个 .el-col 各自拉伸，卡填满列高（内容不足留白而不是一高一低）。
  assert.match(css, /\.equal-height-row > \.el-col > \.el-card\s*\{[^}]*height:\s*100%/)
})

// ── 页头单源（DS-P-8） ────────────────────────────────────────────

/** 整页视图（根 .page）但页头由布局/父页承担的白名单（逐条有理由）。 */
const HEADERLESS_PAGES: Record<string, string> = {
  'src/views/Login.vue': '认证页无外壳（DS-AU-8）',
  'src/views/security/ThreatScreen.vue': '暗色大屏独立域（DS-TS）',
  'src/views/AsyncPageError.vue': '异步错误独立壳',
  'src/views/settings/TaskMonitor.vue': '设置分页子视图，页头由 Settings.vue 提供',
}

test('DS-P-8：一级页页头唯一 PageHeader，且 Settings 不得再包一层 .page', () => {
  const pageViews = VUE.filter((f) => {
    const t = code(f)
    return /^<template>\s*<div class="page"/.test(t) || /^<template>\s*<!--[\s\S]*?-->\s*<div class="page"/.test(t)
  })
  assert.ok(pageViews.length >= 10, `整页视图只识别到 ${pageViews.length} 个（扫描面失效）`)
  const missing = pageViews.filter((f) => HEADERLESS_PAGES[f] === undefined && !code(f).includes('<PageHeader'))
  assert.deepEqual(missing, [], `一级页必须使用 PageHeader：${missing.join(', ')}`)
  // 白名单不得变成「谁都能加」：条目集合被断言。
  assert.deepEqual(Object.keys(HEADERLESS_PAGES).sort(), [
    'src/views/AsyncPageError.vue',
    'src/views/Login.vue',
    'src/views/security/ThreatScreen.vue',
    'src/views/settings/TaskMonitor.vue',
  ])

  // API 接入页自带 .page 根：Settings 直接渲染，双层 .page 会叠两份 gap/max-width。
  const settings = code('src/views/Settings.vue')
  assert.match(settings, /<APIKeys v-if="activeTab === 'apikeys'" \/>/)
  assert.doesNotMatch(settings, /<div class="page" v-if="activeTab === 'apikeys'">/)
})

// ── 表格列宽预算（DS-TB-20） ───────────────────────────────────────

/** 列宽预算（2026-11-26 用户裁定：1568/1280 视口均不得出现横向滚动）。
 *  en 全量合计 1264 ≤ 1568 视口下卡片内容宽 1266；1280 视口收窄名称/域名/操作列后合计 964。 */
// 更新时间列 144/96 → 168（2026-11-26 用户裁定：时间/日期列禁止截断，宽度按完整时间戳
// 预算）；差额从域名列（132→104）、更新者列（88→68）、英文操作列（224→252）让出。
const RULE_WIDTHS_WIDE = [96, 220, 84, 84, 52, 76, 76, 76, 68, 140, 72, 200] as const
// 2026-11-26：时间列改内容自适应定宽（≈140），域名列吸收剩余（宽 200 / 窄 120）。
const RULE_WIDTHS_NARROW = [64, 128, 76, 60, 44, 76, 64, 76, 64, 140, 56, 120] as const
const CONTENT_1568 = 1266
const CONTENT_1280 = 978

test('DS-TB-20：规则表列宽预算（宽/窄两档均不横滚，且不隐藏列）', () => {
  const rules = code('src/views/Rules.vue')
  const expected = [
    ':min-width="narrowTable ? 64 : 96"',
    ':min-width="narrowTable ? 128 : (isEn ? 140 : 220)"',
    ':width="narrowTable ? 76 : 84"',
    ':width="narrowTable ? 60 : (isEn ? 100 : 84)"',
    ':width="narrowTable ? 44 : 52"',
    ':width="narrowTable ? 76 : (isEn ? 116 : 76)"',
    ':width="narrowTable ? 64 : (isEn ? 88 : 76)"',
    ':width="narrowTable ? 64 : (isEn ? 92 : 68)"',
    'class-name="is-time" :width="updatedAtColumnWidth"',
    ':width="narrowTable ? 56 : 72"',
    ':width="narrowTable ? 120 : (isEn ? 252 : 200)"',
  ]
  const missing = expected.filter((item) => !rules.includes(item))
  assert.deepEqual(missing, [], `规则表列宽必须与预算一致：\n${missing.join('\n')}`)

  const wide = RULE_WIDTHS_WIDE.reduce((a, b) => a + b, 0)
  const narrow = RULE_WIDTHS_NARROW.reduce((a, b) => a + b, 0)
  assert.ok(wide <= CONTENT_1568, `宽档列宽合计 ${wide} > ${CONTENT_1568}`)
  assert.ok(narrow <= CONTENT_1280, `窄档列宽合计 ${narrow} > ${CONTENT_1280}`)
  // 不隐藏列：12 列无 v-if 门控（旧的 showXxxColumn 已撤销）。
  assert.doesNotMatch(rules, /showMetaColumns|showHealthColumn|showUpstreamTypeColumn|showTlsColumn|showPortColumn|showPolicyColumn/)
  assert.match(rules, /fixed="right"/, '操作列必须右固定')
  // 判别自测：旧宽档操作列 260 会超 1568 容器。
  const mutated = RULE_WIDTHS_WIDE.map((w, i) => (i === 11 ? 260 : w)).reduce((a, b) => a + b, 0)
  assert.ok(mutated > CONTENT_1568, '变异自测：旧 260 操作列应超预算')

  // 事件表（zh 定宽）总宽 ≤ 容器（1600 视口下内容区 1298），不出横向滚动/固定列遮挡。
  const events = code('src/views/security/SecurityEvents.vue')
  const tableStart = events.indexOf('<el-table class="ds-table" :data="events"')
  const tableEnd = events.indexOf('</el-table>', tableStart)
  assert.ok(tableStart > 0 && tableEnd > tableStart, '事件表扫描面失效')
  const region = events.slice(tableStart, tableEnd)
  const widthSum = [...region.matchAll(/\b(?:min-)?width="(\d+)"/g)].reduce((sum, m) => sum + Number(m[1]), 0)
  assert.ok(widthSum <= 1298, `事件表列宽合计 ${widthSum} > 1298（会出横向滚动与固定列遮挡）`)
  assert.ok(widthSum >= 1200, `事件表列宽合计 ${widthSum} 过小（表格会留大片空白）`)

  // 备份表：内容列用 min-width 吸收剩余宽度（定宽列合计 855 < 902 会留右侧空白）。
  const basic = code('src/views/settings/BasicSettings.vue')
  assert.match(basic, /autoBackup\.colContent'\)" min-width="230"/)
})

// ── 行为锁定：表单行居中/说明换行来自单源，不允许页面再写副本 ─────────

test('DS-FM-1/2：组件内不得另写 el-form-item__content 对齐 / form-hint 换行副本', () => {
  const offenders = VUE.filter((f) => /\.el-form-item__content\s*\{[^}]*align-items/.test(code(f)))
  assert.deepEqual(offenders, [], `表单行对齐只允许 main.css 单源：${offenders.join(', ')}`)
})
