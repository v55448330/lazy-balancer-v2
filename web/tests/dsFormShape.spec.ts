// 表单形态唯一口径 + 第四轮 10 项纠偏的静态守卫（DESIGN_SPEC §27.32，2026-11-26）。
//
// 静态部分（源码可判定）：
//   DS-DH-2   彩色竖条只属于正文分区标题：DialogHeader 无 dh-mark；SectionHeader 有 3×16。
//   DS-FORM-1 表单形态唯一（DESIGN_SPEC §27.34，2026-11-30 用户裁定）：标签在左、与控件同行——
//             全站任何 el-form 不得 label-position="top"，main.css 不得保留 label-top 规则。
//   DS-SENT-1 长说明拆短句列表：splitSentences 判别自测 + 阶段 1 说明块消费它。
//   DS-SC-5  系统资源：数值行 → 进度条 8。
//   DS-FT-13 策略搜索贴 tab 行右侧、只按策略名（无分类下拉、无独立工具行）。
//   DS-CC-2  关联规则 TCP 说明：与协议徽标同左缘（13 = 1 边框 + 12 内边距）、可折行。
//   DS-KE-2  创建/功能配置密钥弹框：同一形状；权限卡内 label + 开关同行。
//
// 每条守卫都带 R-1 判别自测（对合成/变异源码必须判红），防止断言空转。
// 几何部分（实测宽度/行高/间距/重叠）在 scripts/check-layout-standards.mjs。
//
// 运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, webFiles } from './_helpers.ts'
import { splitSentences } from '../src/utils/sentenceList.ts'

const POLICIES = 'src/views/security/SecurityPolicies.vue'
const KEYS = 'src/views/Keys.vue'
const CSS = 'src/styles/main.css'

// ── DS-DH-2 竖条归位 ───────────────────────────────────────────────────────

const headerMarkViolations = (header: string, section: string): string[] => {
  const out: string[] = []
  if (/dh-mark/.test(header)) out.push('DialogHeader 不得含彩色竖条（dh-mark）')
  if (!/class="dsh-mark"/.test(section)) out.push('DialogSectionHeader 必须保留分区竖条（dsh-mark）')
  if (!/\.dsh-mark \{[^}]*width: 3px;[^}]*height: 16px/s.test(section)) out.push('分区竖条必须 3×16')
  return out
}

test('DS-DH-2：竖条只在正文分区标题，弹框头不带竖条', () => {
  const header = code('src/components/DialogHeader.vue')
  const section = code('src/components/DialogSectionHeader.vue')
  assert.deepEqual(headerMarkViolations(header, section), [])
  // R-1 变异：把竖条加回弹框头 / 删掉分区竖条 / 改高度，必须各自判红。
  assert.ok(headerMarkViolations(header + '\n<span class="dh-mark"></span>', section).length >= 1)
  assert.ok(headerMarkViolations(header, section.replace('class="dsh-mark"', 'class="x"')).length >= 1)
  assert.ok(headerMarkViolations(header, section.replace('height: 16px', 'height: 14px')).length >= 1)
})

// ── DS-FORM-1 表单形态唯一：标签在左、与控件同行 ──────────────────────────────

/** 文本里所有把标签放到控件上方的 `el-form` 开标签（全站零容忍）。 */
const labelTopForms = (text: string): string[] =>
  [...text.matchAll(/<el-form(?![-\w])[^>]*>/g)].map((m) => m[0]).filter((tag) => /label-position="top"/.test(tag))

test('DS-FORM-1：全站表单只有一种形态——标签在左、与控件同行（无标签在上）', () => {
  // 扫描面 = 全部 SFC（不是被点名的几个文件）：标签在上的表单一旦在别处复活必须判红。
  const files = webFiles('src', ['.vue'])
  assert.ok(files.length >= 60, `SFC 扫描面异常：${files.length}`)
  const offenders = files.flatMap((file) => labelTopForms(code(file)).map((tag) => `${file}: ${tag.slice(0, 60)}`))
  assert.deepEqual(offenders, [], '标签在左、与控件同行是全站唯一表单形态')
  // 弹框与页面卡片同一形态（不是「按场景区分」）。
  assert.match(code('src/views/settings/BasicSettings.vue'), /label-width=/, '页面卡片表单为左标签')
  assert.match(code(POLICIES), /<el-form :model="form" label-width="144px" :disabled="formFrozen">/, '策略向导为左标签 144')
  assert.match(code(KEYS), /<el-form label-width="112px" class="key-create-form"/, '创建密钥弹框为左标签 112')
  // main.css 不得再保留标签在上的规则（形态唯一的第二道钉）。
  assert.doesNotMatch(code(CSS), /label-top/, 'main.css 不得再有 label-top 规则')
  // R-1 变异：任一 el-form 改回 label-position="top" 必须判红。
  assert.equal(labelTopForms('<el-form label-position="top" class="x">').length, 1)
  assert.equal(labelTopForms('<el-form label-width="144px">').length, 0)
})

// ── DS-SENT-1 长说明拆短句列表 ──────────────────────────────────────────────

test('DS-SENT-1：splitSentences 按既有标点拆句（不改语义、不新增词条）', () => {
  assert.deepEqual(splitSentences('甲。乙；丙'), ['甲。', '乙；', '丙'])
  assert.deepEqual(splitSentences('a. b. c'), ['a.', 'b.', 'c'])
  assert.deepEqual(splitSentences('没有句号的一段话'), ['没有句号的一段话'])
  assert.deepEqual(splitSentences(''), [])
  assert.deepEqual(splitSentences('   '), [])
  assert.deepEqual(splitSentences('只。'), ['只。'])
  // 阶段 1 说明块消费它（分区标题下、整宽块、短句列表）。
  const policies = code(POLICIES)
  assert.match(policies, /import \{ splitSentences \} from '@\/utils\/sentenceList'/)
  assert.match(policies, /const aclNoteLines = computed<\{ text: string; tone\?: 'warning' \}\[\]>\(\(\) => \[/)
  assert.match(policies, /<ul class="sentence-list">\s*<li v-for="line in aclNoteLines"/, '阶段 1 描述必须渲染为短句列表')
  assert.match(policies, /\.sentence-list \{ display: flex; flex-direction: column; gap: 4px;/)
  // R-1 变异：把短句列表退回单个 <p> 必须判红。
  assert.equal(/<ul class="sentence-list">\s*<li v-for="line in aclNoteLines"/.test('<FormNote block><p>{{ aclListTip }}</p></FormNote>'), false)
})

// ── DS-SC-5 系统资源：数值行 → 进度条 8 ─────────────────────────────────────

const progressGapViolations = (card: string): string[] =>
  /\.stat-card\.is-split :deep\(\.el-progress\) \{ margin-top: 8px; \}/.test(card) ? [] : ['split 卡片的进度条必须 margin-top 8']

test('DS-SC-5：系统资源数值行与进度条之间 8（不得贴在一起）', () => {
  const card = code('src/components/common/StatCard.vue')
  assert.deepEqual(progressGapViolations(card), [])
  // R-1 变异：去掉间距必须判红。
  assert.equal(progressGapViolations(card.replace('margin-top: 8px', 'margin-top: 0')).length, 1)
})

// ── DS-FT-13 策略搜索贴 tab 行右侧 ──────────────────────────────────────────

const searchRowViolations = (text: string): string[] => {
  const out: string[] = []
  if (!/<div class="policy-tabs-row">\s*<el-tabs[^>]*>[\s\S]*?<\/el-tabs>\s*<el-input v-model="policySearch" class="policy-search"[^>]*\/>\s*<\/div>/.test(text)) {
    out.push('搜索框必须与类型 tab 同在一个 flex 行（.policy-tabs-row）')
  }
  if (/class="table-toolbar"/.test(text)) out.push('不得再保留独立的搜索工具行')
  if (/policyCategory|categoryFilter/.test(text)) out.push('不得再有分类筛选')
  if (!/\.policy-tabs-row \.policy-search \{ flex: 0 0 280px; width: 280px; margin-top: 6px; \}/.test(text)) out.push('检索框定宽 280、与 tab 文字同一中线')
  return out
}

test('DS-FT-13：策略搜索与 tab 同排、只按策略名（无分类下拉/独立工具行）', () => {
  const policies = code(POLICIES)
  assert.deepEqual(searchRowViolations(policies), [])
  const filter = /const filteredPolicies = computed\(\(\) => \{[\s\S]*?\n\}\)/.exec(policies)?.[0] ?? ''
  assert.match(filter, /p\.name \|\| ''\)\.toLowerCase\(\)\.includes\(query\)/, '策略搜索只按名称过滤')
  // R-1 变异：挪回独立工具行 / 加回分类筛选，必须判红。
  const moved = policies.replace('<div class="policy-tabs-row">', '<div class="table-toolbar">')
  assert.ok(searchRowViolations(moved).length >= 1)
  assert.ok(searchRowViolations(`${policies}\nconst policyCategory = 1`).length >= 1)
})

// ── DS-CC-2 关联规则 TCP 说明 ──────────────────────────────────────────────

const tcpNoteViolations = (text: string): string[] => {
  const out: string[] = []
  const rule = /\.tcp-warn-note \{[^}]*\}/s.exec(text)?.[0] ?? ''
  if (!rule) return ['缺少 .tcp-warn-note 声明']
  if (!/margin: 8px 0 0 (?:13px|calc\(1px \+ 12px\))/.test(rule)) out.push('左缘 = 卡片边框 1 + 内边距 12（13px）')
  if (!/font-size: 12px/.test(rule)) out.push('12px')
  if (!/color: var\(--warning\)/.test(rule)) out.push('warning 色')
  if (/white-space: nowrap/.test(rule)) out.push('不得 nowrap（英文长句会溢出/与相邻文本重叠）')
  if (!/overflow-wrap: anywhere/.test(rule)) out.push('必须允许长词折行')
  return out
}

test('DS-CC-2：TCP 说明与协议徽标同左缘、可折行（不 nowrap 溢出）', () => {
  const policies = code(POLICIES)
  assert.deepEqual(tcpNoteViolations(policies), [])
  // R-1 变异：恢复 nowrap / 把左缘改回 12，必须判红。
  assert.ok(tcpNoteViolations(policies.replace('overflow-wrap: anywhere;', 'white-space: nowrap;')).length >= 1)
  assert.equal(tcpNoteViolations(policies.replace('calc(1px + 12px)', 'calc(1px + 8px)')).length, 1)
})

// ── DS-KE-2 创建/功能配置密钥弹框 ───────────────────────────────────────────

const keysShapeViolations = (text: string): string[] => {
  const out: string[] = []
  if ((text.match(/<el-form label-width="112px" class="key-(create|feature)-form"/g) ?? []).length !== 2) {
    out.push('创建/功能配置两个弹框都必须是左标签 112（全站唯一表单形态）')
  }
  if (/label-position="top"/.test(text)) out.push('密钥页不得再有标签在上的表单')
  if (!/\.perm-row \{ display: flex; align-items: center; justify-content: space-between; gap: 12px; min-height: 32px; \}/.test(text)) {
    out.push('权限行必须 label + 开关同行（space-between）')
  }
  if (!/\.perm-row :deep\(\.el-switch\) \{ flex: none; \}/.test(text)) out.push('开关不参与拉伸')
  if ((text.match(/<div class="perm-row">/g) ?? []).length < 8) out.push('两个弹框各有 4 个权限行')
  if (/\.form-section-head/.test(text)) out.push('旧的分区标题包裹层已收敛（DialogSectionHeader 直接挂）')
  if ((text.match(/width="min\(640px, 94vw\)"/g) ?? []).length < 2 || /width="min\(520px, 94vw\)"/.test(text)) out.push('创建/功能配置弹框 640（标签 112 + 控件列 480）')
  if ((text.match(/<el-form-item :label="t\('common\.app\.views\.keys\.permSection'\)">\s*<!--[^>]*-->\s*<div class="perm-grid">|<el-form-item :label="t\('common\.app\.views\.keys\.permSection'\)">\s*<div class="perm-grid">/g) ?? []).length !== 2) out.push('权限两卡必须是「权限」字段的控件（占满控件列，不再整宽悬浮）')
  for (const form of text.match(/<el-form label-width="112px" class="key-(create|feature)-form"[\s\S]*?<\/el-form>/g) ?? []) {
    if (/style="width: /.test(form)) out.push('密钥弹框的独占行控件不得写内联宽度（全局规则撑满控件列）')
  }
  return out
}

test('DS-KE-2：密钥弹框与全站同形态（左标签 112、控件撑满 640），权限卡是「权限」字段的控件', () => {
  const keys = code(KEYS)
  assert.deepEqual(keysShapeViolations(keys), [])
  // R-1 变异：功能配置弹框退回标签在上 / 权限行退回 el-form-item，必须判红。
  assert.ok(keysShapeViolations(keys.replace('<el-form label-width="112px" class="key-feature-form"', '<el-form label-position="top" class="key-feature-form"')).length >= 1)
  assert.ok(keysShapeViolations(keys.replace(/<div class="perm-row">/g, '<el-form-item :label="x">')).length >= 1)
})

// ── DS-P-9 页头副标题与标题同左缘 ────────────────────────────────────────────

const pageHeaderViolations = (header: string): string[] => {
  const out: string[] = []
  // 副标题必须在 .ds-page-copy 内（与标题同一容器 → 天然同左缘）。
  if (!/class="ds-page-copy"[\s\S]*?class="ds-page-title"[\s\S]*?class="ds-page-desc"/.test(header)) out.push('标题与副标题必须在同一 .ds-page-copy 内')
  // 任何给 .ds-page-desc 的 margin-left 都是叠加缩进（图标 + gap 之外再推一次）。
  const descRules = [...header.matchAll(/[^{}]*\.ds-page-desc[^{}]*\{[^}]*\}/g)].map((m) => m[0])
  for (const rule of descRules) {
    if (/margin-left:\s*(?!0[;\s}])/.test(rule)) out.push(`副标题不得再叠加左缩进：${rule.replace(/\s+/g, ' ').slice(0, 80)}`)
  }
  return out
}

test('DS-P-9：页头副标题左缘 = 标题文字左缘（不叠加缩进）', () => {
  const header = code('src/components/common/PageHeader.vue')
  assert.deepEqual(pageHeaderViolations(header), [])
  // R-1 变异：加回 `.ds-page-head.has-icon .ds-page-desc { margin-left: 24px }` 必须判红。
  const mutated = header.replace('.ds-page-actions {', '.ds-page-head.has-icon .ds-page-desc { margin-left: 24px; }\n\n.ds-page-actions {')
  assert.ok(pageHeaderViolations(mutated).length >= 1, '变异：给副标题加回 24px 缩进必须判红')
})
