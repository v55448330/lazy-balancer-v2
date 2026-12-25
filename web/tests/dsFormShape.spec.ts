// 表单形态唯一口径 + 第四轮 10 项纠偏的静态守卫（DESIGN_SPEC §27.32，2026-11-26）。
//
// 静态部分（源码可判定）：
//   DS-DH-2   彩色竖条只属于正文分区标题：DialogHeader 无 dh-mark；SectionHeader 有 3×16。
//   DS-FORM-1 表单形态唯一（DESIGN_SPEC §27.34，2026-11-30 用户裁定）：标签在左、与控件同行——
//             全站任何 el-form 不得 label-position="top"，main.css 不得保留 label-top 规则。
//   DS-ACL-1  阶段 1 说明下沉到字段级（2026-11-30 用户裁定）：模式口径紧贴单选组（行内右置），
//             引用口径挂在「引用名单」字段内，分区标题下不再有整宽说明块。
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
  assert.match(code(POLICIES), /<el-form label-position="left" label-width="auto" :model="form" :disabled="formFrozen">/, '策略向导为左标签、标签列自适应')
  assert.match(code(KEYS), /<el-form label-position="left" label-width="auto" class="key-create-form"/, '创建密钥弹框为左标签、标签列自适应')
  // main.css 不得再保留标签在上的规则（形态唯一的第二道钉）。
  assert.doesNotMatch(code(CSS), /label-top/, 'main.css 不得再有 label-top 规则')
  // R-1 变异：任一 el-form 改回 label-position="top" 必须判红。
  assert.equal(labelTopForms('<el-form label-position="top" class="x">').length, 1)
  assert.equal(labelTopForms('<el-form label-width="144px">').length, 0)
})

// ── DS-ACL-1 阶段 1 说明下沉到字段级 ────────────────────────────────────────

/** IP 访问控制步骤的模板段（到 CC 步骤之前）。 */
const aclStepRegion = (policies: string): string => {
  const start = policies.indexOf('v-show="currentStep === WIZARD_STEP.IP_ACL"')
  const end = policies.indexOf('v-show="currentStep === WIZARD_STEP.CC')
  assert.ok(start > 0 && end > start, '策略向导步骤标记变了（扫描面坏了，守卫必须硬失败）')
  return policies.slice(start, end)
}

test('DS-ACL-1：阶段 1 说明挂在字段上——单选说明紧贴单选组、引用口径在引用名单字段内、分区标题下无整宽块', () => {
  const region = aclStepRegion(code(POLICIES))
  const radioNote = /<el-radio-group v-model="form\.ip_acl_mode"[^>]*>[\s\S]*?<\/el-radio-group>\s*(?:<!--[\s\S]*?-->\s*)?<FormNote v-if="aclListTip" :text="aclListTip" \/>/
  const refNote = /v-model="ipACLListRefs"[^>]*>[\s\S]*?<\/el-select>\s*(?:<!--[\s\S]*?-->\s*)*<FormNote :text="t\('app\.security\.policies\.acl\.refTip'\)" \/>/
  const headerBlock = /(?:acl|geo)\.divider'\)" \/>\s*(?:<!--[\s\S]*?-->\s*)*<FormNote block/
  assert.match(region, radioNote, '模式口径必须紧贴控制模式单选组（行内右置）')
  assert.match(region, refNote, '引用口径必须挂在引用名单字段内（整宽控件 → 自动下置）')
  assert.doesNotMatch(region, headerBlock, '分区标题下不得再有整宽说明块')
  // R-1 变异：说明退回分区标题下的整宽块、或单选说明与单选组之间隔了别的控件，必须判红。
  assert.equal(headerBlock.test('<DialogSectionHeader :title="t(\'app.security.policies.acl.divider\')" />\n<FormNote block><p>x</p></FormNote>'), true)
  assert.equal(radioNote.test('<el-radio-group v-model="form.ip_acl_mode"></el-radio-group><el-select />\n<FormNote v-if="aclListTip" :text="aclListTip" />'), false)
})

// ── 规则向导高级步：PROXY v2 说明挂在字段上 ─────────────────────────────────

/** 高级步模板段（预览步之前）。 */
const advancedStepRegion = (rules: string): string => {
  const start = rules.indexOf('<div v-show="currentStep === WIZARD_STEP.ADVANCED"')
  const end = rules.indexOf('<div v-show="currentStep === WIZARD_STEP.PREVIEW"')
  assert.ok(start > 0 && end > start, '规则向导步骤标记变了（扫描面坏了，守卫必须硬失败）')
  return rules.slice(start, end)
}

// 说明挂在它解释的字段上（DESIGN_SPEC §27.36.1 第 1 条）：PROXY v2 的采信规则
// 只解释 PROXY V2 一个开关，多句长说明以字段级块落在该字段内容区；连接重试
// 分区标题下不再挂说明块（用户实测：整段说明压在「连接重试」标题下读起来像
// 在解释重试配置）。
test('规则向导高级步：PROXY v2 说明挂在 PROXY V2 字段内，连接重试分区标题下无说明块', () => {
  const region = advancedStepRegion(code('src/views/Rules.vue'))
  const fieldNote = /label="PROXY V2">\s*<el-switch v-model="wizardForm\.tcp_proxy_protocol" \/>\s*<FormNote block scope="field">\s*<p>\{\{ t\('common\.app\.rules\.wizard\.proxyV2Hint'\) \}\}<\/p>\s*<\/FormNote>\s*<\/el-form-item>/
  const headerBlock = /connectRetry'\)" \/>\s*<FormNote\b[^>]*\bblock\b/
  assert.match(region, fieldNote, 'PROXY v2 采信说明必须挂在 PROXY V2 字段内容区（字段级块）')
  assert.doesNotMatch(region, headerBlock, '连接重试分区标题下不得再挂说明块')
  // R-1 变异：说明退回分区标题下的分区块、或字段内说明丢失（开关裸挂），必须判红。
  assert.equal(headerBlock.test('<DialogSectionHeader :title="t(\'x.connectRetry\')" />\n<FormNote v-if="p" block><p>x</p></FormNote>'), true)
  assert.equal(fieldNote.test('<el-form-item label="PROXY V2"><el-switch v-model="wizardForm.tcp_proxy_protocol" /></el-form-item>'), false)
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
  if (!/font-size: var\(--fs-note\)/.test(rule)) out.push('说明档 12')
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
  if ((text.match(/<el-form label-position="left" label-width="auto" class="key-(create|feature)-form"/g) ?? []).length !== 2) {
    out.push('创建/功能配置两个弹框都必须是左标签 + 自适应标签列（全站唯一表单形态）')
  }
  if (/label-position="top"/.test(text)) out.push('密钥页不得再有标签在上的表单')
  if (!/\.perm-row \{ display: flex; align-items: center; justify-content: space-between; gap: 12px; min-height: 32px; \}/.test(text)) {
    out.push('权限行必须 label + 开关同行（space-between）')
  }
  if (!/\.perm-row :deep\(\.el-switch\) \{ flex: none; \}/.test(text)) out.push('开关不参与拉伸')
  if ((text.match(/<div class="perm-row">/g) ?? []).length < 8) out.push('两个弹框各有 4 个权限行')
  if (/\.form-section-head/.test(text)) out.push('旧的分区标题包裹层已收敛（DialogSectionHeader 直接挂）')
  if ((text.match(/width="min\(640px, 94vw\)"/g) ?? []).length < 2) out.push('创建/功能配置弹框 640（480 时权限卡比例不协调，用户裁定加宽）')
  if ((text.match(/<el-form-item :label="t\('common\.app\.views\.keys\.permSection'\)">/g) ?? []).length !== 2) out.push('权限两卡是「权限」字段的控件（占满字段列 480）')
  if ((text.match(/style="width: var\(--form-control-w-long\)"/g) ?? []).length < 5) out.push('密钥名称 / 过期时间 / IP 白名单同为长档 480（同一表单同类同档）')
  if (/label-width="(112|144)px"/.test(text)) out.push('密钥页不得再写固定标签宽')
  return out
}

test('DS-KE-2：密钥弹框与全站同形态（左标签自适应、弹框 640、字段同为长档），权限卡是「权限」字段的控件', () => {
  const keys = code(KEYS)
  assert.deepEqual(keysShapeViolations(keys), [])
  // R-1 变异：功能配置弹框退回标签在上 / 权限行退回 el-form-item，必须判红。
  assert.ok(keysShapeViolations(keys.replace('<el-form label-position="left" label-width="auto" class="key-feature-form"', '<el-form label-position="top" label-width="auto" class="key-feature-form"')).length >= 1)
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

// ── DS-FM-6 字段内分组：组名即字段名（DESIGN_SPEC §27.40，2026-12-04 用户裁定） ──

/** 控件列内堆叠的组名：块级元素（div/p/h*）带 label/title/heading/name 语义类名、后面紧跟
 *  `<el-checkbox-group | el-radio-group>`——块级元素独占一行，组名必然落在选项上方。这是
 *  「标签在上」的手写变体：DS-FORM-1 只查 el-form 的 label-position，量不到手写组名。
 *  行内组名（通知模板的 `<span class="tpl-format-label">` 与选项组同一行）不命中。 */
const stackedGroupLabels = (text: string): string[] =>
  [...text.matchAll(
    /<(div|p|h[1-6])\b[^>]*class="[^"]*\b[\w-]*(?:label|title|heading|name)\b[^"]*"[^>]*>(?:(?!<\/\1>)[\s\S])*?<\/\1>\s*<el-(?:checkbox|radio)-group(?=[\s/>])/g,
  )].map((m) => m[0].slice(0, m[0].indexOf('>') + 1))

test('DS-FM-6：字段内分组——组名即字段名，控件列内不得堆叠组名', () => {
  // R-1 判别自测：旧形态（控件列内加粗组名 + 其下选项组）判红；新形态（左标签字段）不命中。
  const old = `<el-form-item :label="t('x.scopeLabel')" class="grid-full">
    <div class="x-groups"><div class="x-group">
      <div class="x-group-label">{{ t('x.scopeGroupConfirmed') }}</div>
      <el-checkbox-group v-model="form.scope"><el-checkbox value="blocked" /></el-checkbox-group>
    </div></div></el-form-item>`
  assert.equal(stackedGroupLabels(old).length, 1, '变异：控件列内堆叠组名必须判红')
  const now = `<el-form-item :label="t('x.scopeGroupConfirmed')">
    <el-checkbox-group v-model="form.scope"><el-checkbox value="blocked" /></el-checkbox-group></el-form-item>`
  assert.equal(stackedGroupLabels(now).length, 0)
  // 行内组名（规则向导 UA 预设分组：组名与标签同一行，其后不是选项组）不误报。
  assert.equal(stackedGroupLabels(`<span class="preset-group-label">{{ g.label }}</span><div class="preset-group-tags"><StatusTag /></div>`).length, 0)

  const files = webFiles('src', ['.vue'])
  const offenders = files.flatMap((file) => stackedGroupLabels(code(file)).map((tag) => `${file}: ${tag.slice(0, 60)}`))
  assert.deepEqual(offenders, [], '字段内分组：组名必须是 el-form-item 的左标签（标签在左、与选项同行），不得在控件列内堆叠')

  // 自动封禁统计口径：两组各为左标签字段，选项口径说明归各自字段（字段级说明块跟在选项组之后）——
  // 2026-12-04 用户实测：跨列共享说明的左缘落在标签列、与上下行间距倒置，看不出描述哪个配置项。
  const events = code('src/views/security/SecurityEvents.vue')
  for (const [group, hint] of [['scopeGroupConfirmed', 'scopeHintConfirmed'], ['scopeGroupSuspicion', 'scopeHintSuspicion']]) {
    assert.match(
      events,
      new RegExp(`<el-form-item :label="t\\('app\\.security\\.events\\.${group}'\\)">\\s*<el-checkbox-group v-model="autobanForm\\.scope">[\\s\\S]*?</el-checkbox-group>\\s*<FormNote block scope="field"><p>\\{\\{ t\\('app\\.security\\.events\\.${hint}'\\) \\}\\}</p></FormNote>\\s*</el-form-item>`),
      `「${group}」应为左标签字段：标签后紧跟选项组，选项组后紧跟本字段的口径说明`,
    )
  }
  assert.doesNotMatch(events, /autoban-grid-full"><p>/, '口径说明不得再跨列共享（跨列说明看不出归属）')
  assert.doesNotMatch(events, /autoban-scope-group/, '旧的堆叠组名结构（.autoban-scope-group*）不得残留')
})
