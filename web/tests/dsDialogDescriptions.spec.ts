// 全弹框说明布局的静态守卫（设计规范 §27.33，2026-11-26 全量审计）。
//
// 为什么需要它：说明（description）位置口径此前改过三次（一律下置 → 行内优先可折 2 行 →
// 单行否则下置），且每次只修被点名的几个弹框。本文件把「修完之后不会再退化」的
// 源码可判定部分钉死；渲染后的几何（左缘/行数/截断/重叠/label/形态）由
// `npm run check:layout` 的 D-1…D-6 组用真实 Chromium 复跑。
//
//   DD-1 弹框清单与弹框头：73 个 el-dialog；每个都有 DialogHeader；禁 `:title=` 裸标题。
//   DD-2 说明容器归属：分区级提示条（info-note-bar）不得包在 el-form-item 字段壳里；
//        字段内提示只允许显式 in-field 形态（form-item-note-bar）。
//   DD-3 字段必有标签：弹框内每个 el-form-item 必须有 label / #label / aria-label。
//   DD-4 同弹框表单形态唯一：一个弹框内只允许一种有效标签形态（在上 / 在左）。
//   DD-5 说明单源冻结：说明只走 FormNote / info-note-bar / DialogSectionHeader description /
//        el-alert；存量 ad-hoc 说明类按「文件:类名」白名单冻结，只减不增。
//   DD-6 禁截断：说明类不得有 ellipsis / line-clamp / max-height / overflow:hidden；
//        FormNote 不得再用 `:title` 兜底或 `wide` 上限。
//
//   DD-7 隐藏容器内挂载的说明必须在容器显示后重测：FormNote 对 0×0 首测只登记
//        「待显示重测」并监听 resize（拿到非零尺寸后清滞回重测）；两个向导的步骤切换
//        派发合成 resize。否则隐藏步骤里的开关说明全部错判下置（2026-12-03 实测 D-1 ✗8）。
// 每条守卫带 R-1 判别自测（对合成源码必须判红）。

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code } from './_helpers.ts'
import { readdirSync } from 'node:fs'
import { fileURLToPath } from 'node:url'

const webRoot = fileURLToPath(new URL('../', import.meta.url))

const vueFiles = (): string[] => {
  const out: string[] = []
  const walk = (dir: string): void => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = `${dir}/${entry.name}`
      if (entry.isDirectory()) walk(full)
      else if (entry.name.endsWith('.vue')) out.push(full.slice(webRoot.length))
    }
  }
  walk(`${webRoot}src`)
  return out.sort()
}

interface DialogBlock {
  file: string
  line: number
  text: string
}

/** 每个 el-dialog 的源码块（嵌套弹框也各自成块——ProfileDialog 的 MFA 确认框）。 */
const dialogBlocks = (): DialogBlock[] => {
  const out: DialogBlock[] = []
  for (const file of vueFiles()) {
    const text = code(file)
    for (let i = text.indexOf('<el-dialog'); i !== -1; ) {
      let depth = 0
      let j = i
      while (j < text.length) {
        const open = text.indexOf('<el-dialog', j + 1)
        const close = text.indexOf('</el-dialog>', j + 1)
        if (close === -1) { j = text.length; break }
        if (open !== -1 && open < close) { depth++; j = open } else {
          if (depth === 0) { j = close; break }
          depth--; j = close
        }
      }
      // 嵌套弹框：把内层从外层块里再切出来，保证每个弹框单独判定。
      const block = text.slice(i, j)
      const nested = block.indexOf('<el-dialog', '<el-dialog'.length)
      const line = text.slice(0, i).split('\n').length
      if (nested === -1) out.push({ file, line, text: block })
      else {
        out.push({ file, line, text: block.slice(0, nested) })
        out.push({ file, line: line + block.slice(0, nested).split('\n').length - 1, text: block.slice(nested) })
      }
      i = text.indexOf('<el-dialog', j + 1)
    }
  }
  return out
}

// ── DD-1 弹框清单与弹框头 ───────────────────────────────────────────────────

const headerViolations = (blocks: DialogBlock[]): string[] => {
  const out: string[] = []
  for (const b of blocks) {
    const tag = b.text.slice(0, b.text.indexOf('>') + 1)
    if (/\s:title=|\stitle=/.test(tag)) out.push(`${b.file}:${b.line} el-dialog 用了裸 :title（必须 DialogHeader）`)
    if (!b.text.includes('<DialogHeader')) out.push(`${b.file}:${b.line} 弹框缺少 DialogHeader`)
  }
  return out
}

test('DD-1：78 个弹框全部使用 DialogHeader、无裸标题', () => {
  const blocks = dialogBlocks()
  // 规则库五个更新详情弹框收敛为一个共享组件（RuleLibUpdateDialog）后：71 − 5 + 1；关闭云服务确认弹框 +1；
  // 云备份并入备份与还原弹框（原云备份弹框 −1），两个隐私确认共用一个弹框（−1），云备份下载弹框 +1；
  // 默认策略弹框下线（DS-RH-12，入口由场景防护页取代）：67 − 1；
  // 场景防护页新增三个弹框（强度 / 场景设置 / 应用预览与结果）：66 + 3。
  // 规则集页按 ID 查规则原文弹框 +1（场景设置 MFA 范围弹框与面板证书弹框均由原位置迁入，净数不变）：73 + 1 = 74；场景卡片新增两个只读明细弹框后 = 76。
  // 云备份恢复密钥保存向导与「已存在」提示弹框各 +1（78）。
  assert.equal(blocks.length, 78, `弹框清单变化（${blocks.length}）：新增/删除弹框须同步 DS 审计台账`)
  assert.deepEqual(headerViolations(blocks), [])
  // R-1 变异：裸标题 / 缺头，必须判红。
  assert.ok(headerViolations([{ file: 'x', line: 1, text: `<el-dialog :title="t('a')"><div /></el-dialog>` }]).length >= 1)
  assert.ok(headerViolations([{ file: 'x', line: 1, text: '<el-dialog><div /></el-dialog>' }]).length === 1)
})

// ── DD-2 说明容器归属 ───────────────────────────────────────────────────────

interface NoteHit { file: string; line: number; cls: string; inFormItem: boolean }

/** 弹框内所有说明条/说明块开标签及其 el-form-item 嵌套深度。 */
const scanNoteContainers = (blocks: DialogBlock[]): NoteHit[] => {
  const hits: NoteHit[] = []
  for (const b of blocks) {
    const lines = b.text.split('\n')
    let depth = 0
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i]!
      const opens = (line.match(/<el-form-item\b/g) ?? []).length
      const closes = (line.match(/<\/el-form-item>/g) ?? []).length
      const cls = /class="([^"]*info-note-bar[^"]*)"/.exec(line)?.[1] ?? (/class="([^"]*form-note-block[^"]*)"/.exec(line)?.[1] ?? '')
      if (cls) hits.push({ file: b.file, line: b.line + i, cls, inFormItem: depth > 0 })
      depth += opens - closes
    }
  }
  return hits
}

const containerViolations = (hits: NoteHit[]): string[] => {
  const out: string[] = []
  for (const h of hits) {
    if (!h.inFormItem) continue
    // 字段内只允许显式 in-field 形态：更窄的提示条必须自带 form-item-note-bar 语义类。
    if (!/form-item-note-bar/.test(h.cls)) out.push(`${h.file}:${h.line} 分区级说明条包在 el-form-item 内（${h.cls}）`)
  }
  return out
}

test('DD-2：分区级说明条不得包在字段壳里（只允许显式 in-field 形态）', () => {
  const hits = scanNoteContainers(dialogBlocks())
  // 默认策略弹框下线后存量说明条 29 条（该弹框原贡献 3 条）。
  assert.ok(hits.length >= 29, `说明条扫描过少（${hits.length}），扫描逻辑可能失效`)
  assert.deepEqual(containerViolations(hits), [])
  // R-1 变异：字段壳内的分区级说明条必须判红；显式 in-field 形态放行。
  assert.equal(containerViolations([{ file: 'x', line: 1, cls: 'info-note-bar', inFormItem: true }]).length, 1)
  assert.equal(containerViolations([{ file: 'x', line: 1, cls: 'info-note-bar form-item-note-bar', inFormItem: true }]).length, 0)
})

// ── DD-3 字段必有标签 ───────────────────────────────────────────────────────

const labelViolations = (blocks: DialogBlock[]): string[] => {
  const out: string[] = []
  for (const b of blocks) {
    for (const m of b.text.matchAll(/<el-form-item\b/g)) {
      const end = b.text.indexOf('>', m.index) + 1
      const tag = b.text.slice(m.index, end)
      if (/:label=|label="/.test(tag)) continue
      const close = b.text.indexOf('</el-form-item>', m.index)
      const inner = b.text.slice(m.index, close === -1 ? m.index + 600 : close)
      if (/#label/.test(inner) || /aria-label/.test(tag)) continue
      // 「标题即字段名」：分区标题下直接跟单选组的无标签行，可见名称由分区标题承担（§27.36）。
      if (/^\s*<el-radio-group[^>]*class="cc-choice-group"/.test(inner.slice(tag.length))) continue
      out.push(`${b.file}:${b.line + b.text.slice(0, m.index).split('\n').length - 1} el-form-item 无标签：${tag.slice(0, 70)}`)
    }
  }
  return out
}

test('DD-3：弹框内每个字段都有可见标签', () => {
  const blocks = dialogBlocks()
  assert.ok(blocks.length === 78)
  assert.deepEqual(labelViolations(blocks), [])
  // R-1 变异：裸字段必须判红；#label 插槽放行。
  assert.equal(labelViolations([{ file: 'x', line: 1, text: '<el-form-item><el-input /></el-form-item>' }]).length, 1)
  assert.equal(labelViolations([{ file: 'x', line: 1, text: '<el-form-item><template #label>A</template><el-input /></el-form-item>' }]).length, 0)
})

// ── DD-4 同弹框表单形态唯一 ─────────────────────────────────────────────────

const effectiveMode = (tag: string): 'top' | 'left' | 'none' => {
  if (/label-position="top"/.test(tag)) return 'top'
  if (/label-width=/.test(tag) || /label-position="right"/.test(tag)) return 'left'
  return 'none'
}

const shapeViolations = (blocks: DialogBlock[]): string[] => {
  const out: string[] = []
  for (const b of blocks) {
    const modes = new Set<'top' | 'left'>()
    for (const m of b.text.matchAll(/<el-form(?![-\w])[^>]*>/g)) {
      const mode = effectiveMode(m[0])
      if (mode !== 'none') modes.add(mode)
    }
    if (modes.size > 1) out.push(`${b.file}:${b.line} 同一弹框混用标签在上/在左（${[...modes].join('+')}）`)
  }
  return out
}

test('DD-4：一个弹框只用一种标签形态', () => {
  const blocks = dialogBlocks()
  assert.deepEqual(shapeViolations(blocks), [])
  // R-1 变异：top + left 必须判红。
  const mixed = '<el-dialog><el-form label-position="top" /><el-form label-width="112px" /></el-dialog>'
  assert.equal(shapeViolations([{ file: 'x', line: 1, text: mixed }]).length, 1)
})

// ── DD-5 说明单源冻结 ───────────────────────────────────────────────────────

/** 存量 ad-hoc 说明类白名单（文件 → 类名→次数）。新增说明一律走组件，不得再添加。 */
const ADHOC_BASELINE: Record<string, Record<string, number>> = {
  'src/views/Rules.vue': { 'strategy-card-desc': 1, 'cert-fact-note': 2 },
  'src/views/Keys.vue': { 'mcp-table-scroll-hint': 1 },
  'src/views/settings/BasicSettings.vue': { 'import-v1-hint': 2, 'import-waf-hint': 1 },
  'src/views/settings/ClusterSettings.vue': { 'service-control-card-desc': 1 },
  'src/views/settings/TaskMonitor.vue': { 'tm-log-refresh-hint': 1 },
  'src/views/security/SecurityEvents.vue': { 'autoban-section-desc': 1, 'autoban-preset-hint': 1, 'autoban-preset-desc': 1 },
  // 强度弹框档位卡：可选卡片（原生 button）内的一行档位说明，同 autoban-preset-desc 族
  'src/views/security/scenarios/ScenarioRulesDialog.vue': {},
  'src/views/security/scenarios/ScenarioRulePacksDialog.vue': {},
  'src/views/security/scenarios/ScenarioSiteConfigDialog.vue': {},
  'src/views/security/SecurityPolicies.vue': {
    'exclusion-empty-tip': 1,
    'crs-rule-suggestion-desc': 1,
    'tcp-warn-note': 1,
    'preview-meta-desc': 1,
    'preview-stage-footnote': 1,
  },
  'src/views/security/SecurityRules.vue': { 'ip-list-preset-value--desc': 1 },
  'src/views/notifications/ChannelCards.vue': { 'bind-tip': 5, 'bind-helper': 1, 'rebind-note': 1 },
  'src/views/notifications/NotificationCenter.vue': { 'tpl-hints': 1 },
  'src/components/ProfileDialog.vue': { 'profile-readonly-note': 1 },
  'src/views/security/SecurityOverview.vue': { 'challenge-live-auto-label': 1 },
}

const ADHOC_RE = /(^|\s)[\w-]*(desc|hint|tip|note)(\s|$)/
const SKIP_CLASS = /(form-hint|form-note|info-note|form-item-note-bar|el-tooltip|dh-sub|takeover-badge|bind-stage-note)/

const adhocViolations = (actual: Record<string, Record<string, number>>, baseline: Record<string, Record<string, number>>): string[] => {
  const out: string[] = []
  for (const [file, classes] of Object.entries(actual)) {
    for (const [cls, n] of Object.entries(classes)) {
      const allowed = baseline[file]?.[cls] ?? 0
      if (n > allowed) out.push(`${file} 新增说明类 ${cls}（${allowed} → ${n}）；新说明必须走 FormNote / 说明块 / 分区标题 description`)
    }
  }
  return out
}

const collectAdhoc = (blocks: DialogBlock[]): Record<string, Record<string, number>> => {
  const agg: Record<string, Record<string, number>> = {}
  for (const b of blocks) {
    for (const m of b.text.matchAll(/class="([^"]*)"/g)) {
      for (const cls of m[1]!.split(/\s+/)) {
        if (!cls || !ADHOC_RE.test(cls) || SKIP_CLASS.test(cls)) continue
        agg[b.file] ??= {}
        agg[b.file]![cls] = (agg[b.file]![cls] ?? 0) + 1
      }
    }
  }
  return agg
}

test('DD-5：说明单源——ad-hoc 说明类只减不增（存量按文件:类名冻结）', () => {
  const actual = collectAdhoc(dialogBlocks())
  assert.deepEqual(adhocViolations(actual, ADHOC_BASELINE), [])
  // R-1 变异：白名单外新增一个说明类必须判红。
  const mutated = JSON.parse(JSON.stringify(actual)) as Record<string, Record<string, number>>
  mutated['src/views/Keys.vue'] = { 'brand-new-hint': 1 }
  assert.ok(adhocViolations(mutated, ADHOC_BASELINE).length >= 1)
})

// ── DD-6 禁截断 ─────────────────────────────────────────────────────────────

const truncationViolations = (css: string, note: string): string[] => {
  const out: string[] = []
  const noteBlocks = [...css.matchAll(/\.(?:form-hint-inline|form-hint-below|form-note-block)[^{]*\{[^}]*\}/g)].map((m) => m[0])
  for (const block of noteBlocks) {
    if (/text-overflow:\s*ellipsis/.test(block)) out.push(`说明类禁止 ellipsis 截断：${block.slice(0, 60)}`)
    if (/-webkit-line-clamp/.test(block)) out.push('说明类禁止 line-clamp')
    if (/max-height/.test(block)) out.push(`说明类不得限高（会裁掉文本）：${block.slice(0, 60)}`)
    if (/overflow:\s*hidden/.test(block)) out.push('说明类不得 overflow:hidden')
  }
  if (/:title="text"/.test(note)) out.push('FormNote 不得再用 :title 兜底（截断即违规，不做悬停补偿）')
  if (/\bwide\b/.test(note.split('<script')[0] ?? '')) out.push('FormNote 的 wide 上限已废止')
  return out
}

test('DD-6：说明禁止截断（禁 ellipsis/line-clamp/限高/title 兜底）', () => {
  const css = code('src/styles/main.css')
  const note = code('src/components/common/FormNote.vue')
  assert.deepEqual(truncationViolations(css, note), [])
  // R-1 变异：任一截断手段必须判红。
  assert.ok(truncationViolations(css + '\n.form-hint-below { max-height: 24px; }', note).length >= 1)
  assert.ok(truncationViolations(css + '\n.form-note-block { overflow: hidden; }', note).length >= 1)
  assert.ok(truncationViolations(css, note + '\n<span :title="text" />').length >= 1)
})

test('DD-7：隐藏容器内挂载的说明必须在容器显示后重测（向导步骤切换派发 resize）', () => {
  const note = code('src/components/common/FormNote.vue')
  assert.match(note, /contentRect\.width === 0 && contentRect\.height === 0/, 'FormNote 必须识别隐藏容器内的 0×0 首测')
  assert.match(note, /window\.addEventListener\('resize', onPendingShowResize\)/, '隐藏首测必须登记待显示重测（监听 resize）')
  assert.match(note, /belowAtWidth = 0\n\s*schedule\(\)/, '显示后重测必须清滞回（允许 below→inline）')
  assert.match(note, /window\.removeEventListener\('resize', onPendingShowResize\)/, '重测完成/卸载必须解绑 resize')
  const stepWatch = /watch\(currentStep, \(\) => window\.dispatchEvent\(new Event\('resize'\)\)\)/
  for (const f of ['src/views/Rules.vue', 'src/views/security/SecurityPolicies.vue']) {
    const src = code(f)
    assert.match(src, stepWatch, `${f}：步骤切换必须派发 resize`)
    // 判别自检（R-1）：删掉派发（旧形态：策略向导无此 watch）必须判红。
    const old = src.replace(stepWatch, '/* old: no resize on step change */')
    assert.notEqual(old, src, `${f}：变异未生效`)
    assert.doesNotMatch(old, stepWatch)
  }
  // 判别自检（R-1）：旧形态——无待显示重测——必须判红。
  const oldNote = note.replace(/window\.addEventListener\('resize', onPendingShowResize\)/, '/* old: no pending re-measure */')
  assert.notEqual(oldNote, note, '变异未生效：FormNote 的 resize 登记形态变了')
  assert.doesNotMatch(oldNote, /window\.addEventListener\('resize', onPendingShowResize\)/)
})
