// 表格操作列版式守卫（web/DESIGN_SPEC.md §26-16「表格行内垂直居中」）。
//
// 事故（2026-11-26 用户实测）：负载均衡表某一行「日志」比其他行高 1-2px。根因不是
// 按钮本身，而是同一列里**有的按钮被 el-tooltip 的 trigger div 包着、有的裸着**：
// 包裹层是 block 高 23px，裸按钮作为 flex 子项被 stretch 到 23px，于是各自按不同的
// 盒高落位，视觉差 1-3px（实测 dy=+1.3px）。
//
// 判据（静态层）：
//   A. 全站操作列必须包 `.row-actions`（间距/高度/对齐只在 main.css 单源定义）；
//   B. main.css 的 `.row-actions` 契约不得漂移（flex + center + 28px + 包裹层居中）；
//   C. 组件内不得给操作列写 `vertical-align: baseline` 或裸 `display: inline-block`
//      拼接（两类都是「按基线落位」的写法，宿主盒高变化时必错位）。
//
// 几何层判据（真实渲染后的偏差 ≤0.5px、标签/说明折行 ≤2 行）在
// `scripts/check-table-row-align.mjs`：需要浏览器与实例，CI 外本地跑。
//
// 运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, cssDeclarations, webFiles } from './_helpers.ts'

/** 带表格操作列的 SFC（action 列 = 放置「编辑/删除/查看」等行内按钮的那一列）。 */
const ACTION_TABLE_FILES: readonly string[] = [
  'src/views/Rules.vue',
  'src/views/Users.vue',
  'src/views/Keys.vue',
  'src/views/security/SecurityRules.vue',
  'src/views/SecurityRuleSets.vue',
  'src/views/settings/TaskMonitor.vue',
  'src/views/security/SecurityEvents.vue',
  'src/views/AuditLog.vue',
]

/** 操作列开标签：label 走 actions 词条，或列上带操作类名。 */
const ACTION_COLUMN = /<el-table-column[^>]*(?:\bactions\b|tm-op-cell|op-cell)[^>]*>/g

/** 取某个开标签后的整段（同名标签配对，嵌套安全）。 */
const elementSlice = (text: string, start: number, tag: string): string => {
  const open = new RegExp(`<${tag}\\b(?:[^>"']|"[^"]*"|'[^']*')*?/?>|</${tag}>`, 'g')
  open.lastIndex = start
  let depth = 0
  let match: RegExpExecArray | null
  while ((match = open.exec(text))) {
    if (match[0].startsWith(`</${tag}`)) {
      depth -= 1
      if (depth === 0) return text.slice(start, match.index + match[0].length)
    } else {
      depth += 1
    }
  }
  assert.fail('操作列缺少闭合标签（扫描面坏了，守卫必须硬失败）')
}

/** 每个操作列单元格必须有 .row-actions 包装。 */
const missingRowActions = (text: string): string[] => {
  const out: string[] = []
  for (const match of text.matchAll(ACTION_COLUMN)) {
    const slice = elementSlice(text, match.index!, 'el-table-column')
    // 数据列里没有 #default 插槽 = 纯文本列，不属于操作列形态
    if (!slice.includes('#default')) continue
    // 只判定「含按钮的单元格」：纯文本/标签列不需要包装层。
    const hasButton = /<el-button\b/.test(slice)
    if (!hasButton) continue
    if (!/class="[^"]*\brow-actions\b[^"]*"/.test(slice)) {
      const label = /:label="([^"]*)"/.exec(match[0])?.[1] ?? match[0].slice(0, 60)
      out.push(label)
    }
  }
  return out
}

/** 组件样式段里的基线/裸 inline-block 写法（作用域限定在操作列相关选择器）。 */
const BASELINE_WRITE = /(?:^|[,\s])(?:\.row-actions|\.operation-buttons|\.tm-op-trigger)[^{]*\{[^}]*(?:vertical-align:\s*baseline|display:\s*inline-block)/

// —— 用例 ————————————————————————————————————————————————————————

test('A. 操作列单元格必须包 .row-actions（间距/对齐全站单源）', () => {
  const violations: string[] = []
  let columnTotal = 0
  for (const path of ACTION_TABLE_FILES) {
    const text = code(path)
    columnTotal += [...text.matchAll(ACTION_COLUMN)].length
    for (const label of missingRowActions(text)) violations.push(`${path}: ${label}`)
  }
  assert.deepEqual(violations, [], '操作列未包 .row-actions')
  assert.ok(columnTotal >= 6, `只识别到 ${columnTotal} 个操作列（扫描面可能失效）`)
})

test('B. main.css .row-actions 契约：flex + 居中 + 28 高 + 包裹层同高', () => {
  const css = code('src/styles/main.css')
  const box = cssDeclarations(css, '.row-actions')
  assert.equal(box.get('display'), 'flex', '操作列必须是 flex（inline-block 拼接触发 baseline 错位）')
  assert.equal(box.get('align-items'), 'center')
  assert.equal(box.get('height'), '28px', '行内可交互元素统一 28 高')
  assert.equal(box.get('gap'), '8px')
  const wrapper = cssDeclarations(css, '.row-actions > *')
  assert.equal(wrapper.get('display'), 'inline-flex', '包裹层（tooltip trigger）必须自己居中，否则按钮按基线落位')
  assert.equal(wrapper.get('align-items'), 'center')
  assert.equal(wrapper.get('height'), '28px')
  const button = cssDeclarations(css, '.row-actions .el-button')
  assert.equal(button.get('height'), '28px')
  assert.equal(button.get('vertical-align'), 'middle')
  assert.equal(cssDeclarations(css, '.el-tag.el-tag').get('height'), 'var(--tag-h)', '标签高 22 由全局契约保证')
  assert.equal(cssDeclarations(css, '.row-actions .el-switch').get('height'), '16px', '开关不改变行高（2026-11-30 开关小一号：16）')
  // B-2：带边框的行内按钮（plain，如封禁与累犯弹框的解封 / 移除）保留内边距——
  // 上面 .el-button 的 0 2px 是给 link 文字按钮的，套在 plain 上文字贴边（2026-12-19 用户反馈）。
  assert.equal(cssDeclarations(css, '.row-actions .el-button:not(.is-link)').get('padding'), '0 var(--sp-8)', 'plain 行内按钮内边距走间距令牌')
  // R-1：把该规则删掉（plain 回到 0 2px）必须判红（选择器缺失时 cssRule 抛错）
  const withoutPlainRule = css.replace(/\.row-actions \.el-button:not\(\.is-link\)\s*\{[^}]*\}/, '')
  assert.notEqual(withoutPlainRule, css, "R-1 变异未命中：规则文本变了才说明删对了")
  assert.throws(() => cssDeclarations(withoutPlainRule, '.row-actions .el-button:not(.is-link)'), /missing selector/)
})

test('C. 组件内不得再用 baseline / 裸 inline-block 拼操作列', () => {
  const violations: string[] = []
  for (const path of webFiles('src', ['.vue'])) {
    for (const hit of code(path).matchAll(/<style[^>]*>([\s\S]*?)<\/style>/g)) {
      if (BASELINE_WRITE.test(hit[1]!)) violations.push(path)
    }
  }
  assert.deepEqual(violations, [], '操作列改为全局 .row-actions，组件内不得自写 baseline / inline-block 版式')
})

test('D. 旧的 .operation-buttons 私有版式已退役', () => {
  for (const path of webFiles('src', ['.vue'])) {
    assert.doesNotMatch(code(path), /\.operation-buttons\s*\{/, `${path} 仍留着操作列私有样式`)
  }
})

// —— 判别自测：守卫本身不得空转 ——————————————————————————————————

test('判别自测：缺包装与基线写法必须被抓到', () => {
  const missing = `<el-table-column :label="t('x.actions')" width="140"><template #default="{ row }"><el-button link>编辑</el-button></template></el-table-column>`
  const tagOnly = `<el-table-column label="状态"><template #default="{ row }"><StatusTag>{{ row.status }}</StatusTag></template></el-table-column>`
  assert.deepEqual(missingRowActions(tagOnly), [], '纯标签列不要求包装层')
  assert.deepEqual(missingRowActions(missing), [`t('x.actions')`])
  const wrapped = `<el-table-column :label="t('x.actions')" width="140"><template #default="{ row }"><div class="row-actions"><el-button link>编辑</el-button></div></template></el-table-column>`
  assert.deepEqual(missingRowActions(wrapped), [])
  const plainColumn = `<el-table-column prop="name" label="名称" />`
  assert.deepEqual(missingRowActions(plainColumn), [])
  assert.ok(BASELINE_WRITE.test('.row-actions { display: inline-block }'))
  assert.ok(BASELINE_WRITE.test('.row-actions .el-button { vertical-align: baseline }'))
  assert.ok(!BASELINE_WRITE.test('.card-title { vertical-align: baseline }'), '无关选择器不得误报')
})
