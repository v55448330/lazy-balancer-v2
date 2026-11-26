// 说明块作用域 / 弹框溢出 / 自绘行的静态守卫（DESIGN_SPEC §26-5 三次修订，2026-11-26）。
//
// 用户在实测中确立的机械判据（几何部分在 scripts/check-layout-standards.mjs 用真实
// Chromium 复跑，本文件只做源码可判定的部分）：
//   DS-NS-1 说明块两档作用域必判：位于 el-form-item 内的 block 说明必须显式
//           scope="field"；位于分区级（body/step-content/el-form 直接子级）的必须
//           不写 scope（默认 section）。不许靠渲染位置隐式推断。
//   DS-NS-2 分区级说明禁止放进 el-form-item__content（本文件覆盖 DS-NS-1 的反向）。
//   DS-NS-3 旧「正文说明一律 margin-left: 标签宽」规则不得回归（它既右移又溢出）。
//   DS-NS-4 弹框正文必须 overflow-x:hidden + 直接子级 max-width:100%。
//   DS-NS-5 筛选行非 URI 槽定宽不拉伸（flex-grow:0）。
//   DS-FR-1 FormRow 组件存在且保证 32px 行高带（标签与首控件同中线）。
//
// 运行：cd web && npm test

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

interface NoteHit {
  file: string
  line: number
  block: boolean
  scope: string | null
  inFormItem: boolean
}

/** 逐行扫描 SFC 模板，返回所有 FormNote 开标签及其 el-form-item 嵌套深度。 */
const scanNotes = (): NoteHit[] => {
  const hits: NoteHit[] = []
  for (const file of vueFiles()) {
    const text = code(file)
    const lines = text.split('\n')
    let depth = 0
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i]!
      const opens = (line.match(/<el-form-item\b/g) ?? []).length
      const closes = (line.match(/<\/el-form-item>/g) ?? []).length
      if (line.includes('<FormNote')) {
        // 收集跨行开标签的属性（这些 FormNote 都是少量属性，最多 4 行）
        let tag = line
        for (let k = 1; k < 4 && !tag.includes('>'); k++) tag += ` ${lines[i + k] ?? ''}`
        const head = tag.slice(tag.indexOf('<FormNote'), tag.indexOf('>') + 1)
        if (!head.includes('script')) {
          const scopeMatch = /scope="([^"]+)"/.exec(head)
          hits.push({
            file,
            line: i + 1,
            block: /\bblock\b/.test(head),
            scope: scopeMatch ? scopeMatch[1]! : null,
            inFormItem: depth > 0,
          })
        }
      }
      depth += opens - closes
    }
  }
  return hits
}

test('DS-NS-1/2：说明块作用域显式且与所在位置一致', () => {
  const notes = scanNotes().filter((n) => !n.file.includes('common/FormRow.vue'))
  assert.ok(notes.length >= 40, `FormNote block 用例过少（${notes.length}），扫描逻辑可能失效`)
  const bad: string[] = []
  for (const n of notes.filter((x) => x.block)) {
    if (n.inFormItem && n.scope !== 'field') bad.push(`${n.file}:${n.line} 位于 el-form-item 内的说明块必须 scope="field"（现为 ${n.scope ?? '默认 section'}）`)
    if (!n.inFormItem && n.scope === 'field') bad.push(`${n.file}:${n.line} 分区级位置的说明块不得写 scope="field"`)
  }
  assert.deepEqual(bad, [], `说明块作用域违例：\n${bad.join('\n')}`)
})

test('DS-NS-3：正文说明不得再按标签宽整体右移', () => {
  const css = code('src/styles/main.css')
  assert.ok(!/margin-left:\s*var\(--dlg-label-w/.test(css), '正文说明不得再按 --dlg-label-w 右移（会造成右偏 + 横向溢出）')
  assert.ok(!/--dlg-label-w:\s*1[0-9]{2}px/.test(css), '--dlg-label-w 不得再取标签宽值')
})

test('DS-NS-4：弹框正文禁横向溢出', () => {
  const css = code('src/styles/main.css')
  assert.match(css, /\.el-dialog__body\s*\{\s*overflow-x:\s*hidden/, '弹框正文必须 overflow-x:hidden')
  assert.match(css, /\.el-dialog__body\s*>\s*\*\s*\{[^}]*max-width:\s*100%/, '弹框正文直接子级必须 max-width:100%')
})

test('DS-NS-5：筛选行非 URI 槽定宽不拉伸', () => {
  const css = code('src/styles/main.css')
  // DS-FT-12（2026-11-26 用户裁定）：基准 160 可压缩到 96（单行预算），不 grow；URI 占余。
  assert.match(css, /\.filter-bar\s*>\s*\.filter-select\s*\{\s*flex:\s*0\s+1\s+var\(--filter-select-w\)/, '筛选下拉必须基准定宽（flex:0 1），不得 grow')
  assert.match(css, /\.filter-bar\s*>\s*\.filter-input\s*\{\s*flex:\s*0\s+1\s+var\(--filter-input-w\)/, '筛选文本槽必须基准定宽（flex:0 1）')
  assert.match(css, /\.filter-bar\s*>\s*\.filter-uri\s*\{[^}]*min-width:\s*var\(--filter-uri-min\)/, 'URI 槽最小宽 = URI 令牌')
})

test('DS-NS-6：说明块可读行宽 70ch 且盒宽不缩短', () => {
  const css = code('src/styles/main.css')
  assert.match(css, /max-width:\s*70ch/, '说明正文行宽上限 70ch')
  assert.match(css, /\.form-note-block\s*>\s*:is\(p,\s*li,\s*span:not\(\.el-link\)\)\s*\{/, '可读行宽规则必须挂在分区级说明块正文上')
  const blockRule = /\.form-note-block\s*\{[^}]*\}/.exec(css)
  assert.ok(blockRule, '缺少 .form-note-block 声明')
  assert.match(blockRule![0], /width:\s*100%/, '说明块盒宽保持 100%')
})

test('DS-FR-1：FormRow 保证 32px 行高带与说明按档定位', () => {
  const row = code('src/components/common/FormRow.vue')
  assert.match(row, /min-height:\s*32px/, 'FormRow 首行必须是 32px 行高带')
  assert.match(row, /align-items:\s*center/, 'FormRow 首行控件与说明垂直居中')
  assert.match(row, /width === 'full' \? 'below' : 'inline'/, '说明位置必须由控件宽度档自动决定')
  assert.match(row, /\.fr-unit\s*\{[^}]*align-items:\s*center/, '单位文本与控件中线对齐')
})

test('DS-FM-1：标签行高带统一 32px（开关不再偏上）', () => {
  const css = code('src/styles/main.css')
  const labelRule = /\.el-form-item\s*>\s*\.el-form-item__label\s*\{[^}]*\}/.exec(css)
  assert.ok(labelRule, '缺少标签行高带声明')
  assert.match(labelRule![0], /min-height:\s*32px/, '标签盒必须 32px 高（旧 height:28 让开关偏上 4px）')
  const contentRule = /\.el-form-item__content\s*\{\s*align-items:\s*center;\s*min-height:\s*32px/.exec(css)
  assert.ok(contentRule, '内容区必须 align-items:center; min-height:32px')
  assert.ok(!/height:\s*var\(--control-h\)/.test(labelRule![0]), '标签不得再写死 height:var(--control-h)')
})

// ── 行内优先（§27.29.8，2026-11-26 用户裁定）──────────────────────────────
// 判定必须实测（FormNote 克隆探针量折行数），不得写死列宽阈值；行内 basis 0
// 保证「说明与控件同排、剩余宽度内折行 ≤2」，不再整条下置。
const inlineFirstViolations = (note: string, css: string): string[] => {
  const out: string[] = []
  if (!/cloneNode\(true\)/.test(note)) out.push('FormNote 缺少实测探针（cloneNode 量折行数）')
  if (!/hintLayout[^\n]*\'auto\'/.test(note)) out.push('FormNote 默认必须是 auto（测量决定）')
  if (!/below\.value = fullWidth \|\| available < 24 \|\| lines > 2/.test(note)) out.push('下置条件必须为「满宽 / 剩余不足 / >2 行」')
  if (!/\.form-hint-inline\s*\{[^}]*flex:\s*1 1 0/.test(css)) out.push('.form-hint-inline 必须 basis 0（同行折行，不整条下置）')
  return out
}

test('NOTE-1：行内优先（实测探针 + basis 0 + 下置三条件）', () => {
  const note = code('src/components/common/FormNote.vue')
  const css = code('src/styles/main.css')
  assert.deepEqual(inlineFirstViolations(note, css), [])
  // R-1 变异：去掉探针 / 改回 basis auto / 放宽下置条件，必须各自报红。
  assert.ok(inlineFirstViolations(note.replace('cloneNode(true)', 'cloneNode()'), css).length >= 1)
  assert.ok(inlineFirstViolations(note, css.replaceAll('flex: 1 1 0', 'flex: 0 1 auto')).length >= 1)
  assert.ok(inlineFirstViolations(note.replace('lines > 2', 'lines > 99'), css).length >= 1)
})
