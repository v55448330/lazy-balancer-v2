// 交互件守卫（DESIGN_SPEC §27 家族「交互件」DS-WD-1/2/3/4/7/9/10/11；B5 批）。
//
// 条款 → 断言映射：
//   DS-WD-1 Tabs 禁 padding/负边距 hack；内容上 16（全局单源）        → test 1
//   DS-WD-2 Steps 标题 13（禁英文放大）                              → test 1
//   DS-WD-3 Switch 高 16，调用方禁 size                              → test 2
//   DS-WD-4 分段控件（radio-button）高 28                            → test 2
//   DS-WD-7 Message 三类参数单源（offset/duration/grouping）          → test 3
//   DS-WD-9 CodeEditor 高度只 240/480、aria-label 必填                → test 4
//   DS-WD-10 Markdown 只经 mdPreview.ts；预览排版单源 .md-preview      → test 5
//   DS-WD-11 滚动条 thumb 用 --border-strong                          → test 6
//   DS-WD-8 Notification / Drawer 不新增入口（保持 0）                → test 6
//
// 运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, source, webFiles } from './_helpers.ts'

const VUE = webFiles('src', ['.vue'])
const TS = webFiles('src', ['.ts'])

test('DS-WD-1/2：Tabs 禁边距 hack；Steps 标题 13 且英文不放大', () => {
  // 自检（R-1 变异）：hack 形态必须命中，全局契约放行
  assert.equal(/\.el-tab-pane\s*\{[^}]*padding/.test('.el-tab-pane { padding: 6px; margin: 0; }'), true)
  assert.equal(/\.el-tab-pane\s*\{[^}]*padding/.test('.el-tabs__content { padding-top: 16px; }'), false)

  const hack = VUE.filter((f) => /\.el-tab-pane\s*\{[^}]*padding/.test(code(f)))
  assert.deepEqual(hack, [], `Tabs 内容边距必须由全局 .el-tabs__content 提供：${hack.join(', ')}`)
  assert.match(source('src/styles/main.css'), /\.el-tabs__content\s*\{\s*padding-top:\s*16px;/, 'Tabs 内容上距 16（全局单源）')

  const enStep = VUE.filter((f) => /data-locale='en'[^{]*\.el-step__title[^{]*\{[^}]*font-size/.test(code(f)))
  assert.deepEqual(enStep, [], `Steps 标题 13 全语言（禁英文放大）：${enStep.join(', ')}`)
})

test('DS-WD-3/4：Switch 高 16（禁 size）；分段控件高 28', () => {
  assert.equal(/<el-switch[^>]*\bsize=/.test('<el-switch v-model="x" size="small" />'), true)
  const sized = VUE.filter((f) => /<el-switch[^>]*\bsize=/.test(code(f)))
  assert.deepEqual(sized, [], `Switch 统一尺寸（高 16），禁 size：${sized.join(', ')}`)
  const css = source('src/styles/main.css')
  // 2026-11-30 用户裁定「开关再小一号」：高 20 → 16；轨道 32×16、旋钮 12 同步收小，
  // 只改高度不改旋钮会让旋钮顶满轨道。
  assert.match(css, /body \.el-switch[^{]*\{[^}]*height:\s*16px/, '全局开关高 16')
  assert.match(css, /body \.el-switch \.el-switch__core \{ min-width: 32px;/, '轨道宽 32')
  assert.match(css, /body \.el-switch \.el-switch__core \.el-switch__action \{ width: 12px; height: 12px; \}/, '旋钮 12')
  assert.doesNotMatch(css, /body \.el-switch[^{]*\{[^}]*height:\s*20px/, '旧的开关高 20 不得残留')
  assert.match(css, /\.el-radio-button__inner\s*\{[^}]*height:\s*var\(--control-h\)/, '分段控件高 28（--control-h）')
})

test('DS-WD-7：Message 只经 utils/feedback（offset/duration/grouping 单源）', () => {
  // 自检：直用 ElMessage 必须命中（ElMessageBox 不误伤）
  assert.equal(/\bElMessage\b/.test('ElMessage.success("x")'), true)
  assert.equal(/\bElMessage\b/.test('ElMessageBox.confirm("x")'), false)

  const direct = [...VUE, ...TS].filter((f) => f !== 'src/utils/feedback.ts' && /\bElMessage\b/.test(code(f)))
  assert.deepEqual(direct, [], `全部提示必须经 utils/feedback 的 toast（禁直用 ElMessage）：${direct.join(', ')}`)

  // duration:0 只允许 feedback.block；toast.* 调用不得自传 duration:0
  assert.equal(/toast\.(success|error|warning|info|show)\(\{[^}]*duration:\s*0\b/.test('toast.warning({ message: x, duration: 0 })'), true)
  const blockDurations = [...VUE, ...TS].filter((f) => f !== 'src/utils/feedback.ts' && /toast\.(success|error|warning|info|show)\(\{[^}]*duration:\s*0\b/.test(code(f)))
  assert.deepEqual(blockDurations, [], `duration:0 只允许阻塞式警告（feedback.toast.block）：${blockDurations.join(', ')}`)

  const feedback = code('src/utils/feedback.ts')
  assert.match(feedback, /offset:\s*20/, 'offset 单源 20')
  assert.match(feedback, /duration:\s*3000/, 'duration 单源 3000')
  assert.match(feedback, /grouping:\s*true/, '同屏同类合并（grouping）')
  assert.match(feedback, /block:/, '阻塞式警告唯一入口 toast.block')
})

test('DS-WD-9：CodeEditor 高度只 240/480、aria-label 必填', () => {
  assert.equal(/<CodeEditor[^>]*height="220px"/.test('<CodeEditor height="220px" aria-label="x" />'), true)
  const offenders: string[] = []
  for (const f of VUE) {
    for (const m of code(f).matchAll(/<CodeEditor((?:[^>"']|"[^"]*"|'[^']*')*)>/g)) {
      const attrs = m[1] as string
      const h = /(?:^|\s)height="([^"]*)"/.exec(attrs)?.[1]
      if (!h || (h !== '240px' && h !== '480px')) offenders.push(`${f}: height=${h ?? '缺失'}`)
      if (!/(?:^|\s)(:|v-bind:)?aria-label/.test(attrs)) offenders.push(`${f}: 缺 aria-label`)
    }
  }
  assert.deepEqual(offenders, [], offenders.join('\n'))
})

test('DS-WD-10：Markdown 只经 mdPreview.ts；预览排版单源 .md-preview', () => {
  const markedUsers = TS.filter((f) => /from 'marked'/.test(code(f)))
  assert.deepEqual(markedUsers, ['src/utils/mdPreview.ts'], `marked 只允许在 mdPreview.ts：${markedUsers.join(', ')}`)
  assert.match(source('src/styles/main.css'), /\.md-preview\s*\{[^}]*font-size:\s*var\(--fs-body\)/, 'Markdown 正文字号单源')
  assert.match(source('src/styles/main.css'), /\.md-preview table\s*\{[^}]*font-size:\s*var\(--fs-note\)/, 'Markdown 表格 12')
  const containers = VUE.filter((f) => /tpl-md-preview/.test(code(f)))
  for (const f of containers) {
    const blocks = code(f).match(/class="tpl-md-preview[^"]*"/g) ?? []
    if (blocks.some((b) => !/md-preview/.test(b))) assert.fail(`${f}: Markdown 预览容器必须带 md-preview 排版单源类`)
  }
})

test('DS-WD-11/8：滚动条 thumb 单源；Notification/Drawer 不新增入口', () => {
  const css = source('src/styles/main.css')
  const thumb = /::-webkit-scrollbar-thumb\s*\{([^}]*)\}/.exec(css)?.[1] ?? ''
  assert.match(thumb, /var\(--border-strong\)/, '滚动条 thumb 必须取 --border-strong（废弃 --border-light）')
  assert.doesNotMatch(css, /--border-light\)/, '滚动条不得再消费废弃别名')

  const notif = [...VUE, ...TS].filter((f) => /\bElNotification\b/.test(code(f)))
  assert.deepEqual(notif, [], `Notification 不新增入口（现 0）：${notif.join(', ')}`)
  const drawer = VUE.filter((f) => /<el-drawer\b/.test(code(f)))
  assert.deepEqual(drawer, [], `Drawer 不新增入口（现 0）：${drawer.join(', ')}`)
})
