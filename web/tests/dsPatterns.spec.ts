// 覆盖矩阵缺项并入守卫（设计规范 §27.10–§27.27；G-01…G-14 / S-01…S-15）。
//
// 条款 → 断言映射：
//   DS-FT-1/2/3/7 筛选工具栏样式单源、宽档令牌、换行           → test 1/2
//   DS-FT-4/5/6   顺序（按钮组收尾）、Enter 提交、重置复位页码   → test 3
//   DS-LG-1/2/3/4/8 日志类名单源、工具条在页签外、截断提示单源  → test 4
//   DS-TB-15/16/17 可排序列集合、显式 sort-orders、禁 default   → test 5
//   DS-NT-10/11    KV 标签列定宽令牌、gap 令牌                  → test 6
//   DS-TG-9/10/12  chip 集合锁定、域名 chip 走 StatusTag        → test 7
//   DS-SH-1/2/4/5  侧栏宽度/菜单高/折叠无障碍/浮层层级          → test 8
//   DS-AU-1/2/3/5/6 登录卡宽/大控件白名单/错误单通道/QR 220      → test 9
//   DS-TS-3/4/5/6/7 KPI 档位、aria-pressed、域令牌隔离           → test 10
//   DS-IM-3/5      分类 chip aria-pressed、确认禁用条件          → test 11
//
// 运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, codeSection, section, webFiles } from './_helpers.ts'

const VUE = webFiles('src', ['.vue'])
const CSS = webFiles('src', ['.css'])
const TS = webFiles('src', ['.ts'])

/** 开标签 → 属性文本（与 dsForm/dsWidgets 同口径，避免属性顺序依赖）。 */
const openTags = (text: string, tag: string): string[] =>
  [...text.matchAll(new RegExp(`<${tag}(?=[\\s/>])(?:[^>"']|"[^"]*"|'[^']*')*>`, 'g'))].map((m) => m[0])

/** 筛选行片段：从 `.filter-bar` 开标签到按钮组（含全部控件）。 */
const filterRegion = (text: string): string => {
  const start = text.indexOf('<div class="filter-bar">')
  const end = text.indexOf('class="filter-actions"')
  assert.ok(start >= 0 && end > start, '筛选行必须用 .filter-bar 且以 .filter-actions 收尾')
  const close = text.indexOf('</div>', end)
  assert.ok(close > end, '筛选按钮组必须闭合')
  return text.slice(start, close + '</div>'.length)
}

test('DS-FT-1 / DS-LG-1/2：工具栏与日志容器样式只在 main.css 声明', () => {
  // R-1 变异自检：组件内声明必须命中，令牌消费不得命中。
  const declRe = /^[ \t]*\.(?:filter-bar|table-toolbar|filter-actions|log-viewer|log-toolbar|log-meta)\s*\{/m
  assert.equal(declRe.test('.filter-bar { display: flex; }'), true)
  assert.equal(declRe.test('.log-viewer { height: 55vh; }'), true)
  // :is() 组合选择无法成为第二个声明处（main.css 同一行内），不参与命中。
  assert.equal(declRe.test('.log-viewer :is(pre, .log-content) { margin: 0; }'), false)

  const offenders = VUE.filter((f) => declRe.test(code(f)))
  assert.deepEqual(offenders, [], `筛选/日志容器样式必须只在 main.css：${offenders.join(', ')}`)

  const css = code('src/styles/main.css')
  for (const cls of ['filter-bar', 'table-toolbar', 'filter-actions', 'log-toolbar', 'log-viewer', 'log-meta']) {
    assert.match(css, new RegExp(`^\\s*\\.${cls}\\s*\\{`, 'm'), `main.css 缺 .${cls} 契约`)
  }
  // 主源值（DS-FT/DS-LG 表格）
  // DS-FT-9 的槽宽令牌（2026-11-26 收口）：日期区间 280、下拉 140、文本 160（可压缩 96）；单行预算见 DS-TB-24。
  assert.match(css, /^\s*--filter-w:\s*160px;/m)
  assert.match(css, /^\s*--filter-date-w:\s*260px;/m)
  assert.match(css, /^\s*--filter-datetime-w:\s*280px;/m)
  assert.match(css, /^\s*--filter-select-w:\s*140px;/m)
  assert.match(css, /^\s*--filter-input-w:\s*160px;/m)
  assert.match(css, /^\s*--log-h:\s*55vh;/m)
  assert.match(css, /^\s*--log-h-min:\s*320px;/m)
  assert.match(css, /^\s*--log-h-max:\s*700px;/m)
  const viewer = /^\.log-viewer\s*\{([^}]*)\}/m.exec(css)?.[1] ?? ''
  assert.match(viewer, /height:\s*var\(--log-h\)/, '日志面板高度取令牌')
  assert.match(viewer, /min-height:\s*var\(--log-h-min\)/)
  assert.match(viewer, /max-height:\s*var\(--log-h-max\)/)
  assert.match(viewer, /font-size:\s*var\(--log-font\)/, '日志字号取令牌')

  // 日志消费方：5 个入口用同一容器类名，旧别名 0 处。
  const consumers = VUE.filter((f) => /class="[^"]*\blog-viewer\b/.test(code(f))).sort()
  assert.deepEqual(consumers, [
    'src/views/Rules.vue',
    'src/views/settings/BasicSettings.vue',
    'src/views/settings/CaddyGlobalSettings.vue',
    'src/views/settings/CertJobs.vue',
    'src/views/settings/TaskMonitor.vue',
  ])
  for (const f of VUE) {
    for (const alias of ['rule-log-viewer', 'tm-log-container', 'log-container']) {
      assert.doesNotMatch(code(f), new RegExp(`class="[^"]*(?<![\\w-])${alias}(?![\\w-])`), `${f}: 日志容器别名 ${alias} 已退役`)
    }
  }
  assert.doesNotMatch(css, /\.(?:rule-log-viewer|tm-log-container|log-container)\s*\{/)
})

test('DS-FT-2/3/9/10：筛选控件走语义槽令牌，日期区间走精度令牌，整行填满不留孤儿', () => {
  const audit = code('src/views/AuditLog.vue')
  const events = code('src/views/security/SecurityEvents.vue')

  // R-1 变异自检：内联宽度必须命中（槽位化后页面不应再出现任何内联宽）。
  const inlineWidths = (slice: string): string[] =>
    [...slice.matchAll(/style="([^"]*)"/g)].flatMap((m) => [...m[1].matchAll(/width:\s*([^;"]+)/g)].map((x) => x[1].trim()))
  assert.deepEqual(inlineWidths('<div class="x"><el-select style="width: 160px" /></div>'), ['160px'])

  for (const [page, name] of [[audit, 'AuditLog'], [events, 'SecurityEvents']] as const) {
    const region = filterRegion(page)
    assert.deepEqual(inlineWidths(region), [], `${name}: 筛选控件宽不得内联（用 .filter-select/.filter-input/.filter-uri 槽位）`)
    assert.match(region, /class="[^"]*\bfilter-range\b/, `${name}: 日期区间必须用 .filter-range 槽`)
    assert.match(region, /class="[^"]*\bfilter-select\b/, `${name}: 下拉必须用 .filter-select 槽`)
    assert.match(region, /class="[^"]*\bfilter-input\b/, `${name}: 文本输入必须用 .filter-input 槽`)
  }
  // URI 只在事件页存在：它是行尾的满宽槽，吸收整行剩余宽度（不得回退成 160 定宽）。
  assert.match(filterRegion(events), /class="[^"]*\bfilter-uri\b/, 'SecurityEvents: URI 必须用 .filter-uri 槽（吸收整行剩余宽度）')

  // 槽位宽（DS-FT-12，2026-11-26 收口）：下拉 140 / 文本 160（可压缩 96）、日期区间 280。
  const css = code('src/styles/main.css')
  assert.match(css, /^\s*--filter-select-w:\s*140px;/m)
  assert.match(css, /^\s*--filter-input-w:\s*160px;/m)
  assert.match(css, /^\s*--filter-date-w:\s*260px;/m)
  assert.match(css, /^\s*--filter-datetime-w:\s*280px;/m)
  for (const [slot, token, min] of [['filter-select', '--filter-select-w', '--filter-select-min'], ['filter-input', '--filter-input-w', '--filter-input-min']] as const) {
    const rule = new RegExp(`\\.filter-bar > \\.${slot}\\s*\\{([^}]*)\\}`).exec(css)?.[1] ?? ''
    assert.match(rule, new RegExp(`flex:\\s*0 1 var\\(${token}\\)`), `.${slot} 必须基准定宽、可压缩（flex:0 1）`)
    assert.match(rule, new RegExp(`min-width:\\s*var\\(${min}\\)`), `.${slot} 压缩下限取 ${min}`)
  }
  const actionsRule = /\.filter-bar > \.filter-actions\s*\{([^}]*)\}/.exec(css)?.[1] ?? ''
  assert.match(actionsRule, /margin-left:\s*auto/, '筛选按钮组恒在行尾（右侧吸附），最后一行不留尾随空白')

  // 日期区间：两页均 datetime（秒级）→ 同一精度令牌。
  for (const [page, cls] of [[audit, 'audit-filter-date-range'], [events, 'events-filter-date-range']] as const) {
    const rule = new RegExp(`\\.${cls}\\.el-date-editor\\)?\\s*\\{([^}]*)\\}`).exec(page)?.[1] ?? ''
    assert.match(rule, /width:\s*var\(--filter-datetime-w\)/, `${cls} 宽度取 --filter-datetime-w`)
    assert.match(rule, /--el-date-editor-width:\s*var\(--filter-datetime-w\)/)
  }
  // 换行（DS-FT-12）：≥1440 单行 nowrap，只有窄屏媒体查询里才 wrap。
  assert.match(css, /^\.filter-bar\s*\{[^}]*flex-wrap:\s*nowrap;/m)
  assert.match(css, /@media \(max-width: 1439px\) \{\s*\.filter-bar \{ flex-wrap: wrap; \}/, '窄屏才允许换行')
  assert.doesNotMatch(events, /\.table-toolbar\s*\{[^}]*nowrap/)
})

test('DS-FT-4/5/6：按钮组收尾、文本 Enter 提交、筛选与重置复位页码', () => {
  const audit = code('src/views/AuditLog.vue')
  const events = code('src/views/security/SecurityEvents.vue')

  for (const page of [audit, events]) {
    const region = filterRegion(page)
    // 顺序：控件在前、按钮组在末尾。
    assert.ok(region.indexOf('filter-actions') > 0)
    const inputs = openTags(region, 'el-input')
    assert.ok(inputs.length > 0, '筛选行必须有文本输入')
    const enter = inputs.filter((t) => /@keyup\.enter="applyFilters"/.test(t))
    assert.equal(enter.length, inputs.length, `每个筛选文本输入都要 Enter 提交（${inputs.length - enter.length} 个缺失）`)
    // 只有一个 primary 按钮（筛选），重置为默认按钮。
    const buttons = openTags(region, 'el-button')
    assert.equal(buttons.filter((b) => /type="primary"/.test(b)).length, 1, '筛选按钮组只一个 primary')
  }

  const auditReset = codeSection('src/views/AuditLog.vue', 'const resetFilters = () => {', '// 动作词色调')
  const auditApply = codeSection('src/views/AuditLog.vue', 'const applyFilters = () => {', '// EP 的页大小变化')
  const eventsReset = codeSection('src/views/security/SecurityEvents.vue', 'const resetFilters = () => {', 'const handleSizeChange')
  const eventsApply = codeSection('src/views/security/SecurityEvents.vue', 'const applyFilters = () => {', 'const resetFilters')
  for (const [name, body] of [['audit.reset', auditReset], ['audit.apply', auditApply], ['events.reset', eventsReset], ['events.apply', eventsApply]] as const) {
    assert.match(body, /page\.value = 1/, `${name} 必须复位页码`)
  }
})

test('DS-LG-3/4/8：工具条在页签之外、截断提示单源、内容经 ansi 单源', () => {
  const rules = code('src/views/Rules.vue')
  const dialog = section(rules, 'v-model="ruleLogDialogVisible"', '</el-dialog>')
  const toolbarAt = dialog.indexOf('<div class="log-toolbar">')
  const tabsAt = dialog.indexOf('<el-tabs')
  assert.ok(toolbarAt >= 0 && tabsAt > toolbarAt, '自动刷新/刷新工具条必须在两个页签之外（切到统计仍可用）')
  assert.equal((dialog.match(/v-model="ruleLogAutoRefresh"/g) ?? []).length, 1, '两个页签复用同一开关')

  // 截断提示：任务日志与证书日志共用 .log-meta（main.css 单源）。
  assert.match(code('src/views/settings/TaskMonitor.vue'), /class="log-meta">\{\{ t\('common\.app\.views\.logStorage\.truncatedNotice'\)/)
  assert.match(code('src/views/settings/CertJobs.vue'), /class="log-meta">\{\{ t\('common\.app\.views\.logStorage\.truncatedNotice'\)/)

  // ANSI 只经 utils/ansi（页面不得自写转义）。
  const ansi = TS.filter((f) => /function ansiToHtml|export const ansiToHtml/.test(code(f)))
  assert.deepEqual(ansi, ['src/utils/ansi.ts'], 'ANSI→HTML 单源 utils/ansi')
})

test('DS-TB-15/16/17：可排序列恰三处、显式 sort-orders、禁 default-sort', () => {
  const sortable: string[] = []
  for (const f of VUE) {
    for (const tag of openTags(code(f), 'el-table-column')) {
      if (/\ssortable(?=[\s/>]|$)/.test(tag)) {
        sortable.push(`${f} :: ${tag.slice(0, 80)}`)
        assert.match(tag, /:sort-orders="/, `${f}: 可排序列必须显式 sort-orders（DS-TB-15）`)
      }
      if (/sortable="custom"/.test(tag)) assert.fail(`${f}: 禁 sortable="custom"（不改后端参数）`)
    }
    assert.doesNotMatch(code(f), /default-sort=/, `${f}: 禁 default-sort（首屏顺序 = 后端顺序）`)
  }
  assert.equal(sortable.length, 3, `可排序列只三处白名单：\n${sortable.join('\n')}`)
  const joined = sortable.join('\n')
  assert.match(joined, /AuditLog\.vue/)
  assert.match(joined, /SecurityEvents\.vue/)
  assert.match(joined, /TaskMonitor\.vue/)
})

test('DS-NT-10/11：KV 标签列定宽与网格间距取令牌', () => {
  const flow = code('src/components/RuleFlowDialog.vue')
  const label = /\.flow-kv-label\s*\{([^}]*)\}/.exec(flow)?.[1] ?? ''
  assert.match(label, /flex:\s*0 0 var\(--kv-label-w\)/, '标签列定宽取 --kv-label-w（禁 px 字面量）')
  assert.match(label, /word-break:\s*keep-all/, '长标签整词换行')
  const grid = /\.flow-kv-grid\s*\{([^}]*)\}/.exec(flow)?.[1] ?? ''
  assert.match(grid, /gap:\s*var\(--sp-8\) var\(--sp-24\)/, '网格间距取令牌尺')
  assert.match(code('src/styles/main.css'), /^\s*--kv-label-w:\s*112px;/m)
  // 同一弹框内不得两种详情写法并用：flow-kv 与 el-descriptions 不同时出现。
  assert.doesNotMatch(flow, /<el-descriptions/, '流程弹框只用 KV 网格（DS-NT-12）')
})

test('DS-TG-9/10/12：自绘 chip 集合锁定，域名 chip 走 StatusTag', () => {
  // R-1 变异自检：新增 chip 类必须被识别。
  const chipRe = /\.([a-z0-9-]+-chip)(?=[\s,{.:)>])/g
  const classRe = /\bclass="([^"]*)"/g
  const collect = (text: string): string[] => [
    ...[...text.matchAll(chipRe)].map((m) => m[1]),
    ...[...text.matchAll(classRe)].flatMap((m) => m[1].split(/\s+/).filter((c) => c.endsWith('-chip'))),
  ]
  assert.deepEqual(collect('.new-thing-chip { color: red; }'), ['new-thing-chip'])
  assert.deepEqual(collect('<div class="a-chip b"></div>'), ['a-chip'])

  const found = new Set<string>()
  for (const f of [...VUE, ...CSS]) for (const n of collect(code(f))) found.add(n)
  const WHITELIST = [
    'binding-order-chip', 'cond-chip', 'conn-domain-chip', 'flow-detail-chip',
    'flow-domain-chip', 'import-summary-chip', 'live-chip', 'rr-stat-chip',
    'section-chip', 'tl-chip', 'tm-cq-chip', 'tm-cq-domain-chip',
  ]
  assert.deepEqual([...found].sort(), WHITELIST, '自绘 chip 类集合 = 白名单（新增必须登记 §27.26-3 并说明理由）')

  const task = code('src/views/settings/TaskMonitor.vue')
  assert.match(task, /<StatusTag[^>]*class="tm-cq-domain-chip"/, '域名 chip 必须是 StatusTag（DS-TG-9）')
  assert.doesNotMatch(task, /<span[^>]*class="tm-cq-domain-chip"/, '域名 chip 不得回退为自绘 span')
  assert.doesNotMatch(task, /\.tm-cq-domain-chip\s*\{[^}]*background:/, '域名 chip 不再自绘底色/内边距')
})

test('DS-SH-1/2/4/5：侧栏宽度单源、菜单 44、折叠无障碍、浮层层级 < 2000', () => {
  const layout = code('src/components/layout/AppLayout.vue')
  const sidebar = code('src/utils/sidebarLayout.ts')
  // R-1 变异自检
  assert.match(sidebar, /sidebarWidth = \(collapsed: boolean\): string => \(collapsed \? '64px' : '220px'\)/)
  assert.match(layout, /:width="sidebarWidth\(effectiveCollapsed\)"/, '侧栏宽度只经 sidebarWidth()')
  assert.doesNotMatch(layout, /width:\s*(?:220|64)px/, '组件内禁写侧栏宽字面量')

  const menuItems = /\.layout-menu :deep\(\.el-menu-item\),\s*\n\.layout-menu :deep\(\.el-sub-menu__title\)\s*\{([^}]*)\}/.exec(layout)?.[1] ?? ''
  assert.match(menuItems, /height:\s*44px/, '菜单项高 44（唯一声明）')
  // 44 只两处：菜单项与页脚（同高，侧栏与底部条齐平）
  assert.equal([...layout.matchAll(/(?<![-\w])height:\s*44px/g)].length, 2, '44 高只两处：菜单项 / 页脚')
  assert.match(layout, /\.layout-footer\s*\{[^}]*height:\s*44px/)

  assert.match(layout, /aria-controls="app-sidebar-nav"/)
  assert.match(layout, /:aria-expanded="!effectiveCollapsed"/)
  assert.match(layout, /z-index:\s*1901;/)
  assert.match(layout, /z-index:\s*1900;/)
  const zs = [...layout.matchAll(/z-index:\s*(\d+)/g)].map((m) => Number(m[1]))
  assert.deepEqual(zs.filter((z) => z >= 2000), [], '应用侧栏层级恒 < 2000（EP 遮罩号段）')
  // 语言切换唯一实现、只两处消费
  const switchers = VUE.filter((f) => /<LanguageSwitcher/.test(code(f))).sort()
  assert.deepEqual(switchers, ['src/components/layout/AppLayout.vue', 'src/views/Login.vue'])
})

test('DS-AU-1/2/3/5/6：登录卡 400、large 白名单、错误单通道、语言切换在卡外、QR 220', () => {
  const login = code('src/views/Login.vue')
  assert.match(login, /\.login-card\s*\{[^}]*max-width:\s*400px/)
  assert.ok(login.indexOf('<LanguageSwitcher') < login.indexOf('<el-card class="login-card"'), '语言切换必须在卡片之外')
  assert.match(login, /\.login-btn\s*\{[^}]*height:\s*42px/)
  // 错误只内联 alert（单通道），提交路径 silent
  assert.match(login, /<el-alert v-if="error" :title="error" type="error" show-icon :closable="false" class="login-error" \/>/)
  assert.match(login, /\{ silent: true \}/, '初始化探测/首次安装提交走 silent（不与全局 toast 叠文案）')

  // large 白名单：只三处消费方（DS-IN-1 / DS-BT-10 同源）
  const large: Record<string, number> = {}
  for (const f of VUE) {
    const n = (code(f).match(/\bsize="large"/g) ?? []).length
    if (n > 0) large[f] = n
  }
  assert.deepEqual(Object.keys(large).sort(), [
    'src/components/MfaBindingWizard.vue',
    'src/components/settings/RestoreResultDialog.vue',
    'src/views/Login.vue',
  ])

  const mfa = code('src/components/MfaBindingWizard.vue')
  assert.match(mfa, /<canvas ref="qrCanvas" width="220" height="220" role="img"/, 'QR 画布 220 且带可访问名')
  assert.match(mfa, /:aria-label="t\('common\.app\.views\.mfa\.scanWithApp'\)"/)
})

test('DS-TS-3/4/5/6/7：KPI 档位、aria-pressed、域令牌隔离、减少动效', () => {
  const page = code('src/views/security/ThreatScreen.vue')
  assert.match(page, /\.kpi-value\s*\{[^}]*font-size:\s*var\(--ts-fs-kpi\)[^}]*font-weight:\s*700/)
  assert.match(page, /\.kpi-value\s*\{[^}]*font-variant-numeric:\s*tabular-nums/)
  assert.match(page, /\.kpi-label\s*\{[^}]*font-size:\s*var\(--ts-fs-caption\)/)
  assert.match(page, /aria-pressed/)
  assert.match(page, /@media \(prefers-reduced-motion: reduce\)/)
  assert.match(page, /role="group"/, 'severity 过滤器成组（带 aria-label）')

  // 域隔离：`--ts-*` 字面量只在令牌声明与大屏视图（JS 侧镜像用短键，由 dsColor 对表）
  const tsFiles = [...VUE, ...CSS, ...TS].filter((f) => /--ts-[a-z]/.test(code(f))).sort()
  assert.deepEqual(tsFiles, [
    'src/styles/threat-screen-tokens.css',
    'src/views/security/ThreatScreen.vue',
  ], `--ts-* 只允许大屏域消费：${tsFiles.join(', ')}`)
  const tsMirror = code('src/utils/threatTokens.ts')
  assert.match(tsMirror, /export const threatTokens = \{/)
})

test('DS-IM-3/5：导入/导出分类 chip 有 aria-pressed、确认按钮受四条件门控', () => {
  const page = code('src/views/settings/BasicSettings.vue')
  const restore = code('src/components/settings/RestoreFlowDialog.vue')
  const local = code('src/components/settings/LocalBackupRestoreDialog.vue')
  assert.match(restore, /:aria-pressed="sections\.includes\(sec\.key\)"/)
  assert.match(page, /:aria-pressed="exportSections\.includes\(sec\.key\)"/)
  assert.match(
    restore,
    /:disabled="!preview\?\.valid \|\| sections\.length === 0 \|\| validating \|\| disabled"/,
    '确认导入必须在「无有效校验 / 0 分类 / 校验在途 / 只读 / 非主节点」时禁用',
  )
  // 文件选择：显式按钮 + 隐藏 input
  assert.match(local, /\.local-restore-input\s*\{\s*display:\s*none/)
  assert.match(local, /<input ref="fileInput" type="file"/)
})
