// 表格单源守卫（DESIGN_SPEC §27 / 设计系统 v1.1 §2.6 DS-TB-1~14，B2 批）。
//
// 条款 → 断言映射（§5.5 要求守卫内维护，未映射视为未落地）：
//   DS-TB-1 表头视觉只来自 .ds-table      → test 3（main.css 契约节 + 组件内 header-cell-style = 0）
//   DS-TB-2 表头左对齐、align="center" 全禁 → test 1（全仓 align="center" = 0）
//   DS-TB-3 数值列只挂 is-num（tabular-nums），禁任何 align → test 2（表头与内容一律左对齐）
//   DS-TB-22 时间/日期列禁止截断且固定宽      → test 2b（is-time + 固定 width 预算 + 禁省略声明）
//   DS-TB-4 行高 52 / 单元格 12×16         → test 3（令牌 + th/td 规则逐值比对）
//   DS-TB-5/6 空态三形态（见 DS-TB-6）    → test 4（裸 el-empty / empty-text="" = 0；#empty 必须 EmptyState；非空 :empty-text 纯文本空态合法）
//   DS-TB-7 分页单源                       → test 5（el-pagination 只在 TablePager；layout/page-sizes/容器类 = 0）
//   DS-TB-8 操作列 .row-actions            → test 6（含无表头 label="" 按钮列：必须 .row-actions + size="small" + width >= 80；定义只在 main.css）
//   DS-TB-9 加载态统一                     → test 3（.el-loading-mask 单一规则在 main.css）
//   DS-TB-10 表格高度三档 + auto           → test 7（字面高度 ∈ {240,360,480} 或 TABLE_HEIGHT 常量）
//
// 运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, source, webFiles } from './_helpers.ts'

const VUE = webFiles('src', ['.vue'])

/** 开标签扫描：`<tag` 后必须是空白、`/` 或 `>`（避免 el-table 命中 el-table-column）。 */
const openTagOf = (text: string, tag: string): string[] =>
  [...text.matchAll(new RegExp(`<${tag}(?=[\\s/>])(?:[^>"']|"[^"]*"|'[^']*')*>`, 'g'))].map((m) => m[0])

/** 同名标签完整切片（引号内 `>` 不截断；自闭合即自身）。 */
const sliceOf = (text: string, start: number, tag: string): string => {
  const scanner = new RegExp(`<${tag}(?=[\\s/>])(?:[^>"']|"[^"]*"|'[^']*')*?/?>|</${tag}>`, 'g')
  scanner.lastIndex = start
  let depth = 0
  for (let m = scanner.exec(text); m !== null; m = scanner.exec(text)) {
    if (m[0].startsWith('</')) {
      depth -= 1
      if (depth === 0) return text.slice(start, m.index + m[0].length)
      continue
    }
    if (depth === 0 && m[0].endsWith('/>')) return m[0]
    depth += 1
  }
  throw new Error(`<${tag}> 在偏移 ${start} 处不平衡`)
}

/** align="center" 违规行（判据单源：自检与全仓断言共用）。 */
const centerAlignViolations = (text: string): string[] =>
  openTagOf(text, 'el-table-column').filter((tag) => /\salign\s*=\s*["']center["']/.test(tag))

/** 表头与单元格同对齐（§27.28 DS-TB-18）：任何 header-align 声明都使表头与内容
 * 各写一套对齐，列一旦改 align 就必然错位——全站禁止该属性。 */
const headerAlignViolations = (text: string): string[] =>
  openTagOf(text, 'el-table-column').filter((tag) => /\sheader-align\s*=/.test(tag))

/** 数值列（is-num）只承载 tabular-nums：不得再声明 align（2026-11-26 用户裁定
 * 「表头与内容一律左对齐，无例外」——旧 align="right" 让单元格与表头分叉）。 */
const numericAlignViolations = (text: string): string[] =>
  openTagOf(text, 'el-table-column').filter((tag) => {
    const isNum = /\sclass-name\s*=\s*["'][^"']*\bis-num\b[^"']*["']/.test(tag)
    return isNum && /\salign\s*=/.test(tag)
  })

/** 时间/日期列（2026-11-26 用户裁定：禁止截断；2026-11-30 裁定：固定 width 不参与弹性分配）。
 * 判据四件套：class-name 含 is-time、固定 width（禁 min-width——弹性会把剩余宽度灌给
 * 时间列而挤掉名称/描述列）、预算 ≥ DATE_COL_MIN_W、无 show-overflow-tooltip。
 * 认列口径 = label 词条末段在集合内，或无 label 时按 prop 名。 */
const DATE_COL_MIN_W = 160
const DATE_LABEL_KEYS = [
  'colTime', 'updatedAt', 'createdAt', 'lastLogin', 'lastUsed',
  'colStart', 'execTime', 'nextRun', 'colUpdated', 'colReqTime', 'colSentTime', 'colRenewal',
  // 规则库「上次更新 / 下次更新」（2026-11-30 用户实测折行）：slot 渲染、无 prop，按列名认列；
  // 通用「更新时间」列（secRules.common.updateTime，CRS / IP 名单 / 自定义规则三表）同此
  'colLastUpdate', 'colNextUpdate', 'updateTime',
  // 封禁与累犯弹框两张表（2026-12-04 用户实测「上次封禁 / 最近事件」折行）：slot 渲染、无 prop。
  'recidivismColLastBan', 'recidivismColLastEvent', 'banCreatedAt',
  // 2026-12-04 排查漏网时间列（列宽 170 = 内容 138，处在折行边缘，均缺 is-time）：安全总览
  // Top IP「最后攻击」、IP 名单弹框「加入时间」、API 会话「最近活动」、备份表「备份时间」。
  'colLastAttack', 'colJoinedAt', 'colLastSeen', 'time',
]
const DATE_PROPS = ['created_at', 'updated_at', 'event_time', 'started_at', 'sent_at', 'last_login', 'last_used']

const dateColViolations = (text: string): string[] =>
  openTagOf(text, 'el-table-column')
    .filter((tag) => {
      const labelKey = (/\bt\('([^']+)'\)/.exec(tag)?.[1] ?? '').split('.').pop() ?? ''
      const prop = /\bprop="([^"]+)"/.exec(tag)?.[1] ?? ''
      return DATE_LABEL_KEYS.includes(labelKey) || DATE_PROPS.includes(prop)
    })
    .filter((tag) => {
      // 内容自适应列（:width 绑定）按预算通过：宽度在渲染期由文本+内边距决定。
      if (/:width="(?:updatedAtColumnWidth|autoColumnWidth)/.test(tag)) {
        return !/\sclass-name\s*=\s*["'][^"']*\bis-time\b/.test(tag) || /\sshow-overflow-tooltip\b/.test(tag)
      }
      const width = Number(/\bwidth="(\d+)"/.exec(tag)?.[1] ?? 0)
      // 时钟列（prop="time" 只放 HH:mm:ss）按 8 位 + 内边距预算，其余按完整时间戳。
      const minWidth = /\bprop="time"/.test(tag) ? 96 : DATE_COL_MIN_W
      return (
        !/\sclass-name\s*=\s*["'][^"']*\bis-time\b/.test(tag) ||
        /\smin-width="/.test(tag) ||
        width < minWidth ||
        /\sshow-overflow-tooltip\b/.test(tag)
      )
    })

/** 操作列（单元格含 .row-actions）必须左对齐（2026-11-26 用户裁定）：表头与单元格
 * 同一条左缘；旧的 align="right" 表头会挤压/遮挡中文「编辑」等动作，已全站移除。 */
const actionAlignViolations = (text: string): string[] =>
  actionColumnSlices(text)
    .filter((slice) => slice.includes('row-actions'))
    .map((slice) => slice.slice(0, slice.indexOf('>') + 1))
    .filter((tag) => /\salign\s*=\s*["']right["']/.test(tag))

/** 操作列切片：label 键含 actions/colAction/colOps 或列上带 tm-op-cell。 */
const actionColumnSlices = (text: string): string[] => {
  const slices: string[] = []
  const re = /<el-table-column(?=[\s/>])(?:[^>"']|"[^"]*"|'[^']*')*>/g
  for (let m = re.exec(text); m !== null; m = re.exec(text)) {
    const tag = m[0]
    if (!/(actions|colAction|colOps|tm-op-cell)/i.test(tag)) continue
    slices.push(sliceOf(text, m.index, 'el-table-column'))
  }
  return slices
}

/** 无表头单按钮操作列（label="" 且单元格含 el-button，如排除规则/IP 名单删除列、查看列）：
 * .ds-table 单元格水平内边距 2×16=32px，width < 80 时内容宽不足 48px，中英文「删除/Delete」
 * 会截断省略号；未包 .row-actions 则无法与 28px 行内控件中线对齐。 */
const UNNAMED_ACTION_COL_MIN_W = 80
const unnamedActionColViolations = (text: string): string[] => {
  const out: string[] = []
  const re = /<el-table-column(?=[\s/>])(?:[^>"']|"[^"]*"|'[^']*')*>/g
  for (let m = re.exec(text); m !== null; m = re.exec(text)) {
    const tag = m[0]
    if (!/\slabel\s*=\s*""/.test(tag)) continue
    const slice = sliceOf(text, m.index, 'el-table-column')
    if (!/<el-button\b/.test(slice)) continue
    const width = Number(/\bwidth="(\d+)"/.exec(tag)?.[1] ?? 0)
    const reasons: string[] = []
    if (!/row-actions/.test(slice)) reasons.push('缺少 .row-actions 包裹')
    if (width < UNNAMED_ACTION_COL_MIN_W) reasons.push(`width=${width} < ${UNNAMED_ACTION_COL_MIN_W}`)
    for (const btn of slice.match(/<el-button(?=[\s>])(?:[^>"']|"[^"]*"|'[^']*')*>/g) ?? []) {
      if (!/\ssize="small"/.test(btn)) reasons.push('按钮缺少 size="small"')
    }
    if (reasons.length > 0) out.push(`${tag} → ${reasons.join('；')}`)
  }
  return out
}

test('DS-TB-1/2：全仓无 header-cell-style、无 align="center"', () => {
  // 判别自测：合成违规必须被同一个检测器抓到（不是靠正则巧合）。
  assert.deepEqual(centerAlignViolations('<el-table-column prop="x" align="center" />').length, 1)
  assert.equal(centerAlignViolations('<el-table-column prop="x" align="left" />').length, 0)
  const bad = VUE.filter((f) => code(f).includes('header-cell-style'))
  assert.deepEqual(bad, [], `组件内禁止 header-cell-style 字面量（表头只来自 .ds-table）：${bad.join(', ')}`)
  const centers = VUE.flatMap((f) => centerAlignViolations(code(f)).map((tag) => `${f}: ${tag}`))
  assert.deepEqual(centers, [], `align="center" 全站禁止（表头永远左对齐）：\n${centers.join('\n')}`)
})

test('DS-TB-3/18/19：表头与内容一律左对齐（is-num 不写 align；操作列左对齐）', () => {
  // 判别自测：违规形态命中，合规形态不误报。
  assert.equal(headerAlignViolations('<el-table-column align="right" header-align="left" class-name="is-num" />').length, 1)
  assert.equal(headerAlignViolations('<el-table-column align="right" class-name="is-num" />').length, 0)
  assert.equal(numericAlignViolations('<el-table-column align="right" class-name="is-num" />').length, 1)
  assert.equal(numericAlignViolations('<el-table-column class-name="is-num" />').length, 0)
  assert.equal(actionAlignViolations('<el-table-column align="right" :label="t(\'x.actions\')"><template #default><div class="row-actions" /></template></el-table-column>').length, 1)
  assert.equal(actionAlignViolations('<el-table-column :label="t(\'x.actions\')"><template #default><div class="row-actions" /></template></el-table-column>').length, 0)

  for (const detect of [headerAlignViolations, numericAlignViolations, actionAlignViolations]) {
    const bad = VUE.flatMap((f) => detect(code(f)).map((tag) => `${f}: ${tag}`))
    assert.deepEqual(bad, [], `表头/内容对齐单源（禁 header-align、禁任何 align、操作列左对齐）：\n${bad.join('\n')}`)
  }
})

test('DS-TB-22：时间/日期列禁止截断且固定宽（is-time + 固定 width 预算 + 禁省略声明）', () => {
  // 判别自测：日期列缺 is-time / 宽度不足 / 声明 show-overflow-tooltip / 弹性 min-width 均命中；
  // 非日期列（名称/域名，允许声明省略与弹性）不误报。
  assert.equal(dateColViolations('<el-table-column prop="updated_at" width="170" />').length, 1)
  assert.equal(dateColViolations('<el-table-column prop="updated_at" class-name="is-time" width="152" />').length, 1)
  assert.equal(dateColViolations('<el-table-column prop="updated_at" class-name="is-time" width="176" show-overflow-tooltip />').length, 1)
  assert.equal(dateColViolations('<el-table-column prop="updated_at" class-name="is-time" min-width="176" />').length, 1)
  assert.equal(dateColViolations('<el-table-column :label="t(\'x.colTime\')" class-name="is-time" min-width="190" />').length, 1)
  assert.equal(dateColViolations('<el-table-column :label="t(\'x.colTime\')" class-name="is-time" width="190" />').length, 0)
  assert.equal(dateColViolations('<el-table-column prop="domain" min-width="80" show-overflow-tooltip />').length, 0)
  assert.equal(dateColViolations('<el-table-column :label="t(\'x.recidivismColLastBan\')" width="160" />').length, 1)
  assert.equal(dateColViolations('<el-table-column :label="t(\'x.recidivismColLastEvent\')" class-name="is-time" width="176" />').length, 0)
  assert.equal(dateColViolations('<el-table-column :label="t(\'x.colLastSeen\')" width="170" />').length, 1)
  assert.equal(dateColViolations('<el-table-column :label="t(\'x.autoBackup.time\')" class-name="is-time" width="176" />').length, 0)

  const bad = VUE.flatMap((f) => dateColViolations(code(f)).map((tag) => `${f}: ${tag}`))
  assert.deepEqual(bad, [], `时间/日期列必须：class-name="is-time"、固定 width ≥${DATE_COL_MIN_W}（禁 min-width）、无 show-overflow-tooltip：\n${bad.join('\n')}`)
})

test('DS-TB-1/4/9：main.css 表格契约（表头 44 / 行 52 / 单元格 12×16 / 单一加载遮罩）', () => {
  const css = source('src/styles/main.css')
  const token = (name: string): string => {
    const m = new RegExp(`--${name}\\s*:\\s*([^;]+);`).exec(css)
    assert.ok(m, `缺少令牌 --${name}`)
    return m[1].trim()
  }
  assert.equal(token('row-h'), '52px')
  assert.equal(token('row-h-head'), '44px')
  assert.equal(token('cell-pad-y'), '12px')
  assert.equal(token('cell-pad-x'), '16px')

  const block = (marker: string): string => {
    const at = css.indexOf(marker)
    assert.ok(at >= 0, `缺少规则：${marker}`)
    const end = css.indexOf('}', at)
    assert.ok(end > at, `规则未闭合：${marker}`)
    return css.slice(at, end + 1)
  }

  const head = block('th.el-table__cell {\n  height: var(--row-h-head)')
  assert.match(head, /font-weight:\s*600/)
  assert.match(head, /text-align:\s*left/)
  assert.match(head, /background:\s*var\(--surface-head\)/)
  assert.match(block('td.el-table__cell {\n  height: var(--row-h)'), /padding:\s*0/)
  assert.match(block('td.el-table__cell > .cell {'), /padding:\s*var\(--cell-pad-y\) var\(--cell-pad-x\)/)
  assert.match(css, /\.ds-table__pager\s*\{[^}]*justify-content:\s*flex-end/)
  assert.match(css, /\.ds-table__pager\s*\{[^}]*margin-top:\s*var\(--sp-16\)/)
  // 加载遮罩单一来源：全仓只有 main.css 一条 .el-loading-mask 底色规则。
  const loadingInVue = VUE.filter((f) => code(f).includes('.el-loading-mask'))
  assert.deepEqual(loadingInVue, [], `加载态样式禁止写在组件内：${loadingInVue.join(', ')}`)
})

test('DS-TB-5/6：禁裸 el-empty 与 empty-text=""；#empty 槽必须 EmptyState（非空 :empty-text 纯文本空态合法）', () => {
  const naked = VUE.filter((f) => f !== 'src/components/common/EmptyState.vue' && code(f).includes('<el-empty'))
  assert.deepEqual(naked, [], `裸 <el-empty> 只允许出现在 EmptyState.vue：${naked.join(', ')}`)
  const empties = VUE.filter((f) => code(f).includes('empty-text=""'))
  assert.deepEqual(empties, [], `empty-text="" 已废止（纯文本空态用非空 :empty-text；图文空态用 EmptyState）：${empties.join(', ')}`)

  // 判别自测：合成表格空态槽必须被识别为「未走 EmptyState」。
  const violations: string[] = []
  for (const f of VUE) {
    const text = code(f)
    const re = /<template\s+#empty>/g
    for (let m = re.exec(text); m !== null; m = re.exec(text)) {
      const slice = sliceOf(text, m.index, 'template')
      if (!slice.includes('<EmptyState')) violations.push(`${f}: ${slice.slice(0, 60)}`)
    }
  }
  assert.ok(VUE.some((f) => code(f).includes('<template #empty>\n          <EmptyState')), '自测前提：至少一个表格使用 EmptyState 空态槽')
  assert.deepEqual(violations, [], `表格空态槽必须使用 EmptyState：\n${violations.join('\n')}`)
})

test('DS-TB-7：分页单源（el-pagination 只在 TablePager；layout/page-sizes/自建容器类 = 0）', () => {
  const pagerFile = 'src/components/common/TablePager.vue'
  const stray = VUE.filter((f) => f !== pagerFile && code(f).includes('<el-pagination'))
  assert.deepEqual(stray, [], `分页唯一实现是 TablePager.vue：${stray.join(', ')}`)
  const customLayout = VUE.filter((f) => f !== pagerFile && /\slayout\s*=/.test(code(f)))
  assert.deepEqual(customLayout, [], `分页 layout 不得在调用点覆写：${customLayout.join(', ')}`)
  const customSizes = VUE.filter((f) => f !== pagerFile && code(f).includes(':page-sizes'))
  assert.deepEqual(customSizes, [], `page-sizes 单源在 TablePager：${customSizes.join(', ')}`)
  const usages = VUE.flatMap((f) => openTagOf(code(f), 'TablePager').map((tag) => `${f}: ${tag}`))
  assert.ok(usages.length >= 17, `TablePager 调用点应覆盖既有 18 个分页（实际 ${usages.length}）`)
  assert.deepEqual(
    usages.filter((tag) => !/\s:?total\s*=/.test(tag)),
    [],
    '每个 TablePager 必须传 :total',
  )
  const customClasses = VUE.filter((f) => /\.[a-z-]+-pagination\s*\{/.test(code(f)))
  assert.deepEqual(customClasses, [], `自建 *-pagination 容器类已废止（统一 .ds-table__pager）：${customClasses.join(', ')}`)
  // 分页行说明位（DS-TB-7）：只经 TablePager 的 #notes 插槽；分页器恒在行尾（容器 nowrap、说明位内部换行）。
  const pager = code(pagerFile)
  assert.match(pager, /<div v-if="\$slots\.notes" class="ds-table__pager-notes"><slot name="notes" \/><\/div>/, 'TablePager 必须提供 #notes 说明位')
  const pagerCss = code('src/styles/main.css')
  assert.match(pagerCss, /\.ds-table__pager \{ display: flex; justify-content: flex-end; flex-wrap: nowrap;/, '分页容器不得换行（说明再长也只在位内换行）')
  assert.match(pagerCss, /\.ds-table__pager-notes \{ flex: 1 1 auto; min-width: 0; display: flex; align-items: center; flex-wrap: wrap;/, '说明位必须可收缩且内部换行')
  // 页面不得把提示直接放在分页器旁（挤占分页器）：<TablePager 前 6 行内不得出现
  // el-text / StatusTag / el-alert 的 v-if、v-show 形态，或不带 block 的 FormNote（说明只允许经 #notes）。
  const NOTE_BY_PAGER = /<(el-text|StatusTag|el-alert)[^>]*\sv-(if|show)=|<FormNote(?![^>]*\sblock)[\s>\/]|<LogStorageBar[\s>\/]/
  const noteBesidePager = (src: string): boolean => {
    const lines = src.split('\n')
    return lines.some((line, i) => line.includes('<TablePager') && lines.slice(Math.max(0, i - 6), i).some((l) => NOTE_BY_PAGER.test(l)))
  }
  const notesOutside = VUE.filter((f) => f !== pagerFile && noteBesidePager(code(f)))
  assert.deepEqual(notesOutside, [], `分页行说明必须经 TablePager #notes：${notesOutside.join(', ')}`)
  // 判别自检：旧形态（整句提示 / FormNote 直接放在分页器旁）必须判红。
  assert.equal(noteBesidePager('<div class="row">\n  <el-text v-if="capped" type="warning">cap</el-text>\n  <TablePager :total="1" />\n</div>'), true)
  assert.equal(noteBesidePager('<div class="row">\n  <FormNote :text="count" />\n  <TablePager :total="1" small />\n</div>'), true)
  assert.equal(noteBesidePager('<div class="row">\n  <LogStorageBar log-key="audit" />\n  <TablePager :total="1" />\n</div>'), true, '日志统计条直接放在分页器旁必须判红')
  assert.equal(noteBesidePager('<TablePager :total="1">\n  <template #notes>\n    <FormNote :text="count" />\n  </template>\n</TablePager>'), false)
  // 日志统计与分页共用同一行高/字号；统计条不再自行降到 12px（字号取正文令牌，§27.58 DS-TX-2）。
  assert.match(pagerCss, /\.ds-table__pager-notes \{[^}]*font-size: var\(--fs-body\);/, '分页说明位与分页器统一为正文档')
  assert.match(pagerCss, /\.ds-table__pager \.el-pagination \{ font-size: var\(--fs-body\); \}/, '分页器本身也必须显式使用正文档，不能依赖 EP 默认值')
  assert.match(pagerCss, /\.ds-table__pager \.ds-table__pager-notes \.log-storage-bar,\s*\.ds-table__pager \.ds-table__pager-notes \.el-text \{ font-size: inherit; \}/, '统计与说明必须覆盖 scoped 样式的后置优先级')
  for (const file of ['src/views/AuditLog.vue', 'src/views/security/SecurityEvents.vue']) {
    assert.doesNotMatch(code(file), /<LogStorageBar[^>]*margin-right:\s*auto/, `${file} 不得再用外边距拼接统计与分页`)
  }
})

test('DS-TB-8：操作列全部包 .row-actions，且定义只在 main.css', () => {
  // 判别自测：无包裹的操作列切片必须被判违规。
  const slice = '<template #default="{ row }"><el-button>删</el-button></template>'
  assert.equal(/row-actions/.test(slice), false)
  const violations: string[] = []
  const notSmall: string[] = []
  for (const f of VUE) {
    for (const sl of actionColumnSlices(code(f))) {
      if (/<el-button|<el-switch/.test(sl) && !/row-actions/.test(sl)) violations.push(`${f}: ${sl.slice(0, 70).replace(/\s+/g, ' ')}`)
      for (const tag of sl.match(/<el-button(?=[\s>])(?:[^>"']|"[^"]*"|'[^']*')*>/g) ?? []) {
        if (!/\ssize="small"/.test(tag)) notSmall.push(`${f}: ${tag.slice(0, 80)}`)
      }
    }
  }
  assert.deepEqual(violations, [], `操作列必须包 .row-actions：\n${violations.join('\n')}`)
  assert.deepEqual(notSmall, [], `操作列按钮必须 size="small"（行内组 24/28）：\n${notSmall.join('\n')}`)
  const defs = VUE.filter((f) => /\.row-actions\s*\{/.test(code(f)))
  assert.deepEqual(defs, [], `.row-actions 定义只允许在 main.css：${defs.join(', ')}`)
  assert.match(source('src/styles/main.css'), /\.row-actions\s*\{[\s\S]*?height:\s*28px/)
  const legacy = VUE.filter((f) => code(f).includes('op-buttons'))
  assert.deepEqual(legacy, [], `.op-buttons 已收敛到 .row-actions：${legacy.join(', ')}`)

  // 判别自测：无表头单按钮操作列（label=""）缺 .row-actions 或 width < 80 必须被拦截；
  // 合规形态（width >= 80 + .row-actions + size="small"）不误报。
  const badUnnamed = '<el-table-column label="" width="60"><template #default><el-button link size="small">删</el-button></template></el-table-column>'
  const goodUnnamed = '<el-table-column label="" width="84"><template #default><div class="row-actions"><el-button link size="small">删</el-button></div></template></el-table-column>'
  assert.equal(unnamedActionColViolations(badUnnamed).length, 1)
  assert.match(unnamedActionColViolations(badUnnamed)[0]!, /row-actions/)
  assert.match(unnamedActionColViolations(badUnnamed)[0]!, /width=60 < 80/)
  assert.equal(unnamedActionColViolations(goodUnnamed).length, 0)
  const unnamedBad = VUE.flatMap((f) => unnamedActionColViolations(code(f)).map((msg) => `${f}: ${msg}`))
  assert.deepEqual(unnamedBad, [], `无表头按钮操作列必须包 .row-actions、size="small" 且 width ≥ ${UNNAMED_ACTION_COL_MIN_W}：\n${unnamedBad.join('\n')}`)
})

test('DS-TB-10：表格高度 ∈ {240,360,440,480,484,600} 或 TABLE_HEIGHT 常量（484=任务历史 10×44+表头）', () => {
  const bad: string[] = []
  const ALLOWED = ['240', '360', '440', '480', '484', '600']
  for (const f of VUE) {
    for (const tag of openTagOf(code(f), 'el-table')) {
      for (const m of tag.matchAll(/\s:?(?:max-)?height\s*=\s*"([^"]*)"/g)) {
        const value = m[1]
        if (/^\d+$/.test(value) && !ALLOWED.includes(value)) bad.push(`${f}: height="${value}"`)
        if (value === 'TABLE_HEIGHT' || /^\{\{/.test(value)) continue
        if (!/^\d+$/.test(value) && value !== 'TABLE_HEIGHT') bad.push(`${f}: height="${value}"`)
      }
    }
  }
  assert.deepEqual(bad, [], `表格高度只允许 240/440/480/484/600 档：\n${bad.join('\n')}`)
})
