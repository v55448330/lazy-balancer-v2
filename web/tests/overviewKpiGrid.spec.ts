import { test } from 'node:test'
import assert from 'node:assert/strict'
import { code, cssDeclarations, member, openTags, section } from './_helpers.ts'

// 安全总览状态条重设计（用户裁定）：活跃策略退役，三 KPI（拦截/检测/正常请求）
// 等分栅格 + 每列同构（标签/今日/昨日/协议拆分），人机验证挑战移入 CC 卡片，
// 契约字段防御式消费，趋势与攻击类型分布同行等高。源码钉 spec：断言落在剥注释视图上。

/** 状态条防护区（status-guard）按竖分隔线切成三列切片。 */
const guardCols = (): [string, string, string] => {
  const guard = section(code('src/views/security/SecurityOverview.vue'), '<div class="status-guard">', '<div class="status-lib">')
  const cols = guard.split('<div class="strip-divider"></div>')
  assert.equal(cols.length, 3, `前置：防护区必须恰好三列（两条竖分隔线），实际 ${cols.length}`)
  return cols as [string, string, string]
}

test('三 KPI 等分栅格：拦截/检测/正常请求 同构三列，挑战移入 CC 卡片', () => {
  const page = code('src/views/security/SecurityOverview.vue')
  const guard = section(page, '<div class="status-guard">', '<div class="status-lib">')
  assert.equal(
    openTags(guard, 'div').filter((t) => t.includes('class="guard-item"')).length,
    3,
    '必须恰好三个 guard-item 列（挑战统计移至 CC 卡片）',
  )
  assert.equal(guard.split('<div class="strip-divider"></div>').length - 1, 2, '列间必须两条竖分隔线')
  // 结构负钉：活跃策略 KPI 已退役——防护区零消费（接口字段亦已退役，见下方
  // 「Overview 接口零消费字段退役」钉；裸中文「活跃策略」负钉 i18n 后空转）。
  assert.doesNotMatch(guard, /activePolicies|active_policies|kpiActive/, '活跃策略指标必须退役（防护区零消费）')
  // 等分与分隔形态（flex 等宽栅格，不引新组件）
  const item = cssDeclarations(page, '.guard-item')
  assert.equal(item.get('flex'), '1 1 0', '三列必须 flex:1 1 0 等宽')
  assert.equal(item.get('flex-direction'), 'column', '列内四行纵向排布')
  const divider = cssDeclarations(page, '.strip-divider')
  assert.equal(divider.get('width'), '1px', '竖分隔线宽 1px')
})

test('每列同构：标签 / 今日主数值 / 昨日对比 / 协议拆分 / 通过率', () => {
  const page = code('src/views/security/SecurityOverview.vue')
  const [blocked, detected, normal] = guardCols()
  // 卡头统一 SectionCard（DESIGN_SPEC §27 / DS-C-1）：title/图标走 prop 与 #icon 插槽
  const card = section(page, '<SectionCard class="overview-card status-strip-card"', '<div class="status-strip">')
  assert.match(card, /<template #icon><el-icon><Stopwatch \/><\/el-icon><\/template>/, '卡头图标 Stopwatch（SectionCard #icon 插槽）')
  // 卡头（与其他卡片同构）：SectionCard title prop + 语义图标 + 「防护运行状态」。
  // i18n 后双钉:调用点钉键,zh 母本钉原文(任一漂移必红)
  assert.match(card, /:title="t\('app\.security\.overview\.status\.cardTitle'\)"/, '卡头标题「防护运行状态」')
  assert.ok(code('src/locales/zh/security.ts').includes('防护运行状态'), '卡头标题原文必须在 zh 母本词条中')
  // 列 1 拦截：红主题 + 今日合计 + 昨日门 + 双胶囊拆分（HTTP=合计−TCP）
  assert.match(blocked, /class="strip-label">\s*\{\{ t\('app\.security\.overview\.status\.blocked'\) \}\}/, '标签无色点（用户裁定撤回），13px/600')
  assert.match(blocked, /<el-tooltip[^>]*:content="todayCountTip"/, '拦截列保留既有口径 tooltip')
  assert.match(blocked, /class="strip-value is-danger">\{\{ fmtStatNum\(overview\.today_blocked\) \}\}/)
  assert.match(blocked, /v-if="yesterdayBlocked !== null" class="strip-sub"><span class="strip-sub-label">\{\{ t\('app\.security\.overview\.status\.yesterday'\) \}\}<\/span>/)
  assert.match(blocked, /v-if="todayBlockedSplit" class="strip-sub">/)
  assert.match(blocked, /proto-split-label">HTTP<\/span><span class="strip-sub-num">\{\{ fmtStatNum\(todayBlockedSplit\.http\) \}\}/)
  assert.match(blocked, /proto-split-label">TCP<\/span><span class="strip-sub-num">\{\{ fmtStatNum\(todayBlockedSplit\.tcp\) \}\}/)
  // 列 2 检测：橙主题 + 昨日门 + HTTP/TCP 双胶囊拆分（TCP 检测来自信任检测
  // logged——可能产生数据就如实显示；HTTP=today_detected 自身，trust 不在攻击口径合计）
  assert.match(detected, /class="strip-label">\{\{ t\('app\.security\.overview\.status\.detected'\) \}\}/)
  assert.doesNotMatch(detected, /el-tooltip/, '重设计后仅拦截列带 tooltip')
  assert.doesNotMatch(detected, /strip-label-dot/, '标签色点已按用户裁定撤回')
  assert.match(detected, /class="strip-value is-warning">\{\{ fmtStatNum\(overview\.today_detected\) \}\}/)
  assert.match(detected, /v-if="yesterdayDetected !== null" class="strip-sub"><span class="strip-sub-label">\{\{ t\('app\.security\.overview\.status\.yesterday'\) \}\}<\/span>/)
  assert.match(detected, /v-if="todayDetectedSplit" class="strip-sub">/)
  assert.match(detected, /proto-split-label">HTTP<\/span><span class="strip-sub-num">\{\{ fmtStatNum\(todayDetectedSplit\.http\) \}\}/)
  assert.match(detected, /proto-split-label">TCP<\/span><span class="strip-sub-num">\{\{ fmtStatNum\(todayDetectedSplit\.tcp\) \}\}/)
  // 列 3 正常请求：默认深色 + 昨日门 + HTTP/TCP 双点（字段缺失整行隐藏）
  assert.match(normal, /class="strip-label">\{\{ t\('app\.security\.overview\.status\.normal'\) \}\}/)
  // 三列标签/「昨日」原文钉 zh 母本(键改名后负断言不空转)
  assert.ok(code('src/locales/zh/security.ts').includes('拦截'), '拦截标签原文必须在 zh 母本词条中')
  assert.ok(code('src/locales/zh/security.ts').includes('检测'), '检测标签原文必须在 zh 母本词条中')
  assert.ok(code('src/locales/zh/security.ts').includes('"正常请求"'), '正常请求标签原文必须在 zh 母本词条中')
  assert.ok(code('src/locales/zh/security.ts').includes('"昨日"'), '「昨日」标签原文必须在 zh 母本词条中')
  assert.match(normal, /class="strip-value">\{\{ fmtStatNum\(overview\.normal_today\) \}\}/)
  assert.match(normal, /v-if="normalYesterday !== null" class="strip-sub"><span class="strip-sub-label">\{\{ t\('app\.security\.overview\.status\.yesterday'\) \}\}<\/span>/)
  assert.match(normal, /v-if="normalTodaySplit" class="strip-sub">/)
  assert.match(normal, /proto-dot--http[\s\S]{0,200}proto-split-label">HTTP<\/span><span class="strip-sub-num">\{\{ fmtStatNum\(normalTodaySplit\.http\) \}\}/)
  assert.match(normal, /proto-dot--tcp[\s\S]{0,200}proto-split-label">TCP<\/span><span class="strip-sub-num">\{\{ fmtStatNum\(normalTodaySplit\.tcp\) \}\}/)
  // 主数值排版钉测：24px/800；三列主题色（拦截红/检测橙/正常 #303133）；
  // 标签 13px/600（用户裁定：稍大并加粗）；「昨日」标签词 700 加粗
  const value = cssDeclarations(page, '.strip-value')
  assert.equal(value.get('font-size'), 'var(--fs-display)')
  assert.equal(value.get('font-weight'), '800')
  assert.equal(value.get('color'), 'var(--text-primary)')
  assert.equal(cssDeclarations(page, '.strip-value.is-danger').get('color'), 'var(--danger)')
  assert.equal(cssDeclarations(page, '.strip-value.is-warning').get('color'), 'var(--warning)')
  const label = cssDeclarations(page, '.strip-label')
  assert.equal(label.get('font-size'), 'var(--fs-body)')
  assert.equal(label.get('font-weight'), '600')
  assert.doesNotMatch(page, /strip-label-dot/, '色点样式已整体移除')
  assert.equal(cssDeclarations(page, '.strip-sub-label').get('font-weight'), '700')
  // CC 卡片：今日挑战/通过率/通过/失败三行统计（CC 封禁数字已退役——封禁由自动封禁卡承载）
  assert.match(page, /t\('app\.security\.overview\.cc\.title'\)/)
  assert.match(page, /t\('app\.security\.overview\.cc\.challengedToday'\)/)
  assert.match(page, /t\('app\.security\.overview\.cc\.passRate'\)/)
  assert.match(page, /t\('app\.security\.overview\.cc\.passed'\)/)
  assert.match(page, /t\('app\.security\.overview\.cc\.failed'\)/)
  assert.doesNotMatch(page, /cc\.bans/, 'CC 封禁数字已退役（封禁由自动封禁管线承载）')
  assert.match(page, /\.cc-donut-value \{ fill: none; stroke: var\(--success\)/, '通过率圆环用绿色（与通过图例一致）')
  // 2026-11-13 用户裁定：圆环必须含失败段（只画通过会让缺口被读成「未知」），
  // 且两个图表与全站直角铁律一致——不得圆角/圆点/圆头描边。
  assert.match(page, /ccFailRatePct/, '圆环必须有失败段占比计算')
  assert.match(page, /class="cc-donut-fail"/, '圆环必须渲染失败段')
  assert.match(page, /\.cc-donut-fail \{ fill: none; stroke: var\(--danger\)/, '失败段用红色（与失败图例一致）')
  for (const cls of ['.cc-donut-value', '.cc-donut-fail']) {
    assert.equal(cssDeclarations(page, cls).get('stroke-linecap'), 'butt', `${cls} 必须直角描边（不得圆头）`)
  }
  assert.equal(cssDeclarations(page, '.cc-stack').get('border-radius'), '0', '分布条必须直角')
  assert.equal(cssDeclarations(page, '.cc-legend-item i').get('border-radius'), '0', '图例标记必须方块（不得圆点）')
  assert.equal(cssDeclarations(page, '.cc-meta-row').get('border-radius'), '0', '统计行必须直角')
  assert.equal(cssDeclarations(page, '.autoban-stat').get('border-radius'), '0', '自动封禁统计块必须直角')
  assert.equal(cssDeclarations(page, '.challenge-live-counter').get('border-radius'), '0', '实时弹框计数块必须直角')
  assert.doesNotMatch(page, /rateLimitBlocks|fetchRateLimitBlocks|rate-limit-blocks/, '限流卡片与取数必须整体移除')
  assert.doesNotMatch(page, /strip-value is-info|\.strip-value\.is-info/, 'is-info 蓝色变体已随活跃策略列退役（死类，模板与样式均不得残留）')
})

test('防御式消费：契约字段缺失（旧后端）对应行隐藏', () => {
  const page = code('src/views/security/SecurityOverview.vue')
  // /security/overview 新契约字段：全部可选 number（旧后端缺省 → 行隐藏）
  const iface = section(page, 'interface Overview', '}')
  for (const field of [
    'yesterday_blocked', 'yesterday_blocked_tcp', 'yesterday_detected', 'yesterday_detected_tcp',
    'today_blocked_tcp', 'today_detected_tcp',
    'normal_today', 'normal_today_http', 'normal_today_tcp',
    'normal_yesterday', 'normal_yesterday_http', 'normal_yesterday_tcp',
  ]) {
    assert.match(iface, new RegExp(`\\b${field}\\??: number\\b`), `契约字段 ${field} 必须声明为可选 number`)
  }
  // 昨日行共用单源门：非有限数 → null（行隐藏）
  const gate = section(page, 'const statOrNull =', 'const yesterdayBlocked')
  assert.match(gate, /Number\.isFinite/)
  for (const c of ['yesterdayBlocked', 'yesterdayDetected', 'normalYesterday']) {
    assert.match(page, new RegExp(`const ${c} = computed\\(\\(\\) => statOrNull\\(overview\\.value\\.${c === 'normalYesterday' ? 'normal_yesterday' : c === 'yesterdayBlocked' ? 'yesterday_blocked' : 'yesterday_detected'}\\)\\)`))
  }
  // 拦截拆分：today_blocked_tcp 缺失（旧后端）→ null 整行隐藏
  const tbSplit = member(page, 'const todayBlockedSplit =')
  assert.match(tbSplit, /today_blocked_tcp/)
  assert.match(tbSplit, /return null/)
  // 正常请求拆分：HTTP/TCP 两字段齐备才显示，缺失 → null
  const ntSplit = member(page, 'const normalTodaySplit =')
  assert.match(ntSplit, /normal_today_http/)
  assert.match(ntSplit, /normal_today_tcp/)
  assert.match(ntSplit, /return null/)
  // 检测列拆分行：today_detected_tcp 缺失（旧后端）→ null 整行隐藏
  const tdSplit = member(page, 'const todayDetectedSplit =')
  assert.match(tdSplit, /today_detected_tcp/)
  assert.match(tdSplit, /return null/)
  // 检测列两行均带 v-if（昨日门 + 拆分门）
  const [, detected] = guardCols()
  assert.equal([...detected.matchAll(/<div v-if[^>]*class="strip-sub">/g)].length, 2, '检测列昨日行+拆分行各带 v-if')
})

test('Overview 接口零消费字段退役：active_policies/raw_coverage_from/backfill_incomplete/today_human_fail 不声明', () => {
  // 与事件页 AutobanStatus 先例同口径：后端返回但本视图零消费的字段不声明
  // （活跃策略 KPI 已退役；覆盖/回填披露由威胁大屏 stats 消费；今日挑战失败
  // 由 CC 卡 human/stats 承载）。today_challenged 是 CC 卡活字段，不得误删。
  const page = code('src/views/security/SecurityOverview.vue')
  const iface = section(page, 'interface Overview', '\n}')
  for (const field of ['active_policies', 'raw_coverage_from', 'backfill_incomplete', 'today_human_fail']) {
    assert.doesNotMatch(iface, new RegExp(`\\b${field}\\b`), `Overview.${field} 零消费字段必须退役`)
    assert.doesNotMatch(page, new RegExp(`overview\\.value\\.${field}\\b|overview\\.${field}\\b`), `${field} 不得有消费点残留`)
  }
  assert.match(iface, /today_challenged\?: number/, 'today_challenged 是 CC 卡活字段，保留')
})

test('同行等高：趋势与攻击类型分布拉伸同高，「按阶段展示」不撑高卡头', () => {
  const page = code('src/views/security/SecurityOverview.vue')
  // 页面纵向节奏由 .page gap 提供（DS-P-4）：行间距不再由 mb-5 工具类叠加
  assert.match(page, /<el-row :gutter="20" class="charts-row">/, '图表行挂 charts-row 类')
  assert.doesNotMatch(page, /\bmb-5\b/, 'mb-5 已废止（间距归 .page gap）')
  assert.equal(cssDeclarations(page, '.charts-row .el-card').get('height'), '100%', '同行两卡必须 height:100% 拉伸等高')
  // checkbox 脱离内联样式，高度钉到卡头标题行（行内紧凑，不撑高卡头）。
  // i18n 后双钉:调用点钉键,zh 母本钉原文(任一漂移必红)
  assert.match(page, /<el-checkbox v-model="attackByStage" size="small" class="header-checkbox">\{\{ t\('app\.security\.overview\.trend\.byStage'\) \}\}<\/el-checkbox>/)
  assert.ok(code('src/locales/zh/security.ts').includes('按阶段展示'), '「按阶段展示」原文必须在 zh 母本词条中')
  const cb = cssDeclarations(page, '.header-checkbox')
  assert.equal(cb.get('height'), '20px', 'checkbox 高度钉到卡头标题行')
  assert.equal(cb.get('margin-left'), '12px')
  assert.doesNotMatch(page, /style="margin-left: 12px"/, '内联样式必须退役')
})

test('CC 卡实时挑战入口：运行态会话而非事件日志回放', () => {
  const page = code('src/views/security/SecurityOverview.vue')
  assert.match(page, /openChallengeLive/, 'CC 卡必须有实时挑战入口')
  assert.doesNotMatch(page, /overview\.cc\.tag/, '右上角静态「挑战 / 封禁」标签应被实时入口替代')
  assert.match(page, /'\/security\/human\/live'/, '必须消费 lbhuman 运行态端点')
  assert.match(page, /const scope = challengeLiveScope\.value/, '必须区分 active/recent 作用域（发起时快照）')
  assert.match(page, /challengeLiveActiveCount/, '必须显示等待中数量')
  assert.match(page, /remaining_ms/, '必须显示真实 TTL 倒计时')
  assert.match(page, /expires_at_ms/, '必须显示过期时间')
  assert.match(page, /challengeAutoRefresh/, '必须提供自动刷新开关')
  assert.match(page, /setInterval\(\(\) => \{ void fetchChallengeLive\(\) \}, 2000\)/, '打开时 2 秒轮询')
  assert.match(page, /onBeforeUnmount\(stopChallengeTimer\)/, '离开页面必须停止轮询')
  assert.match(page, /:tone="challengeTone\(row\.status\)"/, '通过/失败色调走 statusTone 单源')
  assert.match(code('src/utils/statusTone.ts'), /if \(status === 'expired'\) return 'info'/, '过期=灰色（单源 challengeTone）')
  // 2026-11-13 用户裁定：已通过行必须显示放行剩余/到期（cookie 真实 exp），
  // 不是挑战材料 TTL；且不得为此新增列（弹框禁止水平滚动）。
  assert.match(page, /pass_remaining_ms/, '已通过行必须显示放行剩余倒计时')
  assert.match(page, /pass_expires_at_ms/, '已通过行必须显示放行到期时刻')
  assert.match(page, /livePassExpiresAt/, '放行到期文案键')
  assert.match(page, /challenge-live-countdown is-pass/, '放行倒计时用通过色区分等待验证')
})

test('实时挑战弹框 scope 切换：序号守卫丢弃过期响应（避免旧作用域覆盖新视图）', () => {
  const page = code('src/views/security/SecurityOverview.vue')
  const fn = page.slice(page.indexOf('const fetchChallengeLive = async'), page.indexOf('const stopChallengeTimer'))
  assert.match(page, /let challengeLiveSeq = 0/, '必须有请求序号（模块级）')
  assert.match(fn, /const seq = \+\+challengeLiveSeq/, '每次取数递增序号')
  assert.match(fn, /const scope = challengeLiveScope\.value/, '请求作用域快照（响应按发起时作用域判定）')
  assert.match(fn, /if \(seq !== challengeLiveSeq\) return/, '过期响应必须早退')
  assert.match(fn, /params: \{ scope \}/, '请求参数用快照 scope（不得请求后再读当前值）')
})
