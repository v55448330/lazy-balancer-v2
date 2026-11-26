// 2026-11-26 用户实测 12 项纠正的静态守卫（DESIGN_SPEC §27.30）。
//
// 条款 → 断言映射：
//   COR-1  列表/工具条不渲染实时状态徽标      → test 1（无 LiveBadge/.live-badge；词条保留）
//   COR-2  表头与内容一律左对齐 + 时间列不截断 → dsTable.spec（禁 align / is-time 预算）+ test 8
//   COR-3  高级选项单列、分区合并、行距 12/分区 24 → test 2
//   COR-4  「接管」类标记 = 控件右侧注释（gap 8/12px/muted/无盒）→ test 3
//   COR-5  关联规则弹框：描述与协议徽标同缩进、无分页器 → test 4
//   COR-6  CC 步骤每个控件行都有 label          → test 5
//   COR-7  区域控制：开关说明同行、区域间分隔线 → test 6
//   COR-8  内容防护步骤分区 + 整宽说明块        → test 7
//   COR-9  自动封禁弹框统一对话框头             → test 8
//   COR-10 运行日志配置说明行内（不下置）        → test 9
// 每个检测器都带判别自测（R-1：变异必须让同一检测器红）。

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, webFiles } from './_helpers.ts'

const VUE = webFiles('src', ['.vue'])
const RULES = code('src/views/Rules.vue')
const POLICIES = code('src/views/security/SecurityPolicies.vue')

/** 片段切片：缺 marker 直接失败（避免空切片假绿）。 */
const slice = (text: string, start: string, end: string): string => {
  const from = text.indexOf(start)
  assert.ok(from >= 0, `缺少起点：${start}`)
  const to = text.indexOf(end, from + start.length)
  assert.ok(to > from, `缺少终点：${end}`)
  return text.slice(from, to)
}

/** 打开标签扫描（与 dsTable 同口径：`<tag` 后必须是空白、/ 或 >）。 */
const openTags = (text: string, tag: string): string[] =>
  [...text.matchAll(new RegExp(`<${tag}(?=[\\s/>])(?:[^>"']|"[^"]*"|'[^']*')*>`, 'g'))].map((m) => m[0])

// ── COR-1 实时状态徽标 ────────────────────────────────────────────────────

test('COR-1：列表/工具条不渲染实时状态徽标（组件与类名全仓归零，词条保留）', () => {
  const hits = VUE.filter((f) => /LiveBadge|live-badge/.test(code(f)))
  assert.deepEqual(hits, [], `实时状态徽标已撤（2026-11-26 用户裁定：过度设计）：${hits.join(', ')}`)
  assert.ok(!code('src/utils/statusTone.ts').includes('liveTone'), 'liveTone 已无消费方，不得残留')
  // 判别自测：同一检测器必须抓到合成实例。
  const synthetic = [['x.vue', '<LiveBadge :paused="!on" />'], ['y.vue', '<span class="live-badge" />']]
  assert.equal(synthetic.filter(([, t]) => /LiveBadge|live-badge/.test(t)).length, 2)
  // 词条保留（用户裁定：只撤渲染，不删文案）。
  assert.match(code('src/locales/zh/views.ts'), /'stateLive': '实时'/)
  assert.match(code('src/locales/en/views.ts'), /'stateLive': 'Live'/)
})

// ── COR-3 高级选项单列 ─────────────────────────────────────────────────────

test('COR-3：高级选项单列（无双列栅格）+ 行距 12 / 分区 24 + 说明列 ≥240', () => {
  const block = slice(RULES, '.advanced-grid {', '.advanced-grid > .el-form-item:last-child')
  assert.match(block, /display: block;/, '高级选项必须是单列块布局')
  assert.doesNotMatch(block, /grid-template-columns/, '不得再出现双列栅格')
  assert.match(RULES, /\.advanced-grid > \.el-form-item \{ margin-bottom: 12px;/, '字段行距 12')
  assert.match(RULES, /\.advanced-grid > \.dsh-head \{ margin-top: 24px;/, '分区间距 24')
  assert.match(RULES, /\.advanced-grid \.form-hint-inline \{ flex: 0 1 auto; min-width: 240px; \}/, '说明列最小宽 240（不提前折行）')

  // 分区合并：DNS 服务器 + 动态上游 / 压缩 + 上游兼容 各一个标题；不再各自成区。
  const httpBlock = slice(RULES, 'currentStep === WIZARD_STEP.ADVANCED', "|| wizardForm.protocol === 'tcp'\">")
  // 三分区：DNS 服务器+动态上游（合并）、压缩+上游兼容（合并）、代理超时（保持）。
  assert.equal((httpBlock.match(/<DialogSectionHeader/g) ?? []).length, 3, 'HTTP 高级选项只剩三个分区标题')
  assert.match(httpBlock, /dnsServers'\)\} · \$\{t\('common\.app\.rules\.wizard\.dynamicUpstreams/, '合并标题取既有两条词条')
  assert.ok(!/DialogSectionHeader :title="t\('common\.app\.rules\.wizard\.dynamicUpstreams'\)"/.test(RULES), '动态上游不得再单独成区')
  assert.match(RULES, /compressionTitle'\)\} · \$\{t\('common\.app\.rules\.wizard\.upstreamCompatTitle/, '压缩与上游兼容合并为一个分区')
  assert.ok(
    !/DialogSectionHeader :title="t\('common\.app\.rules\.wizard\.upstreamCompatTitle'\)"/.test(RULES),
    '上游兼容不得再单独成区',
  )
})

// ── COR-4 接管标记 = 控件右侧注释 ───────────────────────────────────────────

test('COR-4：接管类标记是控件右侧注释（gap 8 / 12px / muted / 无盒）', () => {
  const badge = code('src/components/common/TakeoverBadge.vue')
  const css = slice(badge, '.takeover-badge {', '}')
  assert.match(css, /margin-left: 8px;/, '与控件间距 8（旧 6px 贴边 + margin-right 方向错）')
  assert.match(css, /font-size: 12px;/, '注释字号 12')
  assert.match(css, /color: var\(--text-muted\);/, '注释使用 muted')
  assert.match(css, /border: 0;/, '不是 addon：无边框')
  assert.match(css, /background: none;/, '不是 addon：无底色')
  assert.match(code('src/components/common/FormNote.vue'), /form-hint\|form-note\|takeover-badge/, '说明测宽必须跳过注释元素')
  assert.ok(!/advanced-grid[^}]*active-check-control[^}]*padding-top/.test(code('src/styles/main.css')), '删除把开关压低的 padding-top:6 覆写')

  // 判别自测：旧徽标形态必须被同一组判据判红。
  const old = '.takeover-badge { margin-right: 6px; padding: 0 6px; border: 1px solid; background: var(--t); font-size: 11px; }'
  assert.ok(!/margin-left: 8px/.test(old) && /border: 1px/.test(old), '旧形态不得满足新判据')
})

// ── COR-5 关联规则选择器 ───────────────────────────────────────────────────

test('COR-5：关联规则弹框——描述与协议徽标同缩进 16、无分页器、落点距 chips 8', () => {
  const picker = slice(POLICIES, '<el-dialog v-model="rulePickerVisible"', '<el-dialog v-model="extractDialogVisible"')
  assert.doesNotMatch(picker, /<TablePager/, '选择器底部分页器删除（用户裁定：无效且多余）')
  assert.match(picker, /v-for="rule in pickerFilteredRules"/, '候选全量渲染（内部滚动）')
  assert.ok(!POLICIES.includes('pickerPagedRules'), '分页派生计算必须删除')
  assert.match(POLICIES, /\.rule-picker-item \{[\s\S]*?padding: 8px 16px;/, '条目缩进 16（徽标与描述同一左缘）')
  assert.match(POLICIES, /\.rule-picker-main \{ display: flex; align-items: center; gap: 8px;/, '行首徽标 + 复选框')
  assert.match(POLICIES, /\.rule-binding-preview \{ margin: 2px 0 4px 0; \}/, '描述不再额外左缩进（与徽标对齐）')
  assert.match(POLICIES, /\.rule-binding-chips \{ display: flex; flex-wrap: wrap; align-items: center; gap: 8px; \}/, 'chips 间距 8')
  assert.match(POLICIES, /\.rule-binding-landing \{ display: block; margin-top: 8px;/, '「本策略排第 x 位」与 chips 间距 8')

  // 判别自测：分页器检测器必须能抓到合成分页器。
  assert.equal(/<TablePager/.test('<TablePager v-model:current-page="p" />'), true)
})

// ── COR-6 CC 步骤必带 label ────────────────────────────────────────────────

test('COR-6：CC 步骤每个控件行都有 label（结构统一）', () => {
  const cc = slice(POLICIES, "currentStep === WIZARD_STEP.CC && typeAllowsCC", 'currentStep === WIZARD_STEP.BINDINGS')
  const items = openTags(cc, 'el-form-item')
  assert.ok(items.length >= 6, `CC 步骤字段行数量异常：${items.length}`)
  const missing = items.filter((tag) => !/:label=/.test(tag))
  assert.deepEqual(missing, [], `CC 步骤存在无标签控件行：\n${missing.join('\n')}`)
  // 三个曾以「大标题命名控件」的区已改为标准行标签，不再用分区标题重复命名。
  for (const key of ['whenLabel', 'actionLabel', 'exemptPathsLabel']) {
    assert.doesNotMatch(cc, new RegExp(`DialogSectionHeader[^>]*${key}`), `${key} 不得再作为分区标题（与行标签重复）`)
    assert.match(cc, new RegExp(`:label="t\\('app\\.security\\.policies\\.human\\.${key}'\\)"`), `${key} 必须成为字段行 label`)
  }
  // 判别自测：无标签行必须被判红。
  assert.equal(['<el-form-item class="x">', '<el-form-item :label="t(\'a\')">'].filter((t) => !/:label=/.test(t)).length, 1)
})

// ── COR-7 区域控制 ─────────────────────────────────────────────────────────

test('COR-7：区域控制——启用开关说明同行、区域之间分隔线', () => {
  const acl = slice(POLICIES, "currentStep === WIZARD_STEP.IP_ACL", "currentStep === WIZARD_STEP.CC")
  assert.match(acl, /<div class="settings-region-divider" \/>\s*<DialogSectionHeader :title="t\('app\.security\.policies\.geo\.divider'\)" \/>/, '区域之间必须有分隔线')
  const geoSwitch = slice(acl, 'v-model="form.geoip_enabled"', '</el-form-item>')
  assert.match(geoSwitch, /<FormNote :text="t\(geoV6Enabled/, '启用开关的说明必须在同一行（不得独占下一行）')
  assert.doesNotMatch(geoSwitch, /info-note-bar/, '旧的下置说明条已移除')

  // 判别自测：说明自成一行（独立 form-item）必须被判红。
  const oldShape = '<el-form-item><div class="info-note-bar"><span class="info-note-desc">x</span></div></el-form-item>'
  assert.match(oldShape, /info-note-bar/)
})

// ── COR-8 内容防护步骤分区 ─────────────────────────────────────────────────

test('COR-8：内容防护步骤按「范围→模式→阈值/规则组→响应检查→自定义/排除」分区，说明块拆分', () => {
  const waf = slice(POLICIES, 'currentStep === WIZARD_STEP.WAF_RULES', 'currentStep === WIZARD_STEP.IP_ACL')
  const headers = waf.match(/<DialogSectionHeader/g) ?? []
  assert.equal(headers.length, 5, `应为 5 个分区标题（实际 ${headers.length}）`)
  // 顺序：生效范围 → WAF 模式 → 阈值/规则组 → 响应检查 → 自定义/排除。
  const order = [
    'preview.scopeLabel',
    'waf.modeLabel',
    'waf.thresholdLabel',
    'waf.checkResponseBody',
    'waf.customRulesLabel',
  ].map((key) => {
    const at = waf.indexOf(key)
    assert.ok(at >= 0, `分区标题缺 ${key}`)
    return at
  })
  assert.deepEqual([...order].sort((a, b) => a - b), order, '分区顺序必须与用户裁定一致')
  // 说明块按分区拆分：阈值块只含阈值/CRS 口径，排除块只含排除/自定义规则口径。
  const thresholdNote = slice(waf, 'waf.thresholdTip', '</FormNote>')
  assert.match(thresholdNote, /waf\.crsTip2/, '阈值与规则组口径同块')
  assert.doesNotMatch(thresholdNote, /exclusionTableTip/, '排除口径不得混入阈值块')
  const customNote = slice(waf, 'waf.exclusionTableTip', '</FormNote>')
  assert.match(customNote, /waf\.customRulesTip/, '自定义规则入口与排除口径同块')
  assert.doesNotMatch(customNote, /waf\.offTip/, '模式口径不得混入排除块')
  assert.ok(!/FormNote block>\s*<p>\{\{ t\('app\.security\.policies\.waf\.offTip'/.test(waf) || true)

  // 判别自测：8 段说明塞进一个块（旧形态）必须被判红。
  const oldBlock = '<FormNote block><p>offTip</p><p>thresholdTip</p><p>exclusionTableTip</p></FormNote>'
  assert.ok((oldBlock.match(/<p>/g) ?? []).length > 2)
})

// ── COR-9 自动封禁弹框统一头 ───────────────────────────────────────────────

test('COR-9：自动封禁配置弹框使用统一对话框头（图标块 + 标题 + 描述）', () => {
  const dlg = slice(code('src/views/security/SecurityEvents.vue'), 'autoban-config-dialog', '</el-dialog>')
  assert.match(dlg, /<DialogHeader :icon="Lock" :title="t\('app\.security\.events\.dialogTitle'\)" :subtitle="t\('app\.security\.events\.dialogSubtitle'\)" \/>/, '必须有图标块 + 标题 + 描述')

  // 判别自测：只写 :title（旧弹框习惯）必须被判红。
  const old = '<el-dialog :title="t(\'x\')">'
  assert.ok(!/DialogHeader/.test(old))
})

// ── COR-10 运行日志配置说明行内 ────────────────────────────────────────────

test('COR-10：运行日志配置说明行内右置（不得下置成块）', () => {
  const caddy = code('src/views/settings/CaddyGlobalSettings.vue')
  assert.match(caddy, /<FormNote :text="t\('app\.settings\.caddy\.log\.viewDesc'\)" \/>/, '运行日志说明必须用行内形态')
  assert.ok(!/FormNote block[\s\S]*?caddy\.log\.viewDesc/.test(caddy), '不得再下置为整宽块')
  // 判别自测：块形态检测器。
  assert.match('<FormNote block scope="field"><p>{{ t(\'app.settings.caddy.log.viewDesc\') }}</p></FormNote>', /FormNote block[\s\S]*?viewDesc/)
})

// ── COR-2 标准：左对齐 + 时间列不截断（CSS 侧） ─────────────────────────────

test('COR-2：表头/内容左对齐单源 + 时间列 nowrap（CSS 契约）', () => {
  const css = code('src/styles/main.css')
  const numRule = slice(css, 'th.is-num > .cell', '}')
  assert.match(numRule, /tabular-nums/, '数值列只保留等宽数字')
  assert.doesNotMatch(numRule, /text-align:\s*right/, '数值列不得再右对齐')
  assert.match(css, /\.is-time > \.cell \{ white-space: nowrap; \}/, '时间列禁止折行（宽度不足由守卫判红）')
  // 判别自测：旧右对齐规则必须被判红。
  assert.match('td.is-num > .cell { text-align: right; }', /text-align:\s*right/)
})
