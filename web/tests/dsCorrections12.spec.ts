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
  // 三分区：DNS 服务器+动态上游（合并）、压缩+上游兼容（合并）、代理超时。
  assert.equal((httpBlock.match(/<DialogSectionHeader/g) ?? []).length, 3, 'HTTP 高级选项为三个分区标题（规则级响应安全头已退役）')
  assert.match(httpBlock, /dnsServers'\)\} · \$\{t\('common\.app\.rules\.wizard\.dynamicUpstreams/, '合并标题取既有两条词条')
  assert.ok(!/DialogSectionHeader :title="t\('common\.app\.rules\.wizard\.dynamicUpstreams'\)"/.test(RULES), '动态上游不得再单独成区')
  assert.match(RULES, /compressionTitle'\)\} · \$\{t\('common\.app\.rules\.wizard\.upstreamCompatTitle/, '压缩与上游兼容合并为一个分区')
  assert.ok(
    !/DialogSectionHeader :title="t\('common\.app\.rules\.wizard\.upstreamCompatTitle'\)"/.test(RULES),
    '上游兼容不得再单独成区',
  )
})

// ── COR-4 接管标记 = 控件右侧注释 ───────────────────────────────────────────

test('COR-4：接管标记是 StatusTag 样式标签（控件右缘 gap 8）', () => {
  // 2026-11-26 用户裁定（取代 COR-4 的纯文本注释）：接管标记改为 StatusTag 样式标签；
  // 同一字段只保留一处解释（重复的「NTLM 模式锁定」句已删）。
  const badge = code('src/components/common/TakeoverBadge.vue')
  assert.match(badge, /<StatusTag class="takeover-badge" tone="info">/, '接管标记必须走 StatusTag（标签样式）')
  const css = slice(badge, '.takeover-badge {', '}')
  assert.match(css, /margin-left: 8px;/, '与控件间距 8')
  const zh = code('src/locales/zh/rules.ts')
  assert.doesNotMatch(zh, /ntlmLockedNote: '[^']*NTLM 模式锁定/, 'Keepalive 说明不得重复「NTLM 模式锁定」')
  assert.doesNotMatch(zh, /retryWindowNtlmHint: '[^']*NTLM 模式锁定/, '重试窗口说明不得重复「NTLM 模式锁定」')
  assert.match(code('src/components/rules/ProxyTimeoutFields.vue'), /hint-layout="inline"/, '被接管字段说明必须行内、不换行')

  // 判别自测：纯文本注释（无 StatusTag）必须被同一判据判红。
  const old = '<span class="takeover-badge"><slot>{{ label }}</slot></span>'
  assert.doesNotMatch(old, /<StatusTag/, '旧纯文本形态不得满足新判据')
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

// ── COR-6 / DS-CC-1 CC 步骤结构（§27.32 第四轮修订） ─────────────────────

test('COR-6/DS-CC-1：CC 步骤防护模式与触发后动作是彩条分区标题，控件不右移', () => {
  const cc = slice(POLICIES, "currentStep === WIZARD_STEP.CC && typeAllowsCC", 'currentStep === WIZARD_STEP.STANDARD_HEADERS')
  // 2026-11-26 第四轮用户裁定：这两项升级为分区标题（带竖条），控件左缘与标题同缘。
  // 旧口径（COR-6 第二轮：三个区都用行 label）已被本轮取代——只保留可访问名称。
  for (const key of ['whenLabel', 'actionLabel']) {
    assert.match(cc, new RegExp(`<DialogSectionHeader :title="t\\('app\\.security\\.policies\\.human\\.${key}'\\)" />`), `${key} 必须是分区标题`)
    assert.doesNotMatch(cc, new RegExp(`:label="t\\('app\\.security\\.policies\\.human\\.${key}'\\)"`), `${key} 不得再作行 label（控件会被 144px 标签列推到右边）`)
  }
  // 控件无可视 label 时必须由 aria-label 承担可访问名称（不重复分区标题）。
  assert.match(cc, /<el-radio-group class="cc-choice-group" :model-value="ccIntervention" :aria-label="t\('app\.security\.policies\.human\.whenLabel'\)"/)
  assert.match(cc, /<div v-if="ccIntervention === 'anomaly'" class="mode-choice-row">\s*<el-radio-group class="cc-choice-group" v-model="form\.cc_trigger_action" :aria-label="t\('app\.security\.policies\.human\.actionLabel'\)"/)
  // 「将应用于 N 条已关联规则」投影条已在全部步骤撤销（2026-11-30 用户裁定）：任何策略都靠
  // 关联规则生效，关联规则及数量只在「关联规则」步骤呈现。
  assert.doesNotMatch(POLICIES, /stage-projection-bar|bind\.appliesTo|bind\.relatedCount/, '任何步骤都不得再渲染投影条及其计数')
  // 2026-12-19 用户裁定：两个单选组与阶段 3「WAF 检测模式」同形——不套字段壳（el-form-item），
  // 由 .mode-choice-row 行容器承载，说明跟在单选组之后；CC 步骤所有字段行都带 label。
  const items = openTags(cc, 'el-form-item')
  assert.ok(items.length >= 6, `CC 步骤字段行数量异常：${items.length}`)
  assert.equal(items.filter((tag) => !/:label=/.test(tag)).length, 0, 'CC 步骤字段行都带 label（单选组不套字段壳）')
  assert.match(cc, /<DialogSectionHeader :title="t\('app\.security\.policies\.human\.whenLabel'\)" \/>\s*(?:<!--[\s\S]*?-->\s*)?<div class="mode-choice-row">\s*<el-radio-group class="cc-choice-group"/, '防护模式：标题 → 单选组行（与 WAF 模式同形）')
  assert.match(cc, /<DialogSectionHeader :title="t\('app\.security\.policies\.human\.actionLabel'\)" \/>\s*(?:<!--[\s\S]*?-->\s*)?<div v-if="ccIntervention === 'anomaly'" class="mode-choice-row">\s*<el-radio-group class="cc-choice-group"/, '触发后动作：标题 → 单选组行（与 WAF 模式同形）')
  // 2026-12-20 用户裁定（DS-CC-5）：防护模式的说明随所选选项变化，是单选组下方的说明块。
  assert.match(cc, /<\/el-radio-group>\s*<\/div>\s*(?:<!--[\s\S]*?-->\s*)?<FormNote block><p>\{\{ ccModeNote \}\}<\/p><\/FormNote>/, '防护模式说明是单选组下方的说明块')
  assert.doesNotMatch(cc, /<el-radio-button\b/, 'CC 步骤不用分段按钮（与 WAF 模式同形用 el-radio）')
  assert.doesNotMatch(cc, /<DialogSectionHeader[^>]*\/>\s*(?:<!--[\s\S]*?-->\s*)*<FormNote block/, 'CC 步骤分区标题后不得再挂说明块（说明跟着控件走）')
  // 判别自测：把分区标题换回行 label 的旧形态必须被判红。
  assert.match('<el-form-item :label="t(\'x\')">', /:label=/)
  assert.doesNotMatch('<el-form-item :label="t(\'x\')">', /<DialogSectionHeader/)
})

// ── COR-7 区域控制 ─────────────────────────────────────────────────────────

test('COR-7：区域控制——启用开关说明同行、区域之间不画分隔线', () => {
  const acl = slice(POLICIES, "currentStep === WIZARD_STEP.IP_ACL", "currentStep === WIZARD_STEP.CC")
  // 2026-12-20 用户裁定：向导各步骤统一去线（取代 2026-11-26 的「区域之间加分隔线」）；区域控制仍是带标题的独立分区。
  assert.doesNotMatch(acl, /settings-region-divider/, '区域之间不画分隔线')
  assert.match(acl, /<DialogSectionHeader :title="t\('app\.security\.policies\.geo\.divider'\)" \/>/, '区域控制有独立分区标题')
  const geoSwitch = slice(acl, 'v-model="form.geoip_enabled"', '</el-form-item>')
  assert.match(geoSwitch, /<FormNote[^>]*:text="t\(geoV6Enabled/, '启用开关的说明必须在同一行（不得独占下一行）')
  assert.doesNotMatch(geoSwitch, /info-note-bar/, '旧的下置说明条已移除')

  // 判别自测：说明自成一行（独立 form-item）必须被判红。
  const oldShape = '<el-form-item><div class="info-note-bar"><span class="info-note-desc">x</span></div></el-form-item>'
  assert.match(oldShape, /info-note-bar/)
})

// ── COR-8 内容防护步骤分区 ─────────────────────────────────────────────────

test('COR-8：内容防护步骤按「模式→阈值/规则组→商业规则包→响应检查→自定义/排除」分区，说明块拆分', () => {
  const waf = slice(POLICIES, 'currentStep === WIZARD_STEP.WAF_RULES', 'currentStep === WIZARD_STEP.IP_ACL')
  const headers = waf.match(/<DialogSectionHeader/g) ?? []
  // 第五个分区=商业规则包（专业版，2026-12-15）：与 CRS 规则组同一套级联选择交互，
  // 位于规则组之后、响应检查之前（DESIGN_SPEC §27.34.2）。
  assert.equal(headers.length, 5, `应为 5 个分区标题（实际 ${headers.length}）`)
  // 顺序：WAF 模式 → 阈值/规则组 → 商业规则包 → 响应检查 → 自定义/排除。
  const order = [
    'waf.modeLabel',
    'waf.thresholdLabel',
    'waf.rulePacksLabel',
    'waf.checkResponseBody',
    'waf.customRulesLabel',
  ].map((key) => {
    const at = waf.indexOf(key)
    assert.ok(at >= 0, `分区标题缺 ${key}`)
    return at
  })
  assert.deepEqual([...order].sort((a, b) => a - b), order, '分区顺序必须与用户裁定一致')
  // 「生效范围」分区只有投影条一句，已随投影条撤销（2026-11-30 用户裁定）。
  assert.doesNotMatch(waf, /preview\.scopeLabel|stage-projection-bar/, '生效范围分区与投影条不得残留')
  // 说明块按字段拆分（§27.36）：阈值块只含阈值口径，CRS 口径单独一块挂在规则组下，
  // 排除口径与自定义规则入口各挂各的字段。
  const thresholdNote = slice(waf, 'waf.thresholdTip', '</FormNote>')
  assert.doesNotMatch(thresholdNote, /crsTip|exclusionTableTip|customRulesTip/, '阈值块只含阈值口径')
  const crsNote = slice(waf, 'waf.crsTip', '</FormNote>')
  assert.match(crsNote, /waf\.crsTip2/, '规则组口径自成一块')
  const exclusionNote = slice(waf, 'waf.exclusionTableTip', '</FormNote>')
  assert.doesNotMatch(exclusionNote, /customRulesTip|waf\.offTip/, '自定义规则入口/模式口径不得混入排除块')
  assert.match(slice(waf, 'waf.customRulesTip', '</FormNote>'), /goCreateEdit/, '自定义规则入口挂在自定义规则字段下')
  assert.doesNotMatch(waf, /<DialogSectionHeader[^>]*\/>\s*(?:<!--[\s\S]*?-->\s*)*<FormNote block/, '内容防护步骤分区标题后不得再挂说明块')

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
