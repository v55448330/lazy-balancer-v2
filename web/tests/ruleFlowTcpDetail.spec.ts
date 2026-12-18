// 处理流程弹框 TCP（L4）明细口径（2026-10-31 用户裁定）：
//   ①删除「TCP 规则支持阶段 0/1 安全能力…」信息块——能力边界已由阶段行灰态
//     （阶段 2/3「TCP 规则不适用」）与脚注承载，头部说明属重复信息；
//   ②阶段 1 策略明细的「拦截页」行在 TCP 规则下显示「不支持」——现文案
//     「未配置（跟随绑定链首个有效页…）」是 HTTP 渲染语义（403/429 错误路由），
//     L4 拒绝=断连，拦截页整族不参与；
//   ③阶段面板右上「拦截页跟随策略」tag 在 TCP 下改「拦截页不支持」。
//
// 运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { buildStageModel } from '../src/utils/securityStages.ts'
import type { SecurityStageBinding, SecurityStagePolicy } from '../src/utils/securityStages.ts'
import { code } from './_helpers.ts'
import { stagePolicy } from './fixtures/stagePolicy.ts'

const dialog = code('src/components/RuleFlowDialog.vue')

test('信息块已删除：TCP 能力说明不再整块重复（灰态与脚注已承载）', () => {
  // 结构负钉：TCP 能力信息块已删除——能力边界由阶段行灰态（tcpNotSupported）
  // 与脚注承载；不得残留整块说明容器（裸中文负钉 i18n 后空转）。
  assert.doesNotMatch(dialog, /tcp-capability-info|tcpCapabilityNote|TCP 规则支持阶段/, 'TCP 能力信息块必须退役')
})

test('阶段 1 面板头 tag：TCP 下显示“拦截页不支持”，HTTP 保持“拦截页跟随策略”', () => {
  // i18n 后双钉:调用点钉键,zh 母本钉文案原文(任一漂移必红)
  const zhLexicon = code('src/locales/zh/rules.ts')
  assert.ok(zhLexicon.includes("interceptUnsupported: '拦截页不支持'"), '拦截页不支持原文必须在 zh 母本词条中')
  assert.ok(zhLexicon.includes("interceptFollowsPolicy: '拦截页跟随策略'"), '拦截页跟随策略原文必须在 zh 母本词条中')
  assert.match(dialog, /isTcp \? t\('common\.app\.rules\.flow\.interceptUnsupported'\) : t\('common\.app\.rules\.flow\.interceptFollowsPolicy'\)/)
})

// ── 模型行为：拦截页行的 TCP 口径 ──

const binding = (): SecurityStageBinding => ({
  policy_id: 1,
  name: '策略 A',
  mode: 'off',
  enabled: true,
})

const aclPolicy = (): SecurityStagePolicy =>
  stagePolicy({
    id: 1,
    name: '策略 A',
    mode: 'off',
    has_ip_control: true,
    ip_acl_enabled: true,
    ip_acl_list: '["10.0.0.0/8"]',
    block_page_id: 7,
    block_status_code: 403,
  })

const pages = [{ id: 7, name: '页七', content: '<p>x</p>' }]

const stage1Rows = (protocol: string): Array<{ label: string; detail: string }> =>
  buildStageModel([binding()], [aclPolicy()], [], pages, {
    // 规则形状 = lb_rules 行的消费面（buildStageModel 第 5 参）：仅协议（规则级
    // 阶段页覆盖已退役，stagePages 不再携带覆盖 4 字段）
    protocol,
  }).stages[1].groups[0]?.rows ?? []

test('TCP 规则：阶段 1“拦截页”行显示“不支持”，HTTP 语义文案整族退场', () => {
  const rows = stage1Rows('tcp')
  assert.deepEqual(rows.find((row) => row.label === '拦截页'), { label: '拦截页', detail: '不支持' })
  assert.equal(rows.some((row) => row.detail.includes('跟随绑定链')), false, '“跟随绑定链首个有效页”是 HTTP 错误路由语义，TCP 下不得出现')
  assert.equal(rows.some((row) => row.label.includes('策略页')), false, '策略页行限定标签退场（单行口径）')
})

test('HTTP 规则：拦截页行保持策略页文案（回归钉）', () => {
  const rows = stage1Rows('http')
  assert.deepEqual(rows.find((row) => row.label === '拦截页'), { label: '拦截页', detail: '页七（状态码 403）' })
})

test('协议缺省（旧调用形状）：按 HTTP 口径不回退', () => {
  // SecurityPolicies 向导预览传 null——无协议字段的调用面必须保持既有行为
  const rows = buildStageModel([binding()], [aclPolicy()], [], pages, null).stages[1].groups[0]?.rows ?? []
  assert.equal(rows.find((row) => row.label === '拦截页')?.detail, '页七（状态码 403）')
})

test('锁摘要与流程弹框共用模型：TCP 行为钉在单源（buildStageModel）上', () => {
  // Rules.vue 两处 buildStageModel 直接传规则行（含 protocol）——协议无需调用方额外传参
  const rules = code('src/views/Rules.vue')
  assert.match(rules, /securityBindings\.value\[rule\.caddy_id\] \|\| \[\],\n\s*securityPolicies\.value,\n\s*ipLists\.value,\n\s*blockPagesLocalized\.value,\n\s*rule,/, '锁摘要模型以规则行为 stagePages（协议随行携带；页面名多语言化入模）')
})

// ── 阶段 0 信任检测的 TCP 口径（与 HTTP 行为一致性裁定）──

test('阶段 0 脚注 TCP 分支：保留检测=记录为检测后直达上游（不再宣称仅直通）', () => {
  const footnote = dialog.match(/<FormNote block><p>\{\{ isTcp \? t\('([^']+)'\) : t\('app\.security\.policies\.responseHeaders\.flowTrustRequestNote'\) \}\}<\/p><\/FormNote>/)
  assert.ok(footnote, 'TCP 阶段 0 脚注分支存在，HTTP 使用响应头仍生效的新语义')
  // i18n 后双钉:调用点钉键,zh 母本钉原文(原文语义仍按序钉在词条行上)
  assert.equal(footnote![1], 'common.app.rules.flow.trustModeTcpNote', 'TCP 脚注分支必须指向 trustModeTcpNote 词条')
  const entryLine = code('src/locales/zh/rules.ts').split('\n').find((l) => l.includes('trustModeTcpNote:'))
  assert.ok(entryLine, 'trustModeTcpNote 必须在 zh 母本词条中')
  assert.match(entryLine!, /“直通上游”模式：/, '直通模式说明保留')
  assert.match(entryLine!, /“保留检测记录”模式：命中产检测事件[^]*后直达上游，不拦截/, '保留检测模式在 TCP 下明确呈现（logged 语义）')
  // 结构负钉：阶段 0 脚注必须走 trustModeTcpNote 词条键（上面已钉键+zh 母本），
  // 不得本地第二份直通说明（裸中文旧文案负钉 i18n 后空转）。
  assert.doesNotMatch(dialog, /trustModeTcpNote[^}]*\+|tcpTrustLegacyNote/, '不得本地拼装第二份 TCP 信任说明')
})

test('TCP 阶段 1 脚注：保留检测信任命中记录为检测后直达上游', () => {
  // i18n 后双钉:调用点钉键,zh 母本钉原文(顺序语义保留在词条行上)
  assert.match(dialog, /const TCP_STAGE1_FOOTNOTE = t\('common\.app\.rules\.flow\.tcpStage1Footnote'\)/)
  const entryLine = code('src/locales/zh/rules.ts').split('\n').find((l) => l.includes('tcpStage1Footnote:'))
  assert.ok(entryLine, 'tcpStage1Footnote 必须在 zh 母本词条中')
  assert.match(entryLine!, /保留检测信任命中记录为检测[^]*直达上游/)
})

test('策略向导阶段 0 提示：三句直白文案（无类型前缀/无术语/无混合降级句）', () => {
  const policies = code('src/views/security/SecurityPolicies.vue')
  // i18n 后双钉:调用点钉键,zh 母本钉原文。2026-11-30 用户裁定：向导里的信任说明改为直白文案——
  // 去掉“阶段 0 · 信任名单 类型策略：”前缀（步骤标题已有）、“直通=零安全事件”术语与
  // 混合策略降级句（本步骤只服务阶段 0 策略，读不懂且无用）。
  const zhLexicon = code('src/locales/zh/security.ts')
  assert.match(policies, /t\('app\.security\.policies\.stage0\.detectOn'\)/, '开启话术走词条')
  assert.ok(zhLexicon.includes('开启：信任 IP 照样直接放行，但会在安全事件里记一条“检测”（不拦截）'), '开启话术原文（直白）必须在 zh 母本词条中')
  assert.doesNotMatch(policies, /stage0\.(trustTip|detectOn)[^}]*\+/, '阶段 0 话术不得本地拼装')
  assert.match(policies, /t\('app\.security\.policies\.stage0\.trustTip'\)/, '信任 IP 字段说明走词条')
  assert.ok(zhLexicon.includes('名单内的 IP 直接放行，不经过 IP 访问控制、CC 防护和 WAF 检测'), '信任 IP 说明原文（直白）必须在 zh 母本词条中')
  const stage0Block = zhLexicon.slice(zhLexicon.indexOf('"stage0": {'), zhLexicon.indexOf('"stage0": {') + 1500)
  for (const jargon of ['“阶段 0 · 信任名单”类型策略', '独立轻量检测事务', '引擎内检测降级', '内联与引用列表合并生效', '直通=零安全事件']) {
    assert.ok(!stage0Block.includes(jargon), `stage0 向导词条不得再出现「${jargon}」`)
  }
  assert.doesNotMatch(policies, /trustDetectionLegacyNote|detectionOnlyText/, '旧“仅记录检测”本地话术必须退役')
})
