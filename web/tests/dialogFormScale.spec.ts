// 弹框与表单尺度守卫（web/DESIGN_SPEC.md §26；用户 2026-11-25 裁定「弹框宽度根据
// 弹框内容、样式、布局决定」等四项原则，具体数值由主审定在 §26）。
//
// 四道守卫，都是「基线钉」——当前数量必须恰好等于基线：变多 = 新增违规；变少 =
// 基线过松，请在同一提交里把基线调低。存量随界面统一分批改掉。
//
//   U1 弹框宽度：按内容取值，写法只认 min(<像素宽>px, 94vw) 或 fit-content（2026-12-26 用户裁定：
//      宽度不设固定标准，§26-1 的档位表只作参考）。
//   U2 分区标题：分隔线式标题（<el-divider class="section-divider">）废止，改用
//      DialogSectionHeader。
//   U3 直角：样式里白名单外的非零圆角选择器。白名单 = 规范 §26-10 的四个语义图形
//      + 真正的圆点 / 头像 / 加载圈 + 键盘焦点环 + 滚动条滑块。
//   U4 页脚顺序：「取消」等非主操作按钮不得排在主操作（primary）右边。
//
// 运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, openTags, webFiles } from './_helpers.ts'

// 宽度按内容取值（2026-12-26 用户裁定：弹框宽度不设固定标准），只钉写法：min(<像素宽>, 94vw)——
// 窄屏上限不能丢；fit-content 是 §27.31 新增的合法写法（任务详情按内容收缩）。
const CANONICAL_DIALOG_WIDTH = /^(?:min\(\d+px, 94vw\)|fit-content)$/

/** 弹框开标签里不合规的宽度写法。 */
const nonCanonicalDialogWidths = (tag: string): string[] => {
  const match = /\swidth="([^"]*)"/.exec(tag)
  if (match && CANONICAL_DIALOG_WIDTH.test(match[1]!)) return []
  return [match ? match[1]! : '(未设 width)']
}

const SECTION_DIVIDER = /<el-divider\b[^>]*\bclass="[^"]*section-divider[^"]*"/g

// 圆角白名单：规范 §26-10 的四个语义图形；圆点 / 头像 / 加载圈；键盘焦点环；滚动条滑块。
const RADIUS_ALLOWLIST = [
  /^\.stat-icon$/,
  /^\.stat-item$/,
  /channel-type-icon/,
  /(?:^|[-_])(?:dot|avatar|spinner|circle)(?=$|[^a-z])/i,
  /:focus-visible$/,
  /scrollbar-thumb/,
  // 在线指示圆点（ThreatScreen 实时状态灯）
  /^\.live-chip i$/,
]

/** 一段 CSS 里的非零圆角（返回 `选择器 { 圆角 }`）；跳过白名单选择器。 */
const nonZeroRadii = (css: string): string[] => {
  const out: string[] = []
  for (const match of css.matchAll(/([^{}]+)\{([^{}]*)\}/g)) {
    const selector = match[1]!.trim().split('\n').pop()!.trim()
    if (!selector || RADIUS_ALLOWLIST.some((pattern) => pattern.test(selector))) continue
    for (const radius of match[2]!.match(/border-radius\s*:\s*([^;]+);/g) ?? []) {
      const value = radius.replace(/border-radius\s*:\s*/i, '').replace(/!important/, '').replace(/;$/, '').trim()
      if (value === '0') continue
      out.push(`${selector} { ${value} }`)
    }
  }
  return out
}

/** 页脚模板里排在主操作右侧的其它按钮。 */
const footerButtonsAfterPrimary = (footer: string): string[] => {
  const buttons = openTags(footer, 'el-button')
  const primaryAt = buttons.findIndex((tag) => /\stype="primary"/.test(tag))
  if (primaryAt < 0) return []
  return buttons.slice(primaryAt + 1).filter((tag) => !/\stype="primary"/.test(tag))
}

const vueFiles = (): string[] => webFiles('src', ['.vue'])

const collectDialogWidths = (): string[] => {
  const out: string[] = []
  for (const path of vueFiles()) {
    for (const tag of openTags(code(path), 'el-dialog')) {
      for (const width of nonCanonicalDialogWidths(tag)) out.push(`${path}: width="${width}"`)
    }
  }
  return out
}

const collectSectionDividers = (): string[] => {
  const out: string[] = []
  for (const path of vueFiles()) {
    const count = (code(path).match(SECTION_DIVIDER) ?? []).length
    if (count > 0) out.push(`${path} ×${count}`)
  }
  return out
}

const collectRadii = (): string[] => {
  const out: string[] = []
  for (const path of [...vueFiles(), 'src/styles/main.css']) {
    const text = code(path)
    const blocks = path.endsWith('.css') ? [text] : [...text.matchAll(/<style[^>]*>([\s\S]*?)<\/style>/g)].map((match) => match[1]!)
    for (const block of blocks) {
      for (const hit of nonZeroRadii(block)) out.push(`${path}: ${hit}`)
    }
  }
  return out
}

const collectFooters = (): string[] => {
  const out: string[] = []
  for (const path of vueFiles()) {
    for (const match of code(path).matchAll(/<template\s+#footer>([\s\S]*?)<\/template>/g)) {
      for (const tag of footerButtonsAfterPrimary(match[1]!)) out.push(`${path}: ${tag.replace(/\s+/g, ' ').slice(0, 90)}`)
    }
  }
  return out
}

// 当前存量（2026-11-25 基线）。修掉存量后把数字调低；调高即新增违规。
// 界面统一批次 1（设置类页面与弹框）已按 §26 整改：U1 55→36、U2 9→4、U3 36→30、
// U4 2 不变（余量全在设置面之外：密钥/规则/安全/通知/连接等页面）。
// 界面统一批次 2（通知与证书页面与弹框）再降：U1 36→34（模板弹框 960、通道弹框 760）、
// U3 30→29（通道 BETA 徽标直角）；U2 4、U4 2 不变（余量全在密钥/规则/安全/连接面）。
// 界面统一批次 3（规则与安全策略页面及向导）大降：U1 34→12（本批 22 个弹框全部落档）、
// U3 29→9（策略卡/徽标/图标块/锁清单面板/威胁屏 chip 直角）；U2 4 不变（余量 = Keys ×4）、
// U4 2 不变（余量 = 二次验证向导两个辅助按钮）。
// 界面统一批次 4（收尾：其余页面、行内表单、直角清零、遮罩层级）四条基线全部归零：
// U1 12→0（连接控制台 1200、密钥 5 个弹框与 2 个详情/成功框、用户辅助弹框 520、
// 仪表盘历史 960、个人资料 640 与其验码 520、MFA 向导 520、还原结果 640）；
// U2 4→0（密钥两处弹框各 2 处分隔线标题改 DialogSectionHeader）；U3 9→0（代码编辑器/
// 语法高亮/配置预览/接管徽标/还原结果 3 块/密钥代码块/可访问链接悬停底色改直角，
// 用户列表头像 6px→50% 归入 §26-10 头像白名单）；U4 2→0（MFA 向导页脚辅助动作前移）。
// 从此这四条是「零容忍钉」：任何新增违规都必须修，不再有存量余量。
const BASELINE_DIALOG_WIDTH = 0
const BASELINE_SECTION_DIVIDER = 0
const BASELINE_RADIUS = 0
const BASELINE_FOOTER_ORDER = 0

test('判别自检：弹框宽度按内容取值，只钉写法 min(像素宽, 94vw) 或 fit-content', () => {
  assert.deepEqual(nonCanonicalDialogWidths(`<el-dialog width="min(640px, 94vw)" top="6vh">`), [])
  assert.deepEqual(nonCanonicalDialogWidths(`<el-dialog width="min(800px, 94vw)">`), [])
  assert.deepEqual(nonCanonicalDialogWidths(`<el-dialog width="fit-content">`), [])
  assert.deepEqual(nonCanonicalDialogWidths(`<el-dialog width="min(620px, 92vw)">`), ['min(620px, 92vw)'])
  assert.deepEqual(nonCanonicalDialogWidths(`<el-dialog width="min(900px, 96vw)">`), ['min(900px, 96vw)'])
  assert.deepEqual(nonCanonicalDialogWidths(`<el-dialog width="800px">`), ['800px'])
  assert.deepEqual(nonCanonicalDialogWidths(`<el-dialog :model-value="visible">`), ['(未设 width)'])
})

test('判别自检：分隔线式分区标题、白名单外圆角、页脚顺序', () => {
  assert.equal(('<el-divider content-position="left" class="section-divider">权限</el-divider>'.match(SECTION_DIVIDER) ?? []).length, 1)
  assert.equal(('<DialogSectionHeader title="权限" />'.match(SECTION_DIVIDER) ?? []).length, 0)
  assert.deepEqual(
    nonZeroRadii('.strategy-card { border-radius: 8px; } .stat-icon { border-radius: 8px; } .tm-dot { border-radius: 50%; } .el-link:focus-visible { border-radius: 3px; } .box { border-radius: 0; } .card { padding: 4px; }'),
    ['.strategy-card { 8px }'],
  )
  assert.deepEqual(footerButtonsAfterPrimary(`<el-button>取消</el-button><el-button type="primary">保存</el-button>`), [])
  assert.deepEqual(footerButtonsAfterPrimary(`<el-button @click="test">测试连接</el-button><el-button>取消</el-button><el-button type="primary">保存</el-button>`), [])
  assert.deepEqual(
    footerButtonsAfterPrimary(`<el-button type="primary">保存</el-button><el-button>取消</el-button>`),
    ['<el-button>'],
  )
  assert.deepEqual(footerButtonsAfterPrimary(`<el-button type="primary">确定</el-button>`), [])
})

test('U1 弹框宽度：一律写作 min(像素宽, 94vw) 或 fit-content（基线钉）', () => {
  const offenders = collectDialogWidths()
  assert.equal(
    offenders.length,
    BASELINE_DIALOG_WIDTH,
    `宽度不合规的弹框现有 ${offenders.length} 个，基线 ${BASELINE_DIALOG_WIDTH} 个。变多了=新增违规：宽度写作 min(<像素宽>px, 94vw) 或 fit-content；` +
      `变少了=请把基线调到 ${offenders.length}。清单：\n${offenders.join('\n')}`,
  )
})

test('U2 分区标题：分隔线式标题只减不增（基线钉）', () => {
  const offenders = collectSectionDividers()
  const count = offenders.reduce((sum, line) => sum + Number(/×(\d+)$/.exec(line)![1]), 0)
  assert.equal(
    count,
    BASELINE_SECTION_DIVIDER,
    `分隔线式分区标题现有 ${count} 处，基线 ${BASELINE_SECTION_DIVIDER} 处。变多了=新增违规：分区标题请用 DialogSectionHeader；` +
      `变少了=请把基线调到 ${count}。清单：\n${offenders.join('\n')}`,
  )
})

test('U3 直角：白名单外的非零圆角只减不增（基线钉）', () => {
  const offenders = collectRadii()
  assert.equal(
    offenders.length,
    BASELINE_RADIUS,
    `白名单外的非零圆角现有 ${offenders.length} 处，基线 ${BASELINE_RADIUS} 处。变多了=新增违规：容器一律直角（§26-10）；` +
      `变少了=请把基线调到 ${offenders.length}。清单：\n${offenders.join('\n')}`,
  )
})

test('U4 页脚顺序：非主操作不得排在主操作右侧（基线钉）', () => {
  const offenders = collectFooters()
  assert.equal(
    offenders.length,
    BASELINE_FOOTER_ORDER,
    `排在主操作右侧的其它按钮现有 ${offenders.length} 个，基线 ${BASELINE_FOOTER_ORDER} 个。变多了=新增违规：页脚右侧「取消 + 主操作」；` +
      `变少了=请把基线调到 ${offenders.length}。清单：\n${offenders.join('\n')}`,
  )
})
