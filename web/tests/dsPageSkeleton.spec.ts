import { test } from 'node:test'
import assert from 'node:assert/strict'
import { compileTemplate, parse as parseSfc } from '@vue/compiler-sfc'
import type { ElementNode, RootNode, TemplateChildNode } from '@vue/compiler-core'
import { code, cssDeclarations, source, webFiles } from './_helpers.ts'

// 页面骨架与卡片守卫（设计规范 §27）。
//
// 条款 → 断言映射（§5.5 要求守卫内维护，未映射视为未落地）：
//   DS-P-1 视图根唯一且 .page     → test 1（模板 AST 顶层根 + 视图登记表）
//   DS-P-2 页头一律 PageHeader    → test 2（手写 page-header 结构 = 0；整页必须含 <PageHeader>）
//   DS-P-3 max-width 只在 .page   → test 3（1500px 计数 + 来源白名单）
//   DS-P-4 纵向节奏只由令牌       → test 5（.page/.page-stack gap = var(--page-gap)；mb-5 归零）
//   DS-P-7 页签内多区块 .page-stack → test 1（子卡视图根允许 .page-stack）
//   DS-C-1 卡头唯一 SectionCard   → test 4（旧类名/旧卡头结构 = 0；.ds-card-* 只在 SectionCard.vue）
//   DS-C-2/3/5 卡片基线/尺寸      → test 4（main.css .ds-card 单源 + 卡头 48/14·600/16 令牌化）

/** 整页视图：顶层根必须 <div class="page">，且必须有 PageHeader。 */
const PAGE_VIEWS = [
  'src/views/AuditLog.vue',
  'src/views/CaddyConfig.vue',
  'src/views/Dashboard.vue',
  'src/views/Keys.vue',
  'src/views/Rules.vue',
  'src/views/Settings.vue',
  'src/views/Users.vue',
  'src/views/notifications/NotificationCenter.vue',
  'src/views/security/SecurityBlockPages.vue',
  'src/views/security/SecurityEvents.vue',
  'src/views/security/SecurityOverview.vue',
  'src/views/security/SecurityPolicies.vue',
  'src/views/security/SecurityRules.vue',
  'src/views/security/SecurityScenarios.vue',
]

/**
 * 整页视图但页头由布局层承担（无 PageHeader）：任务监控页的标题/入口在
 * 顶栏面包屑与页内筛选条，B1 不新增视觉元素（方案 §6 B1 文件清单未含本页）。
 * 它是 Settings 页签的子页，`.page` 根由 Settings.vue 提供（§27.32 DS-P-8 复核：
 * 子页不得再包一层 .page，否则叠两份 padding/max-width）。
 */
const HEADERLESS_PAGES: string[] = []

/** 页签内多区块子视图：根必须是 .page-stack（区块间距与 .page 同源，DS-P-7）。 */
const STACK_VIEWS = [
  'src/views/settings/TaskMonitor.vue',
  'src/views/notifications/ChannelCards.vue',
  'src/views/settings/AccessStatsCards.vue',
  'src/views/notifications/SystemCredentials.vue',
  'src/views/settings/BasicSettings.vue',
  'src/views/settings/ClusterSettings.vue',
  'src/views/settings/FreeCertificates.vue',
]

/** 单卡子视图：根必须是 SectionCard（卡头唯一形态）。 */
const SINGLE_CARD_VIEWS = [
  'src/views/notifications/DeliveryLog.vue',
  'src/views/settings/CaddyGlobalSettings.vue',
  'src/views/settings/McpSessionsCard.vue',
  'src/views/settings/cluster/ClusterMasterPanel.vue',
  'src/views/settings/cluster/ClusterModeCard.vue',
  'src/views/settings/cluster/ClusterSlavePanel.vue',
  'src/views/settings/cluster/ClusterStatusCard.vue',
]

// 行内动作组件（表格单元格里的 IP 处置：根是 <span class="ip-cell">，无布局壳语义），
// 不参与根容器约束。
const UNCONSTRAINED_VIEWS: Record<string, true> = {
  'src/views/security/IPLocationAction.vue': true,
}

// 非整页视图：登录（独立认证壳）、暗色大屏（独立暗色域）、异步错误页（独立壳）
// 与 settings/* 子卡（被 Settings 页签承载，根是区块栈或单卡）。
/**
 * 顶层弹框（el-dialog / el-drawer / 以 Dialog|Drawer 结尾的自有壳组件）teleport 到
 * body，不参与页面栅格——允许与根容器同层出现。
 */
const isTeleportedRoot = (tag: string): boolean => /(?:^el-)?(?:dialog|drawer)$/.test(tag) || /(?:dialog|drawer)$/i.test(tag)

const NON_PAGE_VIEWS: Record<string, true> = {
  // 场景设置弹框内嵌的固定名单条目编辑器子组件，不持独立页面根。
  'src/views/security/scenarios/ScenarioIpListEditor.vue': true,
  // 规则库表格与更新弹框是 SecurityRules 卡片内的子组件，不另持页面根。
  'src/views/SecurityRuleSets.vue': true,
  // 任务监控是 Settings 页签的子页：`.page` 根由 Settings.vue 提供，自身只能是 .page-stack。
  'src/views/settings/TaskMonitor.vue': true,
  'src/views/Login.vue': true,
  'src/views/security/ThreatScreen.vue': true,
  'src/views/AsyncPageError.vue': true,
  'src/views/security/IPLocationAction.vue': true,
  'src/views/security/SecurityTestDialog.vue': true,
  'src/views/notifications/ChannelCards.vue': true,
  'src/views/notifications/DeliveryLog.vue': true,
  'src/views/notifications/SystemCredentials.vue': true,
  'src/views/settings/AccessStatsCards.vue': true,
  'src/views/settings/BasicSettings.vue': true,
  'src/views/settings/CaddyGlobalSettings.vue': true,
  'src/views/settings/CertJobs.vue': true,
  'src/views/settings/ClusterSettings.vue': true,
  'src/views/settings/FreeCertificates.vue': true,
  'src/views/settings/McpSessionsCard.vue': true,
  'src/views/settings/OIDCSettings.vue': true,
  'src/views/settings/cluster/ClusterMasterPanel.vue': true,
  'src/views/settings/cluster/ClusterModeCard.vue': true,
  'src/views/settings/cluster/ClusterNodeConfigDialog.vue': true,
  'src/views/settings/cluster/ClusterSlavePanel.vue': true,
  'src/views/settings/cluster/ClusterStatusCard.vue': true,
  // 场景防护页的子组件：卡网格/弹框/站点表由页面承载，不另持页面根。
  'src/views/security/scenarios/ScenarioCard.vue': true,
  'src/views/security/scenarios/ScenarioRulesDialog.vue': true,
  'src/views/security/scenarios/ScenarioRulePacksDialog.vue': true,
  'src/views/security/scenarios/ScenarioSiteConfigDialog.vue': true,
  'src/views/security/scenarios/ScenarioSettingsDialog.vue': true,
  'src/views/security/scenarios/ScenarioApplyDialog.vue': true,
  'src/views/security/scenarios/ScenarioSitesTable.vue': true,
  'src/views/security/scenarios/ScenarioSiteBindingDialog.vue': true,
}

/**
 * SFC 模板 AST（Vue 官方编译器解析：属性值里的 `<`/`>`、自闭合组件、注释都按
 * 语义处理）。手写扫描器在 `Pick<RuleFlowUpstream, 'host' | 'port'>` 这类泛型实参
 * 上会错位——曾把 el-select 的 #header 弹层误判成 el-card 卡头。
 */
const templateAst = (file: string): RootNode => {
  const { descriptor } = parseSfc(source(file), { filename: file })
  assert.ok(descriptor.template, `${file} 缺 <template>`)
  const { ast, errors } = compileTemplate({ source: descriptor.template.content, filename: file, id: 'ds-guard' })
  assert.deepEqual(
    errors.map((e) => (typeof e === 'string' ? e : e.message)),
    [],
    `${file} 模板无法编译`,
  )
  assert.ok(ast, `${file} 模板 AST 缺失`)
  return ast
}

const isElement = (node: TemplateChildNode): node is ElementNode => node.type === 1

/** 结构性节点（v-if 分支 / v-for 子块）的子节点——根元素判定与遍历都要穿透。 */
const structuralChildren = (node: TemplateChildNode | undefined): readonly TemplateChildNode[] => {
  if (!node) return []
  if (node.type === 9) return node.branches.flatMap((branch) => branch.children)
  if (node.type === 11) return node.children
  return []
}

/** 模板顶层元素（穿透 v-if/v-else 与 v-for：Settings.vue 双根即 v-if/v-else）。 */
const topLevelElements = (nodes: readonly TemplateChildNode[]): ElementNode[] =>
  nodes.flatMap((node) => (isElement(node) ? [node] : topLevelElements(structuralChildren(node))))

const elementAttr = (node: ElementNode, name: string): string | null => {
  for (const prop of node.props) {
    if (prop.type === 6 && prop.name === name) return (prop.value?.content ?? '') as string
  }
  return null
}

/** el-card 卡头插槽判定：#header / v-slot:header 编译为 prop.type=7（指令）、name='slot'、arg='header'，
 * 旧式静态 slot="header"（写在 <template> 或直接子元素上）按静态属性识别。 */
const cardHasHeaderSlot = (card: ElementNode): boolean =>
  card.children.some(
    (child) =>
      isElement(child) &&
      ((child.tag === 'template' &&
        child.props.some(
          (p) => p.type === 7 && p.name === 'slot' && p.arg?.type === 4 && p.arg.content === 'header',
        )) ||
        elementAttr(child, 'slot') === 'header'),
  )

/** 深度优先遍历元素节点（穿透 v-if/v-else/v-for 结构节点）。 */
const walkElements = (nodes: readonly TemplateChildNode[], visit: (node: ElementNode) => void): void => {
  for (const node of nodes) {
    if (isElement(node)) {
      visit(node)
      walkElements(node.children, visit)
    } else walkElements(structuralChildren(node), visit)
  }
}

test('DS-P-1 页面根容器唯一：整页视图顶层根必须是 .page；子卡视图 .page-stack/单卡', () => {
  // 页根委托：分支页（Settings 的 API 接入页签）直接渲染自带 .page 的整页组件，
  // 不得再包一层 .page（双层 gap/max-width 使页头与其它一级页不一致）。
  // 委托目标必须是已登记的整页视图，集合本身被断言（不能随手加）。
  const PAGE_COMPONENT_ROOTS: Record<string, string> = { APIKeys: 'src/views/Keys.vue' }
  for (const target of Object.values(PAGE_COMPONENT_ROOTS)) {
    assert.ok(PAGE_VIEWS.includes(target), `页根委托目标 ${target} 必须已登记为整页视图`)
  }
  for (const file of [...PAGE_VIEWS, ...HEADERLESS_PAGES]) {
    const roots = topLevelElements(templateAst(file).children)
    const pageRoots = roots.filter((root) => root.tag === 'div' && /(^|\s)page(\s|$)/.test(elementAttr(root, 'class') ?? ''))
    assert.ok(pageRoots.length >= 1, `${file} 必须有 <div class="page"> 根容器`)
    for (const root of roots) {
      if (pageRoots.includes(root)) continue
      if (PAGE_COMPONENT_ROOTS[root.tag] !== undefined) continue
      assert.ok(isTeleportedRoot(root.tag.toLowerCase()), `${file} 顶层多余根 <${root.tag}>（只允许 .page 与 el-dialog/el-drawer）`)
    }
  }
  const allViews = webFiles('src/views', ['.vue'])
  for (const file of allViews) {
    if (PAGE_VIEWS.includes(file) || HEADERLESS_PAGES.includes(file) || NON_PAGE_VIEWS[file] === true || UNCONSTRAINED_VIEWS[file] === true) continue
    assert.fail(`新增视图未登记守卫：${file}（整页进 PAGE_VIEWS/HEADERLESS_PAGES，子卡进 NON_PAGE_VIEWS）`)
  }
  // 页签内多区块：.page-stack 单源（丢类 = 区块贴合，间距失去 token 来源）
  for (const file of STACK_VIEWS) {
    const pageRoots = topLevelElements(templateAst(file).children).filter(
      (root) => root.tag.toLowerCase() === 'div' && /(^|\s)page-stack(\s|$)/.test(elementAttr(root, 'class') ?? ''),
    )
    assert.equal(pageRoots.length, 1, `${file} 子视图根必须是唯一的 <div class="page-stack">`)
  }
  for (const file of SINGLE_CARD_VIEWS) {
    const roots = topLevelElements(templateAst(file).children).filter((root) => !isTeleportedRoot(root.tag.toLowerCase()))
    assert.ok(roots.length >= 1, `${file} 单卡子视图必须有布局根`)
    // v-if/v-else 双分支允许同层多根（ClusterMasterPanel 主/从两态），但每根都必须是 SectionCard
    for (const root of roots) {
      assert.equal(root.tag.toLowerCase(), 'sectioncard', `${file} 单卡子视图的布局根只能是 SectionCard（实际 <${root.tag}>）`)
    }
  }

  // 纯卡片/子视图（settings 子卡、通知页签组件、登录壳、暗色大屏）按白名单豁免：
  // 它们的根由所属页面或独立壳决定（§4.1 DS-P-1 白名单），不参与根容器断言。
  for (const file of Object.keys(NON_PAGE_VIEWS)) {
    assert.ok(webFiles('src/views', ['.vue']).includes(file), `白名单条目指向不存在的视图：${file}`)
  }
})

test('DS-P-2 页头唯一形态：手写 page-header 结构归零，整页必须用 PageHeader', () => {
  const offenders: string[] = []
  for (const file of webFiles('src', ['.vue'])) {
    const body = code(file)
    if (/class="page-header"/.test(body)) offenders.push(`${file}: class="page-header"`)
    if (/class="(?:page-title|page-desc|header-left)"/.test(body)) offenders.push(`${file}: 手写页头子元素类`)
  }
  assert.deepEqual(offenders, [], '手写页头结构已废止（设计规范 §27 / DS-P-2：一律 components/common/PageHeader.vue）')
  for (const file of PAGE_VIEWS) {
    let found = false
    walkElements(templateAst(file).children, (node) => {
      if (node.tag === 'PageHeader') found = true
    })
    assert.ok(found, `${file} 页头必须使用 PageHeader`)
  }
  // 页面内不得再写页头纵向 margin（间距归 .page gap）；页面级按钮 32（不写 small）
  for (const file of PAGE_VIEWS) {
    const body = code(file)
    assert.doesNotMatch(body, /class="ds-page-head"/, `${file} 不得手写 ds-page-head（页头组件单源）`)
  }
})

test('DS-P-3 内容最大宽唯一来源：1500px 只允许 main.css 令牌（+已登记的媒体查询）', () => {
  const hits: string[] = []
  for (const file of webFiles('src', ['.vue', '.css', '.ts'])) {
    for (const m of code(file).matchAll(/1500px/g)) hits.push(`${file}@${m.index}`)
  }
  // 唯一保留：main.css 的 --page-max；SecurityOverview 的 1500 媒体查询属 B4
  // 响应式批（§6 B4 列入），此处登记为待清零项——删除该媒体查询即强制复检。
  const unexpected = hits.filter((hit) => {
    const [file] = hit.split('@')
    return file !== 'src/styles/main.css' && file !== 'src/views/security/SecurityOverview.vue'
  })
  assert.deepEqual(unexpected, [], '1500px 只允许 --page-max（内容最大宽单源）')
  assert.match(source('src/styles/main.css'), /--page-max:\s*1500px;/, '--page-max 必须是 1500px')
  assert.match(code('src/views/security/SecurityOverview.vue'), /@media \(max-width: 1500px\)/, 'SecurityOverview 的 1500 媒体查询仍登记（B4 合并）')
})

test('DS-C-1/C-2/C-3/C-5 卡片唯一形态：旧卡头定义归零，SectionCard 单源承载', () => {
  const legacy: string[] = []
  for (const file of webFiles('src', ['.vue', '.css'])) {
    const body = code(file)
    if (/\.card-header\s*[,\{:]/.test(body)) legacy.push(`${file}: .card-header`)
    if (/\.card-title\s*[,\{:]/.test(body)) legacy.push(`${file}: .card-title`)
    if (/\.title-icon\s*[,\{:]/.test(body)) legacy.push(`${file}: .title-icon`)
    if (/class="(?:card-header|card-title|title-icon)"/.test(body)) legacy.push(`${file}: 旧卡头类在模板`)
    if (/\blist-card\b|\bsettings-card\b/.test(body)) legacy.push(`${file}: 零定义类 list-card/settings-card`)
  }
  assert.deepEqual(legacy, [], '旧卡头类名与零定义类必须清零（卡头唯一形态 SectionCard）')

  // 合成样本自检（正控 + 反控）：证明卡头插槽谓词非恒假，且不误伤无卡头 el-card 或其它组件的 #header。
  const syntheticHasHeader = (tpl: string): boolean => {
    const { ast, errors } = compileTemplate({ source: tpl, filename: 'synthetic-card.vue', id: 'ds-guard-selftest' })
    assert.deepEqual(errors, [], `合成样本模板编译失败：${tpl}`)
    assert.ok(ast, '合成样本模板 AST 缺失')
    let found = false
    walkElements(ast.children, (node) => {
      if (node.tag === 'el-card' && cardHasHeaderSlot(node)) found = true
    })
    return found
  }
  assert.equal(syntheticHasHeader('<el-card class="ds-card"><template #header>rogue</template></el-card>'), true, '正控：#header 插槽必须被识别为自写卡头')
  assert.equal(syntheticHasHeader('<el-card><template v-slot:header>rogue</template></el-card>'), true, '正控：v-slot:header 插槽必须被识别为自写卡头')
  assert.equal(syntheticHasHeader('<el-card><template slot="header">rogue</template></el-card>'), true, '正控：<template slot="header"> 必须被识别为自写卡头')
  assert.equal(syntheticHasHeader('<el-card><div slot="header">rogue</div></el-card>'), true, '正控：子元素 slot="header" 必须被识别为自写卡头')
  assert.equal(syntheticHasHeader('<el-card class="ds-card"><template #default>body</template></el-card>'), false, '反控：无卡头 el-card 不得误报')
  assert.equal(syntheticHasHeader('<el-card class="ds-card"><div>body</div></el-card>'), false, '反控：纯默认插槽 el-card 不得误报')
  assert.equal(syntheticHasHeader('<el-select><template #header>filter</template></el-select>'), false, '反控：el-select 的 #header 不得误判为 el-card 卡头')

  // 有卡头的 el-card 只能出现在 SectionCard 内部（组件自身实现）
  const cardHeads: string[] = []
  for (const file of webFiles('src', ['.vue'])) {
    if (file === 'src/components/common/SectionCard.vue') continue
    walkElements(templateAst(file).children, (node) => {
      if (node.tag !== 'el-card') return
      if (cardHasHeaderSlot(node)) cardHeads.push(file)
    })
  }
  assert.deepEqual([...new Set(cardHeads)], [], '卡片自写卡头已废止（用 SectionCard 的 title/#icon/#actions）')

  // .ds-card-* 定义只在 SectionCard.vue（唯一声明处）
  const stray: string[] = []
  for (const file of webFiles('src', ['.vue', '.css'])) {
    if (file === 'src/components/common/SectionCard.vue') continue
    if (/\.ds-card-(?:head|title|icon|actions|sub)\s*[,{]/.test(code(file))) stray.push(file)
  }
  assert.deepEqual(stray, [], '.ds-card-head/-title/-icon/-actions 只允许在 SectionCard.vue 定义')

  // 卡头尺寸契约（令牌化）：48 高、标题 14/600、图标 16
  const cardSrc = code('src/components/common/SectionCard.vue')
  assert.match(cardSrc, /\.ds-card :deep\(\.el-card__header\) \{[\s\S]*?min-height: 48px;/, '卡头高 48')
  assert.match(cardSrc, /font-size: var\(--fs-base\);/, '卡头标题 14px（--fs-base）')
  assert.match(cardSrc, /font-weight: 600;/, '卡头标题 600')
  assert.match(cardSrc, /font-size: var\(--fs-heading\);/, '卡头图标 16px（--fs-heading）')
  // 卡片基线单源：main.css .ds-card（直角 + --border + --shadow-card + --card-pad）
  const css = source('src/styles/main.css')
  assert.equal(cssDeclarations(css, '.ds-card').get('border'), '1px solid var(--border)', '卡片边框 1px --border')
  assert.equal(cssDeclarations(css, '.ds-card').get('box-shadow'), 'var(--shadow-card)', '卡片阴影恒 always（--shadow-card）')
  assert.equal(cssDeclarations(css, '.ds-card').get('border-radius'), '0', '卡片直角')
  assert.equal(cssDeclarations(css, '.ds-card > .el-card__body').get('padding'), 'var(--card-pad)', '正文留白 --card-pad')

  // 无卡头的卡片也必须挂 .ds-card（否则丢基线边框/阴影/留白）
  // Login 登录卡是独立认证壳（自有 login-card 形态），不参与页面卡片基线
  const CARD_BASELINE_EXEMPT: Record<string, true> = { 'src/views/Login.vue': true }
  const bareCards: string[] = []
  for (const file of webFiles('src/views', ['.vue'])) {
    if (CARD_BASELINE_EXEMPT[file] === true) continue
    walkElements(templateAst(file).children, (node) => {
      if (node.tag !== 'el-card') return
      if (!/(^|\s)ds-card(\s|$)/.test(elementAttr(node, 'class') ?? '')) bareCards.push(file)
    })
  }
  assert.deepEqual([...new Set(bareCards)], [], '视图里的 el-card 必须挂 ds-card（卡片基线单源）或改用 SectionCard')
})

test('DS-P-4 间距只走令牌：.page/.page-stack gap = --page-gap，mb-5 工具类归零', () => {
  const css = source('src/styles/main.css')
  assert.equal(cssDeclarations(css, '.page').get('gap'), 'var(--page-gap)', '.page 区块间距走 token')
  assert.equal(cssDeclarations(css, '.page-stack').get('gap'), 'var(--page-gap)', '页签内多区块同源')
  assert.equal(cssDeclarations(css, '.page').get('max-width'), 'var(--page-max)', '内容最大宽走 token')
  assert.match(css, /--page-gap:\s*20px;/, '--page-gap = 20px（现状 dominant）')
  assert.doesNotMatch(css, /\.mb-5\s*\{/, '.mb-5 工具类已废止（间距归 .page gap）')
  const offenders: string[] = []
  for (const file of webFiles('src', ['.vue'])) {
    // 只看模板段（切到根模板的闭合标签；`split('</template>')[0]` 会被插槽模板的
    // 闭合标签提前截断，断言区间缩水 → 假绿）。脚本里的邮件 HTML 模板字符串
    //（style="margin:0 0 16px"）不属页面节奏。
    const full = code(file)
    const body = full.slice(0, full.lastIndexOf('</template>'))
    if (/\bmb-5\b/.test(body)) offenders.push(`${file}: mb-5`)
    // 页面/卡片纵向间距禁止 px 字面量（只允许 var(--...) 与 0）
    for (const m of body.matchAll(/style="[^"]*?margin-(?:top|bottom):\s*([^;"]+)/g)) {
      if (/\d+px/.test(m[1] as string)) offenders.push(`${file}: margin=${m[1]}`)
    }
  }
  assert.deepEqual(offenders, [], '页面/卡片间距只允许令牌（--page-gap/--sp-*/--form-*），不得写 px 字面量')
})
