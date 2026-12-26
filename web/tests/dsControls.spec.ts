// 按钮与控件守卫（设计规范 §27 / 设计系统 v1.1 §2.2、§2.3、§2.7，B2/B3 批）。
//
// 条款 → 断言映射：
//   DS-BT-1/2 位置→尺寸矩阵            → test 1（每个 el-button 必须显式 size；行内组 small）
//   DS-BT-3 文字按钮只用 link           → test 2（text 属性 = 0；text→link 已迁移）
//   DS-BT-4 组件不写按钮高度            → test 5（组件样式的 .el-button 高度不得写字面 px）
//   DS-BT-9 原生 <button> 仅白名单      → test 3（按文件登记 + 计数不增长）
//   DS-BT-10 size="large" 三处白名单    → test 4（Login / MfaBindingWizard / RestoreResultDialog）
//   DS-IC-1 图标尺寸三档、禁 size 属性  → test 6（<el-icon :size=> = 0；改 CSS 令牌）
//   DS-IC-4 纯图标按钮 → IconButton     → test 7（circle = 0；IconButton 契约 + label 必填）
//   DS-NT-5 tooltip 延迟 200 唯一       → test 8
//   DS-NT-6 tooltip 宽度 360 / 420      → test 8（popper-style 只允许 420）
//   DS-NT-7 警示条四型唯一 el-alert     → test 9（type ∈ 4 值；closable=true = 0）
//
// 运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, source, webFiles } from './_helpers.ts'

const VUE = webFiles('src', ['.vue'])
const openTagOf = (text: string, tag: string): string[] =>
  [...text.matchAll(new RegExp(`<${tag}(?=[\\s/>])(?:[^>"']|"[^"]*"|'[^']*')*>`, 'g'))].map((m) => m[0])

/** 原生 <button> 白名单：文件 → 允许数量（能力不匹配/自绘控件，逐条给理由）。
 *  - ThreatScreen 12：暗色大屏窗口/统计页签/筛选 chip（暗色域非 EP 主题）；
 *  - ConnectionsDialog 3：连接详情分页箭头（日历箭头同族）；
 *  - LanguageSwitcher 1：语言切换触发器（下拉触发器）；
 *  - SecurityRules 2：预设折叠头（aria-expanded 折叠头）；
 *  - Login 1：OIDC 登录按钮（第三方品牌按钮形态）；
 *  - NotificationCenter 2：事件/通道选择触发器（自绘 select 触发器，浮层定位依赖原生盒）；
 *  - RuleFlowDialog 1：流量路径卡片节点（可选卡片，非按钮语义）；
 *  - SecurityEvents 1：封禁预设卡片（可选卡片）；
 *  - BasicSettings 2：导出/自动备份分区 chip（多选 chip，非提交按钮）；
 *  - RestoreFlowDialog 1：共享还原文档分类 chip（多选 chip，非提交按钮）；
 *  - SecurityPolicies 1：关联规则计数 chip（可点击数字，非按钮语义）。 */
const NATIVE_BUTTON_WHITELIST: Record<string, number> = {
  'src/views/security/ThreatScreen.vue': 12,
  'src/components/ConnectionsDialog.vue': 3,
  'src/components/LanguageSwitcher.vue': 1,
  'src/views/security/SecurityRules.vue': 2,
  'src/views/Login.vue': 1,
  'src/views/notifications/NotificationCenter.vue': 2,
  'src/components/RuleFlowDialog.vue': 1,
  'src/views/security/SecurityEvents.vue': 1,
  'src/views/settings/BasicSettings.vue': 1,
  'src/components/settings/BackupPlanForm.vue': 1,
  'src/components/settings/RestoreFlowDialog.vue': 1,
  'src/views/security/SecurityPolicies.vue': 1,
  // 场景强度弹框 1：档位卡片 v-for 渲染五张（可选卡片，非按钮语义，同 SecurityEvents 封禁预设卡片）。
  'src/views/security/scenarios/ScenarioStrengthDialog.vue': 1,
}

/** size="large" 白名单（DS-BT-10）：登录、MFA 绑定向导、恢复结果弹框。 */
const LARGE_SIZE_WHITELIST: Record<string, true> = {
  'src/views/Login.vue': true,
  'src/components/MfaBindingWizard.vue': true,
  'src/components/settings/RestoreResultDialog.vue': true,
}

test('DS-BT-1：每个 el-button 必须显式 size（禁「默认尺寸靠猜」）', () => {
  const missing: string[] = []
  // IconButton 内部的 el-button 尺寸由组件固定 28（--icon-btn），不参与按钮矩阵。
  const INTERNAL: Record<string, true> = { 'src/components/common/IconButton.vue': true }
  for (const f of VUE.filter((name) => !INTERNAL[name])) {
    for (const tag of openTagOf(code(f), 'el-button')) {
      if (!/\ssize\s*=/.test(tag) && !/\s:size\s*=/.test(tag)) missing.push(`${f}: ${tag.slice(0, 80)}`)
    }
  }
  assert.deepEqual(missing, [], `按钮必须显式 size（位置→尺寸矩阵）：\n${missing.slice(0, 20).join('\n')}`)
  // 判别自测：同一判据能识别合成违规。
  assert.equal(/\ssize\s*=/.test('<el-button type="primary">x</el-button>'.slice(0, 30)), false)
})

test('DS-BT-3：text 按钮废止（text = 0，link 承接）', () => {
  const bad: string[] = []
  for (const f of VUE) {
    for (const tag of openTagOf(code(f), 'el-button')) {
      if (/\stext(\s|>|=)/.test(tag)) bad.push(`${f}: ${tag.slice(0, 80)}`)
    }
  }
  assert.deepEqual(bad, [], `text 属性已废止，改用 link：\n${bad.join('\n')}`)
})

test('DS-BT-9：原生 <button> 只在登记白名单内，且数量不增长', () => {
  const actual: Record<string, number> = {}
  for (const f of VUE) {
    const count = (code(f).match(/<button(?=[\s>])/g) ?? []).length
    if (count) actual[f] = count
  }
  assert.deepEqual(actual, NATIVE_BUTTON_WHITELIST, '原生 button 白名单漂移：新增即需登记理由，迁移完成的从表里删除')
})

test('DS-BT-10：size="large" 只在三处白名单文件', () => {
  const bad = VUE.filter((f) => code(f).includes('size="large"') && !LARGE_SIZE_WHITELIST[f])
  assert.deepEqual(bad, [], `size="large" 只允许 Login / MfaBindingWizard / RestoreResultDialog：${bad.join(', ')}`)
})

/** 从一个 <div …> 起始下标取到配对的 </div>（按 <div / </div> 深度配对）。 */
const divBlockOf = (text: string, start: number): string => {
  let depth = 0
  const tags = /<div\b|<\/div>/g
  tags.lastIndex = start
  for (let match = tags.exec(text); match; match = tags.exec(text)) {
    depth += match[0] === '</div>' ? -1 : 1
    if (depth === 0) return text.slice(start, tags.lastIndex)
  }
  return text.slice(start)
}

/** 操作行容器：class 含 actions 的 div，以及卡头 <template #actions> 插槽。 */
const actionRowBlocks = (src: string): string[] => {
  const blocks: string[] = []
  for (const match of src.matchAll(/<div class="[^"]*\b[a-z-]*actions\b[^"]*"[^>]*>/g)) blocks.push(divBlockOf(src, match.index ?? 0))
  for (const match of src.matchAll(/<template #actions(?:\s[^>]*)?>/g)) {
    const start = match.index ?? 0
    let depth = 0
    const tags = /<template\b|<\/template>/g
    tags.lastIndex = start
    for (let tag = tags.exec(src); tag; tag = tags.exec(src)) {
      depth += tag[0] === '</template>' ? -1 : 1
      if (depth === 0) { blocks.push(src.slice(start, tags.lastIndex)); break }
    }
  }
  return blocks
}

/** 行内「外包 div 的提示框」里的按钮数，与其余未包裹的按钮数。 */
const buttonsOfActionRow = (block: string): { wrapped: number; bare: number } => {
  const tooltips = [...block.matchAll(/<el-tooltip\b[\s\S]*?<\/el-tooltip>/g)].map((match) => match[0])
  const wrapped = tooltips.filter((tooltip) => /^<el-tooltip[^>]*>\s*<div\b/.test(tooltip))
    .reduce((total, tooltip) => total + (tooltip.match(/<el-button\b/g) ?? []).length, 0)
  const bare = (block.replace(/<el-tooltip\b[\s\S]*?<\/el-tooltip>/g, '').match(/<el-button\b/g) ?? []).length
  return { wrapped, bare }
}

test('DS-BT-11：同一操作行不混排「提示框包裹的按钮」与「未包裹的按钮」', () => {
  const mixed: string[] = []
  for (const f of VUE) {
    for (const block of actionRowBlocks(code(f))) {
      const { wrapped, bare } = buttonsOfActionRow(block)
      if (wrapped > 0 && bare > 0) mixed.push(`${f}: wrapped=${wrapped} bare=${bare}`)
    }
  }
  assert.deepEqual(mixed, [], `包裹容器带行盒富余高度，与未包裹的按钮同行即错位：整行都包或都不包\n${mixed.join('\n')}`)
  // 判别自测：混排被识别；整行一致不报；嵌套 div 不截断容器。
  const row = (inner: string): string => `<div class="x-actions">${inner}</div>`
  const tipped = (label: string): string => `<el-tooltip :show-after="200" :disabled="off"><div><el-button size="small">${label}</el-button></div></el-tooltip>`
  assert.deepEqual(buttonsOfActionRow(row(`${tipped('a')}<el-button size="small">b</el-button>`)), { wrapped: 1, bare: 1 })
  assert.deepEqual(buttonsOfActionRow(row(`${tipped('a')}${tipped('b')}`)), { wrapped: 2, bare: 0 })
  assert.deepEqual(buttonsOfActionRow(row(`<el-button size="small">a</el-button><el-button size="small">b</el-button>`)), { wrapped: 0, bare: 2 })
  assert.equal(actionRowBlocks(`${row(`${tipped('a')}${tipped('b')}`)}<el-button size="small">outside</el-button>`).length, 1)
  assert.equal(actionRowBlocks('<SectionCard><template #actions><el-button size="small">a</el-button><slot name="actions" /></template></SectionCard>').length, 1)
  assert.equal(
    divBlockOf('<div class="a-actions"><div><el-button size="small">x</el-button></div></div><el-button size="small">y</el-button>', 0),
    '<div class="a-actions"><div><el-button size="small">x</el-button></div></div>',
  )
})

test('DS-BT-4：组件样式不得给 .el-button 写死高度（矩阵由容器决定）', () => {
  const bad: string[] = []
  for (const f of VUE) {
    for (const m of code(f).matchAll(/\.el-button[^{}]*\{[^}]*height:\s*\d+px/g)) bad.push(`${f}: ${m[0].slice(0, 70).replace(/\s+/g, ' ')}`)
  }
  assert.deepEqual(bad, [], `按钮高度由容器/令牌决定，组件禁写字面 px：\n${bad.join('\n')}`)
})

test('DS-IC-1：图标尺寸走 CSS 三档，禁 <el-icon :size=>', () => {
  const bad = VUE.filter((f) => /<el-icon[^>]*\s:?size\s*=/.test(code(f)))
  assert.deepEqual(bad, [], `图标不再用 size 属性（16/20/24 由 --icon-* 令牌 + CSS 控制）：${bad.join(', ')}`)
})

test('DS-IC-4：纯图标按钮走 IconButton（circle = 0，label 必填）', () => {
  const circles = VUE.filter((f) => openTagOf(code(f), 'el-button').some((tag) => /\scircle(\s|>|=)/.test(tag)))
  assert.deepEqual(circles, [], `circle 按钮已废止，纯图标用 IconButton：${circles.join(', ')}`)
  const iconButton = source('src/components/common/IconButton.vue')
  assert.match(iconButton, /width:\s*var\(--icon-btn\)/)
  assert.match(iconButton, /height:\s*var\(--icon-btn\)/)
  assert.match(iconButton, /:aria-label="label"/)
  for (const f of VUE) {
    for (const tag of openTagOf(code(f), 'IconButton')) {
      assert.match(tag, /\s:?label=/, `${f}: IconButton 必须传 label（可访问名）`)
    }
  }
})

test('DS-NT-5/6：tooltip 延迟 200 唯一、宽度 360（仅错误详情 420）', () => {
  const badDelay: string[] = []
  const badWidth: string[] = []
  for (const f of VUE) {
    for (const tag of openTagOf(code(f), 'el-tooltip')) {
      const delay = /:show-after="([^"]*)"/.exec(tag) ?? /show-after="([^"]*)"/.exec(tag)
      if (!delay || delay[1].trim() !== '200') badDelay.push(`${f}: ${tag.slice(0, 90)}`)
      const width = /maxWidth:\s*'([^']*)'/.exec(tag)
      if (width && width[1] !== '420px') badWidth.push(`${f}: maxWidth ${width[1]}`)
    }
  }
  assert.deepEqual(badDelay, [], `tooltip 必须 :show-after="200"：\n${badDelay.slice(0, 12).join('\n')}`)
  assert.deepEqual(badWidth, [], `tooltip 宽度只允许全局 360（错误详情 420）：\n${badWidth.join('\n')}`)
  // 判别自测：延迟判据能识别 150。
  assert.equal((/:show-after="([^"]*)"/.exec('<el-tooltip :show-after="150">') ?? [])[1], '150')
})

test('DS-NT-7：警示条四型 el-alert 唯一实现', () => {
  const allowed: Record<string, true> = { error: true, warning: true, success: true, info: true }
  const bad: string[] = []
  const closableTrue: string[] = []
  for (const f of VUE) {
    for (const tag of openTagOf(code(f), 'el-alert')) {
      const type = /\s(:?)type="([^"]*)"/.exec(tag)
      if (type && type[1] !== ':' && !allowed[type[2]]) bad.push(`${f}: type="${type[2]}"`)
      if (/:closable="true"|closable="true"/.test(tag)) closableTrue.push(`${f}: ${tag.slice(0, 80)}`)
    }
  }
  assert.deepEqual(bad, [], `警示条 type 只有 error/warning/success/info：\n${bad.join('\n')}`)
  assert.deepEqual(closableTrue, [], `警示条不要可关闭（结果/状态需持续可见）：\n${closableTrue.join('\n')}`)
  assert.match(source('src/styles/main.css'), /\.error-banner\.el-alert\s*\{[\s\S]*?padding-top:\s*12px/)
})
