// 弹框正文工具行两槽契约钉（DS-TL-2 §27.38，2026-12-01 用户裁定）：
//   左槽 = 首子元素（上下文：自动刷新开关 / 存储条 / 等待中计数）吃掉剩余宽度，
//   其余控件靠右紧挨成一簇。space-between 在三子元素以上会把中间的控件（复制/暂停、
//   更新时间/重试）顶到正中——用户裁定「不应该居中」。
//   覆盖：main.css `.log-toolbar`（Caddy / 应用 / 规则配置日志弹框、任务监控日志）、
//   `SecurityOverview.vue` `.challenge-live-toolbar`（实时挑战）。
//   判别自检：把 justify-content 改回 space-between → 判据必红。
//
// 运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, cssDeclarations, openTags } from './_helpers.ts'

const mainCss = code('src/styles/main.css')
const overview = code('src/views/security/SecurityOverview.vue')

const isTwoSlot = (decls: Map<string, string>): boolean =>
  decls.get('justify-content') === 'flex-end' && decls.get('display') === 'flex' && /wrap/.test(decls.get('flex-wrap') ?? '')

test('main.css .log-toolbar 两槽：flex-end + 换行，首子元素吃剩余宽度', () => {
  const decls = cssDeclarations(mainCss, '.log-toolbar')
  assert.ok(isTwoSlot(decls), `.log-toolbar 声明=${JSON.stringify([...decls])}`)
  assert.equal(decls.get('gap'), '8px', '簇内间距 gap 8')
  assert.equal(cssDeclarations(mainCss, '.log-toolbar > :first-child').get('margin-right'), 'auto')
  // 判别自检
  assert.equal(isTwoSlot(cssDeclarations(mainCss.replace(/(\.log-toolbar \{[^}]*?)justify-content: flex-end;/, '$1justify-content: space-between;'), '.log-toolbar')), false)
})

test('实时挑战工具行两槽：计数左槽、刷新控件与范围页签靠右成簇，组间竖分隔线', () => {
  const toolbar = cssDeclarations(overview, '.challenge-live-toolbar')
  assert.ok(isTwoSlot(toolbar), `.challenge-live-toolbar 声明=${JSON.stringify([...toolbar])}`)
  assert.equal(cssDeclarations(overview, '.challenge-live-counter').get('margin-right'), 'auto', '等待中计数是左槽')
  // 模板：分隔线位于刷新控件组与范围页签之间
  const toolbarAt = overview.indexOf('class="challenge-live-toolbar"')
  assert.ok(toolbarAt > 0, '找不到 challenge-live-toolbar')
  const seg = overview.slice(toolbarAt, toolbarAt + 2000)
  const toolsAt = seg.indexOf('class="challenge-live-tools"')
  const dividerAt = seg.indexOf('class="challenge-live-divider"')
  const scopeAt = seg.indexOf('v-model="challengeLiveScope"')
  assert.ok(toolsAt > 0 && dividerAt > toolsAt && scopeAt > dividerAt, `顺序 tools(${toolsAt}) < divider(${dividerAt}) < scope(${scopeAt})`)
  assert.ok(openTags(seg, 'span').some((t) => t.includes('class="challenge-live-divider"') && t.includes('aria-hidden="true"')), '分隔线对辅助技术隐藏')
  const divider = cssDeclarations(overview, '.challenge-live-divider')
  assert.equal(divider.get('width'), '1px')
  assert.equal(divider.get('height'), '14px')
  // 判别自检
  assert.equal(isTwoSlot(cssDeclarations(overview.replace('.challenge-live-toolbar { display: flex; align-items: center; justify-content: flex-end;', '.challenge-live-toolbar { display: flex; align-items: center; justify-content: space-between;'), '.challenge-live-toolbar')), false)
})

test('左槽吃剩余宽度由 main.css 两槽规则单源提供（任务监控日志不再内联 margin-right）', () => {
  const taskMonitor = code('src/views/settings/TaskMonitor.vue')
  const toolbarAt = taskMonitor.indexOf('<div class="log-toolbar">')
  const seg = taskMonitor.slice(toolbarAt, taskMonitor.indexOf('</div>', toolbarAt))
  assert.doesNotMatch(seg, /style="margin-right: ?auto"/, '内联左槽样式已退役')
})
