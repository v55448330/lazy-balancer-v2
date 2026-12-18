// 社区四个更新详情弹框与 Lazy 威胁库共享弹框的日志工具行（DS-TL / DS-LG-12）。
// 每个弹框都以同一 autoRefresh 驱动「自动刷新」开关和 LogToolbarActions 的复制/暂停。
import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code } from './_helpers.ts'

const communityPage = code('src/views/security/SecurityRules.vue')
const lazyPage = code('src/views/SecurityRuleSets.vue')

const dialogs = [
  { src: communityPage, log: 'updateLog', auto: 'crsAutoRefresh' },
  { src: communityPage, log: 'ip2regionUpdateLog', auto: 'ip2regionAutoRefresh' },
  { src: communityPage, log: 'threatUpdateLog', auto: 'threatAutoRefresh' },
  { src: lazyPage, log: 'managedDefenseUpdateLog', auto: 'managedDefenseLogAutoRefresh' },
  { src: communityPage, log: 'crawlerUpdateLog', auto: 'crawlerAutoRefresh' },
]

const logHeader = `DialogSectionHeader :title="t('common.app.views.secRules.updateDialogs.updateLog')" />`
const toolbarAfterHeader = (text: string, log: string, auto: string): boolean => {
  const actionsAt = text.indexOf(`<LogToolbarActions :text="${log}"`)
  const headerAt = text.lastIndexOf(logHeader, actionsAt)
  const panelAt = text.indexOf('class="dialog-panel dialog-panel--flush">', actionsAt)
  if (actionsAt < 0 || headerAt < 0 || panelAt < 0) return false
  const between = text.slice(headerAt, panelAt)
  return between.includes('<div class="log-toolbar">')
    && between.includes(`<el-switch v-model="${auto}"`)
    && between.includes(`<LogToolbarActions :text="${log}" :paused="!${auto}" @update:paused="${auto} = !$event"`)
}

test('五个更新详情弹框的日志块都带两槽工具行（自动刷新开关 + 复制/暂停）', () => {
  for (const dialog of dialogs) {
    assert.equal(toolbarAfterHeader(dialog.src, dialog.log, dialog.auto), true, `${dialog.log}: 工具行未接到同一 autoRefresh`)
  }
  // 判别自检：删除 CRS 工具行后同一判据必须转红。
  const mutated = communityPage.replace(/<div class="log-toolbar">\s*<el-switch v-model="crsAutoRefresh"[^]*?<\/div>\n/, '')
  assert.notEqual(mutated, communityPage)
  assert.equal(toolbarAfterHeader(mutated, 'updateLog', 'crsAutoRefresh'), false)
  assert.equal(toolbarAfterHeader(communityPage, 'updateLog', 'crsAutoRefresh'), true)
})
