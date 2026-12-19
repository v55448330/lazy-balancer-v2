// 规则库更新详情弹框的日志工具行（DS-TL / DS-LG-12）：五个库共用共享弹框，工具行只有一份——
// 同一 autoRefresh 驱动「自动刷新」开关和 LogToolbarActions 的复制 / 暂停；各库把自己的
// autoRefresh 与日志文本经 props 接入共享弹框。
import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code } from './_helpers.ts'

const communityPage = code('src/views/security/SecurityRules.vue')
const lazyPage = code('src/views/SecurityRuleSets.vue')
const sharedDialog = code('src/components/RuleLibUpdateDialog.vue')

const dialogs = [
  { src: communityPage, log: 'updateLog', auto: 'crsAutoRefresh' },
  { src: communityPage, log: 'ip2regionUpdateLog', auto: 'ip2regionAutoRefresh' },
  { src: communityPage, log: 'threatUpdateLog', auto: 'threatAutoRefresh' },
  { src: lazyPage, log: 'managedDefenseUpdateLog', auto: 'managedDefenseLogAutoRefresh' },
  { src: communityPage, log: 'crawlerUpdateLog', auto: 'crawlerAutoRefresh' },
]

const logHeader = `DialogSectionHeader :title="t('common.app.views.secRules.updateDialogs.updateLog')" />`
const toolbarWired = (text: string): boolean => {
  const actionsAt = text.indexOf('<LogToolbarActions :text="logs"')
  const headerAt = text.lastIndexOf(logHeader, actionsAt)
  const panelAt = text.indexOf('class="dialog-panel dialog-panel--flush">', actionsAt)
  if (actionsAt < 0 || headerAt < 0 || panelAt < 0) return false
  const between = text.slice(headerAt, panelAt)
  return between.includes('<div class="log-toolbar">')
    && between.includes(':model-value="autoRefresh"')
    && between.includes(`@update:model-value="emit('update:auto-refresh', $event === true)"`)
    && between.includes(`<LogToolbarActions :text="logs" :paused="!autoRefresh" @update:paused="emit('update:auto-refresh', !$event)"`)
}

test('五个更新详情弹框的日志块都带两槽工具行（自动刷新开关 + 复制/暂停）', () => {
  assert.equal(toolbarWired(sharedDialog), true, '共享弹框：工具行未接到同一 autoRefresh')
  for (const dialog of dialogs) {
    assert.ok(dialog.src.includes(`:logs="${dialog.log}"`), `${dialog.log}: 日志文本未接入共享弹框`)
    assert.ok(dialog.src.includes(`v-model:auto-refresh="${dialog.auto}"`), `${dialog.auto}: 自动刷新状态未接入共享弹框`)
  }
  // 判别自检：删掉共享弹框里的自动刷新开关后同一判据必须转红。
  const mutated = sharedDialog.replace(/<el-switch\s+:model-value="autoRefresh"[^]*?\/>\n/, '')
  assert.notEqual(mutated, sharedDialog)
  assert.equal(toolbarWired(mutated), false)
})
