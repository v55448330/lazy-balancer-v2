// 规则库五个更新详情弹框（CRS / IP2Region / 威胁情报 / 托管防护 / 爬虫地址）的日志工具行
// （2026-12-02 用户裁定：日志持续自动刷新，允许关闭，参照任务日志弹框）：
//   「更新日志」标题与日志面板之间必须有 DS-TL 两槽工具行——左「自动刷新」开关绑定
//   该弹框的 autoRefresh，右 LogToolbarActions（复制 / 暂停）接到同一开关。
//   判别自检：删掉任一工具行 → 计数断言必红。
import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code } from './_helpers.ts'

const page = code('src/views/security/SecurityRules.vue')

const dialogs = [
  { log: 'updateLog', auto: 'crsAutoRefresh' },
  { log: 'ip2regionUpdateLog', auto: 'ip2regionAutoRefresh' },
  { log: 'threatUpdateLog', auto: 'threatAutoRefresh' },
  { log: 'managedDefenseUpdateLog', auto: 'managedDefenseLogAutoRefresh' },
  { log: 'crawlerUpdateLog', auto: 'crawlerAutoRefresh' },
]

const toolbarAfterHeader = (text: string, auto: string): boolean => {
  const headerAt = text.indexOf(`DialogSectionHeader :title="t('common.app.views.secRules.updateDialogs.updateLog')" />`)
  const panelAt = text.indexOf('class="dialog-panel dialog-panel--flush">', headerAt)
  if (headerAt < 0 || panelAt < 0) return false
  const between = text.slice(headerAt, panelAt)
  return between.includes('<div class="log-toolbar">') && between.includes(`v-model="${auto}"`) && between.includes(`:paused="!${auto}"`)
}

test('五个更新详情弹框的日志块都带两槽工具行（自动刷新开关 + 复制/暂停）', () => {
  let cursor = 0
  for (const d of dialogs) {
    const chunk = page.slice(cursor)
    const headerAt = chunk.indexOf(`DialogSectionHeader :title="t('common.app.views.secRules.updateDialogs.updateLog')" />`)
    assert.ok(headerAt >= 0, `${d.log}: 找不到更新日志标题`)
    const panelAt = chunk.indexOf('class="dialog-panel dialog-panel--flush">', headerAt)
    const between = chunk.slice(headerAt, panelAt)
    assert.match(between, /<div class="log-toolbar">/, `${d.log}: 缺工具行`)
    assert.match(between, new RegExp(`<el-switch v-model="${d.auto}"`), `${d.log}: 开关未绑定 autoRefresh`)
    assert.ok(between.includes(`<LogToolbarActions :text="${d.log}" :paused="!${d.auto}" @update:paused="${d.auto} = !$event"`), `${d.log}: 复制/暂停未接到同一开关`)
    cursor += panelAt
  }
  // 判别自检
  const mutated = page.replace(/<div class="log-toolbar">\s*<el-switch v-model="crsAutoRefresh"[^]*?<\/div>\n/, '')
  assert.notEqual(mutated, page)
  const firstHeader = mutated.indexOf(`DialogSectionHeader :title="t('common.app.views.secRules.updateDialogs.updateLog')" />`)
  const firstPanel = mutated.indexOf('class="dialog-panel dialog-panel--flush">', firstHeader)
  assert.equal(mutated.slice(firstHeader, firstPanel).includes('<div class="log-toolbar">'), false)
  assert.equal(toolbarAfterHeader(page, 'crsAutoRefresh'), true)
})
