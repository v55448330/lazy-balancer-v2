// 集群节点列表「状态」列契约（2026-12-19 用户反馈）：
//   - 离线时长行只在算出时长时显示——刚批准、还没有任何上报的节点 last_seen 为空，
//     此前会剩一个孤零零的「离线」和上方标签重复；
//   - 状态列宽 96：内容区 64px 放得下 42px 的「离线」标签，不再被裁出省略号。
// 运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code } from './_helpers.ts'

const STATUS_COL_WIDTH = 96

test('状态列：离线时长行以时长存在为条件；列宽放得下状态标签', () => {
  const src = code('src/views/settings/cluster/ClusterMasterPanel.vue')
  const col = /<el-table-column :label="t\('common\.app\.views\.cluster\.colStatus'\)" width="(\d+)" class-name="node-status-col">/.exec(src)
  assert.ok(col, '状态列必须带 class-name="node-status-col" 与固定列宽')
  assert.equal(Number(col[1]), STATUS_COL_WIDTH, `状态列宽应为 ${STATUS_COL_WIDTH}`)
  const duration = /<div v-if="([^"]+)" class="offline-duration">/.exec(src)
  assert.ok(duration, '离线时长行必须带 class="offline-duration"')
  assert.match(duration[1]!, /offlineDuration\(row\.last_seen\)/, '离线时长行必须以「算出时长」为显示条件')
  assert.match(duration[1]!, /row\.status === 'offline'/, '离线时长行只在离线状态显示')
  // R-1：改回「只要离线就显示」必须判红
  assert.doesNotMatch(`row.status === 'offline'`, /offlineDuration\(row\.last_seen\)/)
  assert.doesNotMatch(`<el-table-column :label="t('common.app.views.cluster.colStatus')" width="70" class-name="node-status-col">`, new RegExp(`width="${STATUS_COL_WIDTH}"`))
})
