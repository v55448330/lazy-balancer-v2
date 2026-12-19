// Lazy 威胁库（托管内容）状态重取时点契约（2026-12-19 用户反馈：更新成功后卡头标签没跟着变）：
// 打开更新弹框、弹框观察到更新成功、弹框关闭，三个时点都要重取 GET /license 与任务列表——
// 卡头的 Lazy 威胁库标签只吃这两份数据；关掉弹框不再重取的话，要等 60 秒可见性轮询才刷新。
// 运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code } from './_helpers.ts'

test('托管内容状态在 打开 / 成功 / 关闭 三个时点重取', () => {
  const src = code('src/views/SecurityRuleSets.vue')
  const dialog = src.slice(src.indexOf('useLibUpdateDialog<ManagedDefenseUpdateState>({'), src.indexOf('const syncManagedDefense = async'))
  assert.ok(dialog.length > 0, '找不到托管内容更新弹框的 useLibUpdateDialog 配置段')
  assert.match(dialog, /onSuccess: refreshManagedDefenseState,/, '更新成功后必须重取')
  assert.match(dialog, /onOpen: refreshManagedDefenseState,/, '打开弹框必须重取')
  const closeWrap = /const onManagedDefenseDialogClosed = \(\): void => \{\s*onManagedDefenseDialogClosedBase\(\)\s*refreshManagedDefenseState\(\)\s*\}/.exec(src)
  assert.ok(closeWrap, '关闭弹框必须重取（覆盖成功未被弹框观察就关掉的情况）')
  assert.match(src, /onClosed: onManagedDefenseDialogClosedBase,/, '解构出的关闭钩子改名，避免与模板绑定的包装重名')
  assert.match(src, /@closed="onManagedDefenseDialogClosed"/, '模板关闭事件必须绑定到带重取的包装')
  const refresh = /const refreshManagedDefenseState = \(\): void => \{\s*void Promise\.all\(\[fetchCommercialLibraries\(\), fetchManagedDefenseTask\(\)\]\)\s*\}/.exec(src)
  assert.ok(refresh, '重取必须同时拉 GET /license（标签状态）与任务列表（更新失败判定）')
  // R-1：把关闭时重取删掉必须判红
  const mutated = src.replace(/const onManagedDefenseDialogClosed = \(\): void => \{\s*onManagedDefenseDialogClosedBase\(\)\s*refreshManagedDefenseState\(\)\s*\}/, 'const onManagedDefenseDialogClosed = onManagedDefenseDialogClosedBase')
  assert.notEqual(mutated, src, 'R-1 变异未命中')
  assert.doesNotMatch(mutated, /const onManagedDefenseDialogClosed = \(\): void => \{[^}]*refreshManagedDefenseState/)
})
