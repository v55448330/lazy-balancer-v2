// DS-TG-14 外部库更新后的失效选择标记（DESIGN_SPEC §27.24）。
//
// 条款 → 断言映射：
//   列表名称列在名称之后渲染 StatusTag（warning）「规则已失效」+ 说明   → test 1
//   条件 = 后端 crs_stale_selections；前端类型必须接住该字段             → test 2
//   不新增状态词进状态列、不用文字链 / 裸文字替代                         → test 1
//   词条 zh/en 成对同位                                                   → test 3
//
// 运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, section } from './_helpers.ts'

const PAGE = 'src/views/security/SecurityPolicies.vue'

test('DS-TG-14：策略列表名称列渲染「规则已失效」StatusTag（warning）并带说明', () => {
  const page = code(PAGE)
  const start = page.indexOf(`prop="name" :label="t('app.security.policies.table.name')"`)
  assert.ok(start >= 0, '未找到策略列表名称列——选择器过期，断言会空转')
  const nameCol = section(page, `prop="name" :label="t('app.security.policies.table.name')"`, '</el-table-column>')
  assert.match(nameCol, /v-if="row\.crs_stale_selections"/, '标记以后端失效布尔为条件')
  const tag = section(nameCol, 'v-if="row.crs_stale_selections"', '</StatusTag>')
  assert.match(tag, /<StatusTag[^>]*tone="warning"/, '必须是 warning 语义色的 StatusTag')
  assert.match(tag, /app\.security\.policies\.table\.staleSelectionTag/, '标记文案走词条 staleSelectionTag')
  assert.match(tag, /staleSelectionTip/, '标记带说明词条')
  assert.doesNotMatch(tag, /tone="\{\{|:tone="[^"]*\?/, 'tone 不得动态拼装（DS-TG-3 单源）')
  // 名称本身仍是可点的打开入口：链接在前、标记在后，标记不包住链接（钉语义而非
  // 相邻——标记外面可以有 tooltip 包装与注释）。
  const linkEnd = nameCol.indexOf('</AccessibleLink>')
  const tagStart = nameCol.indexOf('<el-tooltip v-if="row.crs_stale_selections"')
  assert.ok(linkEnd >= 0 && tagStart > linkEnd, '标记必须排在名称链接之后')
  const tooltipBlock = section(nameCol, '<el-tooltip v-if="row.crs_stale_selections"', '</el-tooltip>')
  assert.doesNotMatch(tooltipBlock, /<AccessibleLink|<a\b/, '标记不得包住或做成链接')
})

test('DS-TG-14：前端类型接住后端失效布尔，且不自行比对库内容', () => {
  const page = code(PAGE)
  assert.match(page, /crs_stale_selections\?: boolean/, 'PolicySummary 必须声明 crs_stale_selections')
  // 判定单源在后端：页面不得用规则索引 / ghost 逻辑自行推导列表标记。
  const nameCol = section(page, `prop="name" :label="t('app.security.policies.table.name')"`, '</el-table-column>')
  assert.doesNotMatch(nameCol, /ghostRule|ghostGroup|crsIndex|ruleIndex|crsGroupGhostTags/, '列表标记不得前端自算（应消费后端布尔）')
})

test('DS-TG-14：失效标记词条 zh/en 成对', () => {
  const zh = code('src/locales/zh/security.ts')
  const en = code('src/locales/en/security.ts')
  assert.match(zh, /"staleSelectionTag": "规则已失效"/)
  assert.match(en, /"staleSelectionTag": "Rules unavailable"/)
  assert.match(zh, /"staleSelectionTip": "所选规则组或排除的规则在当前规则库中已不存在，该部分保护不再生效"/)
  assert.match(en, /"staleSelectionTip": "Selected rule groups or excluded rules no longer exist in the current rule set; that part of the protection is no longer in effect"/)
  // 判别自检：旧写法（名称列只有链接）必须被这条断言拒绝。
  assert.doesNotMatch(`<template #default="{ row }"><AccessibleLink type="primary" @click="openDialog(row)">{{ presetName(row) }}</AccessibleLink></template>`, /crs_stale_selections/, '判别自检：旧写法必须没有失效标记')
})
