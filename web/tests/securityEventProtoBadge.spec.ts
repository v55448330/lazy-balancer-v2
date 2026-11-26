// 事件日志/详情弹框的协议口径（2026-10-31 用户二次裁定）：
//   ①事件列表方法列两协议统一 el-tag 徽标——TCP 事件显示「TCP」青标，HTTP 显示
//     GET/POST 蓝标（上一版样式；翻页飘移由 disable-transitions 根治）。规则列
//     不放协议徽标（只留规则名/链接）；
//   ②触发详情弹框与请求详情弹框显示规则协议类型（TCP/HTTP），
//     数据源 = event_type 既有字段；防御式：字段缺失不显示徽标。
//
// 运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, section } from './_helpers.ts'

const events = code('src/views/security/SecurityEvents.vue')
const trigger = code('src/components/events/TriggerDetailDialog.vue')

test('事件列表：规则列不再放 TCP 徽标', () => {
  const ruleColumn = section(events, `:label="t('app.security.events.colRule')"`, `:label="t('app.security.events.colStage')"`)
  assert.doesNotMatch(ruleColumn, /proto-tcp-tag/, '规则列只剩规则名/链接')
  assert.match(ruleColumn, /AccessibleLink/, '规则名链接保持')
})

test('事件列表：方法列两协议统一 el-tag 徽标（上一版样式，翻页飘移由 disable-transitions 根治）', () => {
  const methodColumn = section(events, `:label="t('app.security.events.colMethod')"`, 'label="URI"')
  assert.match(methodColumn, /row\.event_type === 'tcp'/)
  assert.match(methodColumn, /class="proto-tcp-tag[^>]*>TCP<\/StatusTag>/)
  assert.match(methodColumn, /disable-transitions/, '翻页飘移（挂载动画）由 disable-transitions 根治')
  assert.doesNotMatch(methodColumn, />TCP<\/StatusTag>—/, '无「—」占位符')
  // 定宽语义死类已删除：全仓无 .event-method-tag 样式定义，不得回流
  assert.doesNotMatch(events, /event-method-tag/)
})

test('触发详情弹框：命中概览显示协议徽标（TCP 青 / HTTP 蓝）', () => {
  assert.match(trigger, /row\?\.event_type === 'tcp'/)
  assert.match(trigger, /class="proto-tcp-tag[^>]*>TCP<\/StatusTag>/)
  assert.match(trigger, /v-else-if="row\?\.event_type"/, '防御式：event_type 缺失时不显示徽标')
  assert.match(trigger, /[^>]*tone="primary"[^>]*>HTTP<\/StatusTag>/)
  // 死类负钉：trg-proto-tag 全仓零定义（间距类死消费），不得回流
  assert.doesNotMatch(trigger, /trg-proto-tag/, 'trg-proto-tag 零定义死类必须删除')
})

test('请求详情弹框：触发规则行显示协议徽标（防御式）', () => {
  const item = section(events, `:label="t('app.security.events.ctxTriggeredRule')"`, '</el-descriptions-item>')
  assert.match(item, /ctxEvent\.event_type === 'tcp'/)
  assert.match(item, /proto-tcp-tag event-proto-tag[^>]*>TCP<\/StatusTag>/)
  assert.match(item, /v-else-if="ctxEvent\.event_type"/, 'event_type 缺失时不显示徽标')
})
