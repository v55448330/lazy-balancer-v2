// 退役类样式反向清单钉：重构删除标记类时必须连样式一起退役——
// 「删标记留样式」是本仓反复出现的死 CSS 复发形态。本钉为负向清单：
// 类名再入任何源码（模板或样式块）即红；仍在用的容器/同前缀活类正向钉住，
// 防止清理时连带误删。
//
// 运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code } from './_helpers.ts'

test('SecurityRules 退役类零残留（ip-match-result 族、ip2region-source-* 子行族）', () => {
  const page = code('src/views/security/SecurityRules.vue')
  assert.doesNotMatch(page, /ip-match-result/, '查询行内结果文案退役后样式必须一并退役（含 -none 变体）')
  assert.doesNotMatch(page, /ip2region-source-(row|name|ver|msg)/, '子行标记迁出后其样式必须一并退役（含 --off 变体）')
  // 活类正向钉：容器类仍被弹框信息条使用，不得被连带删除。
  assert.match(page, /class="dialog-panel ip2region-sources"/)
  assert.match(page, /\.ip2region-sources \{/)
})

test('SecurityOverview 旧网格布局类零残留（stat-row/stat-col/lib-stat-row）', () => {
  const page = code('src/views/security/SecurityOverview.vue')
  assert.doesNotMatch(page, /\b(?:lib-)?stat-(?:row|col)\b/, 'KPI 状态条重设计后旧网格布局样式必须一并退役')
  // 活类正向钉：状态条现体系类仍在用。
  assert.match(page, /\.status-strip \{/)
})

test('SecurityPolicies 成功色排位变体零残留（rule-binding-landing--trust）', () => {
  const page = code('src/views/security/SecurityPolicies.vue')
  // 排位提示统一灰字基类（阶段 0 不渲染排位行）——成功色变体无模板消费方，
  // 类名再入（模板或样式块）即红。
  assert.doesNotMatch(page, /rule-binding-landing--trust/, '成功色变体退役后样式必须一并退役')
  // 活类正向钉：基类排位提示仍在模板与样式两侧使用，清理时不得连带删除。
  assert.match(page, /class="rule-binding-landing"/)
  assert.match(page, /\.rule-binding-landing \{/)
})

test('main.css 圆角重置组无 tm-detail-desc 退役片段（log-viewer 仍在组内）', () => {
  const css = code('src/styles/main.css')
  // 单数片段已退役（TaskMonitor 实际类名为复数 tm-detail-descs，自有 scoped 样式）。
  assert.doesNotMatch(css, /tm-detail-desc/)
  // 日志查看器类名已收敛（DS-LG）：旧的三处别名退役，仅 .log-viewer 留在组内。
  assert.doesNotMatch(css, /\.tm-log-container/)
  assert.doesNotMatch(css, /\.rule-log-viewer/)
  assert.match(css, /\.log-viewer/)
})

test('CaddyGlobalSettings 行内提示归一：tip-wrap / form-tip-* 全量退场，改走 FormNote', () => {
  const card = code('src/views/settings/CaddyGlobalSettings.vue')
  // 旧类名 tip-nowrap 语义相反（实现=允许换行）：模板与样式双侧退役。
  assert.doesNotMatch(card, /tip-nowrap/, 'tip-nowrap 反语义类名必须退役（含样式定义）')
  // 2026-11-26 二次修订：说明文字只有 FormNote 两种形态（行内 / 分区块），页面级不再
  // 保留 form-tip-* 裸类，也不需要「允许换行」的补丁类——折行是标准形态（§26-5）。
  assert.doesNotMatch(card, /class="[^"]*\bform-tip-(?:line|inline)\b/, 'form-tip-* 裸类必须退役（改 FormNote）')
  assert.doesNotMatch(card, /\.tip-wrap/, 'tip-wrap 补丁类随之退役（.form-hint-inline 自身已允许折行）')
  assert.match(card, /<FormNote :text="t\('app\.settings\.caddy\.log\.sizeHint'\)" \/>/, '短后缀说明走行内 FormNote')
  assert.match(card, /<FormNote block scope="field"><p>\{\{ t\('app\.settings\.caddy\.trust\.desc'\) \}\}<\/p><\/FormNote>/, '长说明走说明块（字段级 scope=field）')
})
