// 人机验证丢失对账 + CC 触发分布的 UI 消费接线：
//   /security/human/stats 透传 events_dropped/events_deliver_failed/
//   events_shutdown_lost（lbhuman/events.go 丢失对账三计数）与 cc_triggers
//   （rps_spike/4xx_ratio/session_anomaly 触发原因分布）。对账闭环不得止于
//   裸 API：丢失合计 >0 必须在 CC 卡片显性披露，触发分布按原因逐项展示。
//   后端字段名册跨栈钉（internal/handlers/human_stats.go JSON tag 逐字对齐）。
//
// 运行：cd web && node --test tests/humanStatsReconciliation.spec.ts

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { code, member, repoCode, section } from './_helpers.ts'

const page = code('src/views/security/SecurityOverview.vue')

// 前后端逐字对表的字段名册（单源）：标题里的数量由长度派生，避免
// 「标题写 7、列表 10」这类覆盖声明失真。
const HUMAN_STATS_FIELDS = [
  'challenges', 'passes', 'fails', 'cc_triggers',
  'queue_waiting', 'queue_admitted_total', 'queue_rejected_total',
  'events_dropped', 'events_deliver_failed', 'events_shutdown_lost',
] as const
// cc_triggers 是开放映射：键集随站点配置变化（内置原因键 + 路径规则 path:<规则 id>）。
const CC_TRIGGER_BUILTIN_KEYS = ['rps_spike', '4xx_ratio', '4xx_count', 'session_anomaly'] as const

test(`取数类型与后端 JSON tag 名册逐字对齐（${HUMAN_STATS_FIELDS.length} 字段全量）`, () => {
  const fetch = member(page, 'const fetchHumanStats = async')
  // 三丢失计数 + cc_triggers 三原因 + 既有三计数：任一 tag 改名必红
  for (const tag of HUMAN_STATS_FIELDS) {
    assert.ok(fetch.includes(tag), `取数类型缺字段 ${tag}`)
  }
  const go = repoCode('internal/handlers/human_stats.go')
  for (const tag of HUMAN_STATS_FIELDS) {
    assert.ok(go.includes(`json:"${tag}"`), `后端 JSON tag 漂移: ${tag}`)
  }
  // 触发分布不枚举键：代理按 map 原样透传（枚举结构体会把路径规则键丢在代理层），
  // 前端取数类型带索引签名；内置原因键的出处钉在插件侧。
  assert.match(go, /CCTriggers\s+map\[string\]int64\s+`json:"cc_triggers"`/, 'cc_triggers 必须按开放映射透传')
  assert.match(fetch, /cc_triggers: \{[^}]*\[trigger: string\]: number/, '取数类型的 cc_triggers 必须带索引签名')
  const plugin = repoCode('lbhuman/admin.go')
  for (const key of CC_TRIGGER_BUILTIN_KEYS) {
    assert.ok(plugin.includes(`"${key}":`), `插件触发原因键漂移: ${key}`)
  }
})

test('丢失合计 >0 才披露警示行，三分类计数逐项可对账', () => {
  const lost = section(page, 'const humanEventsLost = computed', 'const fetchHumanStats = async')
  assert.match(lost, /events_dropped/, '队列满丢弃计数必须参与合计')
  assert.match(lost, /events_deliver_failed/, '投递失败计数必须参与合计')
  assert.match(lost, /events_shutdown_lost/, '停机丢失计数必须参与合计')
  // 卡头统一 SectionCard（设计规范 §27 / DS-C-1）：切片按新开闭标签
  const card = section(page, '<SectionCard class="cc-card"', '</SectionCard>')
  assert.match(card, /v-if="humanEventsLost > 0" class="info-note-bar"/, '丢失警示行按合计条件渲染（零丢失不打扰）')
  assert.match(card, /t\('app\.security\.overview\.cc\.eventsLost', \{ total: humanEventsLost, dropped: humanStats\.events_dropped, failed: humanStats\.events_deliver_failed, shutdown: humanStats\.events_shutdown_lost \}\)/, '警示文案必须携带合计与三分类实数')
})

test('CC 触发分布逐项展示（三原因计数 + 分布标题）', () => {
  // 卡头统一 SectionCard（设计规范 §27 / DS-C-1）：切片按新开闭标签
  const card = section(page, '<SectionCard class="cc-card"', '</SectionCard>')
  assert.match(card, /t\('app\.security\.overview\.cc\.triggerTitle'\)/, '触发分布必须有标题行')
  assert.match(card, /t\('app\.security\.overview\.cc\.triggerRps'\) \}\} \{\{ fmtStatNum\(humanStats\.cc_triggers\.rps_spike\) \}\}/, '请求速率计数消费 rps_spike')
  assert.match(card, /t\('app\.security\.overview\.cc\.trigger4xx'\) \}\} \{\{ fmtStatNum\(humanStats\.cc_triggers\['4xx_ratio'\]\) \}\}/, '4xx激增计数消费 4xx_ratio')
  assert.match(card, /t\('app\.security\.overview\.cc\.triggerSession'\) \}\} \{\{ fmtStatNum\(humanStats\.cc_triggers\.session_anomaly\) \}\}/, '多 UA 计数消费 session_anomaly')
})

test('词条 zh/en 成对且语义与后端归因词一致', () => {
  const zh = code('src/locales/zh/security.ts')
  const en = code('src/locales/en/security.ts')
  for (const key of ['eventsLost', 'triggerTitle', 'triggerRps', 'trigger4xx', 'triggerSession']) {
    assert.ok(zh.includes(`"${key}"`), `zh 缺词条 ${key}`)
    assert.ok(en.includes(`"${key}"`), `en 缺词条 ${key}`)
  }
  // 图例与后端 AutobanCCTriggerReasonLabel 归因词同一维度（速率/4xx激增/多 UA）：
  // 速率图例统一叫「请求速率」；后端归因词是写进名单备注的数据值，保持「突刺」；
  // session_anomaly 前后端统一叫「多 UA」（2026-12-19 约定）。
  assert.ok(zh.includes('"triggerRps": "请求速率"'), '速率图例统一叫「请求速率」')
  assert.ok(zh.includes('"trigger4xx": "4xx激增"'), '4xx激增词条与后端归因词一致')
  assert.ok(zh.includes('"triggerSession": "多 UA"'), '多 UA 词条与后端归因词一致')
  const go = repoCode('internal/services/autoban.go')
  for (const word of ['突刺', '4xx激增', '多 UA']) {
    assert.ok(go.includes(`return "${word}"`), `后端归因词漂移: ${word}`)
  }
})
