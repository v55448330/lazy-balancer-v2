import test from 'node:test'
import assert from 'node:assert/strict'
import { isAutomaticBanEntry } from '../src/utils/autobanEntry.ts'
import { code, repoCode } from './_helpers.ts'

test('封禁来源以服务端 automatic 来源位为唯一判据', () => {
  assert.equal(isAutomaticBanEntry({ automatic: true, remark: '突刺' }), true)
  assert.equal(isAutomaticBanEntry({ automatic: true, remark: '累犯·人机验证失败' }), true)
  // 备注字面量不再参与判定：备注写着「自动封禁」但来源位为手动 → 手动
  assert.equal(isAutomaticBanEntry({ automatic: false, remark: '自动封禁' }), false)
  // 来源位缺失（非封禁名单/旧响应）按手动处理，不得抛错
  assert.equal(isAutomaticBanEntry({ value: '198.51.100.9' }), false)
  assert.equal(isAutomaticBanEntry(undefined), false)
})

test('来源位与后端判据单源逐字对齐（跨栈钉）', () => {
  const go = repoCode('internal/handlers/securityiplists.go')
  assert.ok(go.includes('"automatic"'), '名单详情不再输出 automatic 来源位——封禁来源列将恒为手动')
  assert.ok(go.includes('AutobanEntryIsAutomatic('), '来源位必须由 autobanEntryIsAutomatic 单源派生')
})

// 当前封禁列表的归属地（2026-12-04 用户裁定：后端按需富化，不影响性能）：请求必须带
// with_location=1（名单详情接口默认不富化，其他名单页开销不变）；单元格与 IP 快捷弹框头部
// 共用同一个 location 入参，所以两处都取 row.ip_location。后端侧由
// TestGetIPList_withLocationEnrichesEntries 钉富化与默认不富化。
const locationPinViolations = (events: string, go: string): string[] => {
  const out: string[] = []
  if (!events.includes('/security/ip-lists/${listId}`, { params: { with_location: 1 }, silent: true })')) out.push('当前封禁列表取数未带 with_location=1')
  if (!events.includes(`<IPLocationAction :ip="row.value" :location="row.ip_location || ''" @changed="onBanIpChanged" />`)) out.push('当前封禁列表单元格未把 row.ip_location 交给 IP 快捷弹框')
  if (!go.includes('json:"ip_location,omitempty"')) out.push('名单详情条目缺 ip_location 字段')
  if (!go.includes('c.Query("with_location")')) out.push('名单详情未按 with_location 开关富化')
  return out
}

test('当前封禁列表按需带归属地：请求带开关，单元格与 IP 快捷弹框共用（跨栈钉）', () => {
  const events = code('src/views/security/SecurityEvents.vue')
  const go = repoCode('internal/handlers/securityiplists.go')
  assert.deepEqual(locationPinViolations(events, go), [])
  // R-1 变异：去掉开关、或单元格回退成空归属地，必须各自判红。
  assert.ok(locationPinViolations(events.replace('{ params: { with_location: 1 }, silent: true }', '{ silent: true }'), go).some((v) => v.includes('with_location=1')))
  assert.ok(locationPinViolations(events.replace(`:location="row.ip_location || ''" @changed="onBanIpChanged"`, `:location="''" @changed="onBanIpChanged"`), go).some((v) => v.includes('row.ip_location')))
})
