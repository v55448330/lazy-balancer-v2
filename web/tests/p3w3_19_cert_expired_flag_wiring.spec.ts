// 规则向导手动证书卡片：过期不足 24h（后端剩余天数截断为 0 且 expired=true）时
// 必须与列表列同为红色「今天已过期 / Expired today」，而非黄色「今天到期」或
// 「已过期 0 天 / Expired 0 days ago」。
// 运行：cd web && node --test tests/p3w3_19_cert_expired_flag_wiring.spec.ts

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code } from './_helpers.ts'
import { certExpiryConclusion } from '../src/utils/certExpiry.ts'
import { i18n } from '../src/i18n/index.ts'

test('证书结论对照：未过期当天、负天数已过期、临期色阶与文案稳定', () => {
  const prev = i18n.global.locale.value
  try {
    i18n.global.locale.value = 'zh-CN'
    const today = certExpiryConclusion(0, false)
    assert.equal(today.tone, 'is-warning')
    assert.equal(today.text, '今天到期')

    const past = certExpiryConclusion(-3, true)
    assert.equal(past.tone, 'is-danger')
    assert.match(past.text, /3/)
    assert.ok(!past.text.includes('-'), '带符号天数不得上屏')

    assert.equal(certExpiryConclusion(16).tone, 'is-warning')
  } finally {
    i18n.global.locale.value = prev
  }
})

test('刚过期不足一天（days=0, expired=true）中英文显示专门词条且为 is-danger', () => {
  const prev = i18n.global.locale.value
  try {
    i18n.global.locale.value = 'zh-CN'
    const zh = certExpiryConclusion(0, true)
    assert.equal(zh.tone, 'is-danger')
    assert.equal(zh.text, '今天已过期')

    i18n.global.locale.value = 'en'
    const en = certExpiryConclusion(0, true)
    assert.equal(en.tone, 'is-danger')
    assert.equal(en.text, 'Expired today')
  } finally {
    i18n.global.locale.value = prev
  }
})

test('Rules.vue 证书卡片接线：解析响应读写 expired 布尔并两参传入结论单源', () => {
  const rules = code('src/views/Rules.vue')
  const calls = rules.match(/certExpiryConclusion\(certInfo\.daysUntilExpiry,\s*certInfo\.expired\)/g) ?? []
  assert.equal(calls.length, 2, 'certExpiryText 与 certExpiryMood 都必须把 certInfo.expired 传给 certExpiryConclusion')

  assert.match(rules, /interface CertificateParseResult\s*\{[^}]*\bexpired:\s*boolean/, '解析结果类型必须声明 expired: boolean')
  assert.match(rules, /certInfo\.expired\s*=\s*[^\n]*data\.expired/, '解析成功必须把后端 data.expired 写入 certInfo.expired')
  const resets = rules.match(/\bexpired:\s*false/g) ?? []
  assert.ok(resets.length >= 2, 'certInfo 初始状态与 resetCertInfo 都必须把 expired 复位为 false')
})
