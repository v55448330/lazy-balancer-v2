// 证书刚过期不足一天（后端 CertDaysRemaining 向零截断为 0，同时 expired 状态位为真）时，
// 结论不得渲染成自相矛盾的「已过期 0 天 / Expired 0 days ago」。
// 运行：cd web && node --test tests/p3w3_12_cert_expiry_copy.spec.ts

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { i18n } from '../src/i18n/index.ts'
import { certExpiryConclusion } from '../src/utils/certExpiry.ts'

test('证书有效期对照：负天数已过期、当天未过期、临期结论保持原有文案与色阶', () => {
  const prev = i18n.global.locale.value
  try {
    i18n.global.locale.value = 'zh-CN'
    const past = certExpiryConclusion(-3, true)
    assert.equal(past.tone, 'is-danger')
    assert.match(past.text, /3/)
    assert.ok(!past.text.includes('-'), `负号不得上屏：${past.text}`)

    const today = certExpiryConclusion(0, false)
    assert.equal(today.tone, 'is-warning')
    assert.ok(!today.text.includes('已过期'), `当天未过期不得显示已过期：${today.text}`)

    const soon = certExpiryConclusion(16, false)
    assert.equal(soon.tone, 'is-warning')
    assert.match(soon.text, /16/)
  } finally {
    i18n.global.locale.value = prev
  }
})

test('证书刚过期 0–24 小时（expired=true 且剩余天数为 0）中英文均不得显示 0 天', () => {
  const prev = i18n.global.locale.value
  try {
    i18n.global.locale.value = 'zh-CN'
    const zh = certExpiryConclusion(0, true)
    assert.equal(zh.tone, 'is-danger')
    assert.ok(!zh.text.includes('common.app.'), `词条缺失误露裸键：${zh.text}`)
    assert.ok(!zh.text.includes('0'), `过期不足 1 天不得出现「0 天」，实际文案：${zh.text}`)
    assert.match(zh.text, /过期|失效/, `应明确表达已过期/失效，实际：${zh.text}`)

    i18n.global.locale.value = 'en'
    const en = certExpiryConclusion(0, true)
    assert.equal(en.tone, 'is-danger')
    assert.ok(!en.text.includes('common.app.'), `英文词条缺失误露裸键：${en.text}`)
    assert.ok(!en.text.includes('0'), `英文过期不足 1 天不得出现「0 days」，实际文案：${en.text}`)
    assert.match(en.text, /expired|invalid/i, `英文应明确表达已过期，实际：${en.text}`)
  } finally {
    i18n.global.locale.value = prev
  }
})
