// 云服务与威胁共享是两种不同的隐私确认；文案逐项列出真实字段，不使用“自愿”宣传口径。
import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code } from './_helpers.ts'
import zhPrivacy from '../src/locales/zh/privacy.ts'
import enPrivacy from '../src/locales/en/privacy.ts'

test('云服务同意弹框默认未勾选，未确认不能提交，组件自身零请求', () => {
  const src = code('src/components/settings/CloudConsentDialog.vue')
  assert.match(src, /const ackChecked = ref\(false\)/)
  assert.match(src, /:disabled="!ackChecked"/)
  assert.match(src, /v-if="!view"/)
  assert.match(src, /emit\('confirm'\)/)
  assert.doesNotMatch(src, /request\.|\/license\//)
  for (const key of ['bulletIdentity', 'bulletTelemetry', 'bulletBackup', 'bulletPurpose', 'bulletSecurity', 'bulletWithdraw']) {
    assert.ok(src.includes(`cloudConsent.${key}`), `缺 cloudConsent.${key}`)
  }
})

test('威胁共享与云服务使用不同弹框、词条和确认状态', () => {
  const cloud = code('src/components/settings/CloudConsentDialog.vue')
  const crowd = code('src/components/settings/CrowdConsentDialog.vue')
  assert.ok(cloud.includes('app.settings.cloudConsent.'))
  assert.ok(crowd.includes('app.settings.crowdConsent.'))
  assert.notEqual(cloud, crowd)
})

test('中英隐私词条列明共享字段、传输加密、保留删除和撤回，无 voluntary 文案', () => {
  for (const locale of [zhPrivacy, enPrivacy] as const) {
    const settings = locale.app.settings
    const serialized = JSON.stringify(settings)
    assert.doesNotMatch(serialized, /自愿|voluntary/iu)

    const crowd = JSON.stringify(settings.crowdConsent)
    for (const field of ['IPv4', '/64', 'category', 'rule_id', 'hit_count', 'observed_at']) {
      assert.ok(crowd.toLocaleLowerCase('en').includes(field.toLocaleLowerCase('en')), `共享字段缺 ${field}: ${crowd}`)
    }
    for (const excluded of ['domain', 'URI', 'header', 'body']) {
      assert.ok(crowd.toLocaleLowerCase('en').includes(excluded.toLocaleLowerCase('en')), `排除字段缺 ${excluded}`)
    }
    assert.match(crowd, /HTTPS/)
    assert.match(crowd, /删除|delet/iu)
    assert.match(crowd, /撤回|withdraw/iu)

    const cloud = JSON.stringify(settings.cloudConsent)
    for (const concept of ['node_name', 'machine_fingerprint', 'license_key', 'uptime_seconds', 'cpu_percent', 'requests_24h', 'blocked_24h', 'rule_hits', 'backup_id', 'plaintext_sha256', 'HTTPS']) {
      assert.ok(cloud.toLocaleLowerCase('en').includes(concept.toLocaleLowerCase('en')), `云服务说明缺 ${concept}`)
    }
    assert.match(cloud, /删除|delet/iu)
    assert.match(cloud, /撤回|withdraw/iu)
  }
})
