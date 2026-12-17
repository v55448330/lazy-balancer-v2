// 激活后的首次专业版引导：只能由在线/离线激活应答中的 Community→Pro 稳定结果触发。
// 登录后的 GET /license 快照、Pro 续期与集群同步都不是该事件；激活自身不开启任何外发服务。
import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, section } from './_helpers.ts'
import { shouldOfferProOnboarding } from '../src/composables/licenseCloud.ts'

test('首次激活判定只接受 online/offline 响应中的 first_community_to_pro=true', () => {
  for (const method of ['online', 'offline'] as const) {
    assert.equal(shouldOfferProOnboarding({ activation: { method, first_community_to_pro: true } }), true)
    assert.equal(shouldOfferProOnboarding({ activation: { method, first_community_to_pro: false } }), false)
  }
  assert.equal(shouldOfferProOnboarding(undefined), false)
  assert.equal(shouldOfferProOnboarding({}), false)
})

test('登录/快照加载不弹云引导，仅在线与离线激活结果可触发', () => {
  const src = code('src/views/settings/BasicSettings.vue')
  const load = section(src, 'const loadLicenseSnapshot = async', 'const activating = ref(false)')
  assert.doesNotMatch(load, /openProOnboarding|PRO_ONBOARDING_STORAGE_KEY/, 'GET /license 快照不得推断首次激活')

  for (const [start, end] of [
    ['const activate = async', 'const onOfflineFile = async'],
    ['const onOfflineFile = async', 'const sync = async'],
  ] as const) {
    const action = section(src, start, end)
    assert.match(action, /offerProOnboarding\(/)
    assert.doesNotMatch(action, /openProOnboarding\(\)\s*\n\s*\}/, '不得无条件弹引导')
  }
})

test('激活后快照未确认专业版时不得弹引导或丢弃后续选择', () => {
  const src = code('src/views/settings/BasicSettings.vue')
  for (const [start, end] of [
    ['const activate = async', 'const onOfflineFile = async'],
    ['const onOfflineFile = async', 'const sync = async'],
  ] as const) {
    const action = section(src, start, end)
    assert.match(action, /const activatedPro = await loadLicenseSnapshot\(\)/)
    assert.match(action, /if \(activatedPro\) offerProOnboarding\(res\.data\)/)
  }
  const load = section(src, 'const loadLicenseSnapshot = async', 'const activating = ref(false)')
  assert.match(load, /let pro = false/, '快照读取失败必须保持非专业版结论')
  assert.match(load, /pro = isProLicense\.value/, '只有成功写入新快照后才允许返回专业版结论')
})

test('首次引导保存不直接开启云服务或众包，两个服务分别进入独立同意弹框', () => {
  const src = code('src/views/settings/BasicSettings.vue')
  const confirm = section(src, 'const confirmProOnboarding = async', 'const dismissProOnboarding')
  assert.doesNotMatch(confirm, /request\.(put|post)/, '引导自身不得写服务开关')
  assert.match(confirm, /choices\.cloud/)
  assert.match(confirm, /openCloudConsentDialog\(false\)/)
  assert.match(confirm, /choices\.crowd/)
  assert.match(confirm, /openCrowdConsentDialog\(false\)/)
})
