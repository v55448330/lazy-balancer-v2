// 授权云弹框、托管防护状态与逐策略 Lazy 地址引用的跨栈呈现守卫。
import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code } from './_helpers.ts'
import { featureCatalogEntries, licenseFeatureEnabled } from '../src/utils/licenseCapabilities.ts'
import type { LicenseOverview } from '../src/types/license.ts'

const overview = (): LicenseOverview => ({
  status: {
    edition: 'pro', active: true, in_grace: false, activation_supported: true,
    features: ['commercial_waf', 'commercial_ip', 'cloud_mgmt', 'security_audit'],
    feature_catalog: [
      { key: 'commercial_waf', enabled: false, scope: 'node' },
      { key: 'commercial_ip', enabled: true, scope: 'node' },
      { key: 'cloud_mgmt', enabled: false, scope: 'cloud' },
      { key: 'security_audit', enabled: true, scope: 'cloud' },
    ], fingerprint: '',
  },
  crowd_telemetry: { opt_in: false, licensed: true, eligible: true, last_report_at: '', last_accepted: 0, last_skipped: 0 },
  ip_feed: { version: 'feed-v1', generated_at: '', sha256: '', tier1_count: 1, tier2_count: 1, synced_at: '2026-12-17' },
  rule_packs: [], manifest_key_configured: true, cloud_url: '', cloud_opt_in: false,
  managed_defense: {
    policy_version: 'mds-1',
    rule_packs: { version: 'pack-a@1', last_known_good_version: 'pack-a@1', error_code: 'sync_failed', auto_update: true, auto_update_known: true },
    ip_feed: { version: 'feed-v1', last_known_good_version: 'feed-v1', auto_update: false, auto_update_known: true },
    schedule_days: [1, 2, 3, 4, 5, 6, 7], schedule_time: '04:00', schedule_known: true,
  },
})

test('能力目录只使用后端真实门，不从 features 或本地清单重建', () => {
  const value = overview()
  assert.deepEqual(featureCatalogEntries(value).map((entry) => entry.key), ['commercial_waf', 'commercial_ip', 'cloud_mgmt', 'security_audit'])
  assert.equal(licenseFeatureEnabled(value, 'commercial_waf'), false, 'features 中的装饰授权不得覆盖真实关闭门')
  assert.equal(licenseFeatureEnabled(value, 'commercial_ip'), true)
  assert.equal(licenseFeatureEnabled(value, 'cloud_mgmt'), false)
  assert.equal(licenseFeatureEnabled(value, 'security_audit'), true)
  value.status.feature_catalog = undefined
  assert.deepEqual(featureCatalogEntries(value), [])
  assert.equal(licenseFeatureEnabled(value, 'commercial_ip'), false, '缺目录时 fail-closed，不能回落 features')
})

test('授权与云服务分框，保留激活、隐私共享、八项目录；逐类版本可见，不展示聚合策略版本', () => {
  const src = code('src/components/settings/LicenseCard.vue')
  assert.match(src, /<el-dialog[^>]*v-model="licenseDialogVisible"/)
  assert.match(src, /<el-dialog[^>]*v-model="cloudDialogVisible"/)
  for (const marker of ['license-controls', 'license-catalog', 'license-cloud-form', 'managedDefense.title', 'license.privacyTitle']) {
    assert.ok(src.includes(marker), `授权/云弹框缺 ${marker}`)
  }
  assert.match(src, /featureCatalogEntries\(props\.overview\)/)
  assert.doesNotMatch(src, /PRO_FEATURE_SCOPES|Object\.keys\(PRO_|licensed\.has/)
  assert.match(src, /feature\.key === 'cloud_mgmt'/)
  assert.match(src, /cloud_backup/)
  // 2026-12-20 用户裁定（DS-MD-1）：聚合策略版本只是本机对已安装内容算出的指纹，没有可读含义，不再展示。
  assert.doesNotMatch(src, /managed_defense\?\.policy_version/)
  assert.match(src, /last_known_good_version/)
  assert.match(src, /error_code/)
  assert.match(src, /emit\('crowd-opt-in', \$event === true\)/)
  assert.match(src, /emit\('crowd-view-consent'\)/)
})

test('策略和库 UI 消费 feature_catalog，Lazy 地址只进入当前策略 deny refs', () => {
  const policies = code('src/views/security/SecurityPolicies.vue')
  assert.match(policies, /licenseFeatureEnabled\(res\.data, 'commercial_waf'\)/)
  assert.match(policies, /managedRulePackTip/)
  assert.match(policies, /v-model="ipACLListRefs"/)
  assert.match(policies, /:disabled="isLazyAddressList\(l\) && !lazyAddressSelectable"/)
  assert.doesNotMatch(policies, /LazyAddressReferenceSelector/)
  assert.match(policies, /rulePackDetectionOnly/)
  assert.match(policies, /rulePackExclusions/)
  assert.doesNotMatch(policies, /SecRule|directives/)

  const rules = code('src/views/SecurityRuleSets.vue')
  assert.match(rules, /licenseFeatureEnabled\(overview, 'commercial_ip'\)/)
  assert.match(rules, /managedIpLibraryScope/)
  assert.match(rules, /managed_defense\?\.rule_packs\?\.error_code/)
  assert.match(rules, /managed_defense\?\.ip_feed\?\.error_code/)
})

test('商业 umbrella 统一命名与稳定任务 key 有双语词条', () => {
  for (const locale of ['zh', 'en'] as const) {
    const src = code(`src/locales/${locale}/defense.ts`)
    for (const key of ['managedDefenseUpdate', 'managedDefenseService', 'managedIpLibrary', 'managedIpLibraryScope', 'managedRulePackTip', 'cloud_backup']) {
      assert.ok(src.includes(key), `${locale} 缺 ${key}`)
    }
    if (locale === 'zh') assert.ok(src.includes('托管防护服务'))
    else assert.ok(src.includes('Managed Defense Service'))
  }
})

test('§27.47 条款与守卫同时存在', () => {
  const spec = code('DESIGN_SPEC.md')
  for (const id of ['DS-P-12', 'DS-LIC-1', 'DS-PRIV-1', 'DS-MD-1', 'DS-LIB-2']) {
    assert.ok(spec.includes(id), `设计规范缺 ${id}`)
  }
})
