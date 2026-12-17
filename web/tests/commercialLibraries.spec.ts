// 社区规则库与托管防护内容统一呈现（DESIGN_SPEC §27.47 DS-LIB-2 / DS-IPG-1）。
// SecurityRules 只展示已安装元数据；SecurityPolicies 是唯一策略使用/排除编辑面。
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { code, section } from './_helpers.ts'

const rules = (): string => code('src/views/security/SecurityRules.vue')

test('托管包与全局 IP 情报作为附加只读行进入既有库表，不替换社区库', () => {
  const src = rules()
  assert.match(src, /request\.get<APIResponse<LicenseOverview>>\('\/license'/)
  const rows = section(src, 'const libRows = computed<LibRow[]>', 'const ipLibraryLibRow')
  assert.match(rows, /rows\.push\(\.\.\.commercialLibraryRows\.value\)/)
  for (const community of ["key: 'crs'", "key: 'ip2region'", "key: 'threat'", "key: 'crawler'"]) {
    assert.ok(rows.includes(community), `社区库行被移除：${community}`)
  }
  const commercial = section(src, 'const commercialLibraryRows = computed', 'const libRows = computed')
  assert.match(commercial, /overview\?\.rule_packs/)
  assert.match(commercial, /overview\?\.ip_feed/)
  assert.match(commercial, /pack\.version/)
  assert.match(commercial, /pack\.rule_count/)
  assert.match(commercial, /commercial: true/)
  assert.match(commercial, /licenseFeatureEnabled\(overview, 'commercial_waf'\)/)
  assert.match(commercial, /licenseFeatureEnabled\(overview, 'commercial_ip'\)/)
  assert.match(commercial, /managed_defense\?\.rule_packs\?\.error_code/)
  assert.match(commercial, /managed_defense\?\.ip_feed\?\.error_code/)
})

test('托管行没有第二份更新调度；唯一动作前往策略使用与排除', () => {
  const src = rules()
  assert.match(src, /v-if="!row\.commercial"/)
  assert.match(src, /row\.commercial \? t\('common\.app\.views\.secRules\.lib\.policyUsage'\)/)
  const open = section(src, 'const openLibDialog = ', 'const threatUpdateLogRef')
  assert.match(open, /row\.commercial/)
  assert.match(open, /authStore\.setCurrentPage\('security-policies'\)/)
  assert.ok(!src.includes('/rule-packs') && !src.includes('rulePackExclusions'), '规则库页不得出现第二份策略编辑')
  const policies = code('src/views/security/SecurityPolicies.vue')
  assert.match(policies, /request\.put\(`\/security\/policies\/\$\{editingId\.value\}\/rule-packs`/)
  assert.match(policies, /rulePackExclusions/)
})

test('统一服务命名与全局情报说明双语成对，pack/source ID 保持数据契约', () => {
  for (const locale of ['zh', 'en'] as const) {
    const src = code(`src/locales/${locale}/defense.ts`)
    for (const key of ['managedDefenseService', 'managedWafLibrary', 'managedIpLibrary', 'managedIpLibraryScope', 'policyUsage', 'notInstalled']) {
      assert.ok(src.includes(key), `${locale} 缺 ${key}`)
    }
  }
  const src = rules()
  assert.match(src, /key: 'commercial-ip'/)
  assert.match(src, /key: `commercial-waf-\$\{pack\.pack_id\}`/)
  assert.match(src, /managedIpLibraryScope/)
})
