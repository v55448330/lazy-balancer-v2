// 面板壳修订（DESIGN_SPEC §27.48）：双栏设置、版本/版本授权合并卡、
// 授权与云服务分框、常显能力目录，以及 CRS/托管/自定义规则共用排除编辑器。
import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, section } from './_helpers.ts'
import { editorRowToRuleExclusion, ruleExclusionToEditorRow } from '../src/utils/rulePackSelection.ts'

const settings = (): string => code('src/views/Settings.vue')
const basic = (): string => code('src/views/settings/BasicSettings.vue')
const upgrade = (): string => code('src/components/settings/AppUpgradePanel.vue')
const license = (): string => code('src/components/settings/LicenseCard.vue')
const policies = (): string => code('src/views/security/SecurityPolicies.vue')

test('设置恢复 5:7 双栏，版本/版本授权/升级只有一个合并卡且无三卡状态行', () => {
  const baseGrid = section(settings(), '.basic-settings-grid {', '}')
  assert.match(baseGrid, /grid-template-columns:\s*minmax\(0,\s*5fr\)\s+minmax\(0,\s*7fr\)/)
  assert.doesNotMatch(baseGrid, /grid-template-columns:\s*minmax\(0,\s*1fr\)/)
  const src = basic()
  assert.doesNotMatch(src, /grid-template-columns:\s*repeat\(3,\s*minmax\(0,\s*1fr\)\)/)
  assert.match(src, /<AppUpgradePanel[\s\S]*?:edition-label="licenseEditionLabel"[\s\S]*?<LicenseCard[\s\S]*?<\/AppUpgradePanel>/)
  assert.match(upgrade(), /<slot\s*\/>/)
  assert.match(section(upgrade(), 'class="upgrade-current"', '</FormRow>'), /currentVersion[\s\S]*editionLabel/)
  assert.doesNotMatch(license(), /<SectionCard/)
})

test('授权管理与云服务共享是两个入口和两个弹框，授权框只含授权与常显收益目录', () => {
  const src = license()
  assert.match(src, /manageEntry/)
  assert.match(src, /cloudEntry/)
  assert.match(src, /<el-dialog[^>]*v-model="licenseDialogVisible"/)
  assert.match(src, /<el-dialog[^>]*v-model="cloudDialogVisible"/)
  const licenseDialog = section(src, 'v-model="licenseDialogVisible"', 'v-model="cloudDialogVisible"')
  const cloudDialog = section(src, 'v-model="cloudDialogVisible"', '<input ref="offlineInput"')
  for (const marker of ['license-summary', 'license-activation', 'license-catalog']) assert.ok(licenseDialog.includes(marker), `授权框缺 ${marker}`)
  for (const marker of ['license-cloud', 'managed-defense', 'license-privacy']) {
    assert.ok(!licenseDialog.includes(marker), `授权框混入云控制 ${marker}`)
    assert.ok(cloudDialog.includes(marker), `云框缺 ${marker}`)
  }
  assert.match(licenseDialog, /featureDescription\(feature\.key\)/)
  assert.doesNotMatch(licenseDialog, /catalogPreviewOpen|hideFeatures|previewFeatures|收起|Collapse/)
})

test('商业资源使用 Lazy 情报规则库与 Lazy 威胁地址库，稳定键不变', () => {
  const zh = code('src/locales/zh/defense.ts') + code('src/locales/zh/settings.ts')
  assert.ok(zh.includes('Lazy 情报规则库'))
  assert.ok(zh.includes('Lazy 威胁地址库'))
  const src = license()
  assert.match(src, /featureCatalogEntries\(props\.overview\)/)
  assert.match(src, /key: 'rule_packs'/)
  assert.match(src, /key: 'ip_feed'/)
})

test('CRS、自定义与托管规则复用同一四态排除编辑器，删除重复商业行形态', () => {
  const src = policies()
  const usages = src.match(/<RuleExclusionEditor\b/g) ?? []
  assert.ok(usages.length >= 2, 'CRS/自定义与托管规则必须都挂载共享编辑器')
  assert.match(src, /v-model:rows="crsExcludedRows"/)
  assert.match(src, /:disabled="exclusionFieldsOff \|\| isReadOnly"/)
  assert.match(src, /const exclusionFieldsOff = computed\(\(\) => form\.value\.mode === 'off'\)/)
  assert.match(src, /v-model:rows="rulePackExclusions\[pack\.pack_id\]"/)
  assert.match(src, /<RuleExclusionEditor\s+v-model:rows="rulePackExclusions\[pack\.pack_id\]"[\s\S]*?combined-scopes/)
  assert.doesNotMatch(src, /class="rule-pack-exclusion"/)
  assert.match(src, /allCustomRules[\s\S]*fetchExclusionSuggestions|fetchExclusionSuggestions[\s\S]*allCustomRules/)
  assert.match(section(src, 'const exclusionRowGhostLabel', 'const exclusionRowGhostTitle'), /allCustomRules\.value\.some\(\(rule\) => String\(rule\.id\) === v\)/)
  assert.match(section(src, 'const exclusionRowGhostTitle', 'const crsFieldsOff'), /allCustomRules\.value\.some\(\(rule\) => String\(rule\.id\) === v\)/)
  const editor = code('src/components/security/RuleExclusionEditor.vue')
  for (const scope of ['all', 'ip', 'list', 'path']) assert.match(editor, new RegExp(`value="${scope}"`))
  for (const scope of ['path_ip', 'path_list']) assert.match(editor, new RegExp(`v-if="combinedScopes" value="${scope}"`))
  assert.match(editor, /v-model="row\.ips"/)
  assert.match(editor, /v-model="row\.listRefs"/)
  assert.match(editor, /v-model="row\.path"/)
})

test('托管排除按稳定名单 ID 往返，组合路径与来源条件不丢字段', () => {
  const list = ruleExclusionToEditorRow({ rule_id: 'rule-a', listRefs: [7, 11] })
  assert.deepEqual(list, { target: 'rule-a', scope: 'list', ips: [], listRefs: [7, 11], path: '' })
  assert.deepEqual(editorRowToRuleExclusion(list), { rule_id: 'rule-a', listRefs: [7, 11] })
  assert.deepEqual(editorRowToRuleExclusion({ target: 'rule-b', scope: 'ip', ips: ['203.0.113.4', '2001:db8::/32'], listRefs: [], path: '' }), {
    rule_id: 'rule-b', client_ip: '203.0.113.4,2001:db8::/32',
  })
  assert.deepEqual(editorRowToRuleExclusion({ target: 'rule-c', scope: 'path', ips: [], listRefs: [], path: '/api' }), {
    rule_id: 'rule-c', path_prefix: '/api',
  })
  assert.deepEqual(editorRowToRuleExclusion({ target: 'rule-d', scope: 'all', ips: ['203.0.113.4'], listRefs: [7], path: '/ignored' }), { rule_id: 'rule-d' })

  for (const combined of [
    { rule_id: 'rule-path-ip', path_prefix: '/api', client_ip: '203.0.113.4,2001:db8::/32' },
    { rule_id: 'rule-path-list', path_prefix: '/api', listRefs: [7, 11] },
  ]) {
    const row = ruleExclusionToEditorRow(combined)
    assert.equal(row.path, '/api')
    assert.deepEqual(editorRowToRuleExclusion(row), combined)
  }
})
