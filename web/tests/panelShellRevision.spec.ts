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

test('设置四卡使用两条独立纵列，基础表单按五个竖条分组且版本授权合并', () => {
  const baseGrid = section(settings(), '.basic-settings-grid {', '}')
  // 2026-12-20 用户裁定（DS-P-13）：双栏等宽，取代左窄右宽的 5fr : 7fr；仍是两轨，不是全宽单列。
  assert.match(baseGrid, /grid-template-columns:\s*minmax\(0,\s*1fr\)\s+minmax\(0,\s*1fr\)/)
  assert.doesNotMatch(baseGrid, /grid-template-areas/)
  assert.doesNotMatch(baseGrid, /5fr|7fr/)
  assert.match(settings(), /<CaddyGlobalSettings\s+class="basic-settings-caddy-card"/)
  assert.match(code('src/views/settings/CaddyGlobalSettings.vue'), /<SectionCard :class="\$attrs\.class"/)

  const src = basic()
  assert.match(src, /<div class="page-stack basic-settings-layout">/)
  assert.doesNotMatch(src, /settings-status-grid/)
  for (const area of ['form', 'upgrade', 'maintenance']) assert.match(src, new RegExp(`class="[^"]*basic-settings-${area}-card`))
  assert.match(src, /<AppUpgradePanel[\s\S]*?:edition-label="licenseEditionLabel"[\s\S]*?<LicenseCard[\s\S]*?<\/AppUpgradePanel>/)
  assert.match(upgrade(), /<slot name="actions"\s*\/>/)
  assert.match(upgrade(), /<slot\s*\/>/)
  assert.match(section(upgrade(), 'class="upgrade-current"', '</FormRow>'), /currentVersion[\s\S]*editionLabel/)
  assert.doesNotMatch(license(), /<SectionCard/)

  const groups = [...src.matchAll(/app\.settings\.basic\.groups\.(\w+)/g)].map((match) => match[1])
  assert.deepEqual(groups, ['logRetention', 'loginRegion', 'threatScreen', 'downloadToken', 'securityAccess'])
  const logs = section(src, 'groups.logRetention', 'groups.loginRegion')
  for (const marker of ['log.appLogLevel', 'log.taskLogSize', 'log.runLogSize', 'appLog.label', 'log.auditRetention', 'log.secEventRetention', 'log.notifyRetention']) {
    assert.ok(logs.includes(marker), `日志与保留缺 ${marker}`)
  }
  assert.doesNotMatch(logs, /caddy_log/)
  const login = section(src, 'groups.loginRegion', 'groups.threatScreen')
  assert.match(login, /log.loginExpiry[\s\S]*basic.tz.label/)
  const threat = section(src, 'groups.threatScreen', 'groups.downloadToken')
  assert.match(threat, /map.siteLocation[\s\S]*map.visualMode[\s\S]*map.trafficSample/)
  const download = section(src, 'groups.downloadToken', 'groups.securityAccess')
  assert.match(download, /proxy.label[\s\S]*proxy.accessToken/)
  const security = section(src, 'groups.securityAccess', '</el-form>')
  assert.match(security, /security.mfaLabel[\s\S]*security.lockout[\s\S]*tls.forceLabel[\s\S]*settings-save-row/)
})

test('检查升级与授权管理同处卡头，云服务入口在系统维护卡片并常显开启状态', () => {
  const host = basic()
  const actions = section(host, '<template #actions>', '</template>')
  assert.match(actions, /licenseCard\?\.openLicenseDialog\(\)/)
  // 2026-12-19 用户裁定（DS-C-10）：云服务是系统维护项——入口与开启状态放进系统维护卡片，
  // 卡头不再放第三个按钮。
  assert.doesNotMatch(actions, /cloudOptInLabel|openCloudDialog/, '卡头只保留检查升级与授权管理')
  assert.match(upgrade(), /preflightBtn[\s\S]*<slot name="actions"/)
  // 2026-12-19 用户裁定：「授权管理」不用 primary，与卡头其它操作按钮一致。
  for (const entry of ['license.manageEntry']) {
    const button = actions.match(new RegExp(`<el-button\\b[^>]*>(?:\\s|\\{\\{[^}]*\\}\\})*[^<]*${entry.replace('.', '\\.')}`))
    assert.ok(button, `未找到 ${entry} 按钮`)
    assert.doesNotMatch(button![0], /type="primary"/, `${entry} 按钮不得使用 primary`)
  }
  const maintenance = section(host, 'basic-settings-maintenance-card', '<CloudServiceOffDialog')
  const cloudRow = section(maintenance, 'basic.system.cloudService', 'basic.system.restart')
  assert.match(cloudRow, /<StatusTag :tone="cloudServiceTone\(cloudManagementLicensed, licenseOverview\.cloud_opt_in, licenseOverview\.consent_stale\)">\{\{ cloudServiceLabel \}\}<\/StatusTag>/, '云服务行常显开启状态（确认记录落后时转警示色，DS-LIC-7）')
  assert.match(cloudRow, /licenseCard\?\.openCloudDialog\(\)/, '「管理配置」打开同一个云服务弹框')
  // 2026-12-20 用户裁定（DS-C-10）：按钮叫「管理配置」，紧跟状态标签、在第二列左对齐，不在行尾右对齐。
  assert.match(cloudRow, /basic\.actions\.manageConfig'/)
  assert.match(cloudRow, /\{\{ cloudServiceLabel \}\}<\/StatusTag>\s*<el-button size="small" :disabled="licenseBusy" @click="licenseCard\?\.openCloudDialog\(\)">/, '按钮紧跟状态标签')
  assert.doesNotMatch(maintenance, /info-actions/, '维护卡不在行尾放动作列')
  assert.doesNotMatch(cloudRow, /settings\.license/, '维护卡片不引用授权词条域')
  assert.match(upgrade(), /<el-button size="small" :loading="checking"[^>]*>@click|<el-button size="small" :loading="checking"[^>]+@click="runCheck"/)
  assert.doesNotMatch(section(upgrade(), '<el-button size="small" :loading="checking"', '</el-button>'), /type="primary"/, '检查升级按钮不得使用 primary')

  const src = license()
  assert.doesNotMatch(src, /license-entry-actions|cloudEntry|cloudDialogTitle/)
  assert.match(src, /defineExpose\(\{ openLicenseDialog, openCloudDialog \}\)/)
  assert.ok(code('src/locales/zh/settings.ts').includes('"cloudOptInLabel": "云服务"'))
  assert.ok(code('src/locales/en/settings.ts').includes('"cloudOptInLabel": "Cloud services"'))
  assert.match(src, /<el-dialog[^>]*v-model="licenseDialogVisible"/)
  assert.match(src, /<el-dialog[^>]*v-model="cloudDialogVisible"/)
  const licenseDialog = section(src, 'v-model="licenseDialogVisible"', 'v-model="cloudDialogVisible"')
  const cloudDialog = section(src, 'v-model="cloudDialogVisible"', '<input ref="offlineInput"')
  for (const marker of ['license-controls', 'license.statusTitle', 'license.activationTitle', 'license-catalog']) assert.ok(licenseDialog.includes(marker), `授权框缺 ${marker}`)
  for (const marker of ['license-cloud-form', 'managedDefense.title', 'license.privacyTitle']) {
    assert.ok(!licenseDialog.includes(marker), `授权框混入云控制 ${marker}`)
    assert.ok(cloudDialog.includes(marker), `云框缺 ${marker}`)
  }
  assert.match(licenseDialog, /featureDescription\(feature\.key\)/)
  assert.doesNotMatch(licenseDialog, /catalogPreviewOpen|hideFeatures|previewFeatures|收起|Collapse/)
})

test('商业资源使用 Lazy 规则库与 Lazy 地址库，稳定键不变', () => {
  const zh = code('src/locales/zh/defense.ts') + code('src/locales/zh/settings.ts')
  assert.ok(zh.includes('Lazy 规则库'))
  assert.ok(zh.includes('Lazy 地址库'))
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
