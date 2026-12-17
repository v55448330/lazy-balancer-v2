// 授权入口与版本/维护分卡（DESIGN_SPEC §27.47 DS-P-12）：
// 卡片只给摘要与入口，授权/云端/隐私/能力目录统一在专属弹框。
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { existsSync } from 'node:fs'

import { code, section } from './_helpers.ts'
import { SETTINGS_TAB_IDS, settingsTabOfPage } from '../src/utils/settingsPages.ts'

const basic = (): string => code('src/views/settings/BasicSettings.vue')
const card = (): string => code('src/components/settings/LicenseCard.vue')

test('独立授权分页无残留，唯一入口是基础设置授权卡', () => {
  assert.equal(existsSync(new URL('../src/views/settings/LicenseCloudSettings.vue', import.meta.url)), false)
  assert.ok(!SETTINGS_TAB_IDS.includes('license' as never))
  assert.equal(settingsTabOfPage('settings-license'), null)
  assert.ok(!code('src/views/Settings.vue').includes('LicenseCloudSettings'))
  assert.ok(!code('src/components/layout/AppLayout.vue').includes('settings-license'))
  assert.match(basic(), /<LicenseCard[\s\S]*?:overview="licenseOverview"[\s\S]*?:snapshot-confirmed="licenseSnapshotConfirmed"/)
})

test('版本卡只含版本与更新；系统维护与授权弹框各自独立', () => {
  const src = basic()
  const version = section(src, '<SectionCard class="info-card" :title="t(\'app.settings.basic.system.title\')">', '</SectionCard>')
  assert.match(version, /basic\.system\.version/)
  assert.match(version, /openUpdateDialog/)
  for (const forbidden of ['system.runMode', 'system.backup', 'system.restart', 'settings.license', 'featureCatalog']) {
    assert.ok(!version.includes(forbidden), `版本卡不得混入 ${forbidden}`)
  }
  const maintenance = section(src, "t('app.settings.basic.system.maintenanceTitle')", '</SectionCard>')
  for (const marker of ['system.runMode', 'system.backup', 'system.restart']) assert.ok(maintenance.includes(marker), `系统维护卡缺 ${marker}`)
  assert.doesNotMatch(maintenance, /settings\.license|featureCatalog/)
  assert.match(card(), /<SectionCard[^>]*:title="t\('app\.settings\.license\.title'\)"/)
  assert.match(card(), /<el-dialog[^>]*v-model="licenseDialogVisible"/)
  const cardBody = section(card(), '<SectionCard', '<el-dialog')
  assert.doesNotMatch(cardBody, /license-activation|license-catalog|license-cloud|license-privacy/)
})

test('授权宿主消费 GET /license，保留五个授权/云端写入口', () => {
  const src = basic()
  assert.ok(src.includes("request.get<APIResponse<LicenseOverview>>('/license'"))
  for (const write of [
    "request.post('/license/activate'",
    "request.post('/license/offline'",
    "request.post('/license/sync'",
    "request.post('/license/deactivate'",
    "request.put('/license/cloud-opt-in', { enabled })",
  ]) assert.ok(src.includes(write), `缺写入口 ${write}`)
  assert.ok(!card().includes('request.'), '授权卡只负责呈现与事件，写请求仍归宿主')
})

test('社区版可从同一弹框预览真实目录；专业版显示实际门状态', () => {
  const src = card()
  assert.match(src, /const catalogPreviewOpen = ref\(false\)/)
  assert.match(src, /v-if="isProLicense \|\| catalogPreviewOpen"/)
  assert.match(src, /v-for="feature in featureCatalog"/)
  assert.match(src, /featureCatalogEntries\(props\.overview\)/)
  const state = section(src, 'const featureStateLabel =', 'const featureLabel =')
  assert.match(state, /if \(!props\.snapshotConfirmed\)[\s\S]*featureUnknown/)
  assert.match(state, /if \(!isProLicense\.value\)[\s\S]*featurePreview/)
  assert.match(state, /feature\.enabled[\s\S]*featureEnabled[\s\S]*featureDisabled/)
})

test('隐私数据共享只在弹框，开关仍由 BasicSettings 的唯一 consent 写路径处理', () => {
  const src = card()
  assert.match(src, /class="license-privacy"/)
  assert.match(src, /overview\.crowd_telemetry\.eligible/)
  assert.match(src, /emit\('crowd-opt-in', \$event === true\)/)
  assert.match(src, /emit\('crowd-view-consent'\)/)
  const host = basic()
  assert.match(host, /@crowd-opt-in="onCrowdToggle"/)
  assert.match(host, /@crowd-view-consent="openCrowdConsentDialog\(true\)"/)
  assert.ok(host.includes("request.put('/license/crowd-telemetry'"))
  assert.ok(host.includes('CrowdConsentDialog'))
})

test('激活与离线导入在弹框独立动作区，同步失败也刷新逐类状态', () => {
  const src = card()
  const activation = section(src, '<div class="license-activation">', '<input ref="offlineInput"')
  const actions = section(activation, '<div class="license-activation-actions">', '</div>')
  assert.match(actions, /offlineBtn/)
  assert.match(actions, /activateBtn/)
  const sync = section(basic(), 'const sync = async', 'const deactivate = async')
  assert.match(sync, /finally \{[\s\S]*await loadLicenseSnapshot\(\)/)
})

test('授权与云服务写函数有函数体自门，不只依赖 disabled', () => {
  const src = basic()
  assert.match(section(src, 'const activate = async', 'const onOfflineFile = async'), /!status\.value\.activation_supported/)
  assert.match(section(src, 'const onOfflineFile = async', 'const sync = async'), /!status\.value\.activation_supported/)
  assert.match(section(src, 'const sync = async', 'const deactivate = async'), /!managedDefenseLicensed\.value/)
  assert.match(section(src, 'const deactivate = async', 'const setCloudOptIn ='), /!isProLicense\.value/)
  const optIn = section(src, 'const setCloudOptIn = async', 'const proOnboardingVisible')
  assert.match(optIn, /!cloudManagementLicensed\.value/)
  assert.match(optIn, /cloudOptInSaving\.value/)
})
