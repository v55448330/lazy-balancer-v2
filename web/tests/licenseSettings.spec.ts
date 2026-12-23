// 授权入口与版本/维护分卡（DESIGN_SPEC §27.48 DS-P-13/DS-DG-14）：
// 版本、版本标签与升级合并；授权管理、云服务分属两个弹框。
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

test('版本、版本标签与升级合并；版本与维护分属左右独立列', () => {
  const src = basic()
  assert.doesNotMatch(src, /system\.title/)
  assert.match(src, /<AppUpgradePanel[\s\S]*?:current-version="appVersion"[\s\S]*?:edition-active="isProLicense"\s*>/)
  // 卡片不再挂更新徽标（2026-12-21 用户裁定：检查升级统一由按钮触发，DS-UP-3）。
  assert.doesNotMatch(src, /update-available=|update-badge-version=|open-update=/)
  assert.doesNotMatch(src, /settings-status-grid/)
  assert.match(src, /class="basic-settings-upgrade-card"/)
  const maintenance = section(src, "t('app.settings.basic.system.maintenanceTitle')", '</SectionCard>')
  for (const marker of ['system.runMode', 'system.backup', 'system.restart']) assert.ok(maintenance.includes(marker), `系统维护卡缺 ${marker}`)
  assert.doesNotMatch(maintenance, /settings\.license|featureCatalog/)
  const shell = code('src/views/Settings.vue')
  const baseGrid = section(shell, '.basic-settings-grid {', '}')
  // 2026-12-20 用户裁定（DS-P-13）：双栏等宽，取代左窄右宽的 5fr : 7fr。
  assert.match(baseGrid, /grid-template-columns: minmax\(0, 1fr\) minmax\(0, 1fr\)/)
  assert.doesNotMatch(baseGrid, /5fr|7fr/)
  assert.doesNotMatch(baseGrid, /grid-template-areas/)
  assert.match(src, /basic-settings-column basic-settings-column--primary/)
  assert.match(src, /basic-settings-column basic-settings-column--secondary/)
  assert.match(src, /class="info-card basic-settings-maintenance-card"/)
  assert.doesNotMatch(card(), /<SectionCard/)
  assert.match(card(), /<el-dialog[^>]*v-model="licenseDialogVisible"/)
  assert.match(card(), /<el-dialog[^>]*v-model="cloudDialogVisible"/)
  const cardBody = section(card(), '<div class="license-entry-panel">', '<el-dialog')
  assert.doesNotMatch(cardBody, /license-activation|license-catalog|license-cloud|license-privacy/)
})

test('授权宿主消费 GET /license，保留五个授权/云端写入口', () => {
  const src = basic()
  assert.ok(src.includes("request.get<APIResponse<LicenseOverview>>('/license'"))
  for (const write of [
    "request.post<APIResponse<LicenseActivationResponse>>('/license/activate'",
    "request.post<APIResponse<LicenseActivationResponse>>('/license/offline'",
    "request.post('/license/sync'",
    "request.post('/license/deactivate'",
    "request.put('/license/cloud-opt-in', enabled",
  ]) assert.ok(src.includes(write), `缺写入口 ${write}`)
  assert.ok(!card().includes('request.'), '授权卡只负责呈现与事件，写请求仍归宿主')
})

test('能力目录常显并按节点与云端分组，隐私共享不冒充收益', () => {
  const src = card()
  assert.doesNotMatch(src, /catalogPreviewOpen|hideFeatures|previewFeatures/)
  assert.match(src, /class="license-dialog-layout"/)
  // 2026-12-20 用户裁定：授权弹框两栏等宽，取代左窄右宽的 0.85fr : 1.15fr（右栏能力目录留白过多）。
  const layout = section(card(), '.license-dialog-layout {', '}')
  assert.match(layout, /grid-template-columns: minmax\(280px, 1fr\) minmax\(0, 1fr\)/)
  assert.doesNotMatch(layout, /0?\.85fr|1\.15fr/)
  assert.match(src, /v-for="feature in nodeFeatures"/)
  assert.match(src, /v-for="feature in cloudFeatures"/)
  assert.match(src, /featureCatalogEntries\(props\.overview\)\.filter\(\(entry\) => entry\.key !== 'crowd_telemetry'\)/)
  assert.match(src, /featureDescription\(feature\.key\)/)
  const state = section(src, 'const featureStateLabel =', 'const featureLabel =')
  assert.match(state, /if \(!props\.snapshotConfirmed\)[\s\S]*featureUnknown/)
  assert.match(state, /if \(!isProLicense\.value\)[\s\S]*featurePreview/)
  assert.match(state, /feature\.enabled[\s\S]*featureEnabled[\s\S]*featureDisabled/)
  for (const locale of ['zh', 'en']) {
    const dict = code(`src/locales/${locale}/settings.ts`)
    assert.match(dict, /featureDescriptions/)
    assert.match(dict, /unlimited_nodes/)
    assert.match(dict, /security_audit/)
  }
  assert.ok(code('src/locales/zh/settings.ts').includes('"security_audit": "云端安全检查"'))
  assert.ok(!code('src/locales/zh/settings.ts').includes('"security_audit": "安全审计增强"'))
})

test('隐私数据共享只在弹框，开关仍由 BasicSettings 的唯一 consent 写路径处理', () => {
  const src = card()
  assert.match(src, /class="license-cloud-form"/)
  assert.match(section(src, `<el-form-item :label="t('app.settings.license.crowdDataLabel')">`, '</el-form-item>'), /overview\.crowd_telemetry\.eligible/)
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
  const activation = section(src, `<DialogSectionHeader :title="t('app.settings.license.activationTitle')" />`, '<input ref="offlineInput"')
  const actions = section(activation, '<div class="license-activation-actions">', '</div>')
  assert.match(actions, /offlineBtn/)
  assert.match(actions, /activateBtn/)
  const sync = section(basic(), 'const sync = async', 'const deactivate = async')
  assert.match(sync, /finally \{[\s\S]*await loadLicenseSnapshot\(\)/)
})

test('离线授权节点开关只禁「开」方向；众包同意过期给出重新确认动作', () => {
  const src = card()
  // 开关本体保持可点（「关」方向永远可用——残留开启值必须能被手动关闭），
  // 离线说明仍以 FormNote 呈现。
  assert.match(src, /:disabled="busy \|\| !cloudManagementLicensed"/)
  assert.match(src, /<FormNote v-else-if="cloudOptInOffline" :text="t\('app\.settings\.license\.cloudOptInOffline'\)" \/>/)
  const gate = section(src, 'const onCloudSwitchChange = (value: string | number | boolean): void => {', '\n}', )
  assert.match(gate, /value === true && props\.overview\.cloud_opt_in_available === false/, '「开」方向必须被可用性投影拦下')
  assert.match(gate, /emit\('cloud-opt-in', value === true\)/)
  // 判别自检：把「开」方向守卫删掉（回退旧形态）必须被同一判据判红。
  const regressedGate = gate.replace('if (value === true && props.overview.cloud_opt_in_available === false) return\n  ', '')
  assert.doesNotMatch(regressedGate, /cloud_opt_in_available === false\) return/, '判别自检：无守卫的处理函数必须被同一判据判红')

  // 众包同意记录落后当前文本版本：上报已暂停——说明文案之外必须有「重新确认」动作，
  // 确认时对已开启的开关原样提交 opt_in:true（不经关→开切换，水位由后端保持）。
  const crowdStale = section(src, 'const crowdStale = computed', 'const crowdHint = computed')
  assert.match(crowdStale, /crowd_telemetry\.consent_stale === true/)
  assert.match(src, /<p v-if="crowdStale">[\s\S]*?t\('app\.settings\.license\.crowdStaleHint'\)[\s\S]*?emit\('crowd-reconfirm'\)[\s\S]*?<\/p>/)
  assert.match(src, /\(e: 'crowd-reconfirm'\): void/)

  const host = basic()
  assert.match(host, /@crowd-reconfirm="onCrowdReconfirm"/)
  const reconfirm = section(host, 'const onCrowdReconfirm = (): void => {', '\n}')
  assert.match(reconfirm, /openCrowdConsentDialog\(false\)/, '重新确认打开确认弹框（confirm 形态）')
  const confirmPath = section(host, 'const confirmCrowdConsent = async (): Promise<void> => {', 'const crowdOptOutFlow')
  assert.match(confirmPath, /opt_in: true/, '确认提交原样 opt_in:true（开关已开时后端保持水位）')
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
