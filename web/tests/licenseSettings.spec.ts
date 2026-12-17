// 授权并入基础设置（DESIGN_SPEC §27.46 DS-P-11）：版本、授权、系统维护分卡；
// 社区版按需预览能力，专业版查看实际授权项，云服务控件不扩散到其它设置卡。
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { existsSync } from 'node:fs'

import { code, section } from './_helpers.ts'
import { SETTINGS_TAB_IDS, settingsTabOfPage } from '../src/utils/settingsPages.ts'

const basic = (): string => code('src/views/settings/BasicSettings.vue')
const card = (): string => code('src/components/settings/LicenseCard.vue')
const ALL_FEATURES = ['unlimited_nodes', 'oidc', 'commercial_waf', 'commercial_ip', 'cloud_mgmt', 'security_audit', 'auto_update', 'crowd_telemetry'] as const

test('独立授权页、导航、路由与组件无残留', () => {
  assert.equal(existsSync(new URL('../src/views/settings/LicenseCloudSettings.vue', import.meta.url)), false)
  assert.ok(!SETTINGS_TAB_IDS.includes('license' as never))
  assert.equal(settingsTabOfPage('settings-license'), null)
  assert.ok(!code('src/views/Settings.vue').includes('LicenseCloudSettings'))
  assert.ok(!code('src/components/layout/AppLayout.vue').includes('settings-license'))
  const views = code('src/locales/zh/views.ts')
  assert.doesNotMatch(section(views, 'settingsTab: {', '},'), /^\s*license:/m)
  assert.doesNotMatch(section(views, 'settingsDesc: {', '},'), /^\s*license:/m)
})

test('版本卡只含版本与更新；授权和系统维护各自独立成卡', () => {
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
  assert.match(src, /<LicenseCard[\s\S]*?:overview="licenseOverview"[\s\S]*?:snapshot-confirmed="licenseSnapshotConfirmed"/)
  assert.match(card(), /<SectionCard[^>]*:title="t\('app\.settings\.license\.title'\)"/)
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

test('社区默认精简，按需预览八项；专业版默认展开实际授权项', () => {
  const src = card()
  assert.match(src, /const catalogPreviewOpen = ref\(false\)/)
  assert.match(src, /v-if="isProLicense \|\| catalogPreviewOpen"/)
  assert.match(src, /v-if="!isProLicense"[^>]*@click="catalogPreviewOpen = !catalogPreviewOpen"/)
  assert.match(src, /v-for="feature in featureCatalog"/)
  const state = section(src, 'const featureStateLabel =', 'const featureLabel =')
  assert.match(state, /if \(!props\.snapshotConfirmed\)[\s\S]*featureUnknown/)
  assert.match(state, /if \(!isProLicense\.value\)[\s\S]*featurePreview/)
  assert.match(state, /feature\.enabled[\s\S]*featureEnabled[\s\S]*featureDisabled/)
  const types = code('src/types/license.ts')
  for (const feature of ALL_FEATURES) {
    assert.ok(types.includes(`'${feature}'`), `类型缺 ${feature}`)
    assert.ok(src.includes(`${feature}:`), `授权卡目录缺 ${feature}`)
    for (const locale of ['zh', 'en'] as const) {
      assert.ok(code(`src/locales/${locale}/settings.ts`).includes(`"${feature}":`), `${locale} 缺 ${feature}`)
    }
  }
})

test('云服务与连接状态只在有效专业版渲染，社区不出现禁用控件', () => {
  const src = card()
  const cloud = section(src, '<div v-if="isProLicense" class="license-cloud">', '</div>\n\n    <div v-if="activationOpen"')
  for (const marker of ['cloudOptInLabel', 'cloudConnectionLabel', 'cloudConnection.last_heartbeat_at', "emit('sync')", "emit('cloud-opt-in', $event === true)"]) {
    assert.ok(cloud.includes(marker), `专业版云服务区缺 ${marker}`)
  }
  assert.doesNotMatch(cloud, /cloud_url|fingerprint/)
})

test('不展示节点数量上限、云端地址或公钥', () => {
  const src = `${basic()}\n${card()}`
  for (const forbidden of ['nodeLimitLabel', 'license.nodeLimit', 'overview.cloud_url', 'license.manifestKey', 'max_slave_nodes']) {
    assert.ok(!src.includes(forbidden), `禁止展示 ${forbidden}`)
  }
  for (const locale of ['zh', 'en'] as const) {
    const translations = code(`src/locales/${locale}/settings.ts`)
    assert.ok(!translations.includes('"unlimited_nodes": "不限从节点"'))
    assert.ok(!translations.includes('"unlimited_nodes": "Unlimited slaves"'))
  }
})

test('激活与离线导入位于独立动作区，不附着授权输入框', () => {
  const src = card()
  const activation = section(src, '<div v-if="activationOpen" class="license-activation">', '<input ref="offlineInput"')
  const input = section(activation, '<el-input', '/>')
  assert.ok(!input.includes('activateBtn'), '激活按钮不得塞在授权输入框内')
  const actions = section(activation, '<div class="license-activation-actions">', '</div>')
  assert.match(actions, /offlineBtn/)
  assert.match(actions, /activateBtn/)
})

test('授权与云服务写函数有函数体自门，不只依赖 disabled', () => {
  const src = basic()
  assert.match(section(src, 'const activate = async', 'const onOfflineFile = async'), /!status\.value\.activation_supported/)
  assert.match(section(src, 'const onOfflineFile = async', 'const sync = async'), /!status\.value\.activation_supported/)
  assert.match(section(src, 'const sync = async', 'const deactivate = async'), /!isProLicense\.value/)
  assert.match(section(src, 'const deactivate = async', 'const setCloudOptIn ='), /!isProLicense\.value/)
  const optIn = section(src, 'const setCloudOptIn = async', 'const proOnboardingVisible')
  assert.match(optIn, /!isProLicense\.value/)
  assert.match(optIn, /cloudOptInSaving\.value/)
})

test('OIDC 专业版提示指向基础设置，不再引用已删除分页', () => {
  for (const locale of ['zh', 'en'] as const) {
    const src = code(`src/locales/${locale}/settings.ts`)
    assert.ok(!src.includes('Settings › License') && !src.includes('设置 › 授权'))
  }
})
