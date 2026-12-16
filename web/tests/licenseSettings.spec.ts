// 授权并入基础设置（DESIGN_SPEC §27.46 DS-P-11）：
// 独立页/导航/页键完整退役；完整专业版能力目录、云服务与连接状态归入版本/授权卡。
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { existsSync } from 'node:fs'

import { code, section } from './_helpers.ts'
import { SETTINGS_TAB_IDS, settingsTabOfPage } from '../src/utils/settingsPages.ts'

const basic = (): string => code('src/views/settings/BasicSettings.vue')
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

test('版本/授权卡消费 GET /license，保留五个授权/云端写入口', () => {
  const src = basic()
  assert.ok(src.includes("request.get<APIResponse<LicenseOverview>>('/license'"))
  for (const write of [
    "request.post('/license/activate'",
    "request.post('/license/offline'",
    "request.post('/license/sync'",
    "request.post('/license/deactivate'",
    "request.put('/license/cloud-opt-in', { enabled })",
  ]) assert.ok(src.includes(write), `缺写入口 ${write}`)
})

test('八项专业版能力在社区版与专业版均展示，逐项带启用/禁用标签', () => {
  const src = basic()
  assert.match(src, /status\.value\.feature_catalog/)
  assert.match(src, /v-for="feature in featureCatalog"/)
  assert.match(src, /:tone="boolTone\(feature\.enabled\)"/)
  assert.match(src, /feature\.enabled \? t\('app\.settings\.license\.featureEnabled'\) : t\('app\.settings\.license\.featureDisabled'\)/)
  const item = section(src, "t('app.settings.license.features')", "t('app.settings.license.cloudOptInLabel')")
  assert.doesNotMatch(item, /v-if="isPro/, '能力目录不得只在专业版渲染')
  const types = code('src/types/license.ts')
  for (const feature of ALL_FEATURES) {
    assert.ok(types.includes(`'${feature}'`), `类型缺 ${feature}`)
    for (const locale of ['zh', 'en'] as const) {
      assert.ok(code(`src/locales/${locale}/settings.ts`).includes(`"${feature}":`), `${locale} 缺 ${feature}`)
    }
  }
})

test('不展示从节点上限、云端地址或公钥；云端只显示状态与最近心跳', () => {
  const src = basic()
  for (const forbidden of ['nodeLimitLabel', 'license.nodeLimit', 'overview.cloud_url', 'license.manifestKey', 'max_slave_nodes']) {
    assert.ok(!src.includes(forbidden), `禁止展示 ${forbidden}`)
  }
  assert.match(src, /cloudConnectionLabel/)
  assert.match(src, /cloudConnection\.last_heartbeat_at/)
  assert.match(src, /cloudConnectionTone\(cloudConnection\.state\)/)
})

test('动作位于独立动作区，不附着版本标签或授权输入框', () => {
  const src = basic()
  const version = section(src, "t('app.settings.basic.system.version')", "t('app.settings.basic.system.runMode')")
  assert.ok(version.includes('info-actions'), '版本更新动作有独立动作区')
  const activation = section(src, "t('app.settings.license.activateKeyLabel')", "t('app.settings.basic.system.backup')")
  const input = section(activation, 'class="info-value"', '</div>')
  assert.ok(!input.includes('activateBtn'), '激活按钮不得塞在授权输入框内容区')
  assert.match(activation, /class="info-actions"[^>]*>[\s\S]*?@click="activate"/)
})

test('授权与云服务写函数有函数体自门，不只依赖 disabled', () => {
  const src = basic()
  assert.match(section(src, 'const activate = async', 'const onOfflineFile = async'), /!status\.value\.activation_supported/)
  assert.match(section(src, 'const onOfflineFile = async', 'const sync = async'), /!status\.value\.activation_supported/)
  assert.match(section(src, 'const sync = async', 'const deactivate = async'), /!isProLicense\.value/)
  assert.match(section(src, 'const deactivate = async', 'const stateNote ='), /!isProLicense\.value/)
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
