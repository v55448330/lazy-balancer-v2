// 「授权与云端」分页（views/settings/LicenseCloudSettings.vue）接线钉：
//
// 1. 数据源只有两个只读接口：GET /license（授权/云端内容概况）与 GET /system/info
//    （版本更新检查结果）；写入口恰五个且与后端端点一一对应——在线激活、导入离线
//    授权包、立即同步、清除授权、众包自愿开关。没有第六个写入口，也没有任何演示数据。
// 2. 专业版门：清除授权与立即同步只在授权有效时渲染；众包开关在无资格时禁用。
// 3. 版本更新提示只认验签通过且确有更新的结果（未验签的清单不产生提示）。
// 4. 特性名是词表：后端给稳定码，未知码原样显示，读取过 hasOwn。
// 5. 离线授权包以文件原文整体提交（请求体就是 .lboffline 文档，不包信封）。
// 6. 文案全部走词条；页签在清单与侧栏各登记一次。
//
// 运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, repoCode, section } from './_helpers.ts'
import { SETTINGS_TAB_IDS, settingsTabOfPage } from '../src/utils/settingsPages.ts'

const view = (): string => code('src/views/settings/LicenseCloudSettings.vue')

test('数据源：只读两个接口，写入口恰五个并与后端路由一一对应', () => {
  const src = view()
  assert.ok(src.includes("request.get<APIResponse<LicenseOverview>>('/license')"), '概况来自 GET /license')
  assert.ok(src.includes("request.get<APIResponse<SystemInfo>>('/system/info')"), '版本更新来自 GET /system/info')
  const writes = [...src.matchAll(/request\.(post|put|delete)(?:<[^>]*>)?\(\s*'([^']+)'/g)].map((m) => `${m[1].toUpperCase()} ${m[2]}`)
  assert.deepEqual(writes, [
    'POST /license/activate',
    'POST /license/offline',
    'POST /license/sync',
    'POST /license/deactivate',
    'PUT /license/crowd-telemetry',
  ])
  // 后端路由登记（跨栈对表）：五个写入口都在 middleware 的 admin 组里。
  const routes = repoCode('internal/middleware/middleware.go')
  for (const [method, path] of [['POST', 'activate'], ['POST', 'offline'], ['POST', 'sync'], ['POST', 'deactivate'], ['PUT', 'crowd-telemetry']]) {
    assert.ok(routes.includes(`admin.${method}("/license/${path}", h.`), `后端缺 ${method} /license/${path}`)
  }
})

test('专业版门：清除授权与立即同步只在授权有效时渲染', () => {
  const src = view()
  assert.match(src, /<template v-if="isPro" #actions>\s*<el-button[^>]*@click="deactivate"/, '清除授权受 isPro 门')
  assert.match(src, /<template v-if="isPro" #actions>\s*<el-button[^>]*@click="sync"/, '立即同步受 isPro 门')
  assert.match(src, /const isPro = computed\(\(\) => status\.value\.edition === 'pro' && status\.value\.active\)/, '专业版 = 版本为 pro 且授权有效（过期未宽限不算）')
  assert.match(src, /:disabled="busy \|\| !overview\.crowd_telemetry\.eligible"[^>]*@change="setCrowdOptIn"/, '众包开关在无资格时禁用')
})

test('版本更新提示只认验签通过且确有更新的结果', () => {
  const src = view()
  assert.match(
    src,
    /const releaseAvailable = computed\(\(\) => release\.value\?\.signature_verified === true && release\.value\.update_available === true && !!release\.value\.latest_version\)/,
  )
  assert.match(src, /<template v-if="releaseAvailable">/, '版本明细只在可提示时渲染')
})

test('特性名是词表：未知码原样显示，读取过 hasOwn', () => {
  const src = view()
  assert.match(src, /Object\.prototype\.hasOwnProperty\.call\(names, feature\) \? names\[feature\] : feature/)
  const zh = code('src/locales/zh/settings.ts')
  const en = code('src/locales/en/settings.ts')
  const zhBlock = section(zh, '"featureNames": {', '}')
  const enBlock = section(en, '"featureNames": {', '}')
  // 与后端签发侧特性清单逐一对应（跨栈对表）。
  const backend = repoCode('internal/entitlement/entitlement.go')
  const features = [...backend.matchAll(/Feature[A-Za-z]+\s+=\s+"([a-z_]+)"/g)].map((m) => m[1])
  assert.ok(features.length >= 7, `后端特性清单应为 7 项，实际 ${features.length}`)
  for (const feature of features) {
    assert.ok(zhBlock.includes(`"${feature}":`), `zh 词表缺特性 ${feature}`)
    assert.ok(enBlock.includes(`"${feature}":`), `en 词表缺特性 ${feature}`)
  }
})

test('离线授权包以文件原文整体提交（不包信封）', () => {
  const src = view()
  assert.match(src, /const body = await file\.text\(\)\s*await request\.post\('\/license\/offline', body, \{ headers: \{ 'Content-Type': 'application\/json' \} \}\)/)
})

test('文案全部走词条，模板零硬编码中文', () => {
  const src = view()
  const template = src.slice(0, src.indexOf('<script setup'))
  assert.ok(!/[\u4e00-\u9fff]/.test(template), '模板不得出现硬编码中文')
  assert.ok(!src.includes('「') && !src.includes('」'), '界面文本不用直角引号')
})

test('页签登记：清单含 license，页键可逆，Settings 与侧栏各挂一次', () => {
  assert.ok(SETTINGS_TAB_IDS.includes('license'))
  assert.equal(settingsTabOfPage('settings-license'), 'license')
  const settings = code('src/views/Settings.vue')
  assert.match(settings, /<LicenseCloudSettings\s+v-else-if="activeTab === 'license'"/)
  assert.match(settings, /import LicenseCloudSettings from '\.\/settings\/LicenseCloudSettings\.vue'/)
  const layout = code('src/components/layout/AppLayout.vue')
  assert.match(layout, /<el-menu-item index="settings-license" @click="goPage\('settings-license'\)">[\s\S]*?NAV_LABELS\['settings-license'\]/)
  assert.match(layout, /<el-icon><Medal \/><\/el-icon>/)
})

test('OIDC 对话框：专业版提示横幅取后端稳定字段，无授权时禁用保存与连接测试（删除仍可用）', () => {
  const src = code('src/views/settings/OIDCSettings.vue')
  assert.ok(src.includes('pro_feature_available'), '读取后端 pro_feature_available')
  assert.match(src, /<el-alert v-if="!proFeature" type="info" :closable="false" show-icon class="mb12"\s*:title="t\('app\.settings\.oidc\.proRequiredBanner'\)"/)
  const footer = section(src, '<div class="dialog-footer">', '</div>')
  assert.match(footer, /@click="test"[^>]*/, '连接测试按钮存在')
  assert.ok(/<el-button[^>]*@click="test"[^>]*:disabled="[^"]*!proFeature/.test(footer) || /<el-button[^>]*:disabled="[^"]*!proFeature[^>]*@click="test"/.test(footer), '连接测试在无授权时禁用')
  assert.ok(/<el-button[^>]*type="primary"[^>]*:disabled="[^"]*!proFeature[^>]*@click="save"/.test(footer) || /<el-button[^>]*:disabled="[^"]*!proFeature[^>]*type="primary"[^>]*@click="save"/.test(footer), '保存并启用在无授权时禁用')
  assert.ok(!/:disabled="[^"]*!proFeature[^"]*"[^>]*@click="remove"/.test(footer) && !/@click="remove"[^>]*:disabled="[^"]*!proFeature/.test(footer), '删除配置不受专业版门限制')
})
