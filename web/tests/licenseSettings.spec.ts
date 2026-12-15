// 「授权」分页（views/settings/LicenseCloudSettings.vue）接线钉（2026-12-15 重设计后）：
//
// 1. 数据源只有一个只读接口：GET /license（授权状态与云端连接概况）。版本更新已按
//    DS-P-10「一个概念一个入口」迁往基础设置（useUpdateCheck），本页不再读 /system/info。
// 2. 写入口恰四个且与后端端点一一对应——在线激活、导入离线授权包、云端连接检测
//    （复用同步端点）、清除授权。众包开关已迁基础设置 › 安全防护（settingsPages 钉）。
// 3. 授权状态卡新增期限类型（按年/永久）、更新服务至与到期内联提示（update_service_expired）。
// 4. 专业版门：清除授权只在授权有效时渲染；众包开关不在本页。
// 5. 特性名是词表：后端给稳定码，未知码原样显示，读取过 hasOwn。
// 6. 离线授权包以文件原文整体提交（请求体就是 .lboffline 文档，不包信封）。
// 7. 文案全部走词条；页签在清单与侧栏各登记一次。
//
// 运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, repoCode, section } from './_helpers.ts'
import { SETTINGS_TAB_IDS, settingsTabOfPage } from '../src/utils/settingsPages.ts'

const view = (): string => code('src/views/settings/LicenseCloudSettings.vue')

test('数据源：只读只有 GET /license，写入口恰四个并与后端路由一一对应', () => {
  const src = view()
  assert.ok(src.includes("request.get<APIResponse<LicenseOverview>>('/license')"), '概况来自 GET /license')
  assert.ok(!src.includes("'/system/info'"), '版本更新已迁基础设置（DS-P-10），本页不再读 /system/info')
  const writes = [...src.matchAll(/request\.(post|put|delete)(?:<[^>]*>)?\(\s*'([^']+)'/g)].map((m) => `${m[1].toUpperCase()} ${m[2]}`)
  assert.deepEqual(writes, [
    'POST /license/activate',
    'POST /license/offline',
    'POST /license/sync',
    'POST /license/deactivate',
  ])
  // 后端路由登记（跨栈对表）：四个写入口都在 middleware 的 admin 组里。
  const routes = repoCode('internal/middleware/middleware.go')
  for (const [method, path] of [['POST', 'activate'], ['POST', 'offline'], ['POST', 'sync'], ['POST', 'deactivate']]) {
    assert.ok(routes.includes(`admin.${method}("/license/${path}", h.`), `后端缺 ${method} /license/${path}`)
  }
})

test('授权状态卡：期限类型、更新服务与到期提示（永久授权三行齐备）', () => {
  const src = view()
  const card = section(src, "t('app.settings.license.statusCard')", "t('app.settings.license.activateCard')")
  assert.ok(card.includes("t('app.settings.license.termType')"), '期限类型行（按年/永久）')
  assert.ok(src.includes("status.value.term_type === 'perpetual'"), '期限类型按后端稳定字段判定（缺省=按年）')
  assert.ok(card.includes("t('app.settings.license.updateServiceUntil')"), '更新服务至行')
  assert.ok(src.includes("status.update_service_expired === true"), '到期提示按后端布尔字段（前端不算过期）')
  assert.ok(card.includes("t('app.settings.license.updateServiceExpiredNotice')"), '内联提示词条在位（功能保留，内容更新服务已到期）')
})

test('云端连接：地址 + 公钥配置 + 测试连接（复用同步端点）聚为一行', () => {
  const src = view()
  const conn = section(src, "t('app.settings.license.connLabel')", '</SectionCard>')
  assert.ok(conn.includes("overview.cloud_url"), '云端地址')
  assert.ok(conn.includes("overview.manifest_key_configured"), '签名公钥是否已配置')
  assert.ok(conn.includes("t('app.settings.license.connTestBtn')"), '测试连接按钮')
  const syncFn = section(src, 'const sync = async', 'const deactivate = async')
  assert.ok(syncFn.includes("request.post('/license/sync')"), '测试连接调用既有同步端点')
  assert.ok(syncFn.includes("t('app.settings.license.connTestDone')"), '成功 toast')
})

test('专业版门：清除授权只在授权有效时渲染，页面不再有众包开关', () => {
  const src = view()
  assert.match(src, /<template v-if="isPro" #actions>\s*<el-button[^>]*@click="deactivate"/, '清除授权受 isPro 门')
  assert.match(src, /const isPro = computed\(\(\) => status\.value\.edition === 'pro' && status\.value\.active\)/, '专业版 = 版本为 pro 且授权有效（过期未宽限不算）')
  assert.ok(!src.includes('crowd-telemetry') && !src.includes('crowdOptIn'), '众包开关已迁基础设置（DS-P-10），本页零众包写点')
})

test('DS-P-10 拆卡：云端内容卡、版本更新卡、众包卡三类旧入口不再出现', () => {
  const src = view()
  for (const key of ['license.cloudCard', 'license.releaseCard', 'license.crowdTelemetry', 'license.ipFeed', 'license.rulePacks', 'useUpdateCheck(']) {
    assert.ok(!src.includes(key), `授权页不得再渲染 ${key}（概念入口已迁各自归属页）`)
  }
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
