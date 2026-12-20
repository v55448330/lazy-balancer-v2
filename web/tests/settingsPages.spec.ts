// 系统设置分页清单单源（utils/settingsPages）：Settings.vue 页头标题/描述与
// AppLayout.vue 面包屑曾各持一份映射——此处钉住单源数据本身（含现有可见文案，
// 改名必须显式改这里）、页键映射，以及两处消费方不再自带第二份字面量。
//
// 运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'

import {
  SETTINGS_TAB_IDS,
  settingsTabConsumesConfig,
  settingsTabDesc,
  settingsTabOfPage,
  settingsTabTitle,
} from '../src/utils/settingsPages.ts'
import { code, section } from './_helpers.ts'

const zhViewsLayout = (): string => code('src/locales/zh/views.ts')

test('分页清单：页键 ↔ 页头标题/描述一一对应（可见文案即契约）', () => {
  assert.deepEqual([...SETTINGS_TAB_IDS], ['basic', 'cluster', 'certificates', 'apikeys', 'tasks'])
  // i18n:标题/描述经 settingsTabTitle/settingsTabDesc(词条 layout.settingsTab/settingsDesc.*)。
  // 断言必须落在 settingsTab/settingsDesc 块内：全文件子串匹配会被其它块同形
  // 键满足——删掉 settingsTab 块内页键也恒绿。（layout 平铺页键已随 settingsTab
  // 单源收敛删除，此处不再以平铺重复键为反例。）
  const zhViews = code('src/locales/zh/views.ts')
  const tabBlock = section(zhViews, 'settingsTab: {', '},')
  const descBlock = section(zhViews, 'settingsDesc: {', '},')
  for (const tab of SETTINGS_TAB_IDS) {
    const title = new RegExp(`^\\s*${tab}: '([^']+)'`, 'm').exec(tabBlock)
    assert.ok(title, `settingsTab 块内缺页键 ${tab}`)
    const desc = new RegExp(`^\\s*${tab}: '([^']+)'`, 'm').exec(descBlock)
    assert.ok(desc, `settingsDesc 块内缺页键 ${tab}（页头描述零覆盖即此形态）`)
    // 行为相位:单源函数必须解析出块内原文（键路径漂移/词条缺失即红）。
    assert.equal(settingsTabTitle(tab), title[1], `${tab} 标题解析与母本漂移`)
    assert.equal(settingsTabDesc(tab), desc[1], `${tab} 描述解析与母本漂移`)
  }
  assert.ok(zhViewsLayout().includes('settingsBreadcrumbParent'), '面包屑父级词条须存在')
})

test('分页清单：settings-<tab> 页键可逆映射，非设置页与未知分页返回 null', () => {
  for (const tab of SETTINGS_TAB_IDS) {
    assert.equal(settingsTabOfPage(`settings-${tab}`), tab)
  }
  assert.equal(settingsTabOfPage('dashboard'), null)
  assert.equal(settingsTabOfPage('security-policies'), null)
  assert.equal(settingsTabOfPage('settings-unknown'), null)
  assert.equal(settingsTabOfPage('settings-'), null)
  assert.equal(settingsTabOfPage('settings-license'), null, '独立授权页键随分页退役，不留伪路由')
})

test('分页清单：两处消费方共用单源，不再自带第二份映射', () => {
  const settings = code('src/views/Settings.vue')
  assert.match(settings, /from '@\/utils\/settingsPages'/)
  assert.match(settings, /settingsTabTitle\(activeTab\.value\)/)
  assert.match(settings, /settingsTabDesc\(activeTab\.value\)/, '页头描述必须同样消费单源（描述不是死代码）')
  assert.match(settings, /settingsTabOfPage\(authStore\.currentPage\) \?\? 'basic'/)
  assert.doesNotMatch(settings, /const titles: Record<string, string>/)
  assert.doesNotMatch(settings, /const descs: Record<string, string>/)

  const layout = code('src/components/layout/AppLayout.vue')
  assert.match(layout, /from '@\/utils\/settingsPages'/)
  assert.match(layout, /settingsTabTitle\(tab\)/)
  assert.match(layout, /settingsBreadcrumbParent\(\)/)
  assert.doesNotMatch(layout, /'settings-basic': '系统设置 \/ 基础设置'/)
})

test('DS-P-10/11 设置页归属：一个概念一个入口（§27.45/46）', () => {
  // 概念 → 唯一入口：版本更新、授权、云服务与隐私数据共享都由基础设置宿主承载；
  // 众包控件在授权弹框，商业内容安装在规则库页，策略使用/排除只在策略编辑器。
  const settingsDir = 'src/views/settings/'
  const settingsViews = [
    'BasicSettings.vue', 'ClusterSettings.vue', 'FreeCertificates.vue',
    'OIDCSettings.vue', 'TaskMonitor.vue', 'CaddyGlobalSettings.vue',
  ].map((name) => `${settingsDir}${name}`)
  // 1) 版本更新 UI 全设置页恰一次（升级卡片；检查弹框由卡片内的组件承载，页面不再各自接线）
  const updateUsages = settingsViews.filter((file) => code(file).includes('<AppUpgradePanel'))
  assert.deepEqual(updateUsages, ['src/views/settings/BasicSettings.vue'], '版本更新入口只在基础设置')
  // 2) 独立授权页完整退役，导航与 Settings 分支均无残留。
  const settings = code('src/views/Settings.vue')
  const layout = code('src/components/layout/AppLayout.vue')
  assert.ok(!settings.includes('LicenseCloudSettings') && !settings.includes("activeTab === 'license'"))
  assert.ok(!layout.includes('settings-license'))
  // 3) 众包开关唯一写点在基础设置：PUT /license/crowd-telemetry 只在 BasicSettings 出现
  const basic = code('src/views/settings/BasicSettings.vue')
  assert.ok(basic.includes("request.put('/license/crowd-telemetry'"), '众包开关写点在基础设置')
  for (const file of settingsViews.filter((f) => !f.endsWith('BasicSettings.vue'))) {
    assert.ok(!code(file).includes('crowd-telemetry'), `${file} 不得有众包写点`)
  }
  // 4) 同意弹框组件唯一挂载面 = 基础设置（弹框正文词条单源 app.settings.crowdConsent）
  assert.ok(basic.includes('CrowdConsentDialog'), '基础设置挂载同意弹框')
  assert.ok(basic.includes("request.put('/license/cloud-opt-in'"), '云服务写点在基础设置')
})

test('DS-P-14 设置四卡按左右独立列堆叠，不共享 2×2 行高', () => {
  const shell = code('src/views/Settings.vue')
  const grid = section(shell, '.basic-settings-grid {', '}')
  assert.match(grid, /grid-template-columns:\s*minmax\(0,\s*1fr\)\s+minmax\(0,\s*1fr\)/)
  assert.doesNotMatch(grid, /grid-template-areas/, '独立列不得再使用 basic/caddy 与 upgrade/maintenance 两行区')
  assert.match(shell, /<template #caddy>\s*<CaddyGlobalSettings\s+class="basic-settings-caddy-card"/)

  const src = code('src/views/settings/BasicSettings.vue')
  const left = section(
    src,
    '<div class="basic-settings-column basic-settings-column--primary">',
    '<div class="basic-settings-column basic-settings-column--secondary">',
  )
  assert.ok(left.indexOf('basic-settings-form-card') < left.indexOf('basic-settings-upgrade-card'), '左列顺序=基础设置→版本与升级')
  assert.doesNotMatch(left, /basic-settings-maintenance-card|name="caddy"/)

  const right = section(src, '<div class="basic-settings-column basic-settings-column--secondary">', '<CloudServiceOffDialog')
  assert.ok(right.indexOf('<slot name="caddy" />') < right.indexOf('basic-settings-maintenance-card'), '右列顺序=Caddy 全局设置→系统维护')
  assert.doesNotMatch(right, /basic-settings-form-card|basic-settings-upgrade-card/)

  const column = section(src, '.basic-settings-column {', '}')
  assert.match(column, /display:\s*flex/)
  assert.match(column, /flex-direction:\s*column/)
  assert.match(column, /gap:\s*var\(--page-gap\)/)
  const desktop = section(src, '<style scoped>', '@media (max-width: 1280px)')
  assert.doesNotMatch(desktop, /grid-area:\s*(?:basic|caddy|upgrade|maintenance)/, '桌面卡片不得再绑定跨列共享行区')
})

test('分页是否消费 /config：仅基础设置与免费证书（配置失败横幅只在这两页有意义）', () => {
  assert.equal(settingsTabConsumesConfig('basic'), true)
  assert.equal(settingsTabConsumesConfig('certificates'), true)
  for (const tab of ['cluster', 'apikeys', 'tasks'] as const) {
    assert.equal(settingsTabConsumesConfig(tab), false, `${tab} 不读 /config`)
  }
  // 接线：Settings.vue 的失败横幅由该判据门控，不是无条件渲染
  const settings = code('src/views/Settings.vue')
  assert.match(settings, /configBannerVisible = computed\(\(\) => configLoadFailed\.value && settingsTabConsumesConfig\(activeTab\.value\)\)/)
  assert.match(settings, /<el-alert v-if="configBannerVisible"/)
})
