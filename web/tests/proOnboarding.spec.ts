// 专业版可选服务引导（DESIGN_SPEC §27.46 DS-DG-13）。
// 弹框只产出明确选择；云服务经宿主 cloud-opt-in，众包必须再过既有同意文本。
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { code, section } from './_helpers.ts'

const dialog = (): string => code('src/components/settings/ProOnboardingDialog.vue')
const basic = (): string => code('src/views/settings/BasicSettings.vue')

test('弹框无请求副作用：云服务与众包默认不选，明确保存/暂不设置', () => {
  const src = dialog()
  assert.ok(!src.includes('request.') && !src.includes('/license/'), '展示组件不得直接调用 API')
  assert.match(src, /const cloudSelected = ref\(false\)/)
  assert.match(src, /const crowdSelected = ref\(false\)/)
  assert.match(src, /cloudSelected\.value = false/)
  assert.match(src, /crowdSelected\.value = false/)
  assert.match(src, /emit\('confirm', \{ cloud: cloudSelected, crowd: crowdSelected \}\)/)
  assert.match(src, /emit\('dismiss'\)/)
  assert.match(src, /proOnboarding\.dismiss/)
  assert.match(src, /proOnboarding\.confirm/)
})

test('有效专业版激活/离线导入后主动引导，同步首次出现按本地标记提示一次', () => {
  const src = basic()
  assert.match(src, /safeLocalStorageGet\(PRO_ONBOARDING_STORAGE_KEY\)/)
  assert.match(src, /safeLocalStorageSet\(PRO_ONBOARDING_STORAGE_KEY, 'seen'\)/)
  const load = section(src, 'const loadLicenseSnapshot = async', 'const emptyCrowdState')
  assert.match(load, /const wasPro = isProLicense\.value/)
  assert.match(load, /pro && !wasPro/)
  assert.match(load, /openProOnboarding\(\)/)
  assert.match(section(src, 'const activate = async', 'const onOfflineFile = async'), /openProOnboarding\(\)/)
  assert.match(section(src, 'const onOfflineFile = async', 'const sync = async'), /openProOnboarding\(\)/)
})

test('保存选择：只有显式勾选云服务才 PUT；众包转既有同意弹框，不直接开启', () => {
  const src = basic()
  const confirm = section(src, 'const confirmProOnboarding = async', 'const dismissProOnboarding')
  assert.match(confirm, /if \(proOnboardingSaving\.value\) return/)
  assert.match(confirm, /const cloudChanged = choices\.cloud && !licenseOverview\.value\?\.cloud_opt_in/)
  assert.match(confirm, /if \(cloudChanged\) await request\.put\('\/license\/cloud-opt-in', \{ enabled: true \}\)/)
  assert.match(confirm, /choices\.crowd && !crowdState\.value\.opt_in/)
  assert.match(confirm, /openCrowdConsentDialog\(false\)/)
  assert.doesNotMatch(confirm, /crowd-telemetry/)
  const dismiss = section(src, 'const dismissProOnboarding =', 'const emptyCrowdState =')
  assert.doesNotMatch(dismiss, /request\./)
})

test('引导文案 zh/en 同批，无硬编码界面文本', () => {
  const template = dialog().slice(0, dialog().indexOf('<script setup'))
  assert.ok(!/[\u4e00-\u9fff]/.test(template))
  for (const locale of ['zh', 'en'] as const) {
    const src = code(`src/locales/${locale}/settings.ts`)
    const block = section(src, '"proOnboarding": {', '"license": {')
    for (const key of ['title', 'subtitle', 'intro', 'cloudLabel', 'cloudHint', 'crowdLabel', 'crowdHint', 'dismiss', 'confirm', 'saved']) {
      assert.ok(block.includes(`"${key}":`), `${locale} 缺 proOnboarding.${key}`)
    }
  }
})
