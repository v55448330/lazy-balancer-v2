// 专业版可选服务引导（DESIGN_SPEC §27.46 DS-DG-13）。
// 弹框只产出明确选择；云服务与众包分别进入独立隐私同意弹框。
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

test('仅首次 Community→Pro 激活应答提供引导，登录与同步快照不触发', () => {
  const src = basic()
  assert.match(src, /safeLocalStorageSet\(PRO_ONBOARDING_STORAGE_KEY, 'seen'\)/)
  const load = section(src, 'const loadLicenseSnapshot = async', 'const activating = ref')
  assert.doesNotMatch(load, /proOnboarding|PRO_ONBOARDING_STORAGE_KEY/)
  for (const [start, end] of [['const activate = async', 'const onOfflineFile = async'], ['const onOfflineFile = async', 'const sync = async']] as const) {
    const action = section(src, start, end)
    assert.match(action, /offerProOnboarding\(res\.data\)/)
    assert.doesNotMatch(action, /proOnboardingVisible\.value = true/)
  }
})

test('关闭引导后重新激活不重复弹出，seen 读取只位于真实激活引导门', () => {
  const src = basic()
  assert.match(src, /import \{ safeLocalStorageGet, safeLocalStorageSet \} from '@\/utils\/safeWebStorage'/)
  const offer = section(src, 'const offerProOnboarding =', 'const confirmProOnboarding =')
  assert.match(offer, /shouldOfferProOnboarding\(data\)/, '必须先由激活应答证明是首次 Community→Pro')
  assert.match(offer, /safeLocalStorageGet\(PRO_ONBOARDING_STORAGE_KEY\) === 'seen'/, '已关闭/保存过引导时不得重复弹出')
  assert.match(offer, /proOnboardingVisible\.value = true/)
  assert.doesNotMatch(section(src, 'const loadLicenseSnapshot = async', 'const activating = ref'), /safeLocalStorageGet|offerProOnboarding/)
})

test('保存选择不直接写服务开关，云服务与众包分别进入独立同意弹框', () => {
  const src = basic()
  const confirm = section(src, 'const confirmProOnboarding = async', 'const dismissProOnboarding')
  assert.match(confirm, /if \(proOnboardingSaving\.value\) return/)
  assert.match(confirm, /const cloudChanged = choices\.cloud && !licenseOverview\.value\.cloud_opt_in/)
  assert.match(confirm, /if \(cloudChanged\) openCloudConsentDialog\(false\)/)
  assert.match(confirm, /const crowdChanged = choices\.crowd && !crowdState\.value\.opt_in/)
  assert.match(confirm, /else if \(crowdChanged\) openCrowdConsentDialog\(false\)/)
  assert.doesNotMatch(confirm, /request\.(put|post)/)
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
