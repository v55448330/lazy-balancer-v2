// 众包隐私授权弹框守卫（DESIGN_SPEC §27.45 DS-DG-12，2026-12-15）：
//
// 1. 主按钮（同意并开启）在勾选前禁用——「不勾选不能开启」是硬门，前端不可能发出
//    未带同意的 PUT（后端仍以 400 license.crowdConsentRequired 兜底）。
// 2. 正文列点固定：六条列点（上报内容/不上报/用途/接收方与保留期/生效范围/撤回）
//    按设计 §4.2 固定顺序渲染，文案仅来自词条（app.settings.crowdConsent.*）。
// 3. view 模式（查看授权文本）不渲染勾选与主按钮。
// 4. 同意确认必带 consent_version（取自 GET /license/crowd-consent 的 text_version）；
//    400 license.crowdConsentRequired（文本升版）→ 弹框重新打开。
//
// 红于旧代码的判据：本守卫新建时旧代码没有 CrowdConsentDialog.vue（文件不存在，
// code() 直接抛错；ackChecked 勾选门 / 列点顺序 / consent_version 携带均为新增行为）。
//
// 运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, section } from './_helpers.ts'

const dialog = (): string => code('src/components/settings/CrowdConsentDialog.vue')
const basic = (): string => code('src/views/settings/BasicSettings.vue')

const BULLET_ORDER = [
  'bulletReport',
  'bulletNever',
  'bulletPurpose',
  'bulletRecipient',
  'bulletScope',
  'bulletWithdraw',
] as const

test('DS-DG-12 主按钮门：勾选前禁用，勾选态绑定同一状态位', () => {
  const src = dialog()
  assert.match(src, /<el-checkbox[^>]*v-model="ackChecked"/, '勾选框绑定 ackChecked')
  const primary = section(src, 'v-if="!view"', '</template>')
  assert.match(primary, /:disabled="!ackChecked"/, '主按钮在勾选前禁用（不勾选不能开启）')
  assert.match(primary, /type="primary"/, '主按钮唯一 primary 形态（DS-BT）')
  assert.match(primary, /@click="emit\('confirm'\)"/, '确认经 confirm 事件交宿主发起请求（组件内不发请求）')
})

test('DS-DG-12 正文列点固定：六条按设计顺序、全部经词条插值', () => {
  const src = dialog()
  const list = section(src, '<ul class="consent-bullets">', '</ul>')
  let at = 0
  for (const key of BULLET_ORDER) {
    const hit = list.indexOf(`t('app.settings.crowdConsent.${key}'`, at)
    assert.ok(hit >= 0, `列点 ${key} 缺失`)
    assert.ok(hit >= at, `列点 ${key} 顺序漂移`)
    at = hit
  }
  // 列点之外只允许 intro 段与勾选行（零硬编码文案）
  const template = src.slice(0, src.indexOf('<script setup'))
  assert.ok(!/[\u4e00-\u9fff]/.test(template), '模板零硬编码中文（文案仅来自词条）')
  assert.ok(template.includes("t('app.settings.crowdConsent.intro')"), '引言段经词条')
})

test('DS-DG-12 区域与文本版本来自后端稳定字段，未知区域码原样回退（hasOwn）', () => {
  const src = dialog()
  assert.match(src, /hasOwn\(regionNames\.value, props\.region\)/, '区域显示名读取过 hasOwn（词表未登记原样回退）')
  assert.match(src, /textVersion/, '文本版本由宿主传入（text_version）')
})

test('DS-DG-12 view 模式：只读查看不渲染勾选与主按钮', () => {
  const src = dialog()
  assert.match(src, /v-if="!view"[^>]*>/, 'view 模式隐藏确认区')
  const footer = section(src, '<template #footer>', '</template>')
  assert.ok(footer.includes("crowdConsent.viewClose"), 'view 模式页脚只有关闭')
})

test('同意确认：必带 consent_version；文本升版 400 → 弹框重开', () => {
  const src = basic()
  const confirmFn = section(src, 'const confirmCrowdConsent = async', 'const crowdOptOutFlow')
  assert.match(confirmFn, /opt_in: true, consent_version: crowdConsentTextVersion\.value/, '同意必须携带文本版本')
  assert.match(confirmFn, /messageKey === 'license\.crowdConsentRequired'/, '按稳定键判定需重新同意（不看文案）')
  assert.match(confirmFn, /crowdConsentVisible\.value = true/, '需要重新同意时弹框再次打开')
})

test('关闭流程：两选一确认框（仅关闭 / 关闭并请求删除），删除请求回带计数 toast', () => {
  const src = basic()
  const flow = section(src, 'const crowdOptOutFlow = async', 'const cloudBackupVisible = ref(false)')
  assert.match(flow, /distinguishCancelAndClose: true/, 'confirm/cancel/close 三态（X=放弃不写）')
  assert.match(flow, /crowdOffOnly/, '仅关闭')
  assert.match(flow, /crowdOffDelete/, '关闭并请求删除')
  assert.match(flow, /opt_in: false/, '关闭写 opt_in=false')
  assert.match(flow, /delete_reported: true/, '请求删除分支携带 delete_reported')
  assert.match(flow, /crowdDeleteRequested/, '删除请求按回带计数 toast')
})

test('开关接线：无资格禁用、开启先弹同意框、查看授权文本入口在位', () => {
  const src = basic()
  const card = code('src/components/settings/LicenseCard.vue')
  const item = section(card, "t('app.settings.license.crowdDataLabel')", 'crowdConsentedAt')
  assert.match(item, /!overview\.crowd_telemetry\.eligible/, '无资格禁用')
  assert.match(item, /emit\('crowd-opt-in', \$event === true\)/, '开关只发事件，不在组件里直接写接口')
  assert.match(item, /emit\('crowd-view-consent'\)/, '查看授权文本入口')
  assert.match(src, /@crowd-opt-in="onCrowdToggle"/)
  assert.match(src, /@crowd-view-consent="openCrowdConsentDialog\(true\)"/)
  const toggleFn = section(src, 'const onCrowdToggle = ', 'const confirmCrowdConsent')
  assert.match(toggleFn, /openCrowdConsentDialog\(false\)/, '开启先弹同意框')
  assert.match(toggleFn, /crowdOptOutFlow\(\)/, '关闭进两选一流程')
  assert.ok(src.includes("request.get<APIResponse<CrowdConsentInfo>>('/license/crowd-consent'"), '文本版本/区域来自 GET /license/crowd-consent')
})
