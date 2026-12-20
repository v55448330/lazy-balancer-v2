// 众包隐私授权弹框守卫（DESIGN_SPEC §27.45 DS-DG-12，2026-12-15）：
//
// 1. 主按钮（同意并开启）在勾选前禁用——「不勾选不能开启」是硬门，前端不可能发出
//    未带同意的 PUT（后端仍以 400 license.crowdConsentRequired 兜底）。
// 2. 正文要点固定：六个要点（你能得到什么/上报内容/不上报/传输与接收方/生效范围/撤回；
//    2026-12-20 用户裁定：收益放首位，去掉「用途」条，条款事实不变、文本版本不升）
//    按词条键序渲染为「小标题 + 摘要」，字段名与补充说明收进默认收起的明细（2026-12-20 用户裁定），
//    文案仅来自词条（app.settings.crowdConsent.items.*），载体是与云服务确认共用的 PrivacyConsentDialog。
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
import zhPrivacy from '../src/locales/zh/privacy.ts'

const dialog = (): string => code('src/components/settings/CrowdConsentDialog.vue')
const basic = (): string => code('src/views/settings/BasicSettings.vue')
const shared = (): string => code('src/components/settings/PrivacyConsentDialog.vue')

const ITEM_ORDER = [
  'gain',
  'report',
  'never',
  'recipient',
  'scope',
  'withdraw',
] as const

test('DS-DG-12 主按钮门：勾选前禁用，勾选态绑定同一状态位', () => {
  const src = shared()
  assert.match(src, /<el-checkbox[^>]*v-model="ackChecked"/, '勾选框绑定 ackChecked')
  const primary = section(src, 'v-if="!view"\n        size="default"\n        type="primary"', '</el-button>')
  assert.match(primary, /:disabled="!ackChecked"/, '主按钮在勾选前禁用（不勾选不能开启）')
  assert.match(primary, /type="primary"/, '主按钮唯一 primary 形态（DS-BT）')
  assert.match(primary, /@click="emit\('confirm'\)"/, '确认经 confirm 事件交宿主发起请求（组件内不发请求）')
})

test('DS-DG-12 正文要点固定：六条按设计顺序、全部经词条插值', () => {
  const src = dialog()
  assert.match(src, /scope="app\.settings\.crowdConsent"/, '授权文本只经词条域交给共享弹框')
  assert.deepEqual(
    Object.keys(zhPrivacy.app.settings.crowdConsent.items),
    ITEM_ORDER,
    '六个要点的顺序由词条键序决定（你能得到什么 / 上报内容 / 不上报 / 传输与接收方 / 生效范围 / 撤回）',
  )
  // 模板零硬编码中文（文案仅来自词条）：薄壳与共享弹框都不写死文案。
  for (const file of [src, shared()]) {
    const template = file.slice(0, file.indexOf('<script setup'))
    assert.ok(!/[\u4e00-\u9fff]/.test(template), '模板零硬编码中文')
  }
  assert.match(shared(), /t\(updated \? `\$\{scope\}\.introUpdated` : `\$\{scope\}\.intro`\)/, '引言段经词条（隐私文本升版时换 introUpdated，DS-LIC-7）')
  assert.match(shared(), /t\(`\$\{props\.scope\}\.items\.\$\{id\}\.summary`, params\)/, '要点摘要经词条并可带参数（接收方区域）')
})

test('DS-DG-12 区域与文本版本来自后端稳定字段，未知区域码原样回退（hasOwn）', () => {
  const src = dialog()
  assert.match(src, /hasOwn\(regionNames\.value, props\.region\)/, '区域显示名读取过 hasOwn（词表未登记原样回退）')
  assert.match(src, /textVersion/, '文本版本由宿主传入（text_version）')
})

test('DS-DG-12 view 模式：只读查看不渲染勾选与主按钮', () => {
  const src = shared()
  assert.match(src, /v-if="!view"[^>]*>/, 'view 模式隐藏确认区')
  const footer = section(src, '<template #footer>', '</template>')
  assert.ok(footer.includes('view ? t(`${scope}.viewClose`)'), 'view 模式页脚只有关闭')
  assert.match(footer, /<el-button\s+v-if="!view"/, '同意按钮只在非 view 模式渲染')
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
  const flow = section(src, 'const crowdOptOutFlow = async', "const backupTab = ref<'local' | 'cloud'>('local')")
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

test('区域码缺失或为空白时按「全球」展示，授权文案不得渲染成空括号', () => {
  const host = basic()
  assert.match(host, /const crowdConsentRegion = computed\(\(\) => crowdConsentInfo\.value\?\.region\?\.trim\(\) \|\| 'global'\)/, '区域取值：去空白，空值回落 global（词条 regions 里有它的显示名）')
  assert.match(dialog(), /hasOwn\(regionNames\.value, props\.region\) \? regionNames\.value\[props\.region\] : props\.region/, '区域显示名取词条，未收录的稳定码原样显示')
  assert.equal(zhPrivacy.app.settings.crowdConsent.regions.global, '全球')
})
