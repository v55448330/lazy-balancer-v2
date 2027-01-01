// 专业版引导说明契约：威胁数据共享的外发开关在后端要求云服务出站已开启，
// 引导说明不得承诺「两项互不作为开启条件」而让用户只勾威胁数据共享后撞 409。
import { test } from 'node:test'
import assert from 'node:assert/strict'

import zhModule from '../src/locales/zh/privacy.ts'
import enModule from '../src/locales/en/privacy.ts'
import { code } from './_helpers.ts'

const zhOnboarding = zhModule.app.settings.proOnboarding
const enOnboarding = enModule.app.settings.proOnboarding

test('正常对照：引导说明词条齐全且弹框实际渲染 privacyNote', () => {
  assert.ok(zhOnboarding.privacyNote.trim().length > 0)
  assert.ok(enOnboarding.privacyNote.trim().length > 0)
  assert.ok(zhOnboarding.crowdHint.trim().length > 0 && enOnboarding.crowdHint.trim().length > 0)
  const dialog = code('src/components/settings/ProOnboardingDialog.vue')
  assert.match(dialog, /proOnboarding\.privacyNote/)
  assert.match(dialog, /proOnboarding\.crowdHint/)
})

test('目标：引导 privacyNote 如实说明威胁数据共享依赖云服务开启而非互不为条件', () => {
  const zhNote: string = zhOnboarding.privacyNote
  const enNote: string = enOnboarding.privacyNote

  assert.ok(!/互不作为|互不取决于|互不以对方/.test(zhNote), `中文 privacyNote 仍宣称两项互不作为开启条件：${zhNote}`)
  assert.ok(!/Neither service enables the other/i.test(enNote), `English privacyNote still claims neither service enables the other: ${enNote}`)

  assert.ok(zhNote.includes('威胁数据共享') && zhNote.includes('云服务'), `中文 privacyNote 应同时点名云服务与威胁数据共享：${zhNote}`)
  assert.ok(
    /(依赖|前提|需先|须先|先开启|同时开启|一并开启|一起开启|开启云服务后)/.test(zhNote),
    `中文 privacyNote 应说明开启威胁数据共享需先/同时开启云服务（或依赖云服务）：${zhNote}`,
  )

  assert.match(enNote, /cloud/i, `English privacyNote should mention cloud service: ${enNote}`)
  assert.match(enNote, /threat data sharing|data sharing/i, `English privacyNote should mention threat data sharing: ${enNote}`)
  assert.match(enNote, /require|depend|prerequisite|first|together|alongside/i, `English privacyNote should state the cloud-service dependency for data sharing: ${enNote}`)
})
