import { test } from 'node:test'
import assert from 'node:assert/strict'

import zhModule from '../src/locales/zh/security.ts'
import enModule from '../src/locales/en/security.ts'

const zhNote: string = zhModule.app.security.scenarios.settings.note.hide_server_tokens
const enNote: string = enModule.app.security.scenarios.settings.note.hide_server_tokens

test('正常对照：隐藏标识说明保留响应头名称与各档默认值说明', () => {
  assert.ok(zhNote.includes('Server') && zhNote.includes('X-Powered-By'), `中文说明应说明删除的响应头：${zhNote}`)
  assert.ok(zhNote.includes('宽松') && zhNote.includes('标准'), `中文说明应保留档位默认值说明：${zhNote}`)
  assert.ok(enNote.includes('Server') && enNote.includes('X-Powered-By'), `English note should name removed headers: ${enNote}`)
  assert.ok(enNote.includes('Relaxed') && enNote.includes('Standard'), `English note should keep tier defaults: ${enNote}`)
})

test('目标：隐藏标识说明如实说明随信息防泄漏场景开关与绑定站点生效、关闭同步停止', () => {
  assert.ok(!zhNote.includes('关闭场景不会自动还原'), `中文说明仍承诺「关闭场景不会自动还原」，与场景子开关门控相反：${zhNote}`)
  assert.ok(!zhNote.includes('全局生效'), `中文说明仍宣称「全局生效」，实际只作用于绑定且启用的策略行站点：${zhNote}`)
  assert.ok(!/not reverted when the scenario is turned off/i.test(enNote), `English note still promises it is not reverted on scenario off: ${enNote}`)
  assert.ok(!/Applies globally/i.test(enNote), `English note still claims global scope: ${enNote}`)

  assert.match(zhNote, /随.*场景.*开关/, `中文说明应明确随信息防泄漏场景开关生效：${zhNote}`)
  assert.match(zhNote, /关闭场景.*(同步停止|停止|不再生效|随之失效)/, `中文说明应明确关闭场景后同步停止隐藏：${zhNote}`)
  assert.ok(zhNote.includes('绑定') || zhNote.includes('生效站点'), `中文说明应明确作用范围为绑定/应用该策略的站点：${zhNote}`)

  assert.match(enNote, /scenario/i, `English note should mention the scenario switch: ${enNote}`)
  assert.match(enNote, /off|disabled|stop/i, `English note should explain turning off the scenario stops hiding: ${enNote}`)
  assert.match(enNote, /bound|applied|sites? where/i, `English note should describe bound/applied sites scope: ${enNote}`)
})
