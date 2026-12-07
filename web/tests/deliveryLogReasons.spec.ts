// 投递记录原因的键化渲染：发送前终止原因由后端下发「稳定键 + 槽位参数」
// （error_key / error_params），前端按键用界面语言渲染——英文界面不再出现后端中文；
// 无键行（发送器原文、键化前的历史行）回落后端原文。
//
// 运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { apiMessageText, templateVerbs } from '../src/utils/apiMessage.ts'
import { API_MESSAGE_EN, API_MESSAGE_ZH } from '../src/i18n/apiMessages.ts'
import { code, section } from './_helpers.ts'

const HAN = /\p{Script=Han}/u

/** 发送前终止原因与跨属主占位的封闭集合：键 → 键化前的中文文案（母本逐字不变）。 */
const REASONS: readonly (readonly [string, string])[] = [
  ['notify.deliveryAccountDisabled', '账号已停用，暂停投递'],
  ['notify.deliveryRuleNoChannels', '规则未选择接收通道（不投递）'],
  ['notify.deliveryRetryChannelsUnavailable', '重发通道均不可用（已删除或停用）'],
  ['notify.deliveryNoEnabledChannels', '无启用的通知通道'],
  ['notify.deliveryExpired', '超过 7 天未投递（已过期）'],
  ['notify.deliveryRetryFilterLookupFailed', '重发通道过滤查询失败: %s'],
  ['notify.deliveryRetryFilterLookupExhausted', '重发通道过滤查询失败: %s（连续失败 %s 次）'],
  ['notify.deliveryChannelLookupFailed', '通道查询失败: %s'],
  ['notify.deliveryChannelLookupExhausted', '通道查询失败: %s（连续失败 %s 次）'],
  ['notify.deliverySubscriptionLookupFailed', '订阅查询失败: %s'],
  ['notify.deliverySubscriptionLookupExhausted', '订阅查询失败: %s（连续失败 %s 次）'],
  ['notify.deliveryErrorMasked', '（错误详情仅属主可见）'],
]

test('投递原因封闭集合：中英词条成对、槽位对等、英文零汉字', () => {
  for (const [key, zh] of REASONS) {
    assert.equal(API_MESSAGE_ZH[key], zh, `${key} 中文母本必须与键化前的文案逐字相同`)
    const en = API_MESSAGE_EN[key]
    assert.ok(typeof en === 'string' && en.length > 0, `${key} 缺英文词条`)
    assert.doesNotMatch(en as string, HAN, `${key} 英文词条含汉字: ${en}`)
    assert.deepEqual(templateVerbs(en as string), templateVerbs(zh), `${key} 中英槽位不对等`)
  }
})

test('键化原因按界面语言渲染：英文界面出英文，槽位填后端参数', () => {
  const exhausted = {
    message: '通道查询失败: db locked（连续失败 30 次）',
    message_key: 'notify.deliveryChannelLookupExhausted',
    message_params: ['db locked', '30'],
  }
  assert.equal(apiMessageText(exhausted, 'en'), 'Failed to query channels: db locked (30 consecutive failures)')
  assert.equal(apiMessageText(exhausted, 'zh-CN'), exhausted.message, '中文界面渲染结果与母本相同')

  const disabled = { message: '账号已停用，暂停投递', message_key: 'notify.deliveryAccountDisabled', message_params: [] }
  assert.equal(apiMessageText(disabled, 'en'), 'Account disabled; delivery paused')

  const masked = { message: '（错误详情仅属主可见）', message_key: 'notify.deliveryErrorMasked', message_params: undefined }
  assert.equal(apiMessageText(masked, 'en'), '(Error details are visible to the owner only)')
})

test('无键行（发送器原文 / 键化前的历史行）渲染不出：调用方回落后端原文', () => {
  assert.equal(apiMessageText({ message: 'webhook 请求失败: x', message_key: '', message_params: [] }, 'en'), null)
  assert.equal(apiMessageText({ message: 'webhook 请求失败: x' }, 'zh-CN'), null)
})

test('投递记录渲染端：主行原因与分通道错误经 storedMessageText 按键渲染', () => {
  const log = code('src/views/notifications/DeliveryLog.vue')
  const expand = section(log, 'type="expand"', 'colReqTime')
  assert.match(expand, /\{\{ deliveryErrorText\(scope\.row\) \}\}/, '主行原因必须经按键渲染入口（不得直出后端原文）')

  const mainRow = section(log, 'const deliveryErrorText = ', '\n\n')
  assert.match(
    mainRow,
    /storedMessageText\(\{ message: row\.error, message_key: row\.error_key, message_params: row\.error_params \}\)/,
    '主行原因把后端的键与参数交给库值消息渲染入口',
  )
  const channelError = section(log, 'const channelErrorText = ', '\n\n')
  assert.match(
    channelError,
    /storedMessageText\(\{ message: \(ch\.error \?\? ''\)\.trim\(\), message_key: ch\.error_key, message_params: undefined \}\)/,
    '分通道错误同样按键渲染（跨属主占位带键；发送器原文无键回落）',
  )

  const types = code('src/types/notifications.ts')
  const dto = section(types, 'export interface NotificationDelivery {', '\n}')
  assert.match(dto, /error_key\?: string \| null/, '投递行类型带稳定键字段')
  assert.match(dto, /error_params\?: string\[\] \| null/, '投递行类型带槽位参数字段')
})
