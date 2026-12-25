// 通知规则页两个契约（接线钉，判别自检=旧实现红）：
//  1) 默认配置原样渲染（2026-12-26 用户裁定）：没有显式订阅行的组，目录默认订阅的事件
//     就是「已勾选」——由 rules 端点在聚合视图里直接给出（后端
//     TestGetNotificationRules_zeroRowGroupRendersDefaultConfigAsChecked 钉住），
//     规则页正常渲染即可：不得出现「默认订阅中」之类的解释性标识，也不得在前端另算默认集。
//  2) 通道读取失败态：全量通道集合保留上一视角是已披露契约，但失败态必须
//     可见（告警条）且阻断写入类操作（启停/行内保存/日报保存/两处模板保存
//     在确认框之前走写操作闸）——否则管理员代管视角下旧属主通道集合会进入
//     按通道 ID 直写的保存，误改上一位用户的通道。
import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code } from './_helpers.ts'

test('默认配置原样渲染：前端不另算默认订阅集、不渲染解释性标识', () => {
  const legacyPattern = /defaultSubscribedMark|isDefaultSubscribedEvent|defaultSubscribedEventSet|default_subscribed|notif-default-sub-mark/
  const text = code('src/views/notifications/NotificationCenter.vue')
  assert.doesNotMatch(text, legacyPattern, '规则页不得自算默认订阅集或渲染「默认订阅中」标识——勾选态直接取 rules 端点返回的配置')
  for (const locale of ['src/locales/zh/notifications.ts', 'src/locales/en/notifications.ts']) {
    assert.doesNotMatch(code(locale), /defaultSubscribedMark/, `${locale} 不得残留标识词条`)
  }
  // 判别自检：旧实现（前端自算默认集并在勾选项上渲染标识）会被同一判据判红。
  const legacy = "const isDefaultSubscribedEvent = (rule: Rule, ev: string): boolean =>\n  !rule.subscribed && defaultSubscribedEventSet.value.has(ev)\n{{ t('app.notification.rules.defaultSubscribedMark') }}"
  assert.match(legacy, legacyPattern)
})

test('通道读取失败态：失败置位/复位 + 可见告警条 + 写操作闸覆盖五处写入', () => {
  const text = code('src/views/notifications/NotificationCenter.vue')
  // 失败态置位/复位（null=本会话读取失败，集合保留上一视角是契约）
  assert.match(text, /payload\.channels !== null/, '会话成功消费通道集合的判据必须在位')
  assert.match(text, /channelsLoadError\.value = false[\s\S]*?} else \{[\s\S]*?channelsLoadError\.value = true/, 'null 必须置失败态、成功读取必须复位')
  // 可见错误态（告警条 + 重试）
  assert.match(text, /v-if="channelsLoadError" type="warning"/, '通道读取失败必须渲染可见告警条')
  assert.match(text, /channelsLoadFailed/, '告警条必须消费失败词条')
  // 写操作闸：确认框之前拦截（写请求不得按保留的上一视角集合发出）
  const guards = text.match(/guardChannelsLoadError\(\)\) return/g) ?? []
  assert.ok(guards.length >= 5, `写操作闸必须覆盖全部写入入口（启停/行内保存/日报保存/日报模板/事件模板），实际 ${guards.length} 处`)
  const tplSave = text.slice(text.indexOf('const saveDailyTplFromDialog'), text.indexOf('const saveTemplate'))
  assert.match(tplSave, /guardChannelsLoadError\(\)\) return/, '日报模板保存（按通道 ID 直写）必须最先过闸')
})
