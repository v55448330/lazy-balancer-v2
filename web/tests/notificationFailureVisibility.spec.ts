// 通知规则页两个失败/缺省可见性契约（接线钉，判别自检=旧实现红）：
//  1) 默认订阅标识：投递侧对无显式订阅行的用户按目录 DefaultSubscribed 兜底
//     投递，规则页维持「显式配置态」显示——零行组显示关+空选。事件勾选项
//     必须给「默认订阅中」标识消歧（仅 subscribed=false 的行标注：已有显式
//     行的组显示的就是生效配置，未勾选=显式停用，不得误标）。
//  2) 通道读取失败态：全量通道集合保留上一视角是已披露契约，但失败态必须
//     可见（告警条）且阻断写入类操作（启停/行内保存/日报保存/两处模板保存
//     在确认框之前走写操作闸）——否则管理员代管视角下旧属主通道集合会进入
//     按通道 ID 直写的保存，误改上一位用户的通道。
import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code } from './_helpers.ts'

test('默认订阅标识：目录 default_subscribed 进前端 + 仅无显式行时标注', () => {
  const text = code('src/views/notifications/NotificationCenter.vue')
  assert.match(text, /default_subscribed\?: boolean/, 'CatalogEvent 必须承载目录默认订阅位（rules 端点已返回）')
  assert.match(text, /!rule\.subscribed && defaultSubscribedEventSet\.value\.has\(ev\)/, '标识判据必须含「无显式订阅行」门——显式停用的默认事件不得误标')
  assert.match(text, /isDefaultSubscribedEvent\(asRule\(row\), ev\)/, '事件勾选项必须消费标识判据')
  assert.match(text, /defaultSubscribedMark/, '勾选项必须渲染默认订阅词条')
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
