import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'

import { channelTypeLabel } from '../src/utils/channelType.ts'
import { channelEditPayload, channelTargetKey } from '../src/utils/channelEdit.ts'
import { buildChannelStyleConfig, emptyChannelStyleForm } from '../src/utils/channelStyle.ts'
import { channelTemplateByteLimit } from '../src/utils/notificationDrafts.ts'
import { defaultEventTpl } from '../src/utils/eventDefaultTemplates.ts'
import { code } from './_helpers.ts'
import zhNotif from '../src/locales/zh/notifications.ts'
import enNotif from '../src/locales/en/notifications.ts'

const fixture = JSON.parse(
  readFileSync(new URL('./fixtures/event-default-templates.json', import.meta.url), 'utf8'),
) as Record<string, string>

test('cloud 通道类型 label、target 构造、style_config 与字节上限单源正确', () => {
  const t = (key: string): string => {
    if (key === 'app.notification.channels.typeCloud') return zhNotif.app.notification.channels.typeCloud
    return key
  }
  assert.equal(channelTypeLabel(t, 'cloud'), '云端通知')
  assert.equal(zhNotif.app.notification.channels.typeCloud, '云端通知')
  assert.equal(enNotif.app.notification.channels.typeCloud, 'Cloud notification')

  assert.equal(channelTargetKey('cloud'), 'scope')
  const payload = channelEditPayload({ name: ' 云端通知 ', targetValue: '', type: 'cloud', targetMasked: true })
  assert.equal(payload.name, '云端通知')
  assert.ok(payload.target)
  assert.deepEqual(JSON.parse(payload.target!), { scope: 'tenant' })

  // style_config 必须返回空对象 {}（即便表单有 content_template 或 extras），不落 content_template 触发 400。
  const style = buildChannelStyleConfig('cloud', { ...emptyChannelStyleForm(), content_template: 'bad', daily_format: 'text' }, {}, { daily_mode: 'modules' })
  assert.deepEqual(style, {})

  // 规则模板字节上限 4000（与后端 validateRuleChannelTemplates 同口径）。
  assert.equal(channelTemplateByteLimit('cloud'), 4000)

  // 默认模板与跨栈夹具逐字一致（后端 defaultEventTemplate("cloud") 共读同一夹具）。
  assert.equal(defaultEventTpl('cloud', 'zh'), fixture.cloud)
  assert.equal(defaultEventTpl('cloud', 'zh'), '{{title}}\n\n{{body}}\n\n{{node}}')
  assert.equal(defaultEventTpl('cloud', 'en'), fixture.cloud)

  // 判别自检：旧错误实现（默认落入 QQ/bot else 分支）不满足这些断言。
  assert.notEqual(channelTargetKey('cloud'), 'target')
  assert.notDeepEqual(buildChannelStyleConfig('qq', { ...emptyChannelStyleForm(), content_template: 'bad' }, {}, {}), {})
})

test('ChannelCards、NotificationCenter 与类型声明接入 cloud 分支且不渲染密钥/URL 输入', () => {
  const cards = code('src/views/notifications/ChannelCards.vue')
  assert.match(cards, /const CHANNEL_TYPES: readonly NotificationChannelType\[\] = \['webhook', 'email', 'qq', 'feishu', 'cloud'\]/)
  assert.match(cards, /case 'cloud': return Cloudy/)
  assert.match(cards, /case 'cloud': return t\('app\.notification\.channels\.cloudTargetLabel'\)/)
  assert.match(cards, /drawerForm\.type === 'cloud'[\s\S]*?cloudChannelHint/)
  // cloud 分支在 QQ 兜底 template v-else 之前。
  const cloudIdx = cards.indexOf(`<template v-else-if="drawerForm.type === 'cloud'">`)
  const qqElseIdx = cards.indexOf(`<template v-else>\n          <el-divider />`)
  assert.ok(cloudIdx > 0 && qqElseIdx > cloudIdx, 'cloud 模板分支必须位于 QQ 绑定区之前')
  assert.match(cards, /drawerForm\.value\.type === 'cloud' \? JSON\.stringify\(\{ scope: 'tenant' \}\)/)

  const center = code('src/views/notifications/NotificationCenter.vue')
  assert.match(center, /if \(typ === 'cloud'\) hints\.push\(t\('app\.notification\.rules\.tplCloudHint'\)\)/)

  const types = code('src/types/notifications.ts')
  assert.match(types, /'webhook' \| 'email' \| 'qq' \| 'feishu' \| 'cloud'/)
})
