import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, section } from './_helpers.ts'
import { channelTypeLabel } from '../src/utils/channelType.ts'

test('通道类型文案单源：四类已知类型、已下线微信、未知类型原样回显，绝不默认归到 QQ', () => {
  const dict: Record<string, string> = {
    'app.notification.channels.typeWebhook': 'Webhook',
    'app.notification.channels.typeEmail': '邮件',
    'app.notification.channels.typeFeishu': '飞书机器人',
    'app.notification.channels.typeQQ': 'QQ 机器人',
    'app.notification.channels.typeWxRetired': '微信机器人（已下线）',
    'app.notification.channels.typeUnknown': '未知类型',
  }
  const t = (k: string): string => dict[k] ?? k

  assert.equal(channelTypeLabel(t, 'webhook'), 'Webhook')
  assert.equal(channelTypeLabel(t, 'email'), '邮件')
  assert.equal(channelTypeLabel(t, 'feishu'), '飞书机器人')
  assert.equal(channelTypeLabel(t, 'qq'), 'QQ 机器人')
  assert.equal(channelTypeLabel(t, 'wx_clawbot'), '微信机器人（已下线）')
  assert.notEqual(channelTypeLabel(t, 'wx_clawbot'), 'QQ 机器人')
  assert.equal(channelTypeLabel(t, 'slack'), 'slack')
  assert.equal(channelTypeLabel(t, ''), '未知类型')
  assert.equal(channelTypeLabel(t, undefined), '未知类型')
})

test('投递记录展开行展示通道类型且通道测试留痕行禁止重发', () => {
  const log = code('src/views/notifications/DeliveryLog.vue')
  assert.match(log, /channelTypeLabel\(t,\s*ch\.channel_type\)/, '展开行必须展示通道类型')
  assert.match(log, /class="ch-expand-type"/, '展开行必须带通道类型标签')
  assert.match(log, /row\.event_type !== 'channel\.test'/, 'channel.test 留痕行必须排除在可重发之外')
})

test('通知设置页双卡契约：独立安全聚合阈值卡片不走 SMTP 测试门且遵守从节点只读', () => {
  const creds = code('src/views/notifications/SystemCredentials.vue')
  assert.match(creds, /creds\.thresholdSection/, '第二张安全聚合阈值卡片必须在位')
  assert.match(creds, /:disabled="savingThresholds \|\| nodeWriteBlocked"/, '阈值表单在从节点必须整体禁用')
  assert.match(creds, /:disabled="!canSaveThresholds \|\| nodeWriteBlocked"/, '阈值保存按钮在从节点必须禁用')
  const saveThresholds = section(creds, 'const saveThresholds = async', 'onMounted(')
  assert.match(saveThresholds, /attack_info_at:\s*thresholdsForm\.value\.infoAt/, '阈值保存必须提交 attack_info_at')
  assert.match(saveThresholds, /attack_warn_at:\s*thresholdsForm\.value\.warnAt/, '阈值保存必须提交 attack_warn_at')
  assert.match(saveThresholds, /attack_critical_at:\s*thresholdsForm\.value\.criticalAt/, '阈值保存必须提交 attack_critical_at')
  assert.doesNotMatch(saveThresholds, /smtpTestOk|smtpHost/, '阈值保存不得耦合 SMTP 测试门')
})

test('通知规则页：聚合事件逐事件订阅级别、代管视角日报测试与模板字节上限单源', () => {
  const nc = code('src/views/notifications/NotificationCenter.vue')
  assert.match(nc, /attack_thresholds/, '规则页必须消费后端实时阈值')
  assert.match(nc, /event_min_levels/, '规则页草稿与提交必须支持逐事件最低订阅级别')
  assert.match(nc, /notif-agg-levels/, '事件浮层必须呈现聚合事件订阅级别选择区')
  const testDaily = section(nc, 'const testDaily = async', 'const dailyFullChannels')
  assert.match(testDaily, /\/notification\/daily\/test\?user_id=\$\{rulesUserId\.value\}/, '管理员代管视角日报测试必须透传 user_id')
  const saveDaily = section(nc, 'const saveDailyTplFromDialog = async', 'if (!plans.length)')
  assert.match(saveDaily, /channelTemplateByteLimit\(ch\.type\)/, '日报模板保存必须走 channelTemplateByteLimit 单源')
  assert.doesNotMatch(saveDaily, />\s*2000|>\s*4000/, '日报模板保存不得硬编码 2000/4000 字节上限')
})

test('日志存储条键化渲染保留策略、任务详情缺失 data 显性报错、启动初始化静默拉取配置', () => {
  const bar = code('src/components/LogStorageBar.vue')
  assert.match(bar, /storedMessageText\(\{[\s\S]*message_key:\s*i\.retention_key/, 'LogStorageBar 必须优先按键和参数渲染保留策略')
  const tm = code('src/views/settings/TaskMonitor.vue')
  const openDetail = section(tm, 'const openDetail = async', 'const logsVisible')
  assert.match(openDetail, /if \(!res\.data \|\| !Array\.isArray\(res\.data\.runs\)\) throw/, 'openDetail 缺失 data 时必须显性抛错')
  const auth = code('src/stores/auth.ts')
  const initFn = section(auth, 'async function init()', 'return {')
  assert.match(initFn, /fetchConfig\(true\)/, 'auth.init 必须静默拉取配置避免重复 toast')
})
