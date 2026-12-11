// 通道编辑目标脱敏契约：通道列表 DTO 带 target_masked，管理员编辑
// 非属主通道时目标已被后端脱敏（脱敏后不再是合法 target JSON）。编辑必须：
//   1. 目标输入框置空 + 占位提示「已脱敏，重新输入完整目标」；
//   2. 未输入新目标 → PUT 体只含 name/style_config，禁止把脱敏串回写覆盖真实目标；
//   3. 输入了新目标 → 按通道类型的 target JSON 键正常提交。
//
// 运行：cd web && node --test tests/channelEdit.spec.ts

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { channelEditPayload, channelTargetKey } from '../src/utils/channelEdit.ts'
import { code } from './_helpers.ts'

test('脱敏态未输入新目标：编辑体只含 name（target 键缺省）', () => {
  const payload = channelEditPayload({ name: '  ops  ', targetValue: '', type: 'webhook', targetMasked: true })
  assert.deepEqual(payload, { name: 'ops' })
  assert.ok(!('target' in payload), '脱敏目标不得回写（后端保留原 target）')
  const blank = channelEditPayload({ name: 'ops', targetValue: '   ', type: 'email', targetMasked: true })
  assert.ok(!('target' in blank), '仅空白字符=未输入新目标')
})

test('脱敏态输入新目标：按通道类型键正常提交 target JSON', () => {
  const webhook = channelEditPayload({ name: 'ops', targetValue: ' https://example.com/hook ', type: 'webhook', targetMasked: true })
  assert.equal(webhook.target, JSON.stringify({ url: 'https://example.com/hook' }))
  const bot = channelEditPayload({ name: 'bot', targetValue: 'openid-1', type: 'qq', targetMasked: true })
  assert.equal(bot.target, JSON.stringify({ openid: 'openid-1' }))
})

test('未脱敏态保持原行为：目标为空同样提交（与后端校验同口径）', () => {
  const payload = channelEditPayload({ name: 'mine', targetValue: '', type: 'email', targetMasked: false })
  assert.equal(payload.target, JSON.stringify({ email: '' }))
})

test('未脱敏通道编辑保留原始 target 中的 bot 凭据', () => {
  const payload = channelEditPayload({
    name: 'qq-a',
    targetValue: 'openid-new',
    type: 'qq',
    targetMasked: false,
    originalTarget: JSON.stringify({ openid: 'openid-old', appid: 'app-1', secret: 'secret-1' }),
  })
  assert.ok(payload.target, 'target 必须提交')
  assert.deepEqual(JSON.parse(payload.target), {
    openid: 'openid-new',
    appid: 'app-1',
    secret: 'secret-1',
  }, '只更新接收者键，不得销毁 per-channel appid/secret')
})

test('类型→target 键映射与通道 target JSON 契约一致', () => {
  assert.equal(channelTargetKey('webhook'), 'url')
  assert.equal(channelTargetKey('email'), 'email')
  assert.equal(channelTargetKey('qq'), 'openid')
  assert.equal(channelTargetKey('unknown'), 'target', '未知类型回落 target 键')
})

test('ChannelCards 接线：target_masked 置空目标 + 占位提示 + 保存经 channelEditPayload', () => {
  const text = code('src/views/notifications/ChannelCards.vue')
  assert.match(text, /target_masked/, '必须消费后端脱敏标记')
  assert.match(text, /originalTarget: editing\.target/, '非脱敏编辑必须把原始 target 交给合并函数以保留 bot 凭据')
  assert.match(text, /channelEditPayload\(/, '编辑保存体必须经纯函数（脱敏态省略 target）')
  assert.match(text, /targetMaskedPlaceholder/, '脱敏目标输入框必须有占位提示')
  assert.match(text, /style_config: buildStyleConfig\(\)/, '样式仍按全量覆盖提交')
})

// ── 编辑抽屉传输分区：请求头说明形态（§27.33 说明三形态） ────────────────────
//
// 请求头说明是「单字段多句」（允许清单 + 禁止清单），按 §27.33.1 的唯一选择顺序落
// 字段级说明块（FormNote block scope="field"，dsFormScope 对字段壳内说明块的硬要求）。
// 旧写法用非块 FormNote（实测自动）：说明在「添加请求头」按钮下方、容器 gap 8px——
// 空编辑器态按钮只有 18px 高、落在首行 32px 行高带内，说明顶边落进带内，几何判据
// D-1 从带底量出「下置说明未紧贴控件（-6px）」。块形态与行数/间距解耦，两个状态
// （空编辑器 / 有行）同一几何结论。

const headersNoteViolations = (text: string): string[] => {
  const rowsAt = text.indexOf('class="header-rows"')
  if (rowsAt < 0) return ['缺 .header-rows 请求头编辑器']
  const seg = text.slice(rowsAt, text.indexOf('</el-form-item>', rowsAt))
  const out: string[] = []
  if (!seg.includes('<FormNote block scope="field">') || !seg.includes("t('app.notification.channels.styleHeadersHint')")) {
    out.push('请求头说明必须是 <FormNote block scope="field">（下置形态在空编辑器态与首行 32px 带重叠）')
  }
  if (/\.header-rows > \.form-hint-below/.test(text)) out.push('下置形态的 margin 覆写已无对象：说明改字段级块后应钉 .form-note-block')
  return out
}

test('webhook 请求头说明落字段级说明块（单字段多句 → 字段级块）', () => {
  assert.deepEqual(headersNoteViolations(code('src/views/notifications/ChannelCards.vue')), [])
})

test('判据自检：请求头说明退回下置形态时判据必须报出违例', () => {
  const src = code('src/views/notifications/ChannelCards.vue')
  const reverted = src
    .replace(/<FormNote block scope="field">\s*<p>\{\{ t\('app\.notification\.channels\.styleHeadersHint'\) \}\}<\/p>\s*<\/FormNote>/, `<FormNote :text="t('app.notification.channels.styleHeadersHint')" />`)
    .replace('.header-rows > .form-note-block { margin-top: 0; }', '.header-rows > .form-hint-below { margin-top: 0; }')
  assert.notEqual(reverted, src, '自检样本未命中源码（实现形态已变，需同步判据）')
  assert.ok(headersNoteViolations(reverted).some((v) => /字段级说明块|margin 覆写/.test(v)), `判据未报出违例：${headersNoteViolations(reverted).join('；') || '无'}`)
})
