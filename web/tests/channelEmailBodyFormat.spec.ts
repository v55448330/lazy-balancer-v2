// 邮件正文格式契约（与后端 emailHTMLBody 事件分支同口径，判别自检=旧实现红）：
//  1) 选择必须如实落库——旧序列化只写 html、text 等于删键（选择纯文本不生效、
//     存量显式 text 行经前端再保存即降级为缺省）；
//  2) 缺省键的有效格式=「无正文模板→HTML 卡片；有正文模板→纯文本」——表单
//     初值与卡片摘要曾固定显示「纯文本」，与真实 SMTP Content-Type 相反。
import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code } from './_helpers.ts'
import {
  buildChannelStyleConfig,
  channelStyleExtras,
  channelStyleFormFrom,
  effectiveEmailBodyFormat,
  emailBodyFormatStored,
  emptyChannelStyleForm,
} from '../src/utils/channelStyle.ts'

test('选择纯文本必须落库 body_format=text（不再当作删键）', () => {
  const built = buildChannelStyleConfig('email', { ...emptyChannelStyleForm(), body_format: 'text' }, {}, {})
  assert.equal(built.body_format, 'text', '显式 text 必须写入保存体（旧实现只写 html）')
})

test('选择 HTML 仍落库 html', () => {
  const built = buildChannelStyleConfig('email', { ...emptyChannelStyleForm(), body_format: 'html' }, {}, {})
  assert.equal(built.body_format, 'html')
})

test('存量显式 text 行再保存不降级（往返稳定）', () => {
  const raw = JSON.stringify({ body_format: 'text', subject_template: 's' })
  const form = channelStyleFormFrom(raw)
  const built = buildChannelStyleConfig('email', form, {}, channelStyleExtras(raw))
  assert.equal(built.body_format, 'text', '存量 text 经前端再保存一次即被删键的旧缺陷不得回归')
})

test('未设置是独立形态：缺省键初值=空选，只改收件人不落键', () => {
  // 初值与写值分离：缺省键的表单初值是「未设置」（空选），不是推导出的有效
  // 格式——若把推导值落库，有事件正文模板的通道仅改收件人保存即固化显式
  // text，日报模板模式复用同一事件键判 Content-Type，日报邮件从 HTML 静默
  // 降为纯文本（后端 emailHTMLBody 日报分支钉测的行为）。
  assert.equal(emptyChannelStyleForm().body_format, '', '表单缺省=未设置（空选）')
  const raw = JSON.stringify({ body_template: 'tpl' })
  const form = channelStyleFormFrom(raw)
  assert.equal(form.body_format, '', '缺省键初值必须是未设置，不得用推导值冒充显式选择')
  const built = buildChannelStyleConfig('email', form, { X: '1' }, channelStyleExtras(raw))
  assert.ok(!('body_format' in built), '仅改收件人等无关字段的保存不得写 body_format 键')
  assert.equal(built.body_template, 'tpl')
  assert.equal(built.subject_template, undefined, '无关字段按既有口径（subject 未填不落键）')
})

test('用户从未设置切到纯文本 → 落键 text（主动选择才落库）', () => {
  const raw = JSON.stringify({ body_template: 'tpl' })
  const form = channelStyleFormFrom(raw)
  form.body_format = 'text'
  const built = buildChannelStyleConfig('email', form, {}, channelStyleExtras(raw))
  assert.equal(built.body_format, 'text')
})

test('显式存量两种口径单源：emailBodyFormatStored 区分落库值与推导值', () => {
  assert.equal(emailBodyFormatStored(JSON.stringify({ body_format: 'text' })), 'text')
  assert.equal(emailBodyFormatStored(JSON.stringify({ body_format: 'html' })), 'html')
  assert.equal(emailBodyFormatStored(JSON.stringify({ body_template: 'tpl' })), '', '缺省键=未设置（推导态）')
  assert.equal(emailBodyFormatStored(undefined), '')
  assert.equal(emailBodyFormatStored(JSON.stringify({ body_format: 'weird' })), '', '未知值不冒充显式')
  // 推导态的有效格式仍由 effectiveEmailBodyFormat 计算（摘要展示用）。
  assert.equal(effectiveEmailBodyFormat(JSON.stringify({ body_template: 'tpl' })), 'text')
})

test('有效格式单源与后端 emailHTMLBody 事件分支同口径', () => {
  assert.equal(effectiveEmailBodyFormat(undefined), 'html', '缺省键+无正文模板=HTML 卡片（全站精美同口径）')
  assert.equal(effectiveEmailBodyFormat(JSON.stringify({})), 'html')
  assert.equal(effectiveEmailBodyFormat(JSON.stringify({ body_template: 'tpl' })), 'text', '缺省键+有正文模板=纯文本')
  assert.equal(effectiveEmailBodyFormat(JSON.stringify({ body_format: 'text' })), 'text', '显式 text 如实')
  assert.equal(effectiveEmailBodyFormat(JSON.stringify({ body_format: 'html' })), 'html', '显式 html 如实')
  assert.equal(effectiveEmailBodyFormat(JSON.stringify({ body_format: 'weird' })), 'html', '未知值按缺省=HTML（后端 !=\"text\" 同向）')
  assert.equal(effectiveEmailBodyFormat(JSON.stringify({ body_template: '   ' })), 'html', '空白模板不算正文模板（表单/摘要侧 trim 口径）')
})

test('组件接线：抽屉初值=未设置（不落推导值）、摘要区分显式/推导双口径', () => {
  const text = code('src/views/notifications/ChannelCards.vue')
  // 初值与写值分离：抽屉不得把推导出的有效格式写进表单初值（保存即固化键，
  // 日报模板模式的日报邮件会静默降级）。
  assert.doesNotMatch(text, /s\.body_format = effectiveEmailBodyFormat/, '抽屉初值不得落推导值')
  assert.doesNotMatch(text, /emailBodyFormatWritable/, '写值分离由未设置空选承担，不需要二次开关')
  // 卡片摘要：显式落库值直显；推导态注明「未设置」并标明实发格式（原缺陷=
  // 显示纯文本、实发 HTML，不得回潮）。
  assert.match(text, /emailBodyFormatStored\(ch\.style_config\) === ''/, '摘要必须区分未设置（推导态）')
  assert.match(text, /effectiveEmailBodyFormat\(ch\.style_config\)/, '推导态实发格式按有效格式单源计算')
  assert.match(text, /bodyFormatUnset/, '推导态摘要必须用未设置词条（zh/en 成对）')
  assert.doesNotMatch(text, /sc\.body_format === 'html' \? 'HTML'/, '旧摘要（缺省一律显示纯文本）不得残留')
})
