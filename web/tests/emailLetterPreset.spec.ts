// 邮件预置模板信函版式守卫（2026-12-08 用户裁定：邮件日报与事件通知统一信函
// 风格——浅灰画布+白卡、品牌行内嵌 logo、品牌色横线、直角）。
//
// 预置模板在 src/views/notifications/NotificationCenter.vue 内拼字符串（通知规则页
// 「预置」按钮写入通道模板），与后端 emailLetterFrame 同形态；邮件 html 一律
// multipart/related 内嵌 logo（Content-ID lb-logo），模板里的 cid: 引用因此可用。
// 日报预置只透传 {{body}}：后端已把日报渲染成完整信函，预置再包一层会出现
// 「卡片套卡片」。
//
// 运行：cd web && node --test tests/emailLetterPreset.spec.ts

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code } from './_helpers.ts'

const VIEW = 'src/views/notifications/NotificationCenter.vue'
const THEME = 'src/utils/mailTheme.ts'
const all = code(VIEW)
// 只看邮件预置模板函数本体（页面自身样式的圆角与邮件无关）
const cardTpl = all.slice(all.indexOf('const emailCardTpl'), all.indexOf('const defaultTplFor'))
const view = all
assert.ok(cardTpl.length > 200, '必须定位到 emailCardTpl 函数体')

test('邮件事件预置走信函版式：内嵌 logo 品牌行，不再有深色品牌头', () => {
  assert.match(cardTpl, /src="cid:lb-logo"/, '品牌行应引用内嵌 logo')
  assert.doesNotMatch(cardTpl, /mailTheme\.headerBg/, '深色品牌头已随信函版式下线')
  assert.doesNotMatch(cardTpl, /border-radius|linear-gradient/, '邮件模板维持直角')
})

test('邮件日报预置只透传正文', () => {
  assert.match(view, /typ === 'email'\) return '<div>\{\{body\}\}<\/div>'/, '日报邮件预置应仅为 <div>{{body}}</div>')
})

test('mailTheme 提供画布与卡片底色键', () => {
  const theme = code(THEME)
  assert.match(theme, /canvas: tokens\./)
  assert.match(theme, /card: tokens\./)
})

// 判别自检：旧版深色头写法必须能被本守卫认出。
test('守卫鉴别力：旧深色头形态判违规', () => {
  const legacy = '<div style="background:${mailTheme.headerBg};padding:16px 24px;">'
  assert.match(legacy, /mailTheme\.headerBg/)
})
