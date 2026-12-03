// 通道卡片等高（DESIGN_SPEC DS-C-8，2026-12-03 用户裁定）：卡片内的状态提示位恒占一行高——
// 有无提示的卡片等高（同排与跨排一致）；提示文案保持单行；空态不画底色与边框。
//
//   CC-1 说明位恒在：每张卡片渲染一个 .rebind-note 槽，空态只切类名（不再 v-if 整块出现）。
//   CC-2 空态同高：空态用不换行空格撑出与单行提示同高的行盒，且底色/边框透明。
//   CC-3 文案单行：两条提示 zh ≤22 字 / en ≤40 字符（1568 视口三列、侧栏展开下不折行）。
//
// 每条带判别自检（对旧代码/变异必红）。运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code } from './_helpers.ts'

const cards = code('src/views/notifications/ChannelCards.vue')
const zh = code('src/locales/zh/notifications.ts')
const en = code('src/locales/en/notifications.ts')

const SLOT = /class="info-note-bar rebind-note" :class="\{ 'is-empty': !cardNote\(ch\) \}"/
const EMPTY_RULE = /\.rebind-note\.is-empty \{ background: none; border-color: transparent; \}/
const EMPTY_LINE = /\.rebind-note\.is-empty::before \{ content: '\\00a0'; \}/

test('CC-1：说明位恒在（空态只切类名，不按条件整块出现）', () => {
  assert.match(cards, SLOT, '卡片说明位必须恒在，并以 is-empty 表达空态')
  assert.doesNotMatch(cards, /<div v-if="[^"]*" class="info-note-bar rebind-note">/, '说明位不得 v-if 整块出现（有无提示会改变卡片高度）')
  // 判别自检：旧形态（按条件整块出现）必须判红。
  const old = cards.replace(SLOT, '<div v-if="needNote(ch)" class="info-note-bar rebind-note">')
  assert.notEqual(old, cards, '变异未生效：说明位标记形态变了')
  assert.match(old, /<div v-if="[^"]*" class="info-note-bar rebind-note">/)
})

test('CC-2：空态与单行提示同高，且不画底色/边框', () => {
  assert.match(cards, EMPTY_LINE, '空态必须撑出单行行盒')
  assert.match(cards, EMPTY_RULE, '空态必须去掉底色与边框')
  // 判别自检：删掉空态规则必须判红。
  const old = cards.replace(EMPTY_LINE, '')
  assert.notEqual(old, cards, '变异未生效：空态规则形态变了')
  assert.doesNotMatch(old, EMPTY_LINE)
})

test('CC-3：提示文案单行（zh ≤22 字 / en ≤40 字符）', () => {
  const pick = (src: string, key: string): string => {
    const m = new RegExp(`${key}:\\s*'((?:[^'\\\\]|\\\\.)*)'`).exec(src)
    assert.ok(m, `找不到词条 ${key}`)
    return m![1]
  }
  for (const key of ['wxSessionStaleHint', 'rebindIncompleteHint']) {
    const z = pick(zh, key)
    const e = pick(en, key)
    assert.ok(z.length <= 22, `${key} 中文 ${z.length} 字 > 22：「${z}」`)
    assert.ok(e.length <= 40, `${key} 英文 ${e.length} 字符 > 40：「${e}」`)
  }
  // 判别自检（R-1）：把中文文案换回旧长文案（60 字），同一判据必须判红。
  const oldZh = zh.replace(/wxSessionStaleHint: '[^']*'/, "wxSessionStaleHint: '微信会话已失效（长时间无入站消息，iLink 上下文过期）。请让该微信先给机器人发一条消息重建会话，或重新扫码绑定。'")
  assert.notEqual(oldZh, zh, '变异未生效：wxSessionStaleHint 词条形态变了')
  assert.equal(pick(oldZh, 'wxSessionStaleHint').length <= 22, false, '旧长文案（60 字）必须判红')
})