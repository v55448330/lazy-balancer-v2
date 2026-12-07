// 微信扫码登录协议对齐（B0，2026-12-08 用户裁定立项）——前端侧（通道弹框绑定区）：
//   BC-1 状态含 need_verifycode：停止自动轮询，出“配对码”输入；提交后轮询带 verify_code；
//        带着码仍被要求 = 上一次的数字不匹配，提醒重输并清掉已提交的码。
//   BC-2 verify_code_blocked / binded_redirect：后端已结束会话，前端进入可刷新的终止态。
//   BC-3 配对码是带左标签的表单字段（DS-FORM-1）：短档宽（DS-IN-2）、同行按钮 small
//        （DS-BT-1）、说明与提醒走 FormNote（DS-NT-1 / §27.36.1），不用带底纹的说明。
//   BC-4 中英文案成对。
// 每条带判别自检（对旧代码 / 变异必红）。运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code } from './_helpers.ts'

const cards = code('src/views/notifications/ChannelCards.vue')
const zh = code('src/locales/zh/notifications.ts')
const en = code('src/locales/en/notifications.ts')

// pollScan 的微信分支：从 wx 状态请求的上一条语句起（发请求前是否记下“已提交配对码”
// 就看这一行），到该 try 分支结束。
const wxBranch = (): string => {
  const url = cards.indexOf("'/notification/wx/qr/status'")
  assert.ok(url > 0, '微信状态轮询必须存在')
  const reqLine = cards.lastIndexOf('\n', url) + 1
  const start = cards.lastIndexOf('\n', reqLine - 2) + 1
  const end = cards.indexOf('} catch {', start)
  assert.ok(end > start, 'pollScan 的 try 分支必须存在')
  return cards.slice(start, end)
}

const SUBMIT = /const submitVerifyCode = async \(\): Promise<void> => \{([\s\S]*?)\n\}/
const FORM_ITEM = /<el-form-item v-if="bindPhase === 'need_verifycode'" :label="t\('app\.notification\.channels\.verifyCodeLabel'\)">/
const INPUT = /<el-input v-model="verifyCode" maxlength="8" inputmode="numeric" :placeholder="t\('app\.notification\.channels\.verifyCodePlaceholder'\)" style="width: var\(--form-control-w-short\)" @input="onVerifyCodeInput" @keyup\.enter="submitVerifyCode" \/>/
const BUTTON = /<el-button size="small" :loading="verifySubmitting" :disabled="verifyCode === ''" @click="submitVerifyCode">\{\{ t\('app\.notification\.channels\.verifyCodeSubmit'\) \}\}<\/el-button>/
const NOTE = /<FormNote :tone="verifyCodeMismatch \? 'warning' : undefined" :text="t\(verifyCodeMismatch \? 'app\.notification\.channels\.verifyCodeMismatch' : 'app\.notification\.channels\.verifyCodeHint'\)" \/>/
const REFRESH = /v-if="bindPhase === 'expired' \|\| bindPhase === 'register_failed' \|\| bindPhase === 'verify_code_blocked' \|\| bindPhase === 'binded_redirect'"/

test('BC-1：要求配对码时停轮询、提交后轮询带 verify_code、不匹配提醒重输', () => {
  const branch = wxBranch()
  assert.match(branch, /const sentCode = verifyCodePending\.value/, '带码与否要在发请求前记下（响应用来判数字是否匹配）')
  assert.match(branch, /params: sentCode \? \{ verify_code: sentCode \} : undefined/, '提交的配对码随这一次状态轮询带给后端')
  assert.match(branch, /const wxStatus = qs\.data\?\.status \?\? ''/)
  assert.match(branch, /wxStatus\.includes\('need_verifycode'\)/, '任何包含 need_verifycode 的状态都要求输入配对码')
  assert.match(branch, /if \(sentCode\) verifyCodeMismatch\.value = true/, '带着码仍被要求 = 上一次的数字不匹配')
  assert.match(branch, /verifyCodePending\.value = ''\n\s*bindPhase\.value = 'need_verifycode'; bindQrImg\.value = ''\n\s*stopBindPolling\(\)/, '要求配对码时清掉已提交的码、停自动轮询')
  const submit = SUBMIT.exec(cards)
  assert.ok(submit, 'submitVerifyCode 必须存在')
  assert.match(submit[1], /verifyCodeMismatch\.value = false\n\s*verifyCodePending\.value = verifyCode\.value\n\s*pollScan\(\)/, '提交：清不匹配标记、记下待提交的码、恢复轮询')

  // 判别自检：去掉「不匹配提醒」或「停轮询」必须判红。
  const noMismatch = branch.replace('if (sentCode) verifyCodeMismatch.value = true', '')
  assert.notEqual(noMismatch, branch, '变异未生效')
  assert.doesNotMatch(noMismatch, /if \(sentCode\) verifyCodeMismatch\.value = true/)
  const noStop = branch.replace(/stopBindPolling\(\)\n\s*bindTimeout = setTimeout\(\(\) => \{ if \(bindPhase\.value === 'need_verifycode'\) bindPhase\.value = 'expired' \}, 300000\)/, '')
  assert.notEqual(noStop, branch, '变异未生效')
})

test('BC-2：数字错误次数过多 / 已绑定未签发新凭据 → 可刷新的终止态', () => {
  const branch = wxBranch()
  assert.match(branch, /wxStatus === 'verify_code_blocked' \|\| wxStatus === 'binded_redirect'/)
  assert.match(branch, /bindPhase\.value = wxStatus; bindQrImg\.value = ''; stopBindPolling\(\); return/, '终止态停止自动轮询')
  assert.match(cards, REFRESH, '两个新终止态都要能给用户刷新二维码')
  assert.match(cards, /<el-alert v-if="bindPhase === 'verify_code_blocked'" type="error"/)
  assert.match(cards, /<el-alert v-if="bindPhase === 'binded_redirect'" type="warning"/)
  // scaned_but_redirect 由后端切换轮询基址，前端不进入终止态
  assert.doesNotMatch(branch, /scaned_but_redirect/)

  // 判别自检：终止态分支被删掉必须判红。
  const noTerminal = branch.replace(/else if \(wxStatus === 'verify_code_blocked' \|\| wxStatus === 'binded_redirect'\) \{[\s\S]*?return\n\s*\} else if/, 'else if')
  assert.notEqual(noTerminal, branch, '变异未生效')
  assert.doesNotMatch(noTerminal, /bindPhase\.value = wxStatus; bindQrImg\.value = ''; stopBindPolling\(\); return/)
})

test('BC-3：配对码是带左标签的表单字段（短档 / small 按钮 / FormNote）', () => {
  assert.match(cards, FORM_ITEM, '配对码字段要有左标签（DS-FORM-1：标签在左）')
  assert.match(cards, INPUT, '输入框：8 位以内数字、短档宽')
  assert.match(cards, BUTTON, '与 28 高输入框同行的按钮用 small')
  assert.match(cards, NOTE, '说明与提醒走 FormNote（提醒 tone=warning）')
  assert.match(cards, /<div class="verify-code-row">/, '输入框与按钮成行')
  const submit = SUBMIT.exec(cards)
  assert.ok(submit, 'submitVerifyCode 必须存在')
  assert.match(submit[1], /if \(!\/\^\\d\{1,8\}\$\/\.test\(verifyCode\.value\) \|\| drawerForm\.value\.type !== 'wx_clawbot'\) return/, '只提交 1–8 位数字，且只对微信通道')
  assert.match(cards, /const onVerifyCodeInput = \(v: string\): void => \{\n\s*verifyCode\.value = v\.replace\(\/\\D\/g, ''\)\.slice\(0, 8\)\n\s*\}/, '输入时只留数字')

  // 判别自检：把输入框换成档外宽度、或去掉 small，必须判红。
  const wide = cards.replace('style="width: var(--form-control-w-short)" @input="onVerifyCodeInput"', 'style="width: 240px" @input="onVerifyCodeInput"')
  assert.notEqual(wide, cards, '变异未生效')
  assert.doesNotMatch(wide, INPUT)
  const big = cards.replace('<el-button size="small" :loading="verifySubmitting"', '<el-button :loading="verifySubmitting"')
  assert.notEqual(big, cards, '变异未生效')
  assert.doesNotMatch(big, BUTTON)
})

test('BC-4：配对码相关文案中英成对', () => {
  for (const key of ['verifyCodeLabel', 'verifyCodePlaceholder', 'verifyCodeHint', 'verifyCodeMismatch', 'verifyCodeSubmit', 'verifyCodeBlocked', 'wxAlreadyBound']) {
    const re = new RegExp(`\\b${key}: '`)
    assert.match(zh, re, `中文缺词条 ${key}`)
    assert.match(en, re, `英文缺词条 ${key}`)
  }
  assert.match(zh, /verifyCodeLabel: '配对码'/, '配置项标签 ≤ 6 个汉字')
})
