// 通道弹框里飞书配对的生命周期（DS-LV-4 陈旧披露 / DS-LV-5 失败可见 / DS-LV-6 弹框
// 关闭即停表、组件卸载必须清理）：
//   CF-1 轮询代次：停表与起一轮新轮询都递增 fsGen；每次 await 之后先判代次。
//   CF-2 服务端已无会话（过期 / 面板重启 / 另一标签页取消 / 错码次数用尽，
//        has_task=false）→ 停表并进入 expired 态，不得继续把配对码当有效倒计时。
//   CF-3 本地倒计时到点同样进入 expired 态（此前悄悄回 idle，用户不知道码已失效）。
//   CF-4 expired 态给可见提示与「重新生成」入口。
//   CF-5 等待中组件卸载（SPA 切页 / 浏览器后退，不触发 @close）必须取消服务端会话：
//        否则后台每 2.5 秒查一次直到倒计时结束，残留轮询还会按 uid 抢走下一轮配对结果。
// 每条带判别自检（去掉被钉的那一行必须判红）。运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code } from './_helpers.ts'

const cards = code('src/views/notifications/ChannelCards.vue')

/** pollFeishuPair 的请求段（从轮询地址到续排之前）。 */
function pollBranch(text: string): string {
  const start = text.indexOf(`'/notification/feishu/pair', { silent: true }`)
  const end = text.indexOf('fsPollTimer = setTimeout(() => { void tick() }, 2500)', start)
  assert.ok(start > 0 && end > start, '飞书配对轮询的请求段必须存在')
  return text.slice(start, end)
}

test('CF-1：停表递增代次；请求返回后先判代次再动状态', () => {
  const STOP = /const stopFeishuPairPolling = \(\): void => \{\n\s*fsGen\+\+\n/
  assert.match(cards, STOP, '停表必须让在途的那条链作废')
  const HEAD = /const pollFeishuPair = \(\): void => \{\n\s*stopFeishuPairPolling\(\)\n\s*const gen = fsGen\n/
  assert.match(cards, HEAD, '起链时记下代次')
  const GUARD = /\{ silent: true \}\)\n\s*if \(gen !== fsGen\) return\n/
  assert.match(pollBranch(cards), GUARD, '请求返回后必须先判代次')
  // 判别自检
  const noStop = cards.replace('fsGen++', '')
  assert.notEqual(noStop, cards)
  assert.doesNotMatch(noStop, STOP)
  const noGuard = cards.replace(GUARD, '{ silent: true })\n')
  assert.notEqual(noGuard, cards)
  assert.doesNotMatch(pollBranch(noGuard), GUARD)
})

test('CF-2：服务端已无会话 → 停表并进入 expired 态', () => {
  const branch = pollBranch(cards)
  const ENDED = /if \(res\.data\?\.has_task === false\) \{\n\s*expireFeishuPair\(\)\n\s*return\n\s*\}/
  assert.match(branch, ENDED, 'has_task=false 必须收口成 expired 并停表')
  // 判别自检：去掉这一分支必须判红。
  const dropped = cards.replace(ENDED, '')
  assert.notEqual(dropped, cards)
  assert.doesNotMatch(pollBranch(dropped), ENDED)
})

test('CF-3：本地倒计时到点进入 expired 态（不得悄悄回 idle）', () => {
  const AT_ZERO = /if \(fsPairLeft\.value <= 0\) \{\n\s*if \(fsCountTimer\) \{ clearInterval\(fsCountTimer\); fsCountTimer = null \}\n\s*if \(fsPairPhase\.value === 'awaiting'\) expireFeishuPair\(\)\n\s*\}/
  assert.match(cards, AT_ZERO)
  const EXPIRE = /const expireFeishuPair = \(\): void => \{\n\s*fsPairCode\.value = ''\n\s*fsPairPhase\.value = 'expired'\n\s*stopFeishuPairPolling\(\)\n/
  assert.match(cards, EXPIRE, '失效必须停轮询并收起配对码')
  // 判别自检：回到旧行为（回 idle 且不停表）必须判红。
  const old = cards.replace("if (fsPairPhase.value === 'awaiting') expireFeishuPair()", "if (fsPairPhase.value === 'awaiting') { fsPairPhase.value = 'idle'; fsPairCode.value = '' }")
  assert.notEqual(old, cards)
  assert.doesNotMatch(old, AT_ZERO)
})

test('CF-4：expired 态有可见提示与重新生成入口', () => {
  assert.match(cards, /v-if="fsPairPhase === 'expired'" type="warning"[^>]*class="bind-success-alert"/, '失效提示')
  assert.match(cards, /v-if="fsPairPhase === 'expired'" size="small" type="primary" plain :loading="fsPairLoading" @click="startFeishuPair">\{\{ t\('app\.notification\.channels\.fsPairRegenerate'\) \}\}/, '重新生成按钮')
  assert.match(cards, /fsPairPhase === 'expired'[\s\S]{0,400}t\('app\.notification\.channels\.fsPairExpired'\)/, '提示走词条 fsPairExpired')
  // 词条成对（zh / en 都有，界面两种语言都不出现缺键）。
  const zh = code('src/locales/zh/notifications.ts')
  const en = code('src/locales/en/notifications.ts')
  assert.match(zh, /fsPairExpired: '[^']+',/)
  assert.match(en, /fsPairExpired: '[^']+',/)
  // 判别自检：去掉提示那一行必须判红。
  const noAlert = cards.replace(/ v-if="fsPairPhase === 'expired'" type="warning"/, ' v-if="false" type="warning"')
  assert.notEqual(noAlert, cards)
  assert.doesNotMatch(noAlert, /v-if="fsPairPhase === 'expired'" type="warning"/)
})

test('CF-5：等待中卸载组件必须取消服务端会话', () => {
  const UNMOUNT = /onUnmounted\(\(\) => \{\n\s*stopBindPolling\(\)\n\s*clearRebindTimer\(\)\n\s*if \(fsPairPhase\.value === 'awaiting'\) void cancelFeishuPair\(\)\n\}\)/
  assert.match(cards, UNMOUNT, '卸载钩子里必须取消飞书配对（DS-LV-6）')
  // cancelFeishuPair 确实先停表再发 DELETE。
  const CANCEL = /const cancelFeishuPair = async \(\): Promise<void> => \{\n\s*stopFeishuPairPolling\(\)\n[\s\S]{0,400}request\.delete\('\/notification\/feishu\/pair', \{ silent: true \}\)/
  assert.match(cards, CANCEL)
  // 判别自检
  const noCancel = cards.replace("  if (fsPairPhase.value === 'awaiting') void cancelFeishuPair()\n", '')
  assert.notEqual(noCancel, cards)
  assert.doesNotMatch(noCancel, UNMOUNT)
})
