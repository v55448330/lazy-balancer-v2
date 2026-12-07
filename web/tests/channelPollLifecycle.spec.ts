// 通道弹框绑定轮询的生命周期（DS-LV-6「弹框关闭即停表；组件卸载必须清理」）：
//   PL-1 轮询代次：停表与起一轮新轮询都递增代次；两条轮询链（扫码状态 / 绑定会话）在每次
//        await 之后、动界面状态与续排之前先判代次，不符即丢弃——否则关了弹框或刷新二维码
//        之后，在途请求返回还会续排，留下一条每 3 秒请求一次的残留链，挤占本人的轮询
//        限流额度，还会把过期的响应写回界面。
//   PL-2 终止态齐全：服务端已结束会话的状态（expired / cancelled / idle /
//        verify_code_blocked / binded_redirect，QQ 的无任务）都停止轮询；重绑遇到任一
//        终止态都回滚，不停留在「已暂停投递」。
//   PL-3 重新获取二维码时清掉上一次的配对码输入。
//   PL-4 startBind 的代次守卫：产码 / 出码在途时关框，不得再起轮询链与倒计时。
//   PL-5 绑定会话的终止态：发起失败、服务端已无会话（idle）、到点未确认都收口成可刷新
//        的终止态，不停留在「连接测试中」空等；发起失败的原因必须让用户看到。
//   PL-6 微信重绑的落库请求带 rebind 标记（服务端只在这时钉这次扫码的机器人）；回滚
//        与普通编辑不带。
// 每条带判别自检（去掉被钉的那一行必须判红）。运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code } from './_helpers.ts'

const cards = code('src/views/notifications/ChannelCards.vue')
const GUARD = /if \(gen !== pollGen\) return/

// pollScan 的微信分支：从 wx 状态请求到该 try 分支结束。
function wxBranch(text: string): string {
  const start = text.indexOf("'/notification/wx/qr/status'")
  const end = text.indexOf('} catch {', start)
  assert.ok(start > 0 && end > start, '扫码轮询的微信分支必须存在')
  return text.slice(start, end)
}

test('PL-1：停表递增代次；两条轮询链在 await 之后先判代次再动状态、续排', () => {
  const STOP = /const stopBindPolling = \(\): void => \{\n\s*pollGen\+\+\n/
  assert.match(cards, STOP, '停表必须让在途的那条链作废')

  const CHAIN_HEAD = (name: string): RegExp => new RegExp(`const ${name} = \\(\\): void => \\{\\n\\s*stopBindPolling\\(\\)\\n\\s*const gen = pollGen\\n`)
  assert.match(cards, CHAIN_HEAD('pollScan'), '扫码轮询起链时记下代次')
  assert.match(cards, CHAIN_HEAD('pollBindSession'), '绑定会话轮询起链时记下代次')

  const guards: Array<[string, RegExp]> = [
    ['QQ 扫码状态', /'\/notification\/qq\/bind-code', \{ silent: true \}\)\n\s*if \(gen !== pollGen\) return\n/],
    ['微信扫码状态', /\{ verify_code: sentCode \} : undefined \}\)\n\s*if \(gen !== pollGen\) return\n/],
    ['扫码请求失败分支', /\} catch \{\n\s*if \(gen !== pollGen\) return\n\s*verifySubmitting\.value = false[^\n]*\n/],
    ['绑定会话状态', /\(q, \{ silent: true \}\)\n\s*if \(gen !== pollGen\) return\n/],
    ['绑定会话请求失败分支', /\} catch \{ if \(gen !== pollGen\) return[^\n]*\}\n\s*bindTimer = setTimeout\(\(\) => \{ void tick\(\) \}, 2500\)/],
  ]
  for (const [name, re] of guards) {
    assert.match(cards, re, `${name}：请求返回后必须先判代次`)
    // 判别自检：只去掉这一处判代次，对应断言必须判红。
    const mutated = cards.replace(re, (m) => m.replace(GUARD, ''))
    assert.notEqual(mutated, cards, `${name}：变异未生效`)
    assert.doesNotMatch(mutated, re, `${name}：去掉判代次后必须判红`)
  }
  // 判别自检：停表不再递增代次，在途的链就作废不了。
  const noBump = cards.replace('pollGen++', '')
  assert.notEqual(noBump, cards, '变异未生效')
  assert.doesNotMatch(noBump, STOP)
})

test('PL-2：服务端结束会话的状态都停轮询；重绑遇到任一终止态都回滚', () => {
  const branch = wxBranch(cards)
  const ENDED = "wxStatus === 'expired' || wxStatus === 'cancelled' || wxStatus === 'idle'"
  const endedAt = branch.indexOf(ENDED)
  assert.ok(endedAt > 0, '过期 / 被放弃 / 服务端已无会话 都要进终止态')
  assert.match(branch.slice(endedAt, endedAt + 400), /bindPhase\.value = 'expired'; bindQrImg\.value = ''; stopBindPolling\(\); return/, '终止态：停轮询、收起二维码、可刷新')

  const BLOCKED = "wxStatus === 'verify_code_blocked' || wxStatus === 'binded_redirect'"
  const blockedAt = branch.indexOf(BLOCKED)
  assert.ok(blockedAt > 0, '数字错误次数过多 / 已绑定不再签发 都要进终止态')
  assert.match(branch.slice(blockedAt, blockedAt + 400), /bindPhase\.value = wxStatus; bindQrImg\.value = ''; stopBindPolling\(\); return/, '后端已结束会话的两个状态：停轮询、可刷新')

  // QQ：任务不存在（过期后后端已清）与显式 expired 同样进终止态——并且停轮询，不只是改相位。
  const QQ_ENDED = /res\.data\?\.expired \|\| res\.data\?\.has_task === false \|\| res\.data\?\.status === 3\) \{\n\s*bindPhase\.value = 'expired'; bindQrImg\.value = ''; stopBindPolling\(\); return\n/
  assert.match(cards, QQ_ENDED, 'QQ 无任务时进终止态并停轮询')
  // 判别自检：只改相位不停轮询，必须判红。
  const qqNoStop = cards.replace("bindPhase.value = 'expired'; bindQrImg.value = ''; stopBindPolling(); return", "bindPhase.value = 'expired'")
  assert.notEqual(qqNoStop, cards, '变异未生效')
  assert.doesNotMatch(qqNoStop, QQ_ENDED)

  const REBIND = /if \(!rebind\.value\) return\n\s*if \(phase === 'confirmed'\) void finalizeRebind\(\)\n\s*else if \(phase === 'expired' \|\| phase === 'register_failed' \|\| phase === 'verify_code_blocked' \|\| phase === 'binded_redirect'\) void abortRebind\(\)/
  assert.match(cards, REBIND, '重绑：确认即落库，任一终止态都回滚')

  // 判别自检：漏掉 idle（服务端已无会话时界面会空等），必须判红。
  const noIdle = cards.replace(`(${ENDED})`, "(wxStatus === 'expired' || wxStatus === 'cancelled')")
  assert.notEqual(noIdle, cards, '变异未生效')
  assert.equal(wxBranch(noIdle).includes(ENDED), false)
  // 判别自检：重绑只认 expired（旧代码），必须判红。
  const oldRebind = cards.replace("phase === 'expired' || phase === 'register_failed' || ", "phase === 'expired' || ")
  assert.notEqual(oldRebind, cards, '变异未生效')
  assert.doesNotMatch(oldRebind, REBIND)
})

test('PL-3：重新获取二维码时清掉上一次的配对码输入', () => {
  const RESET = /bindPhase\.value = 'scanning'\n\s*bindRegistered = false\n\s*verifyCode\.value = ''\n/
  assert.match(cards, RESET, '重新产码前清空配对码')
  const stale = cards.replace("bindRegistered = false\n  verifyCode.value = ''\n", 'bindRegistered = false\n')
  assert.notEqual(stale, cards, '变异未生效')
  assert.doesNotMatch(stale, RESET)
})

test('PL-4：startBind 在每个 await 之后先判代次——关框后在途的产码 / 出码不得再起轮询链', () => {
  const START = /const startBind = async \(\): Promise<boolean> => \{([\s\S]*?)\n\}\nlet bindTimer/
  const body = START.exec(cards)?.[1]
  assert.ok(body, 'startBind 必须存在')
  assert.match(body, /verifySubmitting\.value = false\n\s*const gen = pollGen\n/, '进入时记下代次')
  const guards: Array<[string, RegExp]> = [
    ['产码请求返回', /\(endpoint, \{\}\)\n\s*if \(gen !== pollGen\) return false\n/],
    ['出码返回', /const qrImg = await QRCode\.toDataURL\(qrUrl, \{ width: 200, margin: 1 \}\)\n\s*if \(gen !== pollGen\) return false\n\s*bindQrImg\.value = qrImg\n/],
    ['产码失败分支', /console\.error\(e\)\n\s*if \(gen !== pollGen\) return false\n\s*bindPhase\.value = 'idle'\n/],
  ]
  for (const [name, re] of guards) {
    assert.match(body, re, `${name}：请求返回后必须先判代次`)
    // 判别自检：只去掉这一处判代次，对应断言必须判红。
    const mutated = body.replace(re, (m) => m.replace('if (gen !== pollGen) return false\n', ''))
    assert.notEqual(mutated, body, `${name}：变异未生效`)
    assert.doesNotMatch(mutated, re, `${name}：去掉判代次后必须判红`)
  }
  // 判别自检：不记代次，出码返回后那处判代次形同虚设。
  const noGen = body.replace('const gen = pollGen\n', '')
  assert.notEqual(noGen, body, '变异未生效')
  assert.doesNotMatch(noGen, /verifySubmitting\.value = false\n\s*const gen = pollGen\n/)
})

test('PL-5：绑定会话发起失败、服务端已无会话、到点未确认都进终止态，不停留在「连接测试中」', () => {
  const REGISTER = /\} catch \{\n\s*if \(gen !== pollGen\) return\n\s*bindPhase\.value = 'register_failed'\n\s*return\n\s*\}\n\s*if \(gen !== pollGen\) return\n\s*pollBindSession\(\)\n/
  assert.match(cards, REGISTER, '发起失败进终止态；发起成功也要先判代次再起轮询链')
  // 发起失败的原因要让用户看到：这个请求不能静默（请求层按后端回执键提示）。
  const POST = /await request\.post\('\/notification\/bind-session', \{ type: drawerForm\.value\.type, scanner_id: bindScannerID\.value, bot_key: bindBotKey\.value \}\)\n/
  assert.match(cards, POST, '发起绑定会话不得静默')
  const IDLE = /if \(!d \|\| d\.phase === 'idle'\) \{\n\s*bindPhase\.value = 'expired'\n\s*stopBindPolling\(\)\n\s*return\n\s*\}/
  assert.match(cards, IDLE, '服务端已无会话（idle）按终止态收口')
  const TIMEOUT = /bindTimeout = setTimeout\(\(\) => \{\n\s*stopBindPolling\(\)\n\s*if \(bindPhase\.value !== 'confirmed'\) bindPhase\.value = 'expired'\n\s*\}, 600000\)/
  assert.match(cards, TIMEOUT, '到点未确认进终止态（不能只停表）')
  assert.match(cards, /<el-alert v-if="bindPhase === 'register_failed'" type="error"/, '发起失败有提示')
  assert.match(cards, /v-if="bindPhase === 'expired' \|\| bindPhase === 'register_failed' \|\| bindPhase === 'verify_code_blocked' \|\| bindPhase === 'binded_redirect'"/, '发起失败后可刷新二维码重来')

  // 判别自检：吞掉发起失败（旧代码），必须判红。
  const swallow = cards.replace(/\} catch \{\n\s*if \(gen !== pollGen\) return\n\s*bindPhase\.value = 'register_failed'\n\s*return\n\s*\}/, '} catch { /* 仍轮询 */ }')
  assert.notEqual(swallow, cards, '变异未生效')
  assert.doesNotMatch(swallow, REGISTER)
  const silent = cards.replace(
    "await request.post('/notification/bind-session', { type: drawerForm.value.type, scanner_id: bindScannerID.value, bot_key: bindBotKey.value })",
    "await request.post('/notification/bind-session', { type: drawerForm.value.type, scanner_id: bindScannerID.value, bot_key: bindBotKey.value }, { silent: true })",
  )
  assert.notEqual(silent, cards, '变异未生效')
  assert.doesNotMatch(silent, POST)
  const hang = cards.replace("if (!d || d.phase === 'idle') {", 'if (false) {')
  assert.notEqual(hang, cards, '变异未生效')
  assert.doesNotMatch(hang, IDLE)
  const stopOnly = cards.replace(TIMEOUT, 'bindTimeout = setTimeout(stopBindPolling, 600000)')
  assert.notEqual(stopOnly, cards, '变异未生效')
  assert.doesNotMatch(stopOnly, TIMEOUT)
})

test('PL-6：微信重绑的落库请求带 rebind 标记，回滚与普通编辑不带', () => {
  const REBIND_SAVE = /await request\.put\(`\/notification\/channels\/\$\{rb\.channelId\}`, \{ target, enabled: rb\.enabledBefore, \.\.\.\(rb\.channelType === 'wx_clawbot' \? \{ rebind: true \} : \{\}\) \}\)/
  assert.match(cards, REBIND_SAVE, '微信重绑落库带 rebind:true（服务端只在这时钉这次扫码的机器人）')
  const ROLLBACK = /await request\.put\(`\/notification\/channels\/\$\{rb\.channelId\}`, \{ target: rb\.oldTarget, enabled: rb\.enabledBefore \}\)/
  assert.match(cards, ROLLBACK, '回滚不带标记：旧 target 原样落回，不换机器人')
  assert.doesNotMatch(code('src/utils/channelEdit.ts'), /rebind/i, '普通编辑保存体不得带重绑标记')
  const PLAIN_SAVE = /\.\.\.channelEditPayload\(\{[\s\S]*?\}\),\n\s*style_config: buildStyleConfig\(\),\n\s*\}\)/
  const plain = PLAIN_SAVE.exec(cards)?.[0]
  assert.ok(plain, '普通编辑的保存体必须存在')
  assert.doesNotMatch(plain, /rebind/, '普通编辑的保存体不得带重绑标记')

  // 判别自检：重绑落库不带标记（旧代码），必须判红。
  const unmarked = cards.replace(", ...(rb.channelType === 'wx_clawbot' ? { rebind: true } : {})", '')
  assert.notEqual(unmarked, cards, '变异未生效')
  assert.doesNotMatch(unmarked, REBIND_SAVE)
})
