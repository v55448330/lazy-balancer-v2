// 通道弹框绑定轮询的生命周期（DS-LV-6「弹框关闭即停表；组件卸载必须清理」）：
//   PL-1 轮询代次：停表与起一轮新轮询都递增代次；两条轮询链（扫码状态 / 绑定会话）在每次
//        await 之后、动界面状态与续排之前先判代次，不符即丢弃——否则关了弹框或刷新二维码
//        之后，在途请求返回还会续排，留下一条每 3 秒请求一次的残留链，挤占本人的轮询
//        限流额度，还会把过期的响应写回界面。
//   PL-2 终止态齐全：服务端已结束会话的状态（QQ 的 expired / 无任务）都停止轮询；
//        重绑遇到任一终止态都回滚，不停留在「已暂停投递」。
//   PL-4 startBind 的代次守卫：产码 / 出码在途时关框，不得再起轮询链与倒计时。
//   PL-5 绑定会话的终止态：发起失败、服务端已无会话（idle）、到点未确认都收口成可刷新
//        的终止态，不停留在「连接测试中」空等；发起失败的原因必须让用户看到。
//   PL-6 重绑落库与回滚载荷（普通编辑不带重绑标记）。
// 每条带判别自检（去掉被钉的那一行必须判红）。运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code } from './_helpers.ts'

const cards = code('src/views/notifications/ChannelCards.vue')
const GUARD = /if \(gen !== pollGen\) return/

// pollScan 的请求段（QQ 扫码状态到该 try 分支结束）。
function scanBranch(text: string): string {
  const start = text.indexOf("'/notification/qq/bind-code'")
  const end = text.indexOf('} catch {', start)
  assert.ok(start > 0 && end > start, '扫码轮询的请求段必须存在')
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
    ['扫码请求失败分支', /\} catch \{\n\s*if \(gen !== pollGen\) return[^\n]*\n\s*\}\n/],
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
  // QQ：任务不存在（过期后后端已清）与显式 expired 同样进终止态——并且停轮询，不只是改相位。
  const branch = scanBranch(cards)
  const ENDED = "res.data?.expired || res.data?.has_task === false || res.data?.status === 3"
  const endedAt = branch.indexOf(ENDED)
  assert.ok(endedAt > 0, '过期 / 服务端已无会话 都要进终止态')
  assert.match(branch.slice(endedAt, endedAt + 400), /bindPhase\.value = 'expired'; bindQrImg\.value = ''; stopBindPolling\(\); return/, '终止态：停轮询、收起二维码、可刷新')
  // 判别自检：只改相位不停轮询，必须判红。
  const qqNoStop = cards.replace("bindPhase.value = 'expired'; bindQrImg.value = ''; stopBindPolling(); return", "bindPhase.value = 'expired'")
  assert.notEqual(qqNoStop, cards, '变异未生效')
  assert.equal(scanBranch(qqNoStop).includes("stopBindPolling(); return"), false)

  const REBIND = /if \(!rebind\.value\) return\n\s*if \(phase === 'confirmed'\) void finalizeRebind\(\)\n\s*else if \(phase === 'expired' \|\| phase === 'register_failed'\) void abortRebind\(\)/
  assert.match(cards, REBIND, '重绑：确认即落库，任一终止态都回滚')
  // 判别自检：重绑只认 expired（旧代码），必须判红。
  const oldRebind = cards.replace(" || phase === 'register_failed') void abortRebind()", ") void abortRebind()")
  assert.notEqual(oldRebind, cards, '变异未生效')
  assert.doesNotMatch(oldRebind, REBIND)
})

test('PL-6：重绑落库与回滚载荷（旧 target 原样回滚，普通编辑不带标记）', () => {
  const REBIND_SAVE = /await request\.put\(`\/notification\/channels\/\$\{rb\.channelId\}`, \{ target, enabled: rb\.enabledBefore \}\)/
  assert.match(cards, REBIND_SAVE, '重绑落库按基线还原启用态')
  const ROLLBACK = /await request\.put\(`\/notification\/channels\/\$\{rb\.channelId\}`, \{ target: rb\.oldTarget, enabled: rb\.enabledBefore \}\)/
  assert.match(cards, ROLLBACK, '回滚不带标记：旧 target 原样落回，不换机器人')
  assert.doesNotMatch(code('src/utils/channelEdit.ts'), /rebind/i, '普通编辑保存体不得带重绑标记')
  const PLAIN_SAVE = /channelEditPayload\(\{[\s\S]*?\}\),\n\s*style_config: buildStyleConfig\(\),/
  const plain = PLAIN_SAVE.exec(cards)?.[0]
  assert.ok(plain, '普通编辑的保存体必须存在')
  assert.doesNotMatch(plain, /rebind/, '普通编辑的保存体不得带重绑标记')
  // 飞书编辑走结构化 target 分支（不走 channelEditPayload 合并形态），不得带重绑标记。
  const FEISHU_SAVE = /drawerForm\.value\.type === 'feishu'\n\s*\? \{ name: drawerForm\.value\.name\.trim\(\), target, style_config: buildStyleConfig\(\) \}/
  const feishuSave = FEISHU_SAVE.exec(cards)?.[0]
  assert.ok(feishuSave, '飞书编辑的结构化保存体必须存在')
  assert.doesNotMatch(feishuSave, /rebind/, '飞书编辑保存体不得带重绑标记')

  // 判别自检：落库载荷多出 rebind 标记（旧代码形态），必须判红。
  const marked = cards.replace('{ target, enabled: rb.enabledBefore })', '{ target, enabled: rb.enabledBefore, rebind: true })')
  assert.notEqual(marked, cards, '变异未生效')
  assert.doesNotMatch(marked, REBIND_SAVE)
})

test('PL-4：startBind 在每个 await 之后先判代次——关框后在途的产码 / 出码不得再起轮询链', () => {
  const START = /const startBind = async \(\): Promise<boolean> => \{([\s\S]*?)\n\}\nlet bindTimer/
  const body = START.exec(cards)?.[1]
  assert.ok(body, 'startBind 必须存在')
  assert.match(body, /bindRegistered = false\n\s*const gen = pollGen\n/, '进入时记下代次')
  const guards: Array<[string, RegExp]> = [
    ['产码请求返回', /\('\/notification\/qq\/bind-code', \{\}\)\n\s*if \(gen !== pollGen\) return false\n/],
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
  assert.doesNotMatch(noGen, /bindRegistered = false\n\s*const gen = pollGen\n/)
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
  assert.match(cards, /v-if="bindPhase === 'expired' \|\| bindPhase === 'register_failed'"/, '发起失败后可刷新二维码重来')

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
