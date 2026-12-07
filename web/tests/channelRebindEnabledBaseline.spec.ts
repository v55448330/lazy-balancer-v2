// 通道重绑启用基线契约（web/src/views/notifications/ChannelCards.vue）。
//
// 重新扫码绑定会先把通道 PUT 成 enabled:false 暂停投递；成功落库/失败回滚时必须
// 还原「重绑前」的启用基线，而不是无条件 enabled:true——否则用户本来就停用的
// 通道在重绑后被静默拉起重新投递。因此：
//   (a) RebindState 记录 enabledBefore，startRebind 在暂停投递前从 ch.enabled 捕获；
//   (b) finalizeRebind 落库载荷为 { target, enabled: rb.enabledBefore }（微信另带 rebind:true
//       标记，由 channelPollLifecycle 的 PL-6 钉）；
//   (c) revertRebind 旧机器人可用分支的回滚载荷为 { target: rb.oldTarget, enabled: rb.enabledBefore }；
//   (d) 基线为停用时成功/回滚提示不得声称「恢复投递」：使用 keptDisabled 词条
//       （zh/en 两份 locales/notifications.ts 同位，en 文本不含汉字），且组件
//       必须真实使用这两个键、选择由 enabledBefore 决定；
//   (e) rebindIdleHint / rebindConfirm 词条保持存在；
//   (f) 创建向导切换通道类型：旧类型是机器人（qq/wx_clawbot）且已注册绑定会话
//       时，必须在重置本地绑定态之前按显式三元组回收后端绑定会话——由
//       cleanupBindSession 抽出 cleanupBindSessionFor(type, scannerID, botKey)，
//       watch 回调拿旧值调用它。当前 watch 只重置本地态、不发 DELETE（切类型
//       离开机器人会留下幽灵绑定会话）。
//
// 运行：cd web && node --test tests/channelRebindEnabledBaseline.spec.ts

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, enclosingDecl, matchBrace, member, section } from './_helpers.ts'

const component = (): string => code('src/views/notifications/ChannelCards.vue')

test('重绑基线：RebindState 含 enabledBefore，startRebind 在暂停投递前从 ch.enabled 捕获', () => {
  const text = component()
  const ifaceAt = text.indexOf('interface RebindState')
  assert.ok(ifaceAt > 0, '必须存在 RebindState 接口')
  const open = text.indexOf('{', ifaceAt)
  const iface = text.slice(ifaceAt, matchBrace(text, open) + 1)
  assert.match(iface, /enabledBefore\s*:\s*boolean/, 'RebindState 必须记录重绑前启用基线 enabledBefore: boolean')

  const startFn = member(text, 'const startRebind')
  assert.match(
    startFn,
    /rebind\.value\s*=\s*\{[^}]*enabledBefore\s*:\s*ch\.enabled/,
    'startRebind 必须以 ch.enabled 写入 enabledBefore（等价来源=当前卡片通道对象）',
  )
  assert.match(startFn, /enabled:\s*false/, 'startRebind 仍须先把通道 PUT 成 enabled:false 暂停投递')
  const capturedAt = startFn.search(/enabledBefore\s*:\s*ch\.enabled/)
  const pausedAt = startFn.search(/enabled:\s*false/)
  assert.ok(
    capturedAt >= 0 && pausedAt > capturedAt,
    'enabledBefore 必须在暂停投递（PUT enabled:false）之前捕获，暂停后 ch.enabled 已被本地置 false',
  )
})

test('重绑基线：finalizeRebind 落库按基线还原启用态（禁无条件 enabled:true）', () => {
  const fin = member(component(), 'const finalizeRebind')
  assert.match(
    fin,
    /request\.put\(`\/notification\/channels\/\$\{rb\.channelId\}`\s*,\s*\{\s*target\s*,\s*enabled:\s*rb\.enabledBefore(?:\s*,\s*\.\.\.\(rb\.channelType === 'wx_clawbot' \? \{ rebind: true \} : \{\}\))?\s*\}\)/,
    '落库载荷必须是 { target, enabled: rb.enabledBefore }（微信另带 rebind 标记）',
  )
  assert.doesNotMatch(fin, /enabled:\s*true/, 'finalizeRebind 不得无条件把通道拉回启用态（重绑前停用的通道须保持停用）')
})

test('重绑基线：revertRebind 旧机器人可用分支按基线还原启用态', () => {
  const rev = member(component(), 'const revertRebind')
  assert.match(
    rev,
    /target:\s*rb\.oldTarget\s*,\s*enabled:\s*rb\.enabledBefore/,
    '回滚载荷必须是 { target: rb.oldTarget, enabled: rb.enabledBefore }',
  )
  assert.doesNotMatch(rev, /enabled:\s*true/, '回滚不得无条件把通道拉回启用态')
})

const HAN = /\p{Script=Han}/u
const KEPT_KEYS = ['rebindSuccessKeptDisabled', 'rebindRollbackKeptDisabled'] as const

test('重绑基线：keptDisabled 词条 zh/en 同位、en 无汉字、不声称恢复投递', async () => {
  const [{ default: zh }, { default: en }] = await Promise.all([
    import('../src/locales/zh/notifications.ts'),
    import('../src/locales/en/notifications.ts'),
  ]) as Array<{ default: Record<string, unknown> }>
  const channelsOf = (tree: Record<string, unknown>): Record<string, unknown> => {
    const app = tree.app as Record<string, unknown> | undefined
    const notification = app?.notification as Record<string, unknown> | undefined
    const channels = notification?.channels as Record<string, unknown> | undefined
    assert.ok(channels, '词条必须挂在 app.notification.channels 下')
    return channels
  }
  const zhCh = channelsOf(zh) as Record<string, string>
  const enCh = channelsOf(en) as Record<string, string>
  for (const key of KEPT_KEYS) {
    assert.equal(typeof zhCh[key], 'string', `zh 缺词条 app.notification.channels.${key}`)
    assert.equal(typeof enCh[key], 'string', `en 缺词条 app.notification.channels.${key}`)
    assert.doesNotMatch(enCh[key], HAN, `en 词条 ${key} 不得含汉字`)
    assert.ok(!zhCh[key].includes('恢复投递'), `zh 词条 ${key} 是「基线停用」提示，不得声称恢复投递`)
    assert.ok(!/resum/i.test(enCh[key]), `en 词条 ${key} 不得声称 resume`)
  }
})

test('重绑基线：组件按 enabledBefore 选用 keptDisabled 词条', () => {
  // 剥注释视图断言：注释里复述键名不算使用。
  const text = component()
  for (const key of KEPT_KEYS) {
    const idx = text.indexOf(`app.notification.channels.${key}`)
    assert.ok(idx > 0, `组件必须使用词条 app.notification.channels.${key}（基线停用时不得声称恢复投递）`)
    // 词条选择必须由启用基线的三元表达式决定：启用分支=原「恢复投递」词条，
    // 停用分支=keptDisabled 词条（取反或死分支都不得通过）。
    const decl = enclosingDecl(text, idx)
    assert.notEqual(decl, '<module>', `词条 ${key} 的使用点必须位于顶层声明内`)
    const fn = member(text, `const ${decl}`)
    const selector = new RegExp(`(?:enabledBefore\\.value|rb\\.enabledBefore)\\s*\\?\\s*['"][^'"]+['"]\\s*:\\s*['"][^'"]*\\.${key}['"]`)
    assert.match(fn, selector, `词条 ${key} 必须是「启用基线 ? 恢复投递词条 : ${key}」三元表达式的停用分支`)
  }
})

test('重绑词条保持：rebindIdleHint / rebindConfirm 在 zh/en 均存在', async () => {
  const [{ default: zh }, { default: en }] = await Promise.all([
    import('../src/locales/zh/notifications.ts'),
    import('../src/locales/en/notifications.ts'),
  ]) as Array<{ default: Record<string, unknown> }>
  const channelsOf = (tree: Record<string, unknown>): Record<string, unknown> => {
    const channels = ((tree.app as Record<string, unknown>)?.notification as Record<string, unknown>)?.channels
    assert.ok(channels, '词条必须挂在 app.notification.channels 下')
    return channels as Record<string, unknown>
  }
  const zhCh = channelsOf(zh)
  const enCh = channelsOf(en)
  for (const key of ['rebindIdleHint', 'rebindConfirm']) {
    assert.equal(typeof zhCh[key], 'string', `zh 缺词条 ${key}（重绑流程文案不得缺失）`)
    assert.equal(typeof enCh[key], 'string', `en 缺词条 ${key}（重绑流程文案不得缺失）`)
  }
})

test('切类型回收会话：机器人旧类型且已注册绑定会话时，先回收后端会话再重置本地态', () => {
  const text = component()
  const watchBlock = section(text, 'watch(() => drawerForm.value.type', 'const startBind')
  assert.match(
    watchBlock,
    /watch\(\(\) => drawerForm\.value\.type,\s*\(\s*\w+\s*,\s*old\w*\s*\)/,
    '类型 watch 必须捕获旧值（value, oldValue 双参回调）',
  )
  assert.match(watchBlock, /['"]qq['"]/, '旧类型守卫必须覆盖 qq')
  assert.match(watchBlock, /['"]wx_clawbot['"]/, '旧类型守卫必须覆盖 wx_clawbot')
  assert.match(watchBlock, /bindRegistered/, '仅已注册绑定会话（bindRegistered 为真）时才需要回收')

  assert.match(
    watchBlock,
    /cleanupBindSessionFor\(\s*old\w+/,
    'watch 必须按旧类型调用显式三元组清理 helper cleanupBindSessionFor(type, scannerID, botKey)',
  )
  const cleanupAt = watchBlock.search(/cleanupBindSessionFor\(/)
  const resetRegisteredAt = watchBlock.indexOf('bindRegistered = false')
  const resetScannerAt = watchBlock.indexOf('bindScannerID.value = ')
  assert.ok(cleanupAt >= 0 && resetRegisteredAt > cleanupAt, '回收后端会话必须先于重置 bindRegistered')
  assert.ok(resetScannerAt < 0 || resetScannerAt > cleanupAt, '回收后端会话必须先于清空 bindScannerID（调用要读旧会话三元组）')

  // helper 本体：显式三元组、直连 bind-session DELETE，且不读当前表单类型
  // （切类型回调执行时 drawerForm.value.type 已经是新类型）。
  const helper = member(text, 'const cleanupBindSessionFor')
  // 参数允许行内类型标注（vue-tsc strict 禁隐式 any）：契约是「恰好三个显式
  // 形参 (type, scannerID, botKey)」，与是否标注类型无关——以 `)` + 可选返回
  // 类型 + `=>` 收尾，多一个形参即不匹配。
  assert.match(
    helper,
    /cleanupBindSessionFor\s*=\s*(?:async\s*)?\(\s*\w+(?:\s*:\s*[^,()]+)?\s*,\s*\w+(?:\s*:\s*[^,()]+)?\s*,\s*\w+(?:\s*:\s*[^,()]+)?\s*\)(?:\s*:\s*[^=]+)?=>/,
    'cleanupBindSessionFor 必须接收显式三元组 (type, scannerID, botKey)',
  )
  assert.match(helper, /request\.delete\([^)]*bind-session/, 'helper 必须回收后端绑定会话（DELETE /notification/bind-session）')
  assert.doesNotMatch(helper, /drawerForm\.value\.type/, 'helper 不得读当前表单类型（会话归属由入参三元组决定）')
})
