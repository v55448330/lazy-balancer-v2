// MFA 绑定向导的二维码渲染失败降级：
// 画布上下文不可用（受限 WebView / 隐私模式 / uri 异常）时，原实现让
// QRCode.toCanvas 的 rejection 从 async 函数逃逸——调用点 `void renderQr()`
// 丢弃 promise，结果是「无提示、画布留白」且 unhandled rejection；用户看到的是
// 「卡住了」，而不是「改用下方密钥手动添加」。
//
// 真实前提：node --test 无 .vue 装载器（本套件禁止静态 import .vue），模板依赖
// element-plus 全局组件——失败态的置位与呈现只能用「限段 + 结构」文本钉。
//
// 运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'
import ts from 'typescript'

import { code, member, openTags, section } from './_helpers.ts'

const WIZARD = 'src/components/MfaBindingWizard.vue'

// 每轮渲染先复位：上一次失败后重开向导仍显示失败横幅=把瞬时故障当常态。
test('渲染失败置位并降级：try/catch 收口，不向外抛', () => {
  const text = code(WIZARD)
  const renderQr = section(text, 'const renderQr = async', '\n}\n')
  assert.match(renderQr, /qrError\.value = false/, '每轮渲染先复位失败态')
  assert.match(renderQr, /await QRCode\.toCanvas\(/, '前置：确实在渲染二维码')
  const resetAt = renderQr.indexOf('qrError.value = false')
  const tickAt = renderQr.indexOf('await nextTick()')
  const canvasReadAt = renderQr.indexOf('qrCanvas.value')
  assert.ok(
    resetAt >= 0 && tickAt > resetAt && canvasReadAt > tickAt,
    '必须先 qrError=false、再 await nextTick() 等 v-if 画布重挂回 DOM、最后才读 qrCanvas.value（删 nextTick 会同步读到 null 早退留白）',
  )
  assert.match(renderQr, /try \{[\s\S]*await QRCode\.toCanvas/, '渲染必须包在 try 内（原实现裸 await → unhandled rejection）')
  const catchBlock = section(renderQr, '} catch', '\n  }')
  assert.match(catchBlock, /qrError\.value = true/, '失败必须置位（否则画布留白且无任何提示）')
  assert.match(catchBlock, /console\.warn\(/, '失败需留痕，便于定位画布不可用的运行环境')
  assert.doesNotMatch(catchBlock, /\bthrow\b/, '不得把失败重新抛给 `void renderQr()` 调用点')
})

test('失败态呈现：画布隐藏，改为说明下一步（手动输入密钥）', () => {
  const text = code(WIZARD)
  const frames = openTags(text, 'div').filter((tag) => tag.includes('mfa-qr-frame'))
  assert.equal(frames.length, 1, '二维码容器必须唯一可定位')
  assert.match(frames[0]!, /v-if="!qrError"/, '失败时不得继续挂一块空白画布')

  const banners = openTags(text, 'div').filter((tag) => tag.includes('v-else') && tag.includes('info-note-bar'))
  assert.equal(banners.length, 1, '失败必须渲染说明横幅（v-else 分支）')
  assert.match(banners[0]!, /role="status"/, '降级说明必须对读屏可见（不是纯视觉样式）')

  // 横幅位于密钥与画布之间：说明里承诺「用下方密钥」，密钥必须真的在下方可见。
  const bannerAt = text.indexOf('info-note-bar')
  const frameAt = text.indexOf('mfa-qr-frame')
  const secretAt = text.indexOf('class="mfa-secret"')
  assert.ok(bannerAt > frameAt, '说明横幅排在二维码容器之后')
  assert.ok(secretAt > bannerAt, '手动密钥必须排在说明之后（说明引用「下方密钥」）')
  // i18n 后双钉：调用点钉键，zh 母本钉原文（任一漂移必红）
  const zhViews = code('src/locales/zh/views.ts')
  assert.match(text, /t\('common\.app\.views\.mfa\.qrFailedTitle'\)/, '必须说清失败本身（键化）')
  assert.ok(zhViews.includes('二维码生成失败，无法扫码'), '失败文案必须在 zh 母本词条中')
  assert.match(text, /t\('common\.app\.views\.mfa\.qrFailedHint'\)/, '必须给出可执行的下一步（键化）')
  assert.ok(zhViews.includes('请使用下方密钥在 Google/Microsoft Authenticator 等验证器中手动添加'), '下一步文案必须在 zh 母本词条中')
})

test('关闭向导复位失败态（下次打开是全新一轮）', () => {
  const text = code(WIZARD)
  const closed = section(text, 'const handleClosed = ', '\n}')
  assert.match(closed, /qrError\.value = false/, '关闭必须清失败态，否则下次打开直接显示上一轮的失败横幅')
  // 复位与既有步骤复位同处：harness 只认这一处收尾，分散复位会漏
  assert.match(closed, /step\.value = 0/)
  assert.match(closed, /recoveryCodes\.value = \[\]/)
})

test('二维码失败降级后同一 tick 立即重试：nextTick 后画布已重挂并绘出新二维码（非空白画布）', async () => {
  const renderQrSrc = member(code(WIZARD), 'const renderQr = async')
  const js = ts.transpileModule(`(${renderQrSrc.replace(/^const \w+\s*=\s*/, '')})`, {
    compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.None },
  }).outputText

  const props = { uri: 'otpauth://totp/admin?secret=ABC123' }
  const fakeCanvas = { id: 'remounted-canvas' }
  const qrCanvas: { value: typeof fakeCanvas | null } = { value: fakeCanvas }
  let qrErrorValue = false
  const qrError = {
    get value() { return qrErrorValue },
    set value(v: boolean) { qrErrorValue = v },
  }
  // 模拟 Vue 刷新队列：qrError 变化后画布 v-if 在下一个微任务节拍重挂/卸载，await nextTick() 后才就绪
  const nextTick = async () => {
    await Promise.resolve()
    qrCanvas.value = qrErrorValue ? null : fakeCanvas
  }
  let attempts = 0
  const drawn: Array<{ target: unknown; uri: string }> = []
  const QRCode = {
    toCanvas: async (target: unknown, uri: string) => {
      attempts += 1
      drawn.push({ target, uri })
      if (attempts === 1) throw new Error('canvas 2d context unavailable')
    },
  }

  const renderQr = (new Function('props', 'qrError', 'qrCanvas', 'nextTick', 'QRCode', 'console', `return ${js}`) as (
    ...args: unknown[]
  ) => () => Promise<void>)(props, qrError, qrCanvas, nextTick, QRCode, { warn: () => {} })

  // 第一次渲染失败 → catch 置 qrError=true → Vue 卸载画布（失败后 DOM 里只有降级横幅、没有 canvas）
  await renderQr()
  await nextTick()
  assert.equal(qrError.value, true, '首次失败必须进入降级态')
  assert.equal(qrCanvas.value, null, '失败态下画布已卸载')

  // 用户在降级后立即重试（返回扫码步触发 renderQr）：同一同步节拍内发起，不预先手工刷 DOM
  await renderQr()
  await nextTick()
  assert.equal(qrError.value, false, '重试成功必须撤掉失败横幅')
  assert.equal(attempts, 2, '重试必须真正发起第二次二维码绘制（缺 nextTick 时 qrCanvas 仍为 null 会提前 return）')
  assert.equal(drawn[1]?.target, fakeCanvas, '第二次绘制必须画在重挂回 DOM 的新画布上')
  assert.equal(drawn[1]?.uri, props.uri, '第二次绘制必须使用当前 uri')
  assert.equal(qrCanvas.value, fakeCanvas, '最终 DOM 中必须挂着已绘制的画布而非空白')
})
