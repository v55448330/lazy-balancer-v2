// 自定义规则引用字段目标白名单、IPv6 规范化匹配/移除、通知中心跨属主规则写保护与活跃规则计数。
//
// 运行：cd web && node --test tests/ruleConditionAndIpNormalize.spec.ts
//
// 纯函数直接跑真实实现；通知中心用真实 SFC 编译 + Element Plus 挂载到 jsdom 后切换属主/制造迟到响应，
// 断言真实表格 DOM 与真实发出的 HTTP 写请求。

import { test } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { registerHooks, stripTypeScriptTypes } from 'node:module'
import { pathToFileURL, fileURLToPath } from 'node:url'
import { JSDOM } from 'jsdom'

const webDir = fileURLToPath(new URL('../', import.meta.url))
const srcDir = path.join(webDir, 'src')
const webPkgUrl = pathToFileURL(path.join(webDir, 'package.json')).href
const vueModuleUrl = import.meta.resolve('vue')
const realEpUrl = import.meta.resolve('element-plus')
const emptyModuleUrl = 'data:text/javascript,' + encodeURIComponent('export default {}')


// —— 挂载 NotificationCenter.vue 的共享装载与夹具 ——
type RulesReply = { code: number; data: Record<string, unknown> }
const buildRule = (id: string, title: string, events: string[], enabled: boolean): Record<string, unknown> => ({
  id, trigger: 'event', title, events, event_titles: {}, event_levels: {}, channels: [], channel_ids: null,
  channel_templates: {}, body_template: '', enabled, updated_at: '', subscribed: enabled,
})
const dailyRuleFixture = (enabled = true): Record<string, unknown> => ({
  id: 'daily', trigger: 'daily', title: '每日摘要', items: ['a'], channels: [], channel_ids: null,
  channel_templates: {}, body_template: '', enabled, send_time: '09:00', formats: {}, updated_at: '',
})
const rulesPayload = (rules: Array<Record<string, unknown>>): RulesReply => ({
  code: 0,
  data: {
    rules, channels: [], catalog: [], daily_items: [], daily_modules: [],
    attack_thresholds: { info_at: 1, warn_at: 2, critical_at: 3 },
  },
})

const STUB_BASENAMES: Record<string, true> = {
  'EmptyState.vue': true, 'StatCard.vue': true, 'FormNote.vue': true, 'DialogHeader.vue': true,
  'DialogSectionHeader.vue': true, 'CodeEditor.vue': true, 'SectionCard.vue': true, 'DeliveryLog.vue': true,
  'ChannelCards.vue': true, 'SystemCredentials.vue': true, 'PageHeader.vue': true, 'StatusTag.vue': true,
}
const VIRTUAL_SOURCES: Record<string, string> = {
  'virtual:spec-auth-store': `export function useAuthStore() { return { user: { id: 1, username: 'admin', role: globalThis.__ncRole || 'admin' }, readOnlyReason: null, readOnlyMessage: '', token: 'spec-token' } }`,
  'virtual:spec-utils-api': `
export class ApiRequestError extends Error {}
export const request = {
  get(url, cfg) { return globalThis.__ncHttp.get(url, cfg) },
  put(url, body, cfg) { return globalThis.__ncHttp.put(url, body, cfg) },
  post(url, body, cfg) { return globalThis.__ncHttp.post(url, body, cfg) },
  delete(url, cfg) { return globalThis.__ncHttp.delete(url, cfg) },
}
export const mfaAwareSuccess = () => {}`,
  'virtual:spec-feedback': `export const toast = new Proxy({}, { get: () => () => {} }); export default toast`,
  'virtual:spec-echarts': `export default {}; export const graphic = { LinearGradient: function() {} }`,
}

let getImpl: (url: string) => Promise<unknown> = async () => ({ code: 0, data: {} })
const writeCalls: Array<{ method: string; url: string; body: unknown }> = []
;(globalThis as unknown as { __ncRole: string; __ncHttp: Record<string, unknown> }).__ncRole = 'admin'
;(globalThis as unknown as { __ncHttp: Record<string, unknown> }).__ncHttp = {
  get: (url: string) => getImpl(url),
  post: (url: string, body: unknown) => { writeCalls.push({ method: 'POST', url, body }); return Promise.resolve({ code: 0, data: {} }) },
  put: (url: string, body: unknown) => { writeCalls.push({ method: 'PUT', url, body }); return Promise.resolve({ code: 0, data: {} }) },
  delete: (url: string) => { writeCalls.push({ method: 'DELETE', url, body: undefined }); return Promise.resolve({ code: 0, data: {} }) },
}
// ElMessageBox 通过 element-plus 包装模块自动确认，统计确认次数
let confirmCount = 0
VIRTUAL_SOURCES['virtual:spec-element-plus'] = `export * from '${realEpUrl}';
export { default } from '${realEpUrl}';
export const ElMessageBox = { confirm: async () => { globalThis.__ncConfirm(); return true }, alert: async () => true }`
;(globalThis as unknown as { __ncConfirm: () => void }).__ncConfirm = () => { confirmCount++ }

const hasFile = (candidate: string): boolean => fs.existsSync(candidate) && fs.statSync(candidate).isFile()
const sfcCache: Record<string, string> = {}
const { parse, compileScript, compileTemplate } = (await import('node:module')).createRequire(webPkgUrl)('@vue/compiler-sfc') as {
  parse: (src: string, opts: { filename: string }) => { descriptor: Record<string, any>; errors: unknown[] }
  compileScript: (descriptor: unknown, opts: Record<string, unknown>) => { content: string; bindings: Record<string, unknown> }
  compileTemplate: (opts: Record<string, unknown>) => { code: string; errors?: unknown[] }
}

registerHooks({
  load(url, context, nextLoad) {
    if (url.startsWith('virtual:')) {
      return { format: 'module', source: VIRTUAL_SOURCES[url] ?? 'export default {}', shortCircuit: true }
    }
    if (url.endsWith('.css') || url.includes('/style/css') || url.includes('/style/index')) {
      return { format: 'module', source: 'export default {}', shortCircuit: true }
    }
    if (url.endsWith('.vue')) {
      const filePath = fileURLToPath(url)
      const base = path.basename(filePath)
      if (STUB_BASENAMES[base]) {
        return {
          format: 'module',
          source: `import { defineComponent, h } from 'vue'
export default defineComponent({ inheritAttrs: false, setup(_, { slots }) { return () => h('div', { class: 'nc-stub' }, [slots.default ? slots.default() : null, slots.actions ? slots.actions() : null]) } })`,
          shortCircuit: true,
        }
      }
      if (sfcCache[url] === undefined) {
        const raw = fs.readFileSync(filePath, 'utf8')
        const parsed = parse(raw, { filename: filePath })
        if (parsed.errors.length > 0) throw new Error(`SFC 解析失败 ${base}: ${JSON.stringify(parsed.errors)}`)
        const id = 'nc' + Math.abs([...filePath].reduce((acc, ch) => ((acc << 5) - acc + ch.charCodeAt(0)) | 0, 0)).toString(36)
        const script = compileScript(parsed.descriptor, {
          id,
          fs: { fileExists: hasFile, readFile: (file: string) => (fs.existsSync(file) ? fs.readFileSync(file, 'utf8') : undefined) },
        })
        const scriptJs = stripTypeScriptTypes(script.content, { mode: 'strip' }).replace('export default', 'const __sfcComp =')
        const tpl = compileTemplate({
          source: (parsed.descriptor.template as { content: string }).content,
          filename: filePath,
          id,
          compilerOptions: { bindingMetadata: script.bindings },
        })
        if (tpl.errors && tpl.errors.length > 0) throw new Error(`模板编译失败 ${base}: ${JSON.stringify(tpl.errors)}`)
        const tplJs = stripTypeScriptTypes(tpl.code, { mode: 'strip' }).replace('export function render', 'function render')
        sfcCache[url] = scriptJs + '\n' + tplJs + '\n__sfcComp.render = render;\nexport default __sfcComp;\n'
      }
      return { format: 'module', source: sfcCache[url], shortCircuit: true }
    }
    return nextLoad(url, context)
  },
  resolve(specifier, context, nextResolve) {
    if (specifier === 'vue') return { url: vueModuleUrl, shortCircuit: true }
    if (specifier === 'element-plus') return { url: 'virtual:spec-element-plus', shortCircuit: true }
    if (specifier === 'vue-echarts' || specifier === '@/utils/echarts') return { url: 'virtual:spec-echarts', shortCircuit: true }
    if (specifier.endsWith('.css') || specifier.includes('/style/css') || specifier.includes('/style/index')) {
      return { url: emptyModuleUrl, shortCircuit: true }
    }
    if (specifier === '@/stores/auth' || specifier === '@/stores/auth.ts') return { url: 'virtual:spec-auth-store', shortCircuit: true }
    if (specifier === '@/utils/api') return { url: 'virtual:spec-utils-api', shortCircuit: true }
    if (specifier === '@/utils/feedback') return { url: 'virtual:spec-feedback', shortCircuit: true }
    if (specifier.startsWith('@/')) {
      const target = specifier.slice(2)
      for (const candidate of [path.join(srcDir, target), `${path.join(srcDir, target)}.ts`, `${path.join(srcDir, target)}.vue`, path.join(srcDir, target, 'index.ts')]) {
        if (hasFile(candidate)) return { url: pathToFileURL(candidate).href, shortCircuit: true }
      }
    }
    if ((specifier.startsWith('./') || specifier.startsWith('../')) && context.parentURL?.startsWith('file://')) {
      const base = path.resolve(path.dirname(fileURLToPath(context.parentURL)), specifier)
      for (const candidate of [base, `${base}.ts`, `${base}.vue`, path.join(base, 'index.ts')]) {
        if (hasFile(candidate)) return { url: pathToFileURL(candidate).href, shortCircuit: true }
      }
    }
    if (context.parentURL?.startsWith('virtual:')) {
      return nextResolve(specifier, { ...context, parentURL: webPkgUrl })
    }
    if (!specifier.startsWith('.') && !specifier.startsWith('/') && !specifier.includes(':')) {
      return nextResolve(specifier, { ...context, parentURL: webPkgUrl })
    }
    return nextResolve(specifier, context)
  },
})

const dom = new JSDOM('<!doctype html><html><body></body></html>', { url: 'https://localhost/', pretendToBeVisual: true })
const win = dom.window as unknown as Record<string, any>
for (const key of [
  'window', 'document', 'navigator', 'HTMLElement', 'HTMLInputElement', 'HTMLTextAreaElement', 'HTMLSelectElement',
  'SVGElement', 'Element', 'Node', 'Event', 'MouseEvent', 'KeyboardEvent', 'CustomEvent', 'FocusEvent', 'PointerEvent',
  'MutationObserver', 'getComputedStyle', 'localStorage', 'sessionStorage', 'DOMParser', 'DocumentFragment', 'Text', 'Comment',
  'location', 'history',
]) {
  if (win[key]) Object.defineProperty(globalThis, key, { value: win[key], writable: true, configurable: true })
}
globalThis.requestAnimationFrame = (cb: FrameRequestCallback): number => setTimeout(() => cb(performance.now()), 0) as unknown as number
globalThis.cancelAnimationFrame = (id: number): void => clearTimeout(id)
win.requestAnimationFrame = globalThis.requestAnimationFrame
win.cancelAnimationFrame = globalThis.cancelAnimationFrame
globalThis.ResizeObserver = class { observe(): void {} unobserve(): void {} disconnect(): void {} } as unknown as typeof ResizeObserver
win.ResizeObserver = globalThis.ResizeObserver
globalThis.IntersectionObserver = class { observe(): void {} unobserve(): void {} disconnect(): void {} } as unknown as typeof IntersectionObserver
win.matchMedia = () => ({ matches: false, media: '', addListener(): void {}, removeListener(): void {}, addEventListener(): void {}, removeEventListener(): void {}, onchange: null, dispatchEvent: () => false })
globalThis.matchMedia = win.matchMedia as unknown as typeof matchMedia
win.HTMLElement.prototype.scrollIntoView = function (): void {}
win.Element.prototype.scrollIntoView = function (): void {}
if (!win.CSS) win.CSS = { supports: () => false, escape: (s: string) => s }
globalThis.CSS = win.CSS
win.localStorage.setItem('token', 'spec-token')

// i18n 在 jsdom 就绪后加载（同样属于模块加载边界）
// 以下模块动态导入是刻意跨越模块加载边界：必须先装好 jsdom 宿主与 @/ 别名、.vue 编译、
// 接口桩 resolve/load 钩子，静态 import 会被提升到钩子安装前而失败（同 _helpers.ts 说明）。
const { code, openTags, repoCode, section } = await import('./_helpers.ts')
const ipAddressMod = await import(pathToFileURL(path.join(srcDir, 'utils/ipAddress.ts')).href)
const ipQuickMod = await import(pathToFileURL(path.join(srcDir, 'utils/ipQuickLists.ts')).href)
const customCondMod = await import(pathToFileURL(path.join(srcDir, 'utils/customRuleSetConditions.ts')).href)
const notifOverviewMod = await import(pathToFileURL(path.join(srcDir, 'utils/notificationOverview.ts')).href)
const stagesMod = await import(pathToFileURL(path.join(srcDir, 'utils/securityStages.ts')).href)
const { createApp, nextTick } = await import('vue')
const { default: ElementPlus } = (await import('element-plus')) as { default: Record<string, unknown> }
const i18nMod = (await import(pathToFileURL(path.join(srcDir, 'i18n/index.ts')).href)) as unknown as { i18n: { global: { locale: { value: string } } } }
i18nMod.i18n.global.locale.value = 'zh-CN'
const NotificationCenter = ((await import(pathToFileURL(path.join(srcDir, 'views/notifications/NotificationCenter.vue')).href)) as { default: unknown }).default

const sleep = (ms: number): Promise<void> => {
  const d = Promise.withResolvers<void>()
  setTimeout(d.resolve, ms)
  return d.promise
}
const settle = async (ms = 40): Promise<void> => { await sleep(ms); await nextTick(); await sleep(10) }

const mountNc = async (role = 'admin'): Promise<{ app: { unmount: () => void; _instance: { setupState: Record<string, any> } }; host: HTMLElement; setup: Record<string, any> }> => {
  ;(globalThis as unknown as { __ncRole: string }).__ncRole = role
  const host = document.createElement('div')
  document.body.appendChild(host)
  const app = createApp(NotificationCenter as never) as never as { unmount: () => void; mount: (el: HTMLElement) => void; use: (p: unknown) => unknown; _instance: { setupState: Record<string, any> } }
  app.use(ElementPlus)
  app.use(i18nMod.i18n)
  app.mount(host)
  await settle(60)
  return { app, host, setup: app._instance.setupState }
}
const cleanups: Array<() => void> = []
test.after(() => {
  for (const fn of cleanups.reverse()) fn()
})

test('管理员切到用户 B 后规则读取失败：不渲染 A 的可写行，启停/保存/日报/模板/测试均不发写请求', async () => {
  writeCalls.length = 0
  confirmCount = 0
  const rulesA = [buildRule('gA1', 'A用户专属规则组', ['auth.login_failed'], true), dailyRuleFixture(true)]
  const rulesB = [buildRule('gB1', 'B用户专属规则组', ['auth.login_failed'], true), dailyRuleFixture(true)]
  getImpl = async (url) => {
    if (url.startsWith('/notification/rules')) {
      if (url.includes('user_id=2')) throw new Error('HTTP 500 rules read failed')
      return rulesPayload(rulesA)
    }
    if (url.startsWith('/notification/channels')) return { code: 0, data: { channels: [{ id: 9, type: 'webhook', name: 'A通道', enabled: true }] } }
    if (url === '/notification/admin/overview') return { code: 0, data: { stats: { channels: 1, rules: 2 }, channel_by_type: [], users: [{ id: 1, username: 'admin' }, { id: 2, username: 'bob' }] } }
    return { code: 0, data: {} }
  }
  const m = await mountNc('admin')
  cleanups.push(() => { m.app.unmount(); m.host.remove() })
  assert.ok(m.host.textContent?.includes('A用户专属规则组'), 'A 加载成功后表格展示 A 的规则行')

  // 切到用户 B 且 B 的规则 GET 失败
  m.setup.rulesUserId = 2
  await m.setup.fetchRules(true)
  await settle(50)

  assert.equal(m.host.textContent?.includes('A用户专属规则组'), false, '切到 B 且 B 读取失败后不得继续渲染 A 的规则行')
  assert.equal(m.host.textContent?.includes('默认订阅中'), false, '界面不得出现「默认订阅中」标识')

  // 依次尝试全部规则/日报/模板/测试写入口（直接调真实组件函数）
  const staleRule = { id: 'gA1', trigger: 'event', enabled: false, events: ['auth.login_failed'], channel_ids: [], items: [], send_time: '09:00' }
  await m.setup.toggleRule(staleRule)
  await m.setup.saveAllRuleDrafts()
  await m.setup.testRule(staleRule)
  await m.setup.saveDailyDraft()
  await m.setup.testDaily()
  await m.setup.saveDailyFormat(staleRule, 'email', 'html')
  await m.setup.saveTemplate()
  await m.setup.saveDailyTplFromDialog()
  await settle(40)

  assert.equal(writeCalls.length, 0, `B 未成功加载期间不得发出任何规则/日报/模板写请求，实际发出：${JSON.stringify(writeCalls)}`)

  // 恢复 B 加载成功后写目标应为 B（对照证明守卫没有误锁健康态）
  getImpl = async (url) => {
    if (url.startsWith('/notification/rules')) return rulesPayload(rulesB)
    if (url.startsWith('/notification/channels')) return { code: 0, data: { channels: [] } }
    return { code: 0, data: {} }
  }
  await m.setup.fetchRules(true)
  await settle(50)
  assert.ok(m.host.textContent?.includes('B用户专属规则组'), '重试成功后展示 B 的规则行')
  await m.setup.testRule({ id: 'gB1' })
  assert.equal(writeCalls.length, 1, '恢复加载后健康态测试按钮正常工作')
  assert.ok(writeCalls[0].url.includes('user_id=2'), `写请求必须指向当前属主 B（user_id=2），实际 ${writeCalls[0].url}`)
})

test('切用户并发竞态：A 的迟到响应不覆盖已落地的 B 规则', async () => {
  writeCalls.length = 0
  const lateA = Promise.withResolvers<unknown>()
  const rulesA = [buildRule('gA1', 'A迟到规则组', ['auth.login_failed'], true)]
  const rulesB = [buildRule('gB1', 'B生效规则组', ['auth.login_failed'], true)]
  getImpl = async (url) => {
    if (url.includes('user_id=1')) return lateA.promise
    if (url.startsWith('/notification/rules')) return rulesPayload(rulesB)
    if (url.startsWith('/notification/channels')) return { code: 0, data: { channels: [] } }
    return { code: 0, data: {} }
  }
  const m = await mountNc('admin')
  cleanups.push(() => { m.app.unmount(); m.host.remove() })
  m.setup.rulesUserId = 1
  const pA = m.setup.fetchRules(true)
  await sleep(10)
  m.setup.rulesUserId = 2
  await m.setup.fetchRules(true)
  await settle(30)
  lateA.resolve(rulesPayload(rulesA))
  await pA
  await settle(40)

  assert.ok(m.host.textContent?.includes('B生效规则组'), 'B 的规则行必须保留')
  assert.equal(m.host.textContent?.includes('A迟到规则组'), false, 'A 的迟到响应不得覆盖 B 的规则表')
})

test('活跃规则计数与规则页 enabled 卡片一致（含零行默认配置），无额外默认标识', async () => {
  // 纯函数：显式行 + 零行默认配置（后端对零行组已返回 enabled=true、默认事件已勾选）混合
  const countFn = (notifOverviewMod as Record<string, unknown>).countActiveNotificationRules as ((rules: readonly { enabled: boolean }[]) => number) | undefined
  assert.equal(typeof countFn, 'function', 'notificationOverview.ts 必须导出 countActiveNotificationRules 单源计数')
  const mixedRules = [
    { id: 'g1', enabled: true, subscribed: true, events: ['a'] },   // 显式订阅启用
    { id: 'g2', enabled: true, subscribed: false, events: ['b'] },  // 零显式行：后端返回默认配置 enabled=true、事件已勾选
    { id: 'g3', enabled: true, subscribed: false, events: ['c'] },
    { id: 'g4', enabled: false, subscribed: true, events: [] },     // 显式停用行
    { id: 'daily', enabled: true, events: [] },
  ]
  assert.equal(countFn!(mixedRules), 4, '活跃规则计数直接统计后端返回的 enabled=true 卡片（含默认配置启用卡）')
  assert.equal(countFn!([{ enabled: false }, { enabled: false }]), 0)

  // 普通用户挂载：overviewStats.rules 等于规则接口返回的 enabled=true 卡片数（9 张零行默认卡 + 1 显式 + 1 日报 = 11）
  const defaultGroupCards = Array.from({ length: 9 }, (_, i) =>
    buildRule(`def${i}`, `默认组${i}`, [`ev.${i}`], true),
  )
  defaultGroupCards.push(buildRule('explicit0', '显式停用组', [], false))
  const nonAdminRules = [...defaultGroupCards, dailyRuleFixture(true)]
  getImpl = async (url) => {
    if (url.startsWith('/notification/rules')) return rulesPayload(nonAdminRules)
    if (url.startsWith('/notification/channels')) return { code: 0, data: { channels: [] } }
    if (url === '/notification/delivery-trend') return { code: 0, data: { trend: [] } }
    if (url === '/notification/delivery-stats') return { code: 0, data: { by_channel: [], by_type: [], by_event: [] } }
    return { code: 0, data: {} }
  }
  const m = await mountNc('user')
  cleanups.push(() => { m.app.unmount(); m.host.remove() })
  await m.setup.fetchRules(false)
  await settle(40)
  assert.equal(m.setup.overviewStats.rules, 10, `非管理员概览活跃规则须统计全部启用卡（9 默认 + 1 日报 = 10），实际 ${m.setup.overviewStats.rules}`)
  assert.equal(m.host.textContent?.includes('默认订阅中'), false, '界面不得出现「默认订阅中」字样')

  // 词条文件同样不含「默认订阅中」标识键
  assert.doesNotMatch(code('src/locales/zh/notifications.ts'), /默认订阅中/)
})

// —— 自动封禁卡片摘要消费合并后参数 p，与引擎下发一致 ——
test('自动封禁卡片横幅与键值行展示生效参数 p 而非旧 profile 档位表', async () => {
  const vocab = await import(pathToFileURL(path.join(srcDir, 'views/security/scenarios/scenarioVocabulary.ts')).href)
  // 模拟后端 strength_levels（宽松档旧 AutobanProfile 为 300/30m）与 level_defaults_by_level（specs 400/10m/off）
  const staleProfileLevel = {
    level: 'relaxed', autoban_threshold: 300, autoban_duration: '30m', autoban_escalation: 'off', autoban_counting: 'classic',
  }
  const relaxedSummary = vocab.scenarioHeroKvSummary('autoban', {
    autoban_threshold: 400, autoban_duration_minutes: 10, autoban_duration: '10m',
    autoban_window_minutes: 10, autoban_escalation: 'off',
  }, staleProfileLevel, { enabled: true })
  assert.equal(relaxedSummary.hero.num, '400', '宽松档阈值必须显示实际下发的 400 而非旧 profile 300')
  assert.equal(relaxedSummary.hero.sideValue, '10 分钟', '宽松档时长必须显示 10 分钟而非旧 profile 30m')
  assert.equal(relaxedSummary.rows.length, 3)
  assert.deepEqual(relaxedSummary.rows.map((r: { value: string }) => r.value), ['10 分钟', '关闭', '10 分钟'])

  // 用户覆盖 42 次 / 30 分钟（遗留 autoban_duration='6h' 同时存在时后端优先读 autoban_duration_minutes）/ standard
  const overrideSummary = vocab.scenarioHeroKvSummary('autoban', {
    autoban_threshold: 42, autoban_duration_minutes: 30, autoban_duration: '6h',
    autoban_window_minutes: 20, autoban_escalation: 'standard',
  }, { autoban_threshold: 150, autoban_duration: '1h', autoban_escalation: 'off' }, { enabled: true })
  assert.equal(overrideSummary.hero.num, '42', '手动覆盖阈值后卡片必须显示 42 而非档位默认')
  assert.equal(overrideSummary.hero.sideValue, '30 分钟', 'autoban_duration_minutes 优先于旧字符串 autoban_duration（与后端一致）')
  assert.deepEqual(overrideSummary.rows.map((r: { value: string }) => r.value), ['30 分钟', '标准', '20 分钟'])

  // 永久封禁（0 分钟）映射为后端 duration 字符串 permanent
  const permSummary = vocab.scenarioHeroKvSummary('autoban', { autoban_threshold: 50, autoban_duration_minutes: 0, autoban_escalation: 'aggressive' }, undefined, { enabled: true })
  assert.equal(permSummary.rows[0].value, '永久')
  assert.equal(permSummary.rows[1].value, '激进')
})

// —— 附加 8A：protected_extensions / login_paths 的 FormNote 留空默认全集说明 ——
test('8A 防盗链与登录路径 FormNote 明确提示留空使用默认保护全集（zh/en 成对且无直角引号/英文无中文）', async () => {
  const zhMod = await import(pathToFileURL(path.join(srcDir, 'locales/zh/security.ts')).href)
  const enMod = await import(pathToFileURL(path.join(srcDir, 'locales/en/security.ts')).href)
  const zhNote = zhMod.default.app.security.scenarios.settings.note
  const enNote = enMod.default.app.security.scenarios.settings.note
  assert.match(zhNote.protected_extensions, /默认保护全集/)
  assert.match(zhNote.login_paths, /默认保护全集/)
  assert.match(enNote.protected_extensions, /default protected set/i)
  assert.match(enNote.login_paths, /default protected set/i)
  for (const text of [zhNote.protected_extensions, zhNote.login_paths, enNote.protected_extensions, enNote.login_paths]) {
    assert.doesNotMatch(text, /[「」]/)
  }
  for (const text of [enNote.protected_extensions, enNote.login_paths]) assert.doesNotMatch(text, /[一-龥]/)
  // FormNote 渲染绑定仍为这两个词条键（未绕过 views.ts）
  const dialogCode = code('src/views/security/scenarios/ScenarioSettingsDialog.vue')
  assert.ok(dialogCode.includes("t('app.security.scenarios.settings.note.protected_extensions')"))
  assert.ok(dialogCode.includes("t('app.security.scenarios.settings.note.login_paths')"))
})

// —— 以下纯函数/跨栈对表用例在模块顶层 await import 全部完成后注册，避免测试先于初始化执行 ——

test('裸 IPv6 大写/非压缩形态语义相等且不误伤 CIDR', () => {
  const same = (ipAddressMod as unknown as Record<string, unknown>).sameBareIpAddress as ((a: string, b: string) => boolean) | undefined
  assert.equal(typeof same, 'function', 'ipAddress.ts 必须提供规范化裸地址比较 sameBareIpAddress')
  assert.equal(same!('2001:DB8::1', '2001:db8::1'), true)
  assert.equal(same!('2001:0DB8:0000:0000:0000:0000:0000:0001', '2001:db8::1'), true)
  assert.equal(same!('2001:db8::2', '2001:db8::1'), false)
  assert.equal(same!('2001:db8::1/128', '2001:db8::1'), false, '带前缀 CIDR 不得当裸地址删除')
  assert.equal(same!('10.0.0.1', '10.0.0.1'), true)

  const entries = ['2001:0DB8:0000:0000:0000:0000:0000:0001', '2001:db8::/32', '2001:DB8::2']
  const plan = (ipQuickMod as unknown as Record<string, unknown>).planInlineIpRemoval as ((list: readonly string[], ip: string) => { found: boolean; remaining: string[] }) | undefined
  assert.equal(typeof plan, 'function', 'ipQuickLists.ts 必须提供 planInlineIpRemoval 纯函数')
  const res = plan!(entries, '2001:db8::1')
  assert.equal(res.found, true)
  assert.deepEqual(res.remaining, ['2001:db8::/32', '2001:DB8::2'], '移除大写/非压缩裸 IPv6 时必须保留 CIDR 与其它地址')

  const missing = plan!(['2001:db8::/32'], '2001:db8::1')
  assert.equal(missing.found, false, '列表已无目标地址时返回 found=false（幂等分支）')
})

test('内联来源 exact 判定与列表/事件匹配器统一用规范化地址键', () => {
  const policies = [{ id: 7, name: '白名单策略', policy_type: 'stage0', ip_acl_mode: 'deny', ip_whitelist: JSON.stringify(['2001:0DB8:0000:0000:0000:0000:0000:0001']), ip_acl_list: '[]' }]
  const model = ipQuickMod.buildIpQuickModel('2001:db8::1', policies as never, [], {})
  const inlineSrc = model.trust.sources.find((s: { kind: string }) => s.kind === 'inline')
  assert.ok(inlineSrc, '内联来源出现在信任侧')
  assert.equal(inlineSrc.exact, true, '非压缩大写库存条目应判为精确条目（展示移除按钮而非仅 CIDR 编辑）')

  const matcher = stagesMod.createIpMatcher('2001:db8::1')
  assert.equal(matcher('2001:0DB8:0000:0000:0000:0000:0000:0001'), true, 'createIpMatcher 命中非压缩大写裸 IPv6')
  assert.equal(stagesMod.entryMatchesIp('2001:0DB8:0000:0000:0000:0000:0000:0001', '2001:db8::1'), true, 'entryMatchesIp 同口径命中')

  const actionSrc = code('src/views/security/IPLocationAction.vue')
  const removeFn = section(actionSrc, 'const removeSource =', 'const expandedRefs')
  assert.ok(removeFn.includes('planInlineIpRemoval('), 'IPLocationAction 内联移除必须消费统一 planInlineIpRemoval 结果')
})

test('前端左侧目标白名单与后端 customRuleRefAllowedLeftTarget 完全一致', () => {
  const allowed = customCondMod.CUSTOM_RULE_REF_ALLOWED_LEFT_TARGETS
  assert.ok(Array.isArray(allowed), '必须导出共享常量 CUSTOM_RULE_REF_ALLOWED_LEFT_TARGETS')
  const go = repoCode('internal/services/security.go')
  const decl = go.match(/customRuleRefAllowedLeftTarget\s*=\s*map\[string\]bool\{([^}]*)\}/)
  assert.ok(decl)
  const goTargets = [...decl[1].matchAll(/"([a-z_]+)"\s*:\s*true/g)].map((m) => m[1]).sort()
  assert.deepEqual([...allowed].sort(), goTargets, '前端引用字段左目标白名单必须与后端逐字一致')
  const isAllowed = customCondMod.isCustomRuleRefLeftTargetAllowed
  assert.equal(isAllowed('method'), true)
  assert.equal(isAllowed('client_ip'), true)
  assert.equal(isAllowed('uri'), true)
  assert.equal(isAllowed('args'), false, '请求参数（args）不在白名单，不提供引用字段')
  assert.equal(isAllowed('body'), false, '请求体（body）不在白名单，不提供引用字段')
})

test('引用模式切 method/client_ip 保持可编辑可保存；切 args/body 自动回退固定值来源', () => {
  const applyChange = customCondMod.applyConditionTargetChange
  const validateRef = customCondMod.validateCustomRuleRefCondition

  // ① 选「引用字段」后切 method：ref 保留、operator 归一到引用三算子
  const methodCond = { target: 'uri', operator: 'regex', pattern: 'abc', ref_target: 'request_host' as string | undefined, negate: true as boolean | undefined, ip_list_ids: undefined as number[] | undefined }
  const r1 = applyChange(methodCond)
  assert.equal(r1.refFallback, false)
  assert.equal(methodCond.ref_target, 'request_host')
  assert.equal(methodCond.operator, 'equals')
  assert.equal(methodCond.negate, false)
  assert.equal(validateRef(methodCond), null, 'method + ref 通过前端引用校验（后端同样支持）')

  // 切到 client_ip：ref 保留、清 ip_list_ids、运算符合法
  methodCond.target = 'client_ip'
  methodCond.ip_list_ids = [3]
  methodCond.operator = 'in'
  applyChange(methodCond)
  assert.equal(methodCond.ref_target, 'request_host')
  assert.equal(methodCond.operator, 'equals')
  assert.equal(methodCond.ip_list_ids, undefined)
  assert.equal(validateRef(methodCond), null)

  // ② 切到不支持引用字段的 args / body：自动清 ref_target 回退固定值
  for (const target of ['args', 'body']) {
    const cond = { target, operator: 'contains', pattern: '', ref_target: 'request_host' as string | undefined, negate: false as boolean | undefined }
    const res = applyChange(cond)
    assert.equal(res.refFallback, true, `${target} 不支持引用字段时标记 refFallback 以便界面说明`)
    assert.equal(cond.ref_target, undefined, `${target} 必须清掉 cond.ref_target`)
    assert.notEqual(cond.operator, 'in')
    assert.equal(cond.operator, 'contains', '回退固定值后运算符为合法的 contains（args/body 走固定值文本校验而非集合 IP 校验）')
  }

  assert.notEqual(validateRef({ target: 'method', operator: 'regex' }), null)
  assert.notEqual(validateRef({ target: 'method', operator: 'equals', negate: true }), null)
  assert.equal(validateRef({ target: 'headers', operator: 'starts_with' }), null)

  const page = code('src/views/security/SecurityRules.vue')
  const saveFn = section(page, 'const saveCustomRule', 'savingRule.value = true')
  assert.ok(saveFn.indexOf('if (cond.ref_target)') < saveFn.indexOf('validateSetCondition(cond)'), 'saveCustomRule 必须先处理 ref 分支并跳过 validateSetCondition')
  const tplOps = openTags(page, 'el-option').filter((t) => t.includes('value="equals"'))
  assert.ok(tplOps.some((t) => t.includes('cond.ref_target')), '引用模式下必须提供 equals 运算符选项（method/client_ip 同样可用）')
})
