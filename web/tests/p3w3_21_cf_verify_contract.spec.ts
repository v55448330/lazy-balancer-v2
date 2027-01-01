// Cloudflare DNS 凭证验证弹框文案与域名要求的行为测试。
// 运行：cd web && node --test tests/p3w3_21_cf_verify_contract.spec.ts

import { test } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { createRequire } from 'node:module'

type Loose = Record<string, any>

const WEB_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const webRequire = createRequire(path.join(WEB_ROOT, 'package.json'))
const ts = webRequire('typescript')
const { parse, compileScript } = webRequire('@vue/compiler-sfc')
const vue = webRequire('vue')

const loadDefaultTs = (rel: string): Loose => {
  const file = path.join(WEB_ROOT, rel)
  const out = ts.transpileModule(fs.readFileSync(file, 'utf8'), {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022, esModuleInterop: true },
    fileName: file,
  }).outputText
  const mod: { exports: Loose } = { exports: {} }
  new Function('exports', 'module', out)(mod.exports, mod)
  return mod.exports.default || mod.exports
}

const localeTrees: Record<string, Loose> = {
  'zh-CN': loadDefaultTs('src/locales/zh/settings.ts'),
  'en-US': loadDefaultTs('src/locales/en/settings.ts'),
}
const localeRef = vue.ref('zh-CN')

const lookupText = (tree: Loose, key: string): string | undefined => {
  let cur: unknown = tree
  for (const part of key.split('.')) {
    if (!cur || typeof cur !== 'object') return undefined
    cur = (cur as Loose)[part]
  }
  return typeof cur === 'string' ? cur : undefined
}

const translate = (key: string): string => {
  const active = localeTrees[localeRef.value] || localeTrees['zh-CN']
  return lookupText(active, key) ?? lookupText(localeTrees['zh-CN'], key) ?? key
}

const resolveLocal = (spec: string, fromFile: string): string | null => {
  const raw = spec.startsWith('@/') ? path.join(WEB_ROOT, 'src', spec.slice(2)) : path.resolve(path.dirname(fromFile), spec)
  for (const c of [raw, `${raw}.ts`, `${raw}.js`, path.join(raw, 'index.ts')]) {
    if (fs.existsSync(c) && fs.statSync(c).isFile()) return c
  }
  return null
}

const loadTsModule = (file: string, mocks: Loose, cache: Map<string, Loose>): Loose => {
  if (cache.has(file)) return cache.get(file)!.exports
  const out = ts.transpileModule(fs.readFileSync(file, 'utf8'), {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022, esModuleInterop: true },
    fileName: file,
  }).outputText
  const mod: { exports: Loose } = { exports: {} }
  cache.set(file, mod)
  const fn = new Function('require', 'exports', 'module', '__filename', '__dirname', out)
  fn((spec: string) => loadDependency(spec, file, mocks, cache), mod.exports, mod, file, path.dirname(file))
  return mod.exports
}

const loadDependency = (spec: string, fromFile: string, mocks: Loose, cache: Map<string, Loose>): Loose => {
  if (Object.prototype.hasOwnProperty.call(mocks, spec)) return mocks[spec]
  if (spec === 'vue') return vue
  if (spec === 'vue-i18n') {
    return { useI18n: () => ({ t: translate, locale: localeRef }), createI18n: () => ({ global: { t: translate } }) }
  }
  if (spec === '@element-plus/icons-vue') return new Proxy({}, { get: (_t, k) => `icon:${String(k)}` })
  if (spec === 'element-plus') return { ElMessageBox: { confirm: async () => true } }
  if (spec === '@/stores/auth') return { useAuthStore: () => ({ readOnlyReason: null }) }
  if (spec === '@/composables/useSettingsDraft') {
    return { useSettingsFormTracker: () => ({ isDirty: () => false, setDirty() {}, markSaved() {}, initSaved() {} }) }
  }
  if (spec === '@/utils/feedback') return { toast: { warning() {}, error() {}, success() {}, info() {} } }
  if (spec.endsWith('.css')) return {}
  const local = spec.startsWith('@/') || spec.startsWith('.') ? resolveLocal(spec, fromFile) : null
  if (local) {
    if (local.endsWith('.vue')) return { __esModule: true, default: { render: () => null } }
    if (local.endsWith('.json')) return JSON.parse(fs.readFileSync(local, 'utf8'))
    if (local.endsWith(path.join('src', 'i18n', 'index.ts'))) return { i18n: { global: { t: translate } }, tSafe: translate }
    if (local.endsWith(path.join('src', 'i18n', 'tSafe.ts'))) return { tSafe: translate }
    return loadTsModule(local, mocks, cache)
  }
  if (spec.endsWith('.vue')) return { __esModule: true, default: { render: () => null } }
  return webRequire(spec)
}

const delay = async (ms: number): Promise<void> => {
  const { promise, resolve } = Promise.withResolvers<void>()
  setTimeout(resolve, ms)
  return promise
}

const withTimeout = async <T>(work: Promise<T>, ms: number, label: string): Promise<T> => {
  const timer = Promise.withResolvers<never>()
  const handle = setTimeout(() => timer.reject(new Error(`${label} 超时未完成`)), ms)
  try {
    return await Promise.race([work, timer.promise])
  } finally {
    clearTimeout(handle)
  }
}

const flushAsync = async (): Promise<void> => {
  for (let i = 0; i < 4; i++) {
    const { promise, resolve } = Promise.withResolvers<void>()
    setImmediate(resolve)
    await promise
    await vue.nextTick()
  }
}

interface Harness {
  bindings: Loose
  posts: Array<{ url: string; body: Loose }>
  localeRef: Loose
  unmount: () => void
}

const mountDnsCard = (): Harness => {
  const posts: Array<{ url: string; body: Loose }> = []
  const requestMock = {
    get: async () => ({ data: [] }),
    post: async (url: string, body: Loose) => {
      posts.push({ url, body: body || {} })
      return { message: 'ok' }
    },
    put: async () => ({ data: {} }),
    delete: async () => ({ data: {} }),
  }
  const mocks: Loose = { '@/utils/api': { request: requestMock, mfaAwareSuccess: () => {} } }
  const file = path.join(WEB_ROOT, 'src/views/settings/FreeCertificates.vue')
  const { descriptor, errors } = parse(fs.readFileSync(file, 'utf8'), { filename: file })
  if (errors && errors.length) throw errors[0]
  const compiled = compileScript(descriptor, { id: 'p3w321cf' })
  const out = ts.transpileModule(compiled.content, {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022, esModuleInterop: true },
    fileName: file + '.ts',
  }).outputText
  const mod: { exports: Loose } = { exports: {} }
  new Function('require', 'exports', 'module', '__filename', '__dirname', out)(
    (spec: string) => loadDependency(spec, file, mocks, new Map()),
    mod.exports, mod, file, path.dirname(file),
  )
  const rawComp = mod.exports.default || mod.exports
  const origSetup = rawComp.setup
  let bindings: Loose = {}
  const comp = {
    ...rawComp,
    render: () => null,
    setup(props: Loose, ctx: Loose) {
      bindings = origSetup(props, ctx)
      return bindings
    },
  }
  const ops = {
    createElement: (tag: string) => ({ tag, children: [] as unknown[], props: {} as Loose }),
    createText: (text: string) => ({ tag: '#text', text, children: [] as unknown[] }),
    createComment: (text: string) => ({ tag: '#comment', text, children: [] as unknown[] }),
    setText: (node: Loose, text: string) => { node.text = text },
    setElementText: (node: Loose, text: string) => { node.text = text },
    parentNode: () => null,
    nextSibling: () => null,
    insert: () => {},
    remove: () => {},
    insertStaticContent: () => [{}, {}],
    patchProp: (el: Loose, key: string, _prev: Loose, next: Loose) => { el.props[key] = next },
  }
  const renderer = vue.createRenderer(ops)
  const app = renderer.createApp(comp, {
    configLoaded: true,
    onSave: async () => {},
    revision: 0,
    global: {
      acme_email: 'ops@example.com', cert_expiry_days: 90, cert_renewal_days: 30,
      cert_renewal_attempts: 3, default_ca_provider_id: 1,
    },
    'onUpdate:global': () => {},
  })
  app.config.warnHandler = () => {}
  app.mount({ tag: '#root', children: [], props: {} })
  return {
    bindings,
    posts,
    localeRef,
    unmount: () => {
      app.unmount()
      localeRef.value = 'zh-CN'
    },
  }
}

const certRow = (id: number, provider: string): Loose => ({
  id, name: `${provider}-cfg`, dns_provider: provider, dns_credentials: { token: 't' }, enabled: true,
})

test('对照：非 Cloudflare 提供商验证说明仍如实说明临时 TXT 写入与删除', async () => {
  const h = mountDnsCard()
  try {
    h.bindings.form.value.dns_provider = 'dnspod'
    for (const loc of ['zh-CN', 'en-US']) {
      h.localeRef.value = loc
      for (const isSave of [true, false]) {
        h.bindings.dnsVerifyIsSave.value = isSave
        await vue.nextTick()
        const text = String(h.bindings.dnsVerifySubtitle.value)
        assert.ok(text.includes('TXT') && !text.startsWith('app.settings.'), `${loc} isSave=${isSave} 非 Cloudflare 文案应保留 TXT 说明，实得 ${text}`)
      }
    }
  } finally {
    h.unmount()
  }
})

test('对照：非 Cloudflare 提供商测试连接仍要求合法测试域名后才发请求', async () => {
  const h = mountDnsCard()
  try {
    h.bindings.form.value.dns_provider = 'dnspod'
    const pending = h.bindings.testConfig(certRow(6, 'dnspod'))
    await flushAsync()
    assert.equal(h.bindings.dnsVerifyVisible.value, true, '非 Cloudflare 仍应弹出域名输入框')

    h.bindings.dnsVerifyDomain.value = ''
    h.bindings.confirmDnsVerify()
    assert.notEqual(h.bindings.dnsVerifyError.value, '', '非 Cloudflare 空域名应报域名必填')
    assert.equal(h.posts.length, 0, '非 Cloudflare 空域名不得发测试请求')

    h.bindings.dnsVerifyDomain.value = 'example.com'
    h.bindings.confirmDnsVerify()
    await withTimeout(pending, 1000, 'dnspod testConfig')
    assert.equal(h.posts.length, 1)
    assert.equal(h.posts[0].url, '/certificate-configs/6/test')
    assert.equal(h.posts[0].body.domain, 'example.com')
  } finally {
    h.unmount()
  }
})

test('Cloudflare 验证说明只承诺 Token 有效性且不写 TXT 权限承诺（中英文、保存与测试两种模式）', async () => {
  const h = mountDnsCard()
  try {
    h.bindings.form.value.dns_provider = 'cloudflare'
    for (const loc of ['zh-CN', 'en-US']) {
      h.localeRef.value = loc
      for (const isSave of [true, false]) {
        h.bindings.dnsVerifyIsSave.value = isSave
        await vue.nextTick()
        const text = String(h.bindings.dnsVerifySubtitle.value)
        assert.ok(!text.startsWith('app.settings.'), `${loc} isSave=${isSave} 词条缺失，回落成了键名 ${text}`)
        assert.ok(!text.includes('TXT') && !text.includes('_acme-challenge'), `${loc} isSave=${isSave} Cloudflare 仅查 Token 有效性，不得承诺写入/删除 TXT: ${text}`)
        assert.match(text, /token/i, `${loc} isSave=${isSave} Cloudflare 说明应明确验证 Token 有效性: ${text}`)
      }
    }
  } finally {
    h.unmount()
  }
})

test('Cloudflare 测试连接不强制输入测试域名（空域名可直接确认并发起后端测试）', async () => {
  const h = mountDnsCard()
  try {
    h.bindings.form.value.dns_provider = 'cloudflare'
    const pending = h.bindings.testConfig(certRow(5, 'cloudflare'))
    await flushAsync()
    if (h.bindings.dnsVerifyVisible.value) {
      h.bindings.dnsVerifyDomain.value = ''
      h.bindings.confirmDnsVerify()
      await flushAsync()
    }
    await withTimeout(pending, 1000, 'cloudflare testConfig')

    assert.equal(h.bindings.dnsVerifyError.value, '', 'Cloudflare 空测试域名不应被报必填/格式错误')
    assert.equal(h.posts.length, 1, 'Cloudflare 空测试域名确认后应发起一次凭证测试请求')
    assert.equal(h.posts[0].url, '/certificate-configs/5/test')
    const domain = h.posts[0].body.domain
    assert.ok(domain === undefined || domain === '', `Cloudflare 未填域名时不得伪造非空测试域名，实得 ${String(domain)}`)
  } finally {
    h.unmount()
  }
})
