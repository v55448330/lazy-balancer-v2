import { test } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { createRequire, registerHooks } from 'node:module'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { effectScope, nextTick, reactive } from 'vue'
import type { parse as parseSfc, compileScript as compileSfcScript } from '@vue/compiler-sfc'
import type * as TypeScript from 'typescript'

const require = createRequire(new URL('../package.json', import.meta.url))
const { parse, compileScript } = require('@vue/compiler-sfc') as { parse: typeof parseSfc; compileScript: typeof compileSfcScript }
const ts = require('typescript') as typeof TypeScript

const webRoot = fileURLToPath(new URL('../', import.meta.url))
const sfcPath = path.join(webRoot, 'src/views/security/scenarios/ScenarioIpListEditor.vue')

const bridge = globalThis as typeof globalThis & {
  __p3w3IpListGet?: (url: string, opts?: Record<string, unknown>) => Promise<unknown>
  __p3w3IpListToast?: { success: unknown[]; warning: unknown[]; error: unknown[] }
}

const stubModules: Record<string, string> = {
  '@/utils/api': 'export const request = { get: (u, o) => globalThis.__p3w3IpListGet(u, o), post: async () => ({ data: { ok: true } }) }',
  '@/utils/feedback': 'export const toast = { success: (...a) => globalThis.__p3w3IpListToast.success.push(a), warning: (...a) => globalThis.__p3w3IpListToast.warning.push(a), error: (...a) => globalThis.__p3w3IpListToast.error.push(a) }',
  '@/utils/download': 'export const saveBlob = () => {}',
}
const stubUrls = new Map<string, string>()
for (const [spec, src] of Object.entries(stubModules)) {
  stubUrls.set(spec, 'data:text/javascript,' + encodeURIComponent(src))
}
const componentStubUrl = 'data:text/javascript,' + encodeURIComponent('export default { render: () => null }')
const i18nStubSource = 'export const useI18n = () => ({ t: (k) => k })'
const i18nStubUrl = 'data:text/javascript,' + encodeURIComponent(i18nStubSource)

const { descriptor } = parse(fs.readFileSync(sfcPath, 'utf8'), { filename: sfcPath })
const compiled = compileScript(descriptor, { id: 'p3w316iplist' })
const scriptCode = ts.transpileModule(compiled.content, {
  compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
}).outputText
const virtualSfcUrl = pathToFileURL(path.join(webRoot, '__p3w3_16_ip_list_editor__.mjs')).href
const virtualSources = new Map<string, string>([[virtualSfcUrl, scriptCode]])

registerHooks({
  resolve(specifier, context, nextResolve) {
    if (virtualSources.has(specifier)) return { url: specifier, shortCircuit: true }
    if (stubUrls.has(specifier)) return { url: stubUrls.get(specifier)!, shortCircuit: true }
    if (context.parentURL === virtualSfcUrl) {
      if (specifier === 'vue-i18n') return { url: i18nStubUrl, shortCircuit: true }
      if (specifier.endsWith('.vue')) return { url: componentStubUrl, shortCircuit: true }
    }
    if (specifier.startsWith('@/')) {
      const base = path.join(webRoot, 'src', specifier.slice(2))
      for (const candidate of [base, `${base}.ts`, path.join(base, 'index.ts')]) {
        if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
          return { url: pathToFileURL(candidate).href, shortCircuit: true }
        }
      }
    }
    return nextResolve(specifier, context)
  },
  load(url, context, nextLoad) {
    if (virtualSources.has(url)) return { format: 'module', source: virtualSources.get(url)!, shortCircuit: true }
    if (url === componentStubUrl) return { format: 'module', source: 'export default { render: () => null }', shortCircuit: true }
    if (url === i18nStubUrl) return { format: 'module', source: i18nStubSource, shortCircuit: true }
    for (const [spec, src] of Object.entries(stubModules)) {
      if (stubUrls.get(spec) === url) return { format: 'module', source: src, shortCircuit: true }
    }
    return nextLoad(url, context)
  },
})

const sleep = (ms: number): Promise<void> => new Promise((r) => { setTimeout(r, ms) })

interface EditorInstance {
  entries: () => string[]
  loadErrorFlag: () => boolean
  reload: () => Promise<void>
  setListId: (id: number) => Promise<void>
  stop: () => void
}

const createEditor = async (initialListId: number): Promise<EditorInstance> => {
  // 虚拟 SFC 模块须先注册解析钩子再按运行期虚拟 URL 加载，静态 import 无法表达。
  const mod = await import(virtualSfcUrl)
  const props = reactive({ listId: initialListId, emptyText: '', label: '' })
  let state: Record<string, any> = {}
  let exposed: Record<string, any> = {}
  const scope = effectScope()
  scope.run(() => {
    state = mod.default.setup(props, {
      expose: (o: Record<string, any>) => { exposed = o },
      emit: () => {},
      attrs: {},
      slots: {},
    }) as Record<string, any>
  })
  await nextTick()
  await sleep(5)
  return {
    entries: () => (state.entries.value as Array<{ value: string }>).map((e) => e.value),
    loadErrorFlag: () => Boolean(state.loadError?.value),
    reload: async () => { await (exposed.reload ?? state.reload)() },
    setListId: async (id: number) => { props.listId = id; await nextTick(); await sleep(5) },
    stop: () => scope.stop(),
  }
}

const resetToastBridge = () => {
  bridge.__p3w3IpListToast = { success: [], warning: [], error: [] }
}

test('正常对照：加载成功显示名单条目，切换名单后加载新名单', async () => {
  resetToastBridge()
  bridge.__p3w3IpListGet = async (url) => {
    if (url.includes('/101')) return { data: { entries: [{ value: '1.2.3.4' }] } }
    return { data: { entries: [{ value: '10.0.0.3' }] } }
  }
  const editor = await createEditor(101)
  try {
    await editor.reload()
    assert.deepEqual(editor.entries(), ['1.2.3.4'])
    await editor.setListId(202)
    assert.deepEqual(editor.entries(), ['10.0.0.3'])
  } finally {
    editor.stop()
  }
})

test('名单回拉失败时保留已显示条目并给出可见加载失败提示，恢复后可重试', async () => {
  resetToastBridge()
  let failGet = false
  bridge.__p3w3IpListGet = async () => {
    if (failGet) throw new Error('HTTP 502')
    return { data: { entries: [{ value: '1.2.3.4' }, { value: '5.6.7.8' }] } }
  }
  const editor = await createEditor(0)
  try {
    await editor.setListId(101)
    await editor.reload()
    assert.deepEqual(editor.entries(), ['1.2.3.4', '5.6.7.8'])

    failGet = true
    const toastBefore = bridge.__p3w3IpListToast!.error.length + bridge.__p3w3IpListToast!.warning.length
    await editor.reload()
    assert.deepEqual(
      editor.entries(),
      ['1.2.3.4', '5.6.7.8'],
      'GET 回拉失败不得把已显示的非空名单折叠成空名单',
    )
    const toastDelta = bridge.__p3w3IpListToast!.error.length + bridge.__p3w3IpListToast!.warning.length - toastBefore
    assert.ok(
      toastDelta > 0 || editor.loadErrorFlag(),
      'GET 失败既无错误提示 toast 也无 loadError 错误状态，加载失败被静默吞掉',
    )

    failGet = false
    await editor.reload()
    assert.deepEqual(editor.entries(), ['1.2.3.4', '5.6.7.8'], '恢复后重试应正常回拉名单')
    assert.equal(editor.loadErrorFlag(), false, '恢复成功后 loadError 应清除')
  } finally {
    editor.stop()
  }
})

test('迟到的旧名单响应不得覆盖已切换的新名单数据', async () => {
  resetToastBridge()
  const pending: Array<{ url: string; promise: Promise<unknown>; resolve: (v: unknown) => void }> = []
  bridge.__p3w3IpListGet = (url) => {
    const { promise, resolve } = Promise.withResolvers<unknown>()
    pending.push({ url, promise, resolve })
    return promise
  }
  const editor = await createEditor(11)
  try {
    await editor.setListId(22)
    const req11 = pending.filter((p) => p.url.endsWith('/11')).at(-1)
    const req22 = pending.filter((p) => p.url.endsWith('/22')).at(-1)
    assert.ok(req11 && req22, '名单切换后应分别发起 11 与 22 的请求')
    req22.resolve({ data: { entries: [{ value: '10.0.0.2' }] } })
    await sleep(15)
    await nextTick()
    assert.deepEqual(editor.entries(), ['10.0.0.2'])

    req11.resolve({ data: { entries: [{ value: '192.0.2.99' }] } })
    await sleep(20)
    await nextTick()
    assert.deepEqual(editor.entries(), ['10.0.0.2'], '旧 listId=11 的迟到响应覆盖了当前 listId=22 的名单')
  } finally {
    editor.stop()
  }
})
