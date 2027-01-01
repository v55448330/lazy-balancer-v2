// 绑定弹框托管单选槽交互与运行明细弹框取数失败显性化的行为测试。
// 运行：cd web && node --test tests/scenarioBindingSlotAndRuntimeFailure.spec.ts

import { test } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { createRequire } from 'node:module'

const WEB_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const webRequire = createRequire(path.join(WEB_ROOT, 'package.json'))
const ts = webRequire('typescript')
const { parse, compileScript } = webRequire('@vue/compiler-sfc')
const vue = webRequire('vue')

type MockMap = Record<string, any>
type VNodeTree = { tag: string; props: Record<string, any>; children: VNodeTree[]; text?: string; parent?: VNodeTree }

function loadTsModule(file: string, mocks: MockMap, cache: Map<string, any>): any {
  if (cache.has(file)) return cache.get(file).exports
  const out = ts.transpileModule(fs.readFileSync(file, 'utf8'), {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022, esModuleInterop: true },
    fileName: file,
  }).outputText
  const mod = { exports: {} as any }
  cache.set(file, mod)
  const fn = new Function('require', 'exports', 'module', '__filename', '__dirname', out)
  fn((spec: string) => loadDependency(spec, file, mocks, cache), mod.exports, mod, file, path.dirname(file))
  return mod.exports
}

function loadDependency(spec: string, fromFile: string, mocks: MockMap, cache: Map<string, any>): any {
  if (Object.prototype.hasOwnProperty.call(mocks, spec)) return mocks[spec]
  if (spec === 'vue') return vue
  if (spec === 'vue-i18n') {
    return { useI18n: () => ({ t: (k: string) => k, te: () => true, tm: () => ({}), locale: vue.ref('zh-CN') }) }
  }
  if (spec.endsWith('.css')) return {}
  if (spec.endsWith('.vue')) {
    const base = path.basename(spec, '.vue')
    return {
      __esModule: true,
      default: (props: any, ctx: any) => vue.h('imported:' + base, props, renderSlots(ctx.slots)),
    }
  }
  if (spec.startsWith('@/') || spec.startsWith('.')) {
    const raw = spec.startsWith('@/') ? path.join(WEB_ROOT, 'src', spec.slice(2)) : path.resolve(path.dirname(fromFile), spec)
    const candidates = [raw, raw + '.ts', path.join(raw, 'index.ts'), raw + '.js']
    for (const c of candidates) {
      if (fs.existsSync(c) && fs.statSync(c).isFile()) {
        if (c.endsWith(path.join('src', 'i18n', 'index.ts'))) {
          return { i18n: { global: { t: (k: string) => k, te: () => true, tm: () => ({}) } }, tSafe: (k: string) => k }
        }
        if (c.endsWith('.json')) return JSON.parse(fs.readFileSync(c, 'utf8'))
        return loadTsModule(c, mocks, cache)
      }
    }
  }
  try {
    return webRequire(spec)
  } catch {
    return new Proxy({}, { get: (_t, key) => (key === '__esModule' ? false : function () { return null }) })
  }
}

function renderSlots(slots: any): any[] {
  if (!slots) return []
  const out: any[] = []
  if (slots.default) out.push(...slots.default({ row: {}, index: 0 }))
  if (slots.footer) out.push(...slots.footer())
  return out
}

function loadSfcComponent(relPath: string, mocks: MockMap): any {
  const file = path.join(WEB_ROOT, relPath)
  const { descriptor, errors } = parse(fs.readFileSync(file, 'utf8'), { filename: file })
  if (errors && errors.length) throw errors[0]
  const compiled = compileScript(descriptor, { id: 'spec-binding', inlineTemplate: true })
  const out = ts.transpileModule(compiled.content, {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022, esModuleInterop: true },
    fileName: file + '.ts',
  }).outputText
  const mod = { exports: {} as any }
  const fn = new Function('require', 'exports', 'module', '__filename', '__dirname', out)
  fn((spec: string) => loadDependency(spec, file, mocks, new Map()), mod.exports, mod, file, path.dirname(file))
  return mod.exports.default || mod.exports
}

function mountWithCustomRenderer(comp: any, props: Record<string, any>) {
  const nodeOps = {
    createElement: (tag: string) => ({ tag, props: {} as Record<string, any>, children: [] as VNodeTree[] }),
    createText: (text: string) => ({ tag: '#text', text, props: {} as Record<string, any>, children: [] as VNodeTree[] }),
    createComment: (text: string) => ({ tag: '#comment', text, props: {} as Record<string, any>, children: [] as VNodeTree[] }),
    setText: (node: VNodeTree, text: string) => { node.text = text },
    setElementText: (node: VNodeTree, text: string) => {
      node.children = text ? [{ tag: '#text', text, props: {}, children: [] }] : []
    },
    parentNode: (node: VNodeTree) => node.parent || null,
    nextSibling: () => null,
    insert: (child: VNodeTree, parent: VNodeTree, anchor?: VNodeTree | null) => {
      child.parent = parent
      parent.children = (parent.children || []).filter((c) => c !== child)
      const idx = anchor ? parent.children.indexOf(anchor) : -1
      if (idx >= 0) parent.children.splice(idx, 0, child)
      else parent.children.push(child)
    },
    remove: (child: VNodeTree) => {
      if (child.parent?.children) child.parent.children = child.parent.children.filter((c) => c !== child)
    },
    patchProp: (el: VNodeTree, key: string, _prev: any, next: any) => { el.props[key] = next },
  }
  const renderer = vue.createRenderer(nodeOps)
  const root: VNodeTree = { tag: '#root', props: {}, children: [] }
  const tagStub = (tag: string) => (p: any, ctx: any) => vue.h('tag:' + tag, p, renderSlots(ctx.slots))
  const app = renderer.createApp(comp, props)
  app.config.warnHandler = () => {}
  for (const t of ['el-dialog', 'el-select', 'el-option', 'el-table', 'el-table-column', 'el-input', 'el-button', 'el-tooltip', 'el-alert', 'el-checkbox']) {
    app.component(t, tagStub(t))
  }
  app.mount(root)

  const findAll = (tag: string, out: VNodeTree[] = [], node: VNodeTree = root): VNodeTree[] => {
    if (node.tag === tag) out.push(node)
    for (const c of node.children || []) findAll(tag, out, c)
    return out
  }
  return { app, root, findAll }
}

function collectTexts(node: VNodeTree, out: string[] = []): string[] {
  if (node.text && String(node.text).trim() !== '') out.push(String(node.text))
  for (const c of node.children || []) collectTexts(c, out)
  return out
}

function findOptionsIn(selectNode: VNodeTree): Array<{ value: number; disabled: any }> {
  const out: Array<{ value: number; disabled: any }> = []
  const walk = (n: VNodeTree) => {
    if (n.tag === 'tag:el-option') out.push({ value: Number(n.props.value), disabled: n.props.disabled })
    for (const c of n.children || []) walk(c)
  }
  walk(selectNode)
  return out
}

function hasErrorIndicator(root: VNodeTree): boolean {
  let found = false
  const walk = (n: VNodeTree) => {
    if (found) return
    if (n.tag === 'tag:el-alert' || n.tag === 'tag:InlineErrorState' || n.props?.role === 'alert') found = true
    if (n.tag.startsWith('imported:') && /error/i.test(n.tag.slice('imported:'.length))) found = true
    const cls = typeof n.props?.class === 'string' ? n.props.class : ''
    if (cls.includes('error-banner') || cls.includes('polling-error')) found = true
    for (const c of n.children || []) walk(c)
  }
  walk(root)
  return found
}

const elPlusMock = { ElMessageBox: { confirm: async () => 'confirm', alert: async () => 'confirm' } }
const toastMock = { success() {}, error() {}, warning() {}, info() {}, block() {} }

test('绑定弹框托管 CC 与响应头单选槽位禁改禁清，托管选项保持禁选', async () => {
  const comp = loadSfcComponent('src/components/SecurityBindingEditor.vue', {
    'element-plus': elPlusMock,
    '@/utils/api': { request: { put: async () => ({ code: 0, data: {} }) }, mfaAwareSuccess: () => {} },
    '@/utils/feedback': { toast: toastMock },
  })
  const policies = [
    { id: 10, name: '场景 CC 策略', policy_type: 'stage2', scenario_key: 'cc', enabled: true },
    { id: 20, name: '自建 CC 策略', policy_type: 'stage2', scenario_key: '', enabled: true },
    { id: 40, name: '托管响应头策略', policy_type: 'response_headers', scenario_key: 'dataLeak', enabled: true },
    { id: 41, name: '自建响应头策略', policy_type: 'response_headers', scenario_key: '', enabled: true },
  ]
  const m = mountWithCustomRenderer(comp, {
    modelValue: true, mode: 'rule', readonly: false,
    rule: { caddy_id: 'lb_site_1', protocol: 'http' }, policyId: null, policyName: '', policies,
    bindings: { lb_site_1: [{ policy_id: 10 }, { policy_id: 40 }] }, rules: [],
  })
  try {
    // Given: 站点已绑定场景托管 CC(10) 与托管响应头(40)，onOpen 回填选择集。
    m.findAll('tag:el-dialog')[0].props.onOpen()
    await vue.nextTick()
    const selects = m.findAll('tag:el-select')
    assert.equal(selects.length, 5, '规则模式渲染 5 个阶段分区选择框')
    const stage2Select = selects[2]
    const responseSelect = selects[4]
    assert.deepEqual(stage2Select.props['model-value'], 10)
    assert.deepEqual(responseSelect.props['model-value'], 40)

    // When: 渲染这两个单选槽的 clearable 与选项 disabled 状态。
    // Then: 托管策略占用单选槽时不得提供清空图标，也不得允许改选非托管选项把托管项挤掉。
    const problems: string[] = []
    if (stage2Select.props.clearable !== false) {
      problems.push(`托管 CC 占用 stage2 单选槽时 clearable 应为 false，实际 ${JSON.stringify(stage2Select.props.clearable)}`)
    }
    const ccOpts = findOptionsIn(stage2Select)
    const customCC = ccOpts.find((o) => o.value === 20)
    if (!customCC?.disabled) problems.push('托管 CC 占用单选槽时自建 CC 选项 20 未禁选（可点击改选导致必败提交）')

    if (responseSelect.props.clearable !== false) {
      problems.push(`托管响应头占用 response_headers 单选槽时 clearable 应为 false，实际 ${JSON.stringify(responseSelect.props.clearable)}`)
    }
    const rhOpts = findOptionsIn(responseSelect)
    const customRH = rhOpts.find((o) => o.value === 41)
    if (!customRH?.disabled) problems.push('托管响应头占用单选槽时自建响应头选项 41 未禁选（可点击改选导致必败提交）')

    assert.equal(problems.length, 0, problems.join('\n'))
  } finally {
    m.app.unmount()
  }
})

test('绑定弹框存在托管绑定时不禁死保存与非托管分区，改选或清空自建策略可正常保存', async () => {
  const puts: Array<{ url: string; body: any }> = []
  const comp = loadSfcComponent('src/components/SecurityBindingEditor.vue', {
    'element-plus': elPlusMock,
    '@/utils/api': {
      request: {
        put: async (url: string, body: any) => {
          puts.push({ url, body })
          return { code: 0, message: 'ok', data: {} }
        },
      },
      mfaAwareSuccess: () => {},
    },
    '@/utils/feedback': { toast: toastMock },
  })
  const policies = [
    { id: 5, name: '托管信任名单策略', policy_type: 'stage0', scenario_key: 'trustedProxy', enabled: true },
    { id: 10, name: '场景 CC 策略', policy_type: 'stage2', scenario_key: 'cc', enabled: true },
    { id: 20, name: '自建 CC 策略', policy_type: 'stage2', scenario_key: '', enabled: true },
    { id: 30, name: '自建 WAF 策略 A', policy_type: 'stage3', scenario_key: '', mode: 'blocking', enabled: true },
    { id: 31, name: '自建 WAF 策略 B', policy_type: 'stage3', scenario_key: '', mode: 'blocking', enabled: true },
    { id: 40, name: '托管响应头策略', policy_type: 'response_headers', scenario_key: 'dataLeak', enabled: true },
  ]
  const m = mountWithCustomRenderer(comp, {
    modelValue: true, mode: 'rule', readonly: false,
    rule: { caddy_id: 'lb_site_2', protocol: 'http', enable_tls: true }, policyId: null, policyName: '', policies,
    bindings: { lb_site_2: [{ policy_id: 5 }, { policy_id: 10 }, { policy_id: 31 }, { policy_id: 40 }] },
    rules: [],
  })
  try {
    m.findAll('tag:el-dialog')[0].props.onOpen()
    await vue.nextTick()

    // Given: 站点已绑托管 5/10/40 与自建 WAF 31；保存按钮与非托管 stage3 选择框未被禁死。
    const stage3 = m.findAll('tag:el-select')[3]
    assert.equal(Boolean(stage3.props.disabled), false, '非托管多选分区不得因站点有托管绑定而整体置灰')
    const saveBtn = m.findAll('tag:el-button').find((b) => b.props.type === 'primary')!
    assert.equal(Boolean(saveBtn.props.disabled), false, '存在托管绑定时保存按钮不得被禁死')

    // When: 用户把自建 WAF 从 31 改选为 30 后点击保存。
    stage3.props['onUpdate:modelValue']([30])
    await vue.nextTick()
    await saveBtn.props.onClick()
    await vue.nextTick()

    // Then: 正常发出一次 PUT，保留全部已绑托管项、包含新选自建 30，且不携带旧选 31 或未选 20。
    assert.equal(puts.length, 1, '改选自建 WAF 后应成功发出一次保存请求')
    const ids1: number[] = puts[0].body.policy_ids
    for (const want of [5, 10, 40, 30]) assert.ok(ids1.includes(want), `第一次保存提交集应含 ${want}，实际 ${ids1}`)
    for (const absent of [31, 20]) assert.ok(!ids1.includes(absent), `第一次保存提交集不应含 ${absent}，实际 ${ids1}`)

    // When: 再次打开并清空自建 stage3 分区后保存。
    m.findAll('tag:el-dialog')[0].props.onOpen()
    await vue.nextTick()
    const stage3Again = m.findAll('tag:el-select')[3]
    stage3Again.props['onUpdate:modelValue']([])
    await vue.nextTick()
    await saveBtn.props.onClick()
    await vue.nextTick()

    // Then: 清空非托管分区同样允许保存成功，且托管绑定不丢。
    assert.equal(puts.length, 2, '清空自建分区后应能再次成功保存')
    const ids2: number[] = puts[1].body.policy_ids
    for (const want of [5, 10, 40]) assert.ok(ids2.includes(want), `清空自建分区后提交集仍应含托管 ${want}，实际 ${ids2}`)
    assert.ok(!ids2.includes(31) && !ids2.includes(30), `清空自建分区后不应含 30/31，实际 ${ids2}`)
  } finally {
    m.app.unmount()
  }
})

function makeAutobanMocker() {
  const state = { failStatus: false, failDetail: false }
  const okStatus = { data: { list_id: 5, list_entries: 42, banned_today: 7, escalated_count: 3 } }
  const okDetail = { data: { entries: [{ value: '1.2.3.4', automatic: true, remark: 'cc', expires_at: '' }] } }
  const get = async (url: string) => {
    if (url === '/security/autoban/status') {
      if (state.failStatus) throw new Error('503 Service Unavailable')
      return okStatus
    }
    if (url.startsWith('/security/ip-lists/')) {
      if (state.failDetail || state.failStatus) throw new Error('503 Service Unavailable')
      return okDetail
    }
    throw new Error('unexpected url ' + url)
  }
  return { state, get }
}

test('封禁列表弹框自动刷新遇瞬时失败时保留上次封禁数与列表并显示错误提示', async () => {
  const { state, get } = makeAutobanMocker()
  const comp = loadSfcComponent('src/components/security/AutobanBansDialog.vue', {
    'element-plus': {},
    '@/utils/api': { request: { get } },
  })
  const m = mountWithCustomRenderer(comp, { modelValue: true })
  try {
    // Given: 弹框已成功加载真实封禁数据（42 条生效中、1 条表格记录）。
    const refreshBtn = m.findAll('tag:el-button').find((b) => b.props.size === 'small')!
    await refreshBtn.props.onClick()
    await vue.nextTick()
    const tableBefore = m.findAll('tag:el-table')[0]
    assert.equal((tableBefore.props.data as any[]).length, 1)
    assert.ok(collectTexts(m.root).includes('42'), '初次成功应渲染生效中封禁数 42')

    // When: 下一轮刷新时接口瞬时返回 5xx/网络失败（silent:true，无全局 toast）。
    state.failStatus = true
    await refreshBtn.props.onClick()
    await vue.nextTick()

    // Then: 保留上一次成功数据，不清零不空表，且界面出现显式错误提示。
    const problems: string[] = []
    const tableAfter = m.findAll('tag:el-table')[0]
    const texts = collectTexts(m.root)
    if (!texts.includes('42')) problems.push(`刷新失败后封禁统计被篡改（文本=${texts.join(',')}），期望保留 42`)
    if (texts.includes('0')) problems.push(`刷新失败后被误显示为 0（文本=${texts.join(',')}）`)
    if (!tableAfter || (tableAfter.props.data as any[]).length !== 1) {
      problems.push(`刷新失败后表格数据被清空（data=${JSON.stringify(tableAfter?.props.data)}），期望保留 1 行`)
    }
    if (!hasErrorIndicator(m.root)) problems.push('刷新失败后弹框内未渲染任何错误提示横幅（el-alert/错误态组件/role=alert）')
    assert.equal(problems.length, 0, problems.join('\n'))
  } finally {
    m.app.unmount()
  }
})

test('封禁列表弹框部分接口失败与首次加载失败均不伪装成零封禁或空列表', async (t) => {
  await t.test('status 成功但名单详情失败时保留上次表格与统计', async () => {
    const { state, get } = makeAutobanMocker()
    const comp = loadSfcComponent('src/components/security/AutobanBansDialog.vue', {
      'element-plus': {},
      '@/utils/api': { request: { get } },
    })
    const m = mountWithCustomRenderer(comp, { modelValue: true })
    try {
      const refreshBtn = m.findAll('tag:el-button').find((b) => b.props.size === 'small')!
      await refreshBtn.props.onClick()
      await vue.nextTick()
      state.failDetail = true
      await refreshBtn.props.onClick()
      await vue.nextTick()
      const tableAfter = m.findAll('tag:el-table')[0]
      const problems: string[] = []
      if (!tableAfter || (tableAfter.props.data as any[]).length !== 1) problems.push('详情接口失败时把已有封禁列表清空了')
      if (!collectTexts(m.root).includes('42')) problems.push('详情接口失败时统计数也未保留')
      if (!hasErrorIndicator(m.root)) problems.push('部分接口失败后未显示错误提示')
      assert.equal(problems.length, 0, problems.join('\n'))
    } finally {
      m.app.unmount()
    }
  })

  await t.test('首次打开即失败显示错误态而非暂无封禁空态', async () => {
    const { state, get } = makeAutobanMocker()
    state.failStatus = true
    const comp = loadSfcComponent('src/components/security/AutobanBansDialog.vue', {
      'element-plus': {},
      '@/utils/api': { request: { get } },
    })
    const m = mountWithCustomRenderer(comp, { modelValue: true })
    try {
      const refreshBtn = m.findAll('tag:el-button').find((b) => b.props.size === 'small')!
      await refreshBtn.props.onClick()
      await vue.nextTick()
      const problems: string[] = []
      const tables = m.findAll('tag:el-table')
      const showsEmpty = tables.some((tb) => tb.props['empty-text'] === 'app.security.scenarios.runtime.banEmpty')
      if (showsEmpty) problems.push('首次加载失败仍把表格 empty-text 设为「当前没有封禁中的地址」')
      if (!hasErrorIndicator(m.root)) problems.push('首次加载失败未显示加载失败错误提示')
      assert.equal(problems.length, 0, problems.join('\n'))
    } finally {
      m.app.unmount()
    }
  })
})

function makeQueueMocker() {
  const state = { failLive: false, failStats: false }
  const get = async (url: string) => {
    if (url === '/security/human/live') {
      if (state.failLive) throw new Error('503 Service Unavailable')
      return { data: { now_ms: 1700000000000, queue: { waiting: 12, items: [{ position: 1, entered_at_ms: 1699999980000, client_ip: '5.6.7.8', rule_id: 'r1' }] } } }
    }
    if (url === '/security/human/stats') {
      if (state.failStats || state.failLive) throw new Error('503 Service Unavailable')
      return { data: { queue_admitted_total: 80, queue_rejected_total: 5 } }
    }
    if (url === '/security/scenarios') return { data: { sites: [{ caddy_id: 'r1', domain: 'a.test' }] } }
    throw new Error('unexpected url ' + url)
  }
  return { state, get }
}

test('排队等待室弹框自动刷新失败时保留上次排队数与列表并显示错误提示', async () => {
  const { state, get } = makeQueueMocker()
  const comp = loadSfcComponent('src/components/security/QueueLiveDialog.vue', {
    'element-plus': {},
    '@/utils/api': { request: { get } },
  })
  const m = mountWithCustomRenderer(comp, { modelValue: true })
  try {
    // Given: 弹框已成功加载排队人数 12、准入 80、拒绝 5 与 1 条排队记录。
    const refreshBtn = m.findAll('tag:el-button').find((b) => b.props.size === 'small')!
    await refreshBtn.props.onClick()
    await vue.nextTick()
    assert.equal((m.findAll('tag:el-table')[0].props.data as any[]).length, 1)
    assert.ok(collectTexts(m.root).includes('12'))

    // When: 下一轮刷新接口全部失败或 live 单独失败。
    state.failLive = true
    await refreshBtn.props.onClick()
    await vue.nextTick()

    // Then: 保留旧队列与旧统计，并出现错误提示。
    const problems: string[] = []
    const texts = collectTexts(m.root)
    if (!texts.includes('12')) problems.push(`刷新失败后排队人数被清零（文本=${texts.join(',')}），期望保留 12`)
    if (!texts.includes('80')) problems.push('刷新失败后准入统计被清零，期望保留 80')
    const tableAfter = m.findAll('tag:el-table')[0]
    if (!tableAfter || (tableAfter.props.data as any[]).length !== 1) problems.push('刷新失败后队列表格被清空，期望保留 1 行')
    if (!hasErrorIndicator(m.root)) problems.push('刷新失败后未显示错误提示横幅')
    assert.equal(problems.length, 0, problems.join('\n'))
  } finally {
    m.app.unmount()
  }
})

test('排队等待室统计接口单独失败与首次失败不显示伪零统计或假空队列', async (t) => {
  await t.test('stats 接口单独失败不得把 admitted/rejected 改为 0', async () => {
    const { state, get } = makeQueueMocker()
    const comp = loadSfcComponent('src/components/security/QueueLiveDialog.vue', {
      'element-plus': {},
      '@/utils/api': { request: { get } },
    })
    const m = mountWithCustomRenderer(comp, { modelValue: true })
    try {
      const refreshBtn = m.findAll('tag:el-button').find((b) => b.props.size === 'small')!
      await refreshBtn.props.onClick()
      await vue.nextTick()
      state.failStats = true
      await refreshBtn.props.onClick()
      await vue.nextTick()
      const problems: string[] = []
      const texts = collectTexts(m.root)
      if (!texts.includes('80')) problems.push(`stats 接口失败后准入数被改为 0（文本=${texts.join(',')}），期望保留 80`)
      if (!texts.includes('5')) problems.push('stats 接口失败后拒绝数被改为 0，期望保留 5')
      if (!hasErrorIndicator(m.root)) problems.push('stats 接口失败后未显示错误提示')
      assert.equal(problems.length, 0, problems.join('\n'))
    } finally {
      m.app.unmount()
    }
  })

  await t.test('首次加载失败显示错误提示而非暂无排队空态', async () => {
    const { state, get } = makeQueueMocker()
    state.failLive = true
    const comp = loadSfcComponent('src/components/security/QueueLiveDialog.vue', {
      'element-plus': {},
      '@/utils/api': { request: { get } },
    })
    const m = mountWithCustomRenderer(comp, { modelValue: true })
    try {
      const refreshBtn = m.findAll('tag:el-button').find((b) => b.props.size === 'small')!
      await refreshBtn.props.onClick()
      await vue.nextTick()
      const problems: string[] = []
      const tables = m.findAll('tag:el-table')
      if (tables.some((tb) => tb.props['empty-text'] === 'app.security.scenarios.runtime.queueEmpty')) {
        problems.push('首次加载失败仍把表格 empty-text 设为「当前没有排队中的客户端」')
      }
      if (!hasErrorIndicator(m.root)) problems.push('首次加载失败未显示加载失败错误提示')
      assert.equal(problems.length, 0, problems.join('\n'))
    } finally {
      m.app.unmount()
    }
  })
})
