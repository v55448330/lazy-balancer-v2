// 规则库更新弹框（useLibUpdateDialog，CRS / IP 库 / 威胁库 / 爬虫库共用）
// 的会话生命周期行为验收：
//
// 「立即更新」的触发请求最长可吃到全局超时。原实现只在 finally 复位 starting，
// 于是「请求在途时关掉弹框再打开」会继承上一次的 loading（按钮点不动），
// 而那次迟到响应还会把上一次触发的进度当成本次结果驱动 refreshStatus/轮询。
// 契约：starting 随弹框会话复位，跨会话的迟到响应既不写状态也不驱动轮询，
// 也不得复位新会话的 starting。
//
// api.ts / element-plus 用 data: 模块替身（钩子须先注册）。

import { mock, test } from 'node:test'
import assert from 'node:assert/strict'
import { ref } from 'vue'

import { deferred, flushMicrotasks, installBrowserHost, registerModuleHooks } from './_helpers.ts'
import { calls, resetCalls, STUB_API, STUB_ELEMENT } from './_stubs.ts'


type Harness = {
  __gets: Array<{ url: string }>
  __get: (url: string) => Promise<unknown>
  __post: (url: string) => Promise<unknown>
  __puts?: unknown
}
// 替身记录面：data: 模块经 globalThis.__calls 写调用记录，宿主必须指向共享数组
//（否则 ElMessage 断言恒读到空列表）。
;(globalThis as unknown as { __calls: typeof calls }).__calls = calls
const g = globalThis as unknown as Harness
g.__gets = []
g.__get = async () => ({ data: { running: false } })
g.__post = async () => ({ data: { status: 'started', trigger: 'manual' } })

registerModuleHooks({
  '@/utils/api': STUB_API,
  'element-plus': STUB_ELEMENT,
})

// 动态 import：被测组合子的依赖（api.ts / element-plus）已被上面的 data: 替身
// 顶替，钩子必须先注册再加载模块图——静态 import 会先求值真实依赖（element-plus
// 带 CSS，node 直跑失败）。这是本仓 composable 行为用例的统一形态。
const { useLibUpdateDialog } = await import('../src/composables/useLibUpdateDialog.ts')

interface Info { running: boolean; status?: string }


/** 每个用例都一样的三库形状替身：running 为真视为进行中，终态以 status 判定。 */
const makeDialog = () => useLibUpdateDialog<Info>({
  apiPrefix: '/security/crs',
  logContainer: ref(null),
  isRunning: (info) => info?.running ?? false,
  isFinished: (info) => info.running === false && typeof info.status === 'string',
  isSuccess: (info) => info.status === 'ok',
})

const statusCalls = (): number => g.__gets.filter((item) => item.url.endsWith('/update/status')).length

test('关闭后重开：starting 随会话复位，按钮不再卡在 loading', async () => {
  const browser = installBrowserHost({ visibility: true })
  const pending = deferred()
  g.__post = () => pending.promise
  g.__get = async () => ({ data: { running: true } })
  const dialog = makeDialog()
  try {
    dialog.open()
    void dialog.confirmUpdate()
    assert.equal(dialog.starting.value, true, '前置：触发请求在途')

    dialog.close()
    dialog.onClosed()
    assert.equal(dialog.starting.value, false, '关闭弹框即释放触发占位')
    dialog.open()
    assert.equal(dialog.starting.value, false, '重开不得继承上一次的 loading')

    pending.resolve({ data: { status: 'started' } })
    await flushMicrotasks()
    assert.equal(dialog.starting.value, false)
  } finally {
    dialog.dispose()
    browser.restore()
    g.__post = async () => ({ data: { status: 'started', trigger: 'manual' } })
  }
})

test('跨会话迟到响应不得驱动新会话的 refreshStatus', async () => {
  const browser = installBrowserHost({ visibility: true })
  const pending = deferred()
  g.__post = () => pending.promise
  g.__get = async () => ({ data: { running: true } })
  g.__gets = []
  const dialog = makeDialog()
  try {
    dialog.open()
    void dialog.confirmUpdate()
    dialog.close()
    dialog.onClosed()
    dialog.open() // 新会话：尚未触发任何更新
    const before = statusCalls()
    assert.equal(before, 0, '前置：新会话未发过状态请求')

    pending.resolve({ data: { status: 'started' } })
    await flushMicrotasks()
    assert.equal(statusCalls(), 0, '上一次触发的迟到响应不得在新会话里取状态')
  } finally {
    dialog.dispose()
    browser.restore()
    g.__post = async () => ({ data: { status: 'started', trigger: 'manual' } })
  }
})

test('跨会话迟到响应不得复位新会话的 starting（新触发仍保持 loading）', async () => {
  const browser = installBrowserHost({ visibility: true })
  const first = deferred()
  const second = deferred()
  let post = 0
  g.__post = () => { post += 1; return post === 1 ? first.promise : second.promise }
  g.__get = async () => ({ data: { running: true } })
  const dialog = makeDialog()
  try {
    dialog.open()
    void dialog.confirmUpdate()
    dialog.close()
    dialog.onClosed()
    dialog.open()
    void dialog.confirmUpdate() // 新会话的触发（在途）
    assert.equal(dialog.starting.value, true)

    first.resolve({ data: { status: 'started' } }) // 旧会话的响应迟到
    await flushMicrotasks()
    assert.equal(dialog.starting.value, true, '旧响应收尾不得清掉新会话的 starting')

    second.resolve({ data: { status: 'started' } })
    await flushMicrotasks()
    assert.equal(dialog.starting.value, false, '新会话自己的响应当正常释放占位')
  } finally {
    dialog.dispose()
    browser.restore()
    g.__post = async () => ({ data: { status: 'started', trigger: 'manual' } })
  }
})

test('同会话正常路径不变：409 吞并后仍刷新一次状态，非 409 失败复位且不取状态', async () => {
  const browser = installBrowserHost({ visibility: true })
  const dialog = makeDialog()
  const makeApiError = (globalThis as unknown as { __makeApiError: (message: string, status: number) => Error }).__makeApiError
  try {
    // 409 = 已有任务在跑：不报错，直接刷新一次状态（running=false 避免起轮询定时器）
    g.__post = async () => { throw makeApiError('已在运行', 409) }
    g.__get = async () => ({ data: { running: false } })
    g.__gets = []
    resetCalls()
    dialog.open()
    await dialog.confirmUpdate()
    assert.equal(dialog.starting.value, false)
    assert.equal(calls.filter((call) => call.fn === 'ElMessage.error').length, 0, '409 不是错误（吞并后走状态刷新）')
    assert.ok(statusCalls() >= 1, '409 路径仍刷新一次状态')

    // 非 409 失败：报错、不取状态、复位占位
    g.__post = async () => { throw new Error('触发更新失败') }
    g.__gets = []
    resetCalls()
    dialog.open()
    await dialog.confirmUpdate()
    assert.equal(dialog.starting.value, false)
    assert.equal(calls.filter((call) => call.fn === 'ElMessage.error').length, 1, '非 409 失败必须报错')
    assert.equal(g.__gets.length, 0, '触发未生效时不得把既有任务进度当结果轮询')
  } finally {
    dialog.dispose()
    browser.restore()
    g.__post = async () => ({ data: { status: 'started', trigger: 'manual' } })
  }
})

test('dispose 同样复位 starting（组件卸载后不留 loading 残影）', async () => {
  const browser = installBrowserHost({ visibility: true })
  const pending = deferred()
  g.__post = () => pending.promise
  const dialog = makeDialog()
  try {
    dialog.open()
    void dialog.confirmUpdate()
    assert.equal(dialog.starting.value, true)
    dialog.dispose()
    assert.equal(dialog.starting.value, false)
    pending.resolve({ data: { status: 'started' } })
    await flushMicrotasks()
  } finally {
    browser.restore()
    g.__post = async () => ({ data: { status: 'started', trigger: 'manual' } })
  }
})

// 打开弹框与「立即更新」是同一失败态的两条入口：status=null（瞬时取数失败）
// 在两处必须同口径——靠 2s 轮询收敛。原实现只在 confirmUpdate 起轮询，
// onOpened 空白弹框永不自愈（用户只能关掉重开或点更新）。
test('onOpened 状态取数失败（status=null）→ 靠轮询收敛；终态后转空闲节奏续轮询，关自动刷新即停', async () => {
  const browser = installBrowserHost({ visibility: true })
  mock.timers.enable({ apis: ['setInterval', 'setTimeout'] })
  g.__gets = []
  g.__get = async () => { throw new Error('瞬时取数失败') }
  const dialog = makeDialog()
  try {
    dialog.open()
    await dialog.onOpened()
    assert.equal(dialog.status.value, null, '前置：状态未取到')
    const afterOpen = statusCalls()
    assert.equal(afterOpen, 1, '前置：打开时拉过一次状态')
    mock.timers.tick(2000)
    await flushMicrotasks()
    assert.ok(statusCalls() > afterOpen, 'status=null 必须继续轮询')
    // 状态恢复后：终态不停表，按空闲节奏（5s）续轮询——后续运行在本弹框实时可见
    g.__get = async () => ({ data: { running: false, status: 'ok' } })
    mock.timers.tick(5000)
    await flushMicrotasks()
    const settled = statusCalls()
    mock.timers.tick(5000)
    await flushMicrotasks()
    assert.ok(statusCalls() > settled, '终态后应按空闲节奏继续轮询（2026-12-02 用户裁定：持续自动刷新）')
    dialog.autoRefresh.value = false
    mock.timers.tick(10000)
    await flushMicrotasks()
    const paused = statusCalls()
    mock.timers.tick(10000)
    await flushMicrotasks()
    assert.equal(statusCalls(), paused, '关闭自动刷新后必须停轮询')
  } finally {
    dialog.dispose()
    mock.timers.reset()
    browser.restore()
    g.__get = async () => ({ data: { running: false } })
  }
})

test('onOpened 取到终态（非运行中）→ 仍起空闲轮询；联动刷新对同一运行只触发一次', async () => {
  const browser = installBrowserHost({ visibility: true })
  mock.timers.enable({ apis: ['setInterval', 'setTimeout'] })
  g.__gets = []
  g.__get = async () => ({ data: { running: false, status: 'ok', started_at: 'run-a' } })
  let successes = 0
  const dialog = useLibUpdateDialog<Info & { started_at: string }>({
    apiPrefix: '/security/crs',
    logContainer: ref(null),
    isRunning: (info) => info?.running ?? false,
    isFinished: (info) => info.running === false && typeof info.status === 'string',
    isSuccess: () => true,
    onSuccess: () => { successes += 1 },
  })
  try {
    dialog.open()
    await dialog.onOpened()
    assert.equal(successes, 1, '打开即读到终态：联动刷新一次')
    const afterOpen = statusCalls()
    mock.timers.tick(5000)
    await flushMicrotasks()
    assert.ok(statusCalls() > afterOpen, '终态下也按空闲节奏轮询（持续自动刷新）')
    mock.timers.tick(10000)
    await flushMicrotasks()
    assert.equal(successes, 1, '同一运行的终态不得重复触发联动刷新')
  } finally {
    dialog.dispose()
    mock.timers.reset()
    browser.restore()
    g.__get = async () => ({ data: { running: false } })
  }
})

// —— 2026-12-02 用户裁定：更新详情弹框日志持续自动刷新，且允许关闭（参照任务日志弹框）——
// 弹框打开期间恒轮询（任务进行中 2s / 空闲 5s，测试注入 10/20ms），终态不再停表；
// autoRefresh=false 即停、true 即续；终态成功的联动刷新对同一运行只触发一次。
const sleep = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms))

test('弹框打开期间持续轮询：终态不停表，autoRefresh 关即停、开即续', async () => {
  const browser = installBrowserHost({ visibility: true })
  let running = true
  g.__gets = []
  g.__get = async () => ({ data: { running, status: running ? undefined : 'ok' } })
  const dialog = useLibUpdateDialog<Info>({
    apiPrefix: '/security/crs',
    logContainer: ref(null),
    isRunning: (info) => info?.running ?? false,
    isFinished: (info) => info.running === false && typeof info.status === 'string',
    isSuccess: () => true,
    intervals: { running: 10, idle: 20 },
  })
  try {
    dialog.open()
    await dialog.onOpened()
    const afterOpen = statusCalls()
    await sleep(80)
    assert.ok(statusCalls() > afterOpen, '进行中必须持续轮询')
    running = false
    await sleep(120) // 终态后仍按空闲节奏续轮询
    const afterFinish = statusCalls()
    assert.ok(afterFinish > afterOpen + 2, `终态后应继续轮询（calls=${afterFinish}）`)
    dialog.autoRefresh.value = false
    await sleep(60)
    const paused = statusCalls()
    await sleep(80)
    assert.equal(statusCalls(), paused, '关闭自动刷新后不得再轮询')
    dialog.autoRefresh.value = true
    await sleep(80)
    assert.ok(statusCalls() > paused, '重新打开自动刷新后恢复轮询')
    dialog.onClosed()
    const closed = statusCalls()
    await sleep(80)
    assert.equal(statusCalls(), closed, '关闭弹框即停表')
  } finally {
    dialog.dispose()
    browser.restore()
  }
})

// 快速「打开→关闭」：onOpened 的 await 期间弹框已关闭。旧实现在 await 后无条件
// startPolling()，留下一个每轮被 visible 守卫空跑的定时器直到组件卸载。判别法：
// 关闭后重开——旧实现遗留的定时器先于新会话自己节奏的首次 tick 提前发请求
//（遗留定时器挂在关闭-恢复时刻，新会话的定时器挂在重开时刻）。
test('打开后立刻关闭：await 期间关闭不得遗留空转轮询定时器', async () => {
  const browser = installBrowserHost({ visibility: true })
  mock.timers.enable({ apis: ['setInterval', 'setTimeout'] })
  const pending = deferred()
  g.__get = () => pending.promise
  g.__gets = []
  const dialog = makeDialog()
  try {
    dialog.open()
    const opened = dialog.onOpened()
    await flushMicrotasks()
    assert.equal(statusCalls(), 1, '前置：打开已发出一次状态拉取（在途）')
    dialog.close()
    dialog.onClosed()
    pending.resolve({ data: { running: true } })
    await opened
    await flushMicrotasks()
    // 先推进 1s 再重开：遗留定时器（挂在关闭-恢复时刻）的重开时刻比新会话自己的
    // 定时器（挂在重开时刻）早 1s——两者的首次 tick 才能区分开。
    mock.timers.tick(1000)
    await flushMicrotasks()
    g.__get = async () => ({ data: { running: false } })
    g.__gets = []
    dialog.open()
    await dialog.onOpened()
    assert.equal(statusCalls(), 1, '前置：重开拉取一次状态')
    mock.timers.tick(1999)
    await flushMicrotasks()
    // 重开时刻是 mock 时间 t=1000：新会话重开后状态已取到，空闲节奏（5s）首次
    // tick 在 t=6000；旧实现的遗留定时器挂在关闭-恢复时刻（t=0，status=null 时
    // 的 2s 快节奏），在 t=2000 就提前发一轮——t=2999 处计数必须仍是 1（旧实现红）。
    assert.equal(statusCalls(), 1, '重开 +2s 内不得有上一会话遗留定时器的提前 tick（旧实现此处红）')
    mock.timers.tick(3001)
    await flushMicrotasks()
    assert.equal(statusCalls(), 2, '新会话自己的节奏在重开 +5s 起轮询')
  } finally {
    dialog.dispose()
    mock.timers.reset()
    browser.restore()
    g.__get = async () => ({ data: { running: false } })
  }
})

test('终态成功的联动刷新对同一运行只触发一次；新运行再触发', async () => {
  const browser = installBrowserHost({ visibility: true })
  let startedAt = 'run-1'
  g.__get = async () => ({ data: { running: false, status: 'ok', started_at: startedAt } })
  let successes = 0
  const dialog = useLibUpdateDialog<Info & { started_at: string }>({
    apiPrefix: '/security/crs',
    logContainer: ref(null),
    isRunning: () => false,
    isFinished: (info) => info.running === false && typeof info.status === 'string',
    isSuccess: () => true,
    onSuccess: () => { successes += 1 },
    intervals: { running: 10, idle: 20 },
  })
  try {
    dialog.open()
    await dialog.onOpened()
    await sleep(90)
    assert.equal(successes, 1, `同一终态运行只能触发一次联动刷新（实际 ${successes}）`)
    startedAt = 'run-2'
    await sleep(90)
    assert.equal(successes, 2, '新一轮运行终态应再次触发')
  } finally {
    dialog.dispose()
    browser.restore()
  }
})
