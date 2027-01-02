// 规则启停的失败收尾：回滚本地开关后必须回读列表。
//
// 失败分两类，处理必须不同：
//   - 请求被拒（4xx / 用户取消确认框）：服务端状态未变，回滚本地开关即正确；
//   - 请求已生效但响应丢失（网关 5xx / 超时）：服务端已切换，只拨回本地开关会让
//     页面与服务端长期相反——规则列表没有轮询兜底，回读是唯一能收敛到服务端
//     事实的路径（与用户页启停失败同口径）。
//
// 真实前提：node --test 无 .vue 装载器（本套件禁止静态 import .vue），
// toggleRule 依赖组件内状态与请求层——用「限段 + 顺序」文本钉住收尾路径。
//
// 运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'
import ts from 'typescript'

import { code, member, source } from './_helpers.ts'

const RULES = 'src/views/Rules.vue'

test('失败分支：先回滚开关，再回读列表', () => {
  const text = code(RULES)
  const toggle = member(text, 'const toggleRule = async (rule: Rule) =>')
  const restore = toggle.indexOf('rule.enabled = !nextEnabled')
  const reread = toggle.indexOf('void fetchRules()')
  assert.ok(restore > 0, '失败必须回滚本地开关（否则界面显示未生效的切换）')
  assert.ok(reread > 0, '回滚后必须回读列表（响应丢失时服务端已切换，只拨开关会长期相反）')
  assert.ok(reread > restore, '回读排在回滚之后——与回滚后的本地状态对齐')
  // `void` 形态：回读失败由 fetchRules 内部收口，不得再次抛进 catch 分支
  assert.doesNotMatch(toggle, /await fetchRules\(\)\s*\n\s*rule\.enabled = !nextEnabled/, '回读不得早于回滚')
})

test('成功分支仍回读列表（服务端归一化后的状态以列表为准）', () => {
  const text = code(RULES)
  const toggle = member(text, 'const toggleRule = async (rule: Rule) =>')
  const success = toggle.slice(toggle.indexOf('mfaAwareSuccess'), toggle.indexOf('} catch'))
  assert.match(success, /await fetchRules\(\)/, '成功后回读列表（不得依赖「等待下次轮询同步」）')
  // 注释钉：旧注释声称有轮询兜底（规则列表没有轮询）——必须按 raw 视图钉，
  // code() 剥注释后该负断言恒真（假绿）。
  assert.doesNotMatch(source(RULES), /等待下次轮询同步/, '规则列表没有轮询兜底，不得保留该承诺')
})

test('启停请求目标钉死：启用发往 POST /rules/:id/enable，停用发往 POST /rules/:id/disable（确认文案同向）', async () => {
  const toggleSrc = member(code(RULES), 'const toggleRule = async (rule: Rule) =>')
  const nextDeclAt = toggleSrc.indexOf('const nextEnabled = rule.enabled')
  const confirmAt = toggleSrc.indexOf('await ElMessageBox.confirm(')
  assert.ok(nextDeclAt > 0 && nextDeclAt < confirmAt, 'nextEnabled 必须在 confirm 前取自目标开关态 rule.enabled')
  assert.equal(toggleSrc.match(/nextEnabled\s*=[^=]/g)?.length, 1, 'nextEnabled 在 confirm 前后不得被改写漂移')
  // 分支端点静态映射（code() 已剥注释）
  assert.match(
    toggleSrc,
    /if \((?:rule\.enabled|nextEnabled)\) \{\s*(?:const \w+ = )?await request\.post<[^`]+>\(`\/rules\/\$\{rule\.caddy_id\}\/enable`\)[\s\S]*?\} else \{\s*(?:const \w+ = )?await request\.post<[^`]+>\(`\/rules\/\$\{rule\.caddy_id\}\/disable`\)\s*\}/,
    '启用分支必须 POST /enable、else 分支必须 POST /disable，不得互换',
  )

  // 行为钉：真实执行 toggleRule 函数体，拦截 request.post 记录每次请求方法与完整 URL
  const calls: string[] = []
  const titles: string[] = []
  let fetches = 0
  const deps = {
    isReadOnly: { value: false },
    ruleTogglePending: { value: {} as Record<string, boolean> },
    t: (k: string, params?: { action?: string }) => (params ? `${k}:${params.action ?? ''}` : k),
    h: (tag: string, children?: unknown) => ({ tag, children }),
    ElMessageBox: {
      confirm: async (_body: unknown, title: string) => { titles.push(title); return 'confirm' },
    },
    request: {
      post: async (url: string) => { calls.push(`POST ${url}`); return { data: {} } },
    },
    mfaAwareSuccess: () => {},
    fetchRules: async () => { fetches += 1 },
  }
  const js = ts.transpileModule(`(${toggleSrc.replace(/^const \w+\s*=\s*/, '')})`, {
    compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.None },
  }).outputText
  const names = Object.keys(deps)
  const toggleRule = (new Function(...names, `return ${js}`) as (...vals: unknown[]) => (rule: { caddy_id: string; name: string; enabled: boolean }) => Promise<void>)(
    ...names.map((n) => deps[n as keyof typeof deps]),
  )

  // 开关 v-model 先行翻转：进入 toggleRule 时 rule.enabled 即目标状态（true = 要启用）
  await toggleRule({ caddy_id: 'c-enable-1', name: '站点甲', enabled: true })
  assert.deepEqual(calls, ['POST /rules/c-enable-1/enable'], '启用操作只能请求该规则的 /enable 端点')
  assert.ok(titles[0]?.includes('common.app.rules.common.enable'), '启用确认框动作文案必须与 /enable 请求一致')
  assert.equal(fetches, 1, '成功后回读列表')

  calls.length = 0
  titles.length = 0
  await toggleRule({ caddy_id: 'c-disable-2', name: '站点乙', enabled: false })
  assert.deepEqual(calls, ['POST /rules/c-disable-2/disable'], '停用操作只能请求该规则的 /disable 端点')
  assert.ok(titles[0]?.includes('common.app.rules.common.disable'), '停用确认框动作文案必须与 /disable 请求一致')
  assert.equal(fetches, 2)
  assert.deepEqual(deps.ruleTogglePending.value, { 'c-enable-1': false, 'c-disable-2': false }, 'finally 必须释放在途占位（复位为 false）')
})

test('在途门与只读门仍在（双击不叠双请求）', () => {
  const text = code(RULES)
  const toggle = member(text, 'const toggleRule = async (rule: Rule) =>')
  assert.match(toggle, /if \(isReadOnly\.value\) return/)
  assert.match(toggle, /if \(ruleTogglePending\.value\[rule\.caddy_id\]\) return/, '在途守卫')
  assert.match(toggle, /ruleTogglePending\.value\[rule\.caddy_id\] = false/, 'finally 释放占位')
})

test('用户取消确认框：只回滚本地开关，不触发全量回读', () => {
  const toggle = member(code(RULES), 'const toggleRule = async (rule: Rule) =>')
  const catchBlock = toggle.slice(toggle.indexOf('} catch'))
  assert.match(catchBlock, /if \(e === 'cancel' \|\| e === 'close'\) return/, '取消/关闭必须早退（取消不是失败）')
  const early = catchBlock.indexOf("if (e === 'cancel'")
  const reread = catchBlock.indexOf('void fetchRules()')
  assert.ok(early > 0 && reread > early, '回读只应在真实请求失败分支执行')
})
