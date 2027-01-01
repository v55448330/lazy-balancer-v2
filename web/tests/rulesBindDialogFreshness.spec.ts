// 规则页安全绑定弹框的数据新鲜度（2026-10-31 约定，#4 排查结论的钉测）：
//
// 根因：规则页锁 popover / 流程弹框 / 安全绑定弹框共享 securityBindings 单源
// （这部分本就是单一数据源），但该源的刷新时机只有「页面挂载 / 编辑器保存
// @saved / 手动重试」——策略页向导/绑定规则弹框、或他标签页在页面加载之后
// 产生的绑定变更不会到达本页：绑定弹框以挂载时快照预选与算 delta，锁
// popover 与流程弹框投影同快照，直到 F5 才可见。HTTP 规则同病（同一代码
// 路径，无任何协议条件）。
//
// 修复口径（单一数据源 + 到达时机）：
//   ①openBindDialog 打开前重取快照（与策略页 openBindRulesDialog 同门：
//     就绪门 → 刷新 → 失败不打开）；
//   ②页面重新可见（visibilitychange）时静默刷新绑定快照——弹框打开期间跳过
//    （编辑器按打开时快照计算整集替换 delta，中途换快照会干扰行内摘要/预选）；
//   ③@saved → fetchSecurityBindings（既有）保持钉住。
//
// 运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'
import ts from 'typescript'

import { code, member } from './_helpers.ts'

const rules = code('src/views/Rules.vue')

interface RuleRow {
  caddy_id: string
  name: string
  enabled: boolean
}

/** 执行源码中的箭头函数成员（剥类型注解后注入 mock 依赖，做真实行为断言而非只看字符串）。 */
const runArrowMember = (src: string, deps: Record<string, unknown>): ((...args: never[]) => unknown) => {
  const expr = src.replace(/^const \w+\s*=\s*/, '')
  const js = ts.transpileModule(`(${expr})`, {
    compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.None },
  }).outputText
  const names = Object.keys(deps)
  const factory = new Function(...names, `return ${js}`) as (...vals: unknown[]) => (...args: never[]) => unknown
  return factory(...names.map((n) => deps[n]))
}

test('打开绑定弹框前重取快照，失败不打开（旧快照 delta ≠ 当前绑定集）', () => {
  const open = member(rules, 'const openBindDialog = ')
  assert.match(open, /async/, '打开函数必须等刷新完成后再开')
  const refreshAt = open.indexOf('await fetchSecurityBindings(true)')
  const bindAt = open.indexOf('bindDialogRule.value = rule')
  const visibleAt = open.indexOf('bindDialogVisible.value = true')
  assert.ok(refreshAt > 0, '必须打开前刷新一次快照（含策略目录：编辑器类型门与投影依赖）')
  assert.ok(visibleAt > refreshAt, '刷新成功后才可打开')
  assert.ok(bindAt > refreshAt, '刷新成功后必须把当前点击行写入 bindDialogRule')
  assert.ok(bindAt < visibleAt, '必须先写入 bindDialogRule.value = rule 再置 bindDialogVisible.value = true')
  assert.match(rules, /<SecurityBindingEditor[\s\S]*?:rule="bindDialogRule"/, '弹框编辑器必须绑定 bindDialogRule')
  assert.match(open, /if \(securityBindingsError\.value\) \{/)
  assert.match(open, /toast\.error\(/, '刷新失败必须显性报错并保持弹框关闭')
})

test('打开绑定弹框把当前行写入 bindDialogRule：首开为当前行，连点两行第二行覆盖第一行', async () => {
  const order: string[] = []
  let ruleVal: RuleRow | null = null
  let visibleVal = false
  const bindDialogRule = {
    get value(): RuleRow | null { return ruleVal },
    set value(v: RuleRow | null) { ruleVal = v; order.push('rule') },
  }
  const bindDialogVisible = {
    get value(): boolean { return visibleVal },
    set value(v: boolean) { visibleVal = v; order.push('visible') },
  }
  let refreshCount = 0
  const deps = {
    securityBindingsLoading: { value: false },
    securityBindingsError: { value: '' },
    bindDialogOpening: { value: false },
    toast: { warning: () => {}, error: () => {} },
    t: (k: string) => k,
    fetchSecurityBindings: async () => { refreshCount += 1 },
    bindDialogRule,
    bindDialogVisible,
  }
  const openBindDialog = runArrowMember(member(rules, 'const openBindDialog = '), deps) as unknown as (rule: RuleRow) => Promise<void>

  const ruleA: RuleRow = { caddy_id: 'rule-a', name: '站点 A', enabled: true }
  const ruleB: RuleRow = { caddy_id: 'rule-b', name: '站点 B', enabled: false }

  await openBindDialog(ruleA)
  assert.equal(bindDialogVisible.value, true, '刷新成功后弹框应打开')
  assert.equal(bindDialogRule.value, ruleA, '首开弹框绑定的必须是刚点击的 A 行（不能是 null 或旧规则）')
  assert.equal(bindDialogRule.value?.caddy_id, 'rule-a')
  assert.ok(order[0] === 'rule' && order.indexOf('visible') > order.indexOf('rule'), '先写目标规则再打开弹框')

  // 关闭后再打开 B 行，以及不关闭连续触发打开 B 行：目标都必须覆盖为 B 行
  bindDialogVisible.value = false
  await openBindDialog(ruleB)
  assert.equal(bindDialogRule.value, ruleB, '第二行打开必须覆盖第一行 bindDialogRule')
  assert.equal(bindDialogRule.value?.caddy_id, 'rule-b')
  assert.notEqual(bindDialogRule.value?.caddy_id, ruleA.caddy_id)

  await openBindDialog(ruleA)
  await openBindDialog(ruleB)
  assert.equal(bindDialogRule.value, ruleB, '连续切换行后 bindDialogRule 必须始终等于最后一次点击的行')
  assert.equal(refreshCount, 4, '每次打开前均重取快照')
})

test('打开函数持就绪门：加载中 / 失败 / 打开中 不可重入', () => {
  const open = member(rules, 'const openBindDialog = ')
  assert.match(open, /bindDialogOpening\.value = true/)
  assert.match(open, /finally \{\s*bindDialogOpening\.value = false\s*\}/, 'finally 释放就绪门')
  assert.match(rules, /:disabled="isReadOnly \|\| saving \|\| securityBindingsLoading \|\| securityBindingsError \|\| bindDialogOpening"/, '按钮呈现层同步禁用')
})

test('打开路径无协议条件：HTTP 与 TCP 同门（同病回归钉）', () => {
  const open = member(rules, 'const openBindDialog = ')
  assert.doesNotMatch(open, /protocol/, '协议差异化由编辑器选择侧与后端门承接，打开路径不分支')
})

test('页面重新可见时静默刷新绑定快照（弹框打开期间跳过）', () => {
  assert.match(rules, /document\.addEventListener\('visibilitychange', onSecurityVisibilityChange\)/)
  assert.match(rules, /document\.removeEventListener\('visibilitychange', onSecurityVisibilityChange\)/, '卸载必须摘监听')
  const handler = member(rules, 'const onSecurityVisibilityChange = ')
  assert.match(handler, /visibilityState !== 'visible'/)
  assert.match(handler, /bindDialogVisible\.value \|\| flowDialogVisible\.value/, '任一安全弹框打开期间不刷新（换快照会干扰整集替换 delta）')
  assert.match(handler, /fetchSecurityBindings\(\)/, '可见性刷新只补绑定快照（目录在打开弹框时重取）')
})

test('弹框保存后即时刷新单源：@saved → fetchSecurityBindings（既有行为钉住）', () => {
  assert.match(rules, /@saved="fetchSecurityBindings"/)
})
