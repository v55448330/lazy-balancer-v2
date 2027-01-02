// 自定义规则的集合类条件（请求方法 / 来源 IP）：
//   S1. 方法=固定选项多选：前端选项与后端 customRuleMethods 逐项同序（任一端单独增删即红）；
//       目标下拉里的方法选项不带自由输入（el-select 无 filterable / allow-create）。
//   S2. 来源 IP 值区=名单多选 + 直接填写多行框；运算符只有 属于/不属于（in / not_in）。
//   S3. 切换目标清残留：离开来源 IP 清 ip_list_ids，进入集合类目标把运算符落到 in——
//       后端对「集合目标 + 文本运算符」「文本目标 + ip_list_ids」恒 400。
//   S4. 保存门与后端同口径：方法至少选一项；来源 IP 至少一项且每一项是合法 IP / 网段。
//
// 运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'

import {
  HTTP_METHOD_OPTIONS,
  conditionMethods,
  inlineIpText,
  isSetConditionTarget,
  parseInlineIps,
  patternFromMethods,
  summarizeSetValue,
  validateSetCondition,
} from '../src/utils/customRuleSetConditions.ts'
import { code, openTags, repoCode, section } from './_helpers.ts'

const SECURITY_RULES = 'src/views/security/SecurityRules.vue'
const page = code(SECURITY_RULES)
const backend = repoCode('internal/services/security.go')

test('S1 方法固定选项与后端 customRuleMethods 逐项同序', () => {
  const m = backend.match(/customRuleMethods = \[\]string\{([^}]*)\}/)
  assert.ok(m, '后端 customRuleMethods 字面量应存在')
  const backendMethods = [...m[1].matchAll(/"([A-Z]+)"/g)].map((x) => x[1])
  assert.deepEqual([...HTTP_METHOD_OPTIONS], backendMethods)
})

test('S1 目标下拉里的方法值控件是固定选项多选，无自由输入', () => {
  const select = openTags(page, 'el-select').find((tag) => tag.includes('method-select'))
  assert.ok(select, '方法条件应使用 el-select.multiple')
  assert.ok(select.includes('multiple'))
  assert.ok(!select.includes('filterable') && !select.includes('allow-create'), '方法不允许手填')
  const targetSelect = openTags(page, 'el-select').find((tag) => tag.includes('onConditionTargetChange(cond)'))
  assert.ok(targetSelect)
  assert.ok(!targetSelect.includes('allow-create'), '目标下拉不允许手填')
  for (const value of ['method', 'client_ip']) {
    assert.ok(page.includes(`value="${value}"`), `目标下拉缺 ${value}`)
  }
})

test('S2 来源 IP 值区=名单多选 + 直接填写多行框；运算符只有 in / not_in', () => {
  const lists = openTags(page, 'el-select').find((tag) => tag.includes('ip-lists-select'))
  assert.ok(lists && lists.includes('multiple') && lists.includes('cond.ip_list_ids'), '名单引用多选应绑定 ip_list_ids')
  const setOps = openTags(page, 'el-option').filter((tag) => tag.includes('isSetConditionTarget(cond.target)') && (tag.includes('value="in"') || tag.includes('value="not_in"')))
  assert.equal(setOps.length, 2, '集合类目标只提供两个运算符')
  for (const tag of setOps) {
    assert.ok(tag.includes('!cond.ref_target'), '字段引用模式下不显示集合算子（判别：删 !cond.ref_target 此处判红）')
  }
  const values = setOps.map((tag) => /value="(in|not_in)"/.exec(tag)?.[1]).sort()
  assert.deepEqual(values, ['in', 'not_in'])
})

test('S3 切换目标清残留并把集合类目标落到 in（真实纯函数行为）', async () => {
  const { applyConditionTargetChange } = await import('../src/utils/customRuleSetConditions.ts')
  const fn = section(page, 'const onConditionTargetChange', 'const clientIpErrorText = (')
  assert.ok(fn.includes('applyConditionTargetChange(cond)'), '组件 onConditionTargetChange 必须消费纯函数单源 applyConditionTargetChange')
  const leavingIp: { target: string; operator: string; pattern: string; ip_list_ids?: number[] } = { target: 'client_ip', operator: 'in', pattern: '10.0.0.1', ip_list_ids: [1, 2] }
  leavingIp.target = 'uri'
  applyConditionTargetChange(leavingIp)
  assert.equal(leavingIp.ip_list_ids, undefined, '离开来源 IP 应清 ip_list_ids')
  const enteringMethod: { target: string; operator: string; pattern: string } = { target: 'uri', operator: 'regex', pattern: 'abc' }
  enteringMethod.target = 'method'
  applyConditionTargetChange(enteringMethod)
  assert.equal(enteringMethod.operator, 'in', '进入集合类目标应把运算符落到 in')
  assert.equal(enteringMethod.pattern, '', '进入集合类目标清空旧 pattern')
})

test('S4 保存门对集合类条件走 validateSetCondition', () => {
  const save = section(page, 'const saveCustomRule', 'savingRule.value = true')
  assert.ok(save.includes('validateSetCondition('), '保存前应校验集合类条件')
})

// ---------- 纯函数行为（真实执行） ----------

test('方法存储值与已选项互转：固定顺序、去重、忽略非选项值', () => {
  assert.equal(patternFromMethods(['POST', 'GET', 'POST']), 'GET,POST')
  assert.deepEqual(conditionMethods('post, GET ,TRACE'), ['GET', 'POST'])
  assert.equal(conditionMethods('').length, 0)
})

test('直接填写 IP：多行/逗号/分号分隔都能解析，空行忽略', () => {
  assert.deepEqual(parseInlineIps('10.0.0.1\n2001:db8::1, 192.168.0.0/16;;\n'), ['10.0.0.1', '2001:db8::1', '192.168.0.0/16'])
  assert.equal(inlineIpText('10.0.0.1,10.0.0.2'), '10.0.0.1\n10.0.0.2')
})

test('保存门：方法至少一项；来源 IP 至少一项且每项合法', () => {
  const method = { target: 'method', operator: 'in', pattern: '' }
  assert.deepEqual(validateSetCondition(method), { error: 'methodRequired' })
  assert.equal(validateSetCondition({ ...method, pattern: 'GET' }), null)
  const ip = { target: 'client_ip', operator: 'not_in', pattern: '' }
  assert.deepEqual(validateSetCondition(ip), { error: 'ipRequired' })
  assert.equal(validateSetCondition({ ...ip, ip_list_ids: [3] }), null)
  assert.equal(validateSetCondition({ ...ip, pattern: '203.0.113.0/24,2001:db8::1' }), null)
  assert.deepEqual(validateSetCondition({ ...ip, pattern: '10.0.0.1,nope' }), { error: 'ipInvalid', detail: 'nope' })
})

test('目标与运算符判定', () => {
  assert.equal(isSetConditionTarget('method'), true)
  assert.equal(isSetConditionTarget('client_ip'), true)
  assert.equal(isSetConditionTarget('uri'), false)
})

test('摘要：名单条数 + 地址条数', () => {
  const labels = { lists: (n: number) => `${n} 个名单`, ips: (n: number) => `${n} 个地址` }
  assert.equal(summarizeSetValue({ target: 'method', operator: 'in', pattern: 'GET,POST' }, labels), 'GET, POST')
  assert.equal(summarizeSetValue({ target: 'client_ip', operator: 'in', pattern: '10.0.0.1', ip_list_ids: [1, 2] }, labels), '2 个名单 + 1 个地址')
})

test('S5 来源 IP 说明与名单清空确认写明空名单的后果（中英文）', () => {
  // 空名单：“属于”永不命中、“不属于”命中全部来源——引用它的“不属于 → 拦截”规则会拦下
  // 所有非信任来源。说明与清空确认都必须点名，否则用户以为只是少了几条名单条目。
  const zh = code('src/locales/zh/views.ts')
  const en = code('src/locales/en/views.ts')
  const zhTip = /'clientIpTip': '([^]*?)',\n/.exec(zh)?.[1] ?? ''
  const enTip = /'clientIpTip': '([^]*?)',\n/.exec(en)?.[1] ?? ''
  const zhClear = /'clearConfirmBody': '([^]*?)',\n/.exec(zh)?.[1] ?? ''
  const enClear = /'clearConfirmBody': '([^]*?)',\n/.exec(en)?.[1] ?? ''
  assert.match(zhTip, /空.*属于.*不属于.*所有来源/, 'zh 来源 IP 说明应写明空名单语义')
  assert.match(zhClear, /清空.*不属于.*拦截.*所有来源/, 'zh 名单清空确认应写明被“不属于 → 拦截”规则引用时的后果')
  assert.match(enTip, /[Ee]mpty.*\bin\b.*not in.*every source/, 'en 来源 IP 说明应写明空名单语义')
  assert.match(enClear, /clear.*not in.*block.*every source/, 'en 名单清空确认应写明被 not in → block 规则引用时的后果')
  // 判别自检：只写“取并集”的旧说明不满足
  assert.doesNotMatch('来源 IP 取真实客户端地址；名单与直接填写取并集。条目较多时建议使用地址列表', /空.*属于.*不属于.*所有来源/)
})
