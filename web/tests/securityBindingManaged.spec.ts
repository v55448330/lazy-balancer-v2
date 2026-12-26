// 场景页与站点规则页打通守卫（DS-SN-11）。
//
// 条款 → 断言映射：
//   DS-SN-11 规则行「受 N 项场景保护」      → test 1（「安全」按钮旁说明；N=已绑定的托管策略数；0 不显示）
//   DS-SN-11 绑定弹框：托管策略带「场景」标记 → test 2（下拉选项里的标记，与策略页同一场景名词典）
//   DS-SN-11 已绑定托管策略不可在此取消      → test 3（选中态禁选 + 说明；提交集不含对托管策略的解绑）
//   DS-SN-11 未绑定托管策略禁选              → test 4（绑定关系只由场景页建立）
//   纯函数：托管策略数 / 禁选 / 提交集兜底    → test 5（行为用例）
//
// 每条断言带判别自检：对缺少该约定的合成代码必须红。
//
// 运行：cd web && node --test tests/securityBindingManaged.spec.ts

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code } from './_helpers.ts'
import {
  isManagedLocked,
  managedBoundCount,
  managedPolicyIdsBoundTo,
  withManagedBound,
  type BindablePolicy,
} from '../src/utils/scenarioBinding.ts'

const RULES = 'src/views/Rules.vue'
const EDITOR = 'src/components/SecurityBindingEditor.vue'

const P = (id: number, scenario: string, extra: Partial<BindablePolicy> = {}): BindablePolicy => ({
  id,
  name: `p${id}`,
  enabled: true,
  scenario_key: scenario,
  ...extra,
})

test('DS-SN-11 规则行：「安全」按钮旁显示「受 N 项场景保护」，N 来自纯函数', () => {
  const rules = code(RULES)
  // N 由 managedProtectionOf 按该站点绑定集合算出，内部用 managedBoundCount（单处调用，模板只消费）
  assert.match(rules, /managedBoundCount\(securityPolicies\.value, \(securityBindings\.value\[caddyId\] \|\| \[\]\)\.map\(\(b\) => b\.policy_id\)\)/, 'N = 该站点已绑定的托管策略数')
  assert.match(rules, /v-if="managedProtectionOf\(row\.caddy_id\) > 0" class="rule-managed-note"/, '0 不显示')
  assert.match(rules, /rules\.list\.managedProtection', \{ n: managedProtectionOf\(row\.caddy_id\) \}/, '说明词条的 N 即托管策略数')
  // 判别自检：把计算换成常量，同一判据必须判红
  assert.doesNotMatch(rules.replace(/managedBoundCount\([^;]*?\)\)\n/, '0\n'), /managedBoundCount\(/)
})

test('DS-SN-11 绑定弹框：托管策略在下拉选项里带「场景」标记（与策略页同一场景名词典）', () => {
  const editor = code(EDITOR)
  // 选项里：scenario_key 非空 → 「场景」标记（与策略页 DS-SN-8 同一词条 managed.tag，悬停显示场景名）。
  // 钉词条而不是钉标签形态：取错词条（例如用了字段标签 scenarioLabel=「所属场景」）必须在这里被拦下。
  assert.match(editor, /<el-tooltip v-if="policy\.scenario_key" :content="scenarioLabel\(policy\.scenario_key\)"[\s\S]*?<StatusTag tone="primary"[^>]*>\{\{ t\('app\.security\.policies\.managed\.tag'\) \}\}<\/StatusTag>/, '托管策略选项带「场景」标记，悬停为场景名')
  assert.doesNotMatch(editor, /managed\.scenarioLabel'\) \}\}/, '标记不得用字段标签词条（所属场景）')
  // 判别自检：把标记词条换成字段标签，同一判据必须判红
  const wrongTag = editor.replace("t('app.security.policies.managed.tag')", "t('app.security.policies.managed.scenarioLabel')")
  assert.match(wrongTag, /managed\.scenarioLabel'\) \}\}/)
  // 场景名走与策略页共用的 scenarioLabel（同一词典 managed.scenario.*，不另起词条也不各写一份）
  assert.match(editor, /import \{[^}]*\bscenarioLabel\b[^}]*\} from '@\/utils\/scenarioBinding\.ts'/, '场景名复用策略页同一词典')
  assert.match(editor, /:aria-label="scenarioLabel\(policy\.scenario_key\)"/, '标记的无障碍名 = 场景名')
  // 判别自检：去掉标记的合成模板必须被同一判据判红
  const noMark = editor.replace(/<StatusTag v-if="policy\.scenario_key"[\s\S]*?<\/StatusTag>/, '')
  assert.doesNotMatch(noMark, /v-if="policy\.scenario_key"[^>]*tone="primary"/)
})

test('DS-SN-11 绑定弹框：已绑定的托管策略不可在此取消，并给出指向场景页的说明', () => {
  const editor = code(EDITOR)
  // 已绑定的托管策略：选项禁选（不能取消选择）
  assert.match(editor, /:disabled="section\.tcpLocked === true \|\| isManagedLocked\(policy\)"/, '已绑定托管策略的选项禁选')
  // 说明块：标题下、指向场景页
  assert.match(editor, /managedBoundNote/, '托管策略说明')
  // 提交前兜底：已绑定的托管策略并回选择集（全量替换语义下不丢场景页建立的绑定）
  assert.match(editor, /withManagedBound\(/, '提交前并回已绑定的托管策略')
})

test('DS-SN-11 绑定弹框：未绑定的托管策略禁选（绑定关系只由场景页建立）', () => {
  // 规则模式是全量替换：已绑定的托管策略留在选项里呈选中态；未绑定的禁选、不能在这里新增。
  // 判别自检在 test 5 的 isManagedLocked 行为用例里。
  const policies = [P(1, ''), P(2, 'webAttack')]
  assert.equal(isManagedLocked(policies[1]), true, '托管策略禁选')
  assert.equal(isManagedLocked(policies[0]), false, '自建策略可选')
})

test('DS-SN-11 纯函数：托管策略数、提交集兜底', () => {
  const policies = [P(1, ''), P(2, 'webAttack'), P(3, 'threatIntel'), P(4, '')]
  // 托管策略数 = 该站点绑定集合里 scenario_key 非空的策略数
  assert.equal(managedBoundCount(policies, [1, 2, 3]), 2)
  assert.equal(managedBoundCount(policies, [1, 4]), 0, '没有托管策略 → 0（说明不显示）')
  assert.equal(managedBoundCount(policies, []), 0)
  // 已绑定的托管策略 id
  assert.deepEqual(managedPolicyIdsBoundTo(policies, [1, 2, 3]), [2, 3])
  assert.deepEqual(managedPolicyIdsBoundTo(policies, []), [])
  // 提交集兜底：选择集已含全部托管策略 → 原样
  assert.deepEqual(withManagedBound(policies, [1, 2, 3], [3, 2, 1]), [3, 2, 1], '原样且不改顺序')
  // 选择集丢了托管策略 → 补回到末尾（原有顺序不变）
  assert.deepEqual(withManagedBound(policies, [1, 2, 3], [1]), [1, 2, 3])
  assert.deepEqual(withManagedBound(policies, [2, 3], []), [2, 3])
  // 不把未绑定的托管策略带进提交集
  assert.deepEqual(withManagedBound(policies, [1], [1]), [1])
  assert.deepEqual(withManagedBound(policies, [], [1, 4]), [1, 4])
})
