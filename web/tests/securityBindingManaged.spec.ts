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

test('DS-SN-11（2026-12-28 修订）规则行不再单列「受 N 项场景保护」，托管锁由绑定弹框承担', () => {
  const rules = code(RULES)
  assert.doesNotMatch(rules, /managedProtectionOf|rule-managed-note|rules\.list\.managedProtection/, '规则行不显示场景保护计数（用户裁定删除该需求）')
  assert.doesNotMatch(code('src/locales/zh/rules.ts'), /managedProtection:/, '规则行场景计数词条已清除')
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

// 逐桶精确切片提交映射与单选槽保护，拒绝「全文件出现过 withManagedBound( 就算通过」：
// - stage0 / stage1 / stage3 多选桶：submit 分桶数组对应成员 ids 必须经 keepManaged 并回已绑托管策略；
// - stage2 / response_headers 单选桶：桶成员 + 单选槽托管占用保护（禁清空、禁改选非托管项，
//   判据含 isManagedLocked 且作用于当前选中项），防止托管项被替换/清空后随全量替换解绑。
const collectManagedSubmitProtectionErrors = (editor: string): string[] => {
  const errors: string[] = []
  const start = editor.indexOf('flattenBindingOrder(boundIds, [')
  const end = start >= 0 ? editor.indexOf('])', start) : -1
  if (start < 0 || end < 0) {
    errors.push('submit 未找到 flattenBindingOrder(boundIds, [...]) 分桶提交段')
  } else {
    const buckets = editor.slice(start, end)
    const idsExpr = (stage: string): string | null => {
      const m = buckets.match(new RegExp(`\\{\\s*stage: '${stage}',\\s*ids: ([^}]+?)\\s*\\}\\s*[,\\]]`))
      return m ? m[1].trim() : null
    }
    for (const stage of ['stage0', 'stage1', 'stage3'] as const) {
      const want = `keepManaged('${stage}', bindStage${stage.slice(-1)}.value)`
      if (idsExpr(stage) !== want) {
        errors.push(`提交桶 ${stage} 的 ids=${idsExpr(stage) ?? '<缺失>'}，want ${want}`)
      }
    }
    for (const [stage, ref] of [['stage2', 'bindStage2'], ['response_headers', 'bindResponseHeaders']] as const) {
      const want = `${ref}.value.slice(0, 1)`
      if (idsExpr(stage) !== want) {
        errors.push(`单选桶 ${stage} 的 ids=${idsExpr(stage) ?? '<缺失>'}，want ${want}`)
      }
    }
  }

  // 单选槽托管占用保护函数体切片：必须同时校验「当前选中项属于托管策略」。
  const guardStart = editor.indexOf('const singleSlotManagedOccupied =')
  const guardEnd = guardStart >= 0 ? editor.indexOf('const ruleModeTotal', guardStart) : -1
  const guardSlice = guardStart >= 0 && guardEnd > guardStart ? editor.slice(guardStart, guardEnd) : ''
  if (!/section\.selection\.value\[0\]/.test(guardSlice) || !/isManagedLocked\(/.test(guardSlice)) {
    errors.push('singleSlotManagedOccupied 未基于当前选中项 isManagedLocked 判定托管占用')
  }
  if (!editor.includes(':clearable="section.single && !singleSlotManagedOccupied(section)"')) {
    errors.push('单选槽 el-select :clearable 未受 singleSlotManagedOccupied 门控')
  }
  if (!editor.includes('singleSlotOptionLock(section, policy)')) {
    errors.push('单选槽 el-option 未挂 singleSlotOptionLock 保护（非托管选项未禁改选）')
  }
  return errors
}

test('DS-SN-11 绑定弹框：已绑定的托管策略不可在此取消，并给出指向场景页的说明', () => {
  const editor = code(EDITOR)
  // 已绑定的托管策略：选项禁选（不能取消选择）
  assert.match(editor, /:disabled="section\.tcpLocked === true \|\| isManagedLocked\(policy\)"/, '已绑定托管策略的选项禁选')
  // 说明块：标题下、指向场景页
  assert.match(editor, /managedBoundNote/, '托管策略说明')

  // 提交桶逐桶保护断言（不只搜全文件是否含 withManagedBound 字样）
  assert.deepEqual(collectManagedSubmitProtectionErrors(editor), [], '提交桶映射与单选槽托管保护逐桶齐备')

  // 纯函数层绑定夹具：含 stage0 / stage2 / response_headers 托管策略时，并回与禁选判定均成立
  const policies = [P(1, 'webAttack'), P(10, 'cc'), P(20, 'dataLeak'), P(99, '')]
  assert.equal(isManagedLocked(policies[1]), true, 'stage2 托管策略禁选')
  assert.equal(isManagedLocked(policies[2]), true, 'response_headers 托管策略禁选')
  assert.deepEqual(withManagedBound(policies, [10, 20, 99], []), [10, 20], '托管绑定兜底并回托管 id 且不混入未绑托管')

  // 判别自检：删任一阶段 keepManaged 调用或删掉 stage2/响应头单选保护，同一判据必须判红
  for (const stage of ['stage0', 'stage1', 'stage3'] as const) {
    const ref = `bindStage${stage.slice(-1)}`
    const from = `{ stage: '${stage}', ids: keepManaged('${stage}', ${ref}.value) }`
    const to = `{ stage: '${stage}', ids: ${ref}.value }`
    assert.ok(editor.includes(from), `判别自检锚点存在: ${from}`)
    const mutant = editor.replace(from, to)
    assert.ok(collectManagedSubmitProtectionErrors(mutant).length > 0, `删掉 ${stage} 桶 keepManaged 后必须判红`)
  }
  const clearMutant = editor.replace(':clearable="section.single && !singleSlotManagedOccupied(section)"', ':clearable="section.single"')
  assert.notEqual(clearMutant, editor, '判别自检替换生效')
  assert.ok(collectManagedSubmitProtectionErrors(clearMutant).length > 0, '删掉单选槽禁清空保护后必须判红')
  const guardMutant = editor.replace('const singleSlotManagedOccupied =', 'const singleSlotManagedOccupiedDisabled =')
  assert.ok(collectManagedSubmitProtectionErrors(guardMutant).length > 0, '删掉单选槽托管占用判定函数后必须判红')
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
