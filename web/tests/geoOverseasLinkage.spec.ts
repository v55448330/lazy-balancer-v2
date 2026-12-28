// 海外地域父子联动与单国精确排除守卫：勾父节点后取消任一具体国家不得再被 '海外' 全集哨兵带回。
import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code } from './_helpers.ts'
import { toGeoCascaderModel, fromGeoCascaderModel, OVERSEAS_SENTINEL } from '../src/utils/geoRegions.ts'

const COUNTRIES = ['Japan', 'United States', 'Germany', 'India']

test('地域海外父子联动：哨兵展开全选、全集归一、取消单国精确排除', () => {
  // 1. 存量哨兵 -> 展开全部具体国家供级联勾选显示
  const expanded = toGeoCascaderModel(['海外', '广东省'], COUNTRIES)
  for (const c of COUNTRIES) assert.ok(expanded.includes(c), `应展开国家 ${c}`)
  assert.ok(expanded.includes('广东省'))
  // 2. 全选全部国家 -> 存库归一为 '海外' 紧凑哨兵（未来新增国家自动包含）
  assert.deepEqual(fromGeoCascaderModel(expanded, COUNTRIES), ['广东省', '海外'])
  // 3. 从全选状态取消 United States -> 存具体国家列表，绝不含 '海外' 哨兵
  const afterDeselect = expanded.filter((x) => x !== 'United States')
  const stored = fromGeoCascaderModel(afterDeselect, COUNTRIES)
  assert.ok(!stored.includes(OVERSEAS_SENTINEL), `取消单国后不得含海外哨兵: ${stored}`)
  assert.ok(!stored.includes('United States'), '被取消国家不得存在')
  assert.ok(stored.includes('Japan') && stored.includes('Germany'))
  // 4. 树未加载完成时保留原哨兵不丢数据
  assert.deepEqual(fromGeoCascaderModel(['海外'], []), ['海外'])
})

test('地域父子联动同应用于场景弹框与安全策略页（去 checkStrictly）', () => {
  const dlg = code('src/views/security/scenarios/ScenarioSettingsDialog.vue')
  const pol = code('src/views/security/SecurityPolicies.vue')
  for (const [name, src] of [['场景弹框', dlg], ['安全策略页', pol]] as const) {
    assert.match(src, /checkStrictly:\s*false/, `${name} 级联应为父子联动 checkStrictly:false`)
    assert.doesNotMatch(src, /checkStrictly:\s*true/, `${name} 不得再用 checkStrictly:true`)
    assert.match(src, /fromGeoCascaderModel/, `${name} 保存须经 fromGeoCascaderModel 归一`)
    assert.match(src, /toGeoCascaderModel/, `${name} 回显须经 toGeoCascaderModel 展开`)
  }
  // 判别自检：换回 checkStrictly: true 必须被判据拒绝
  const mutated = dlg.replace('checkStrictly: false', 'checkStrictly: true')
  assert.match(mutated, /checkStrictly:\s*true/)
  assert.doesNotMatch(mutated, /checkStrictly:\s*false/)
})
