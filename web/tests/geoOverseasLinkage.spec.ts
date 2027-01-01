// 海外地域父子联动与单国精确排除守卫：勾父节点后取消任一具体国家不得再被 '海外' 全集哨兵带回。
import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code } from './_helpers.ts'
import { toGeoTreeModel, fromGeoTreeModel, collapseGeoTreeChecked, OVERSEAS_SENTINEL } from '../src/utils/geoRegions.ts'

const TREE = {
  provinces: ['广东省', '浙江省', '海外'],
  cities: { 广东省: ['广州市', '深圳市'], 浙江省: ['杭州市'] },
  countries: ['Japan', 'United States', 'Germany', 'India'],
}

test('地域树选父级折叠：选父级只留 1 个父值，取消个别子项存差集且绝不带回父级全集（DS-SN-55）', () => {
  assert.deepEqual(toGeoTreeModel(['海外', '广东省'], TREE), ['广东省', '海外'])
  const allOverseas = collapseGeoTreeChecked(['海外', ...TREE.countries], TREE)
  assert.deepEqual(allOverseas, ['海外'])
  assert.deepEqual(fromGeoTreeModel(allOverseas, TREE), ['海外'])
  const afterDeselect = collapseGeoTreeChecked(['海外', ...TREE.countries].filter((k) => k !== OVERSEAS_SENTINEL && k !== 'United States'), TREE)
  assert.ok(!afterDeselect.includes(OVERSEAS_SENTINEL), `取消单国后不得含海外哨兵: ${afterDeselect}`)
  assert.ok(!afterDeselect.includes('United States') && afterDeselect.includes('Japan'))
  assert.deepEqual(collapseGeoTreeChecked(['广东省', '广东省/广州市', '广东省/深圳市'], TREE), ['广东省'])
  assert.deepEqual(collapseGeoTreeChecked(['广东省/广州市'], TREE), ['广东省/广州市'])
  assert.deepEqual(toGeoTreeModel(['广东省/广州市', '广东省/深圳市'], TREE), ['广东省'])
})

test('地域树选同应用于场景弹框与安全策略页（el-tree-select 父子联动，含判别自检）', () => {
  const dlg = code('src/views/security/scenarios/ScenarioSettingsDialog.vue')
  const pol = code('src/views/security/SecurityPolicies.vue')
  for (const [name, src] of [['场景弹框', dlg], ['安全策略页', pol]] as const) {
    assert.match(src, /<el-tree-select/, `${name} 地域选择须用 el-tree-select`)
    assert.match(src, /fromGeoTreeModel/, `${name} 保存须经 fromGeoTreeModel 归一`)
    assert.match(src, /toGeoTreeModel/, `${name} 回显须经 toGeoTreeModel 折叠`)
    assert.match(src, /collapseGeoTreeChecked/, `${name} 勾选变更须经 collapseGeoTreeChecked 折叠`)
    assert.doesNotMatch(src, /toGeoCascaderModel/, `${name} 不得再回用展开全部国家的旧模型`)
  }
  const mutated = dlg.replace(/toGeoTreeModel/g, 'toGeoCascaderModel')
  assert.ok(mutated.includes('toGeoCascaderModel'), '判别自检：换回旧函数名时能被识别')
})
