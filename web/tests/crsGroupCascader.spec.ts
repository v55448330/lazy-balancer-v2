// CRS 规则组标准父子联动级联（选项树构造、双向路径桥接、整组自动折叠、搜索过滤、上限校验与视图接线）。
//
// 运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'

import {
  CRS_RULE_GROUPS_MAX_ENTRIES,
  buildCrsCascaderOptions,
  cascaderPathsToCrsGroups,
  crsGroupsToCascaderPaths,
  matchesCrsCascaderFilter,
  type CrsGroupMeta,
  type CrsRuleLeafMeta,
} from '../src/utils/crsGroups.ts'
import { code, section } from './_helpers.ts'

const GROUPS: readonly CrsGroupMeta[] = [
  { value: '33', label: '请求 · 933 · PHP 攻击' },
  { value: '42', label: '请求 · 942 · SQL 注入' },
  { value: '55', label: '响应 · 955 · Web Shells' },
]

const RULES: readonly CrsRuleLeafMeta[] = [
  { id: '901001', label: '初始化', file: 'REQUEST-901-INITIALIZATION.conf', category: '初始化', fullLabel: '初始化规则' },
  { id: '933011', label: 'PHP 攻击 1', file: 'REQUEST-933-APPLICATION-ATTACK-PHP.conf', category: 'PHP 攻击', fullLabel: 'PHP 攻击完整描述 1' },
  { id: '933012', label: 'PHP 攻击 2', file: 'REQUEST-933-APPLICATION-ATTACK-PHP.conf', category: 'PHP 攻击', fullLabel: 'PHP 攻击完整描述 2' },
  { id: '942100', label: 'SQL 注入 1', file: 'REQUEST-942-APPLICATION-ATTACK-SQLI.conf', category: 'SQL 注入', fullLabel: 'SQL Injection Attack Detected via libinjection' },
  { id: '942110', label: 'SQL 注入 2', file: 'REQUEST-942-APPLICATION-ATTACK-SQLI.conf', category: 'SQL 注入', fullLabel: 'SQL Injection Attack: Common Injection Testing Detected' },
  { id: '949110', label: '评估规则', file: 'REQUEST-949-BLOCKING-EVALUATION.conf', category: '评估', fullLabel: 'Inbound Anomaly Score Exceeded' },
]

test('buildCrsCascaderOptions：生成二级选项树，剔除基础设施规则，空组降级为可选叶子', () => {
  const tree = buildCrsCascaderOptions(GROUPS, RULES)
  assert.equal(tree.length, 3)

  // 933 组有 2 条规则叶
  assert.equal(tree[0]!.value, '33')
  assert.equal(tree[0]!.children?.length, 2)
  assert.deepEqual(tree[0]!.children?.map((c) => c.value), ['933011', '933012'])
  assert.equal(tree[0]!.children?.[0]!.isRule, true)
  assert.equal(tree[0]!.children?.[0]!.label, '933011 — PHP 攻击 1')
  assert.equal(tree[0]!.children?.[0]!.fullLabel, 'PHP 攻击完整描述 1')

  // 942 组有 2 条规则叶
  assert.deepEqual(tree[1]!.children?.map((c) => c.value), ['942100', '942110'])

  // 955 组在 RULES 中无匹配规则（模拟空组或索引未就绪）：必须不带 children（叶子节点），允许整组勾选
  assert.equal(tree[2]!.value, '55')
  assert.equal('children' in tree[2]!, false)

  // 索引彻底为空（加载失败场景）：全部组节点退化为叶子，整组选择仍可用
  const fallback = buildCrsCascaderOptions(GROUPS, [])
  assert.equal(fallback.every((g) => !('children' in g)), true)
})

test('crsGroupsToCascaderPaths：两位组号展开为全部子叶路径；混合旧数据去重；索引未就绪时组走单段叶子路径', () => {
  const tree = buildCrsCascaderOptions(GROUPS, RULES)

  // 整组 '33' → 展开为该组全部二级叶路径，使 Element Plus 自动置父节点全选 + 子节点全勾
  assert.deepEqual(crsGroupsToCascaderPaths(['33'], tree), [
    ['33', '933011'],
    ['33', '933012'],
  ])

  // 混合旧数据 ['33', '933011', '942100'] → 去重不重复输出 ['33', '933011']
  assert.deepEqual(crsGroupsToCascaderPaths(['33', '933011', '942100'], tree), [
    ['33', '933011'],
    ['33', '933012'],
    ['42', '942100'],
  ])

  // 叶子组（无规则索引时的 '55'）→ 单段路径 ['55']
  assert.deepEqual(crsGroupsToCascaderPaths(['55'], tree), [['55']])

  // 不可映射 ghost（消失的规则 ID、隐藏组 99、遗留文件名）不产生路径
  assert.deepEqual(crsGroupsToCascaderPaths(['99', '999999', 'REQUEST-942-OLD.conf', '942100'], tree), [
    ['42', '942100'],
  ])
})

test('cascaderPathsToCrsGroups：整组叶全选自动折叠为两位组号，部分选保留 6 位 ID，ghost 完整保留', () => {
  const tree = buildCrsCascaderOptions(GROUPS, RULES)

  // 33 组全选（2/2）→ 自动折叠回 '33'；42 组部分选（1/2）→ 保留 '942100'；55 叶子组 → '55'
  assert.deepEqual(
    cascaderPathsToCrsGroups(
      [
        ['33', '933012'],
        ['33', '933011'],
        ['42', '942100'],
        ['55'],
      ],
      tree,
      [],
    ),
    ['33', '942100', '55'],
  )

  // 从整组取消 1 条后（只剩 '933012'）→ 保留单条 6 位 ID，不再折叠为 '33'
  assert.deepEqual(
    cascaderPathsToCrsGroups([['33', '933012']], tree, ['33']),
    ['933012'],
  )

  // ghost 保护：原有无法映射的 ghost（'99' / '999999' / 遗留文本）在增删可映射项时原样保留
  assert.deepEqual(
    cascaderPathsToCrsGroups([['42', '942100']], tree, ['33', '99', '999999', 'legacy-name']),
    ['942100', '99', '999999', 'legacy-name'],
  )

  // 未知组路径（如索引刚刷新时的陈旧路径）：原样写出叶子 ID 不丢值
  assert.deepEqual(
    cascaderPathsToCrsGroups([['88', '988001']], tree, []),
    ['988001'],
  )

  // 索引未加载降级态：原有 6 位规则 ID '942100' 无法映射，勾选其它组时不得静默丢失该 6 位 ID
  const fallbackTree = buildCrsCascaderOptions(GROUPS, [])
  assert.deepEqual(
    cascaderPathsToCrsGroups([['33']], fallbackTree, ['942100']),
    ['33', '942100'],
  )

  // 清空全部勾选：可映射项清零，ghost 保留
  assert.deepEqual(
    cascaderPathsToCrsGroups([], tree, ['33', '942100', '99']),
    ['99'],
  )
})

test('matchesCrsCascaderFilter：大小写无关匹配组名、规则 ID、完整描述与文件名', () => {
  const node = {
    text: '942100 — SQL 注入 1',
    pathLabels: ['请求 · 942 · SQL 注入', '942100 — SQL 注入 1'],
    data: {
      value: '942100',
      file: 'REQUEST-942-APPLICATION-ATTACK-SQLI.conf',
      fullLabel: 'SQL Injection Attack Detected via libinjection',
      category: 'SQL 注入',
    },
  }
  assert.equal(matchesCrsCascaderFilter(node, ''), true)
  assert.equal(matchesCrsCascaderFilter(node, '   '), true)
  assert.equal(matchesCrsCascaderFilter(node, '942100'), true)
  assert.equal(matchesCrsCascaderFilter(node, 'libinjection'), true)
  assert.equal(matchesCrsCascaderFilter(node, 'SQLI'), true)
  assert.equal(matchesCrsCascaderFilter(node, '请求 · 942'), true)
  assert.equal(matchesCrsCascaderFilter(node, '933011'), false)
})

test('视图接线：CRS 规则组采用标准父子联动级联 + parent 展示策略 + 超上限前置校验', () => {
  const page = code('src/views/security/SecurityPolicies.vue')
  assert.equal(CRS_RULE_GROUPS_MAX_ENTRIES, 200)
  assert.match(page, /:options="crsGroupCascaderOptions"/, 'CRS 级联必须绑定静态构建的选项树')
  assert.match(page, /show-checked-strategy="parent"/, '勾选整组时输入标签必须折叠为父组标签')
  assert.match(page, /:filter-method="filterCrsCascaderNode"/, '搜索必须走自定义过滤支持组名/ID/描述/文件名')
  assert.doesNotMatch(page, /crsGroupCascaderLazyLoad/, '不得残留旧懒加载回调')
  const crsProps = section(page, 'const crsGroupCascaderProps', '\nconst ')
  assert.doesNotMatch(crsProps, /checkStrictly/, 'CRS 规则组级联不得启用 checkStrictly（父子解耦会导致勾一级不勾二级）')
  assert.doesNotMatch(crsProps, /lazy\s*:/, 'CRS 规则组级联不得启用 lazy（未展开父节点无法触发父子联动）')
  assert.match(page, /crsGroupsToCascaderPaths\(/, '读侧必须经 crsGroupsToCascaderPaths 展开')
  assert.match(page, /cascaderPathsToCrsGroups\(/, '写侧必须经 cascaderPathsToCrsGroups 自动折叠')
  assert.match(page, /validateCrsRuleGroups\(\)/, '保存与切步必须校验 CRS 规则组条目上限')
  assert.match(page, /CRS_RULE_GROUPS_MAX_ENTRIES/, '上限必须引用单源常量 CRS_RULE_GROUPS_MAX_ENTRIES')
})
