// OIDC 组名单解析契约：全角逗号「，」与全角分号「；」属于 IdP 字面组名的一部分，
// 不得被前端当作条目分隔符悄悄拆开（后端组匹配只拆半角标点/空白，数组逐字落库匹配）。
// 条目分隔按英文逗号或换行；含半角空白的拒绝组仍按既有规则拒绝。

import { test } from 'node:test'
import assert from 'node:assert/strict'

import {
  buildOidcLoginRestriction,
  typeOidcLoginRestriction,
  type OidcRestrictionInput,
} from '../src/utils/oidcLoginRestriction.ts'
import { formatAllowList, parseGroupAllowList } from '../src/utils/oidcAllowList.ts'

const baseInput = (overrides: Partial<OidcRestrictionInput>): OidcRestrictionInput => ({
  allowAllUsers: false,
  allowedEmails: '',
  allowedEmailDomains: '',
  allowedGroups: '',
  deniedEmails: '',
  deniedEmailDomains: '',
  deniedGroups: '',
  ...overrides,
})

test('拒绝组输入「研发部，外包」保存载荷保留完整单个组名而非拆成两组', () => {
  const result = typeOidcLoginRestriction(baseInput({ deniedGroups: '研发部，外包' }))
  assert.equal(result.ok, true, '含全角逗号的组名不应因本地误拆而报错或变更')
  if (!result.ok) return
  assert.deepEqual(result.value.deniedGroups, ['研发部，外包'], '拒绝组数组必须保留字面完整组名')
  const payload = buildOidcLoginRestriction(result.value)
  assert.deepEqual(payload.denied_groups, ['研发部，外包'], 'PUT 载荷 denied_groups 不得静默拆成两组')
  assert.deepEqual(payload.allowed_groups, [])
})

test('允许组输入全角逗号与全角分号组名按字面保留，换行仍作条目分隔', () => {
  const allowed = typeOidcLoginRestriction(baseInput({ allowedGroups: '研发部，外包\n外包；临时' }))
  assert.equal(allowed.ok, true)
  if (allowed.ok) {
    assert.deepEqual(allowed.value.allowedGroups, ['研发部，外包', '外包；临时'], '全角逗号/分号不得把一个字面组拆短')
  }
  const denied = typeOidcLoginRestriction(baseInput({ deniedGroups: '外包；临时' }))
  assert.equal(denied.ok, true)
  if (denied.ok) {
    assert.deepEqual(denied.value.deniedGroups, ['外包；临时'], '全角分号不是拒绝组条目的分隔符')
  }
})

test('对照：英文逗号与换行分隔的常规组名单仍正常拆分且去空去重', () => {
  const result = typeOidcLoginRestriction(baseInput({ allowedGroups: 'a,b', deniedGroups: 'ops\nops\n, sec,' }))
  assert.equal(result.ok, true)
  if (!result.ok) return
  assert.deepEqual(result.value.allowedGroups, ['a', 'b'], '英文逗号分隔仍是合法条目分隔方式')
  assert.deepEqual(result.value.deniedGroups, ['ops', 'sec'], '换行与英文逗号分隔去空去重行为不变')
  const payload = buildOidcLoginRestriction(result.value)
  assert.deepEqual(payload.allowed_groups, ['a', 'b'])
  assert.deepEqual(payload.denied_groups, ['ops', 'sec'])
})

test('对照：拒绝组含半角空白分隔风险条目仍被本地校验拒绝', () => {
  const result = typeOidcLoginRestriction(baseInput({ deniedGroups: 'external contractors' }))
  assert.equal(result.ok, false, '含空白的拒绝组在运行时字符串 claim 下无法精确命中，须继续拦截')
  if (!result.ok) assert.ok(typeof result.error === 'string' && result.error.length > 0)
})

test('组白名单解析单源同步保留全角标点组名且与换行格式化函数无损往返', () => {
  assert.deepEqual(parseGroupAllowList('研发部，外包'), ['研发部，外包'], 'parseGroupAllowList 不得把全角逗号当分隔符')
  assert.deepEqual(parseGroupAllowList('a,b\n研发部，外包'), ['a', 'b', '研发部，外包'])
  const formatted = formatAllowList(['研发部，外包', '外包；临时'])
  assert.equal(formatted, '研发部，外包\n外包；临时')
  assert.deepEqual(parseGroupAllowList(formatted), ['研发部，外包', '外包；临时'], '格式化后重新解析须无损还原字面组名')
})
