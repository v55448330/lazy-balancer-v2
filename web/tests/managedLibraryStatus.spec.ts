// Lazy 威胁库卡头安装态回归守卫
//   规则库 + 地址库按整体判定：只更新了其中一类不算「未安装」。
//
// 运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { managedLibraryStatus } from '../src/utils/securityLibraries.ts'

test('任一类已安装就不显示未安装；两类都没装才是未安装', () => {
  const rows = (...statuses: string[]) => statuses.map((status) => ({ status }))
  assert.equal(managedLibraryStatus(rows('idle', 'not-installed'), false), 'success')
  assert.equal(managedLibraryStatus(rows('not-installed', 'idle'), false), 'success')
  assert.equal(managedLibraryStatus(rows('idle', 'disabled'), false), 'success')
  assert.equal(managedLibraryStatus(rows('not-installed', 'not-installed'), false), 'not-installed')
  // 只授权了其中一类、且还没更新：同样什么都没装
  assert.equal(managedLibraryStatus(rows('not-installed', 'disabled'), false), 'not-installed')
})

test('全部关闭显示已关闭；更新失败优先于安装态', () => {
  const rows = (...statuses: string[]) => statuses.map((status) => ({ status }))
  assert.equal(managedLibraryStatus(rows('disabled', 'disabled'), false), 'disabled')
  assert.equal(managedLibraryStatus(rows('failed', 'idle'), false), 'failed')
  assert.equal(managedLibraryStatus(rows('idle', 'idle'), true), 'failed')
})
