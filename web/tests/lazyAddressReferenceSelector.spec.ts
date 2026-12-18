// Lazy 地址引用选择器：只改当前策略的既有 ip_acl_list_refs，不再有全局开关。
// 判别性：旧 LazyIPFeedControl 与新组件/内置名单 API/引用事件均不存在，本spec对旧树失败。
import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, section, webFiles } from './_helpers.ts'
import zhDefense from '../src/locales/zh/defense.ts'
import enDefense from '../src/locales/en/defense.ts'

const selector = (): string => code('src/components/security/LazyAddressReferenceSelector.vue')

test('两个 Lazy 分级只经内置名单 API 与当前策略 deny refs 选择', () => {
  const src = selector()
  assert.match(src, /request\.get<APIResponse<LazyBuiltinThreatListsResponse>>\('\/security\/threat-lists\/builtin'/)
  assert.match(src, /v-if="mode === 'deny'"/)
  assert.match(src, /const props = defineProps<\{[\s\S]*modelValue: readonly number\[\][\s\S]*mode: string[\s\S]*readOnly\?: boolean/)
  assert.match(src, /emit\('update:modelValue', next\)/)
  assert.match(src, /const next = \[\.\.\.props\.modelValue, list\.list_id\]/)
  assert.match(src, /filter\(\(id\) => id !== list\.list_id\)/)
  assert.match(src, /lazysoft-cloud-tier1/)
  assert.match(src, /lazysoft-cloud-tier2/)
  assert.doesNotMatch(src, /\/config|lazy_ip_feed_enabled|<el-switch|license\/sync|metadata|policy_level/)
})

test('稳定名称、真实条数、原始版本与专业版/授权/安装状态均来自同一快照', () => {
  const src = selector()
  assert.match(src, /response\.professional/)
  assert.match(src, /response\.licensed/)
  assert.match(src, /response\.installed/)
  const table = section(src, '<el-table', '</el-table>')
  assert.match(table, /entry_count/)
  assert.match(table, /version/)
  assert.match(table, /:title="\(row as LazyBuiltinThreatList\)\.version"/)
  assert.match(src, /:disabled="selectorDisabled"/)
  assert.match(src, /props\.readOnly[\s\S]*loading\.value[\s\S]*loadFailed\.value/)
  const load = section(src, 'const loadLists = async', 'onMounted')
  assert.match(load, /if \(!response \|\| !Array\.isArray\(response\.lists\)\) throw new TypeError/)
  assert.match(load, /loadFailed\.value = true/)
  assert.match(src, /onMounted\(loadLists\)/)
})

test('选择器不复制第二份引用元数据，也不遗留全局控制组件', () => {
  const src = selector()
  assert.match(src, /props\.modelValue\.includes\(list\.list_id\)/)
  assert.doesNotMatch(src, /ref<.*selected|localRefs|configEnabled|feed-refreshed|@saved/)
  assert.ok(!webFiles('src/components/security', ['.vue']).includes('src/components/security/LazyIPFeedControl.vue'))
})

test('选择器与两级名称 zh/en 同位成对', () => {
  const zh = zhDefense.app.security.policies.lazyAddressRefs
  const en = enDefense.app.security.policies.lazyAddressRefs
  assert.deepEqual(Object.keys(zh).sort(), Object.keys(en).sort())
  for (const key of ['title', 'tier1', 'tier2', 'scopeNote', 'unlicensed', 'notInstalled', 'loadFailed', 'retry']) {
    assert.ok(zh[key as keyof typeof zh].trim(), `zh ${key} 为空`)
    assert.ok(en[key as keyof typeof en].trim(), `en ${key} 为空`)
  }
  assert.ok(zh.scopeNote.includes('当前策略') && zh.scopeNote.includes('黑名单'))
  assert.ok(en.scopeNote.includes('current policy') && en.scopeNote.includes('deny'))
})
