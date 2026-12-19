// Lazy 地址名单只经「引用名单」选择器引用（2026-12-19 用户裁定）：安全策略里不再有
// 独立的 Lazy 地址库配置区；有授权且本地已有数据时，两级名单直接出现在内置名单
// 分组里可选，否则禁用并给出原因。判别性：旧实现是独立组件 LazyAddressReferenceSelector，
// 以下断言对旧树失败。
import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, section, webFiles } from './_helpers.ts'
import zhDefense from '../src/locales/zh/defense.ts'
import enDefense from '../src/locales/en/defense.ts'

const view = (): string => code('src/views/security/SecurityPolicies.vue')

test('IP 访问控制步骤不再有独立的 Lazy 地址库配置区，独立组件已删除', () => {
  const src = view()
  const acl = section(src, 'currentStep === WIZARD_STEP.IP_ACL', 'currentStep === WIZARD_STEP.CC')
  assert.doesNotMatch(acl, /LazyAddressReferenceSelector|lazy-address-selector|LazyIPFeedControl|lazy_ip_feed_enabled/)
  assert.doesNotMatch(src, /LazyAddressReferenceSelector/)
  assert.ok(!webFiles('src/components/security', ['.vue']).includes('src/components/security/LazyAddressReferenceSelector.vue'), '独立组件须删除，不留死代码')
})

test('两级 Lazy 名单出现在引用名单的内置分组：有授权且本地有数据才可选，否则禁用并给出原因', () => {
  const src = view()
  const group = section(src, `v-if="form.ip_acl_mode === 'deny' && builtinIpLists.length > 0"`, '</el-option-group>')
  assert.match(group, /:label="builtinListOptionLabel\(l\)"/)
  assert.match(group, /:disabled="isLazyAddressList\(l\) && !lazyAddressSelectable"/)
  const helpers = section(src, 'const LAZY_ADDRESS_OPTION_KEYS', 'const fetchLazyAddressAvailability')
  assert.match(helpers, /'default_preset\.lazyAddressTier1': 'app\.security\.policies\.lazyAddressRefs\.optionTier1'/)
  assert.match(helpers, /'default_preset\.lazyAddressTier2': 'app\.security\.policies\.lazyAddressRefs\.optionTier2'/)
  assert.match(helpers, /hasOwn\(LAZY_ADDRESS_OPTION_KEYS, row\.name_key\)/)
  assert.match(helpers, /lazyAddressUnavailableReason\.value/, '不可选时选项文字带原因')
  const load = section(src, 'const fetchLazyAddressAvailability', 'const fetchIpLists = async')
  assert.match(load, /request\.get<APIResponse<LazyBuiltinThreatListsResponse>>\('\/security\/threat-lists\/builtin'/)
  assert.match(load, /lazyAddressSelectable\.value = data\.licensed === true && data\.installed === true/)
  assert.match(load, /lazyAddressSelectable\.value = false/, '读取失败按不可选处理，不伪造可引用')
  assert.match(section(src, 'const fetchIpLists = async', 'const mergeIpEntries = (inline'), /fetchLazyAddressAvailability\(\)/, '名单加载时同步读取可用性')
  // 判别自检：独立组件形态必须被同一断言判红。
  assert.match('<LazyAddressReferenceSelector\n  v-model="ipACLListRefs"\n/>', /LazyAddressReferenceSelector/)
})

test('选项名称与不可选原因 zh/en 同位成对，且只保留仍在使用的词条', () => {
  const zh = zhDefense.app.security.policies.lazyAddressRefs
  const en = enDefense.app.security.policies.lazyAddressRefs
  assert.deepEqual(Object.keys(zh).sort(), Object.keys(en).sort())
  assert.deepEqual(Object.keys(zh).sort(), ['optionNotInstalled', 'optionTier1', 'optionTier2', 'optionUnavailable', 'optionUnlicensed'])
  assert.ok(zh.optionTier1.includes('Lazy 地址库') && en.optionTier1.includes('Lazy address library'))
  assert.ok(zh.optionTier2.includes('二级') && en.optionTier2.includes('tier 2'))
  for (const key of Object.keys(zh) as Array<keyof typeof zh>) {
    assert.ok(String(zh[key]).trim() && String(en[key]).trim(), `${key} 为空`)
    assert.doesNotMatch(String(en[key]), /\p{Script=Han}/u, `en ${key} 含汉字`)
  }
})
