// Lazy 地址名单只经「引用名单」选择器引用（2026-12-19 用户裁定）：安全策略里不再有
// 独立的 Lazy 地址库配置区；有授权且本地已有数据时，两级名单直接出现在内置名单
// 分组里可选，否则禁用并给出原因。判别性：旧实现是独立组件 LazyAddressReferenceSelector，
// 以下断言对旧树失败。
import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, section, webFiles } from './_helpers.ts'
import zhDefense from '../src/locales/zh/defense.ts'
import enDefense from '../src/locales/en/defense.ts'
import zhSecurity from '../src/locales/zh/security.ts'
import enSecurity from '../src/locales/en/security.ts'
import { CRAWLER_LIST_CATEGORY, IP_LIST_CATEGORIES } from '../src/utils/securityStages.ts'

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
  assert.match(src, /blocked_reason\?: '' \| 'ram_disk_missing' \| 'cloud_services_off'/, '接口类型须带 blocked_reason 可选字段')
  assert.match(load, /lazyAddressSelectable\.value = data\.licensed === true && data\.installed === true && !data\.blocked_reason/, '内存盘未挂载时名单暂不可引用')
  assert.match(load, /data\.licensed !== true\s*\?\s*'app\.security\.policies\.lazyAddressRefs\.optionUnlicensed'/, '未授权原因用既有词条')
  assert.match(load, /data\.blocked_reason === 'cloud_services_off'\s*\?\s*'app\.security\.policies\.lazyAddressRefs\.optionCloudServicesOff'/, '云服务关闭原因用独立词条：已安装的地址库不再进入策略')
  assert.match(load, /data\.blocked_reason === 'ram_disk_missing'\s*\?\s*'app\.security\.policies\.lazyAddressRefs\.optionRamDiskMissing'/, '内存盘未挂载原因用新词条')
  assert.match(load, /:\s*'app\.security\.policies\.lazyAddressRefs\.optionNotInstalled'/, '其余未就绪原因用既有词条')
  // 词条顺序即原因优先级：未授权 → 云服务已关闭 → 内存盘未挂载 → 其余未就绪。
  const unlicensedAt = load.indexOf("'app.security.policies.lazyAddressRefs.optionUnlicensed'")
  const cloudOffAt = load.indexOf("'app.security.policies.lazyAddressRefs.optionCloudServicesOff'")
  const ramDiskAt = load.indexOf("'app.security.policies.lazyAddressRefs.optionRamDiskMissing'")
  const notInstalledAt = load.indexOf("'app.security.policies.lazyAddressRefs.optionNotInstalled'")
  assert.ok(unlicensedAt !== -1 && unlicensedAt < cloudOffAt && cloudOffAt < ramDiskAt && ramDiskAt < notInstalledAt, '原因词条顺序须与优先级一致：未授权 → 云服务已关闭 → 内存盘未挂载 → 其余未就绪')
  assert.match(load, /lazyAddressSelectable\.value = false/, '读取失败按不可选处理，不伪造可引用')
  // 判别自检：不带 blocked_reason 判断的旧实现（licensed && installed 即可选）必须被同一断言判红。
  assert.doesNotMatch('lazyAddressSelectable.value = data.licensed === true && data.installed === true', /&& !data\.blocked_reason/)
  assert.match(section(src, 'const fetchIpLists = async', 'const mergeIpEntries = (inline'), /fetchLazyAddressAvailability\(\)/, '名单加载时同步读取可用性')
  // 判别自检：独立组件形态必须被同一断言判红。
  assert.match('<LazyAddressReferenceSelector\n  v-model="ipACLListRefs"\n/>', /LazyAddressReferenceSelector/)
})

test('爬虫名单不属于威胁名单：内置分组只放威胁名单，爬虫名单自成一组', () => {
  const src = view()
  // 「内置威胁名单」分组只包含威胁名单（category=恶意 IP 的系统名单 + Lazy 地址库两级）；
  // 搜索引擎爬虫名单（Google/OpenAI/Bing/360，category=搜索引擎爬虫）不是威胁，
  // 2026-12-19 用户裁定不得混入该分组。
  const helpers = section(src, 'const builtinIpLists = computed', 'const customIpLists = computed')
  assert.match(helpers, /l\.system && !isCrawlerList\(l\)/, '内置威胁名单分组须排除爬虫名单')
  // 常量单源在 securityStages.ts（名单类别枚举所在文件）：视图只引用、不重复字面量。
  // 与后端播种值（crawler_snapshot.go 写入的 category）逐字一致，且必须是合法的名单类别。
  assert.equal(CRAWLER_LIST_CATEGORY, '搜索引擎爬虫', '爬虫名单类别常量须与后端播种值逐字一致')
  assert.ok(IP_LIST_CATEGORIES.includes(CRAWLER_LIST_CATEGORY), '常量须是合法的名单类别')
  assert.match(code('src/utils/securityStages.ts'), /export const CRAWLER_LIST_CATEGORY = '搜索引擎爬虫'/)
  assert.doesNotMatch(src, /'搜索引擎爬虫'/, '视图不得重复书写类别字面量（单源在 securityStages.ts）')
  assert.match(src, /const isCrawlerList = \(row: IPListRefOption\): boolean => row\.category === CRAWLER_LIST_CATEGORY/)
  assert.match(src, /category\?: string/, '名单行须带 category 字段')
  // 爬虫名单自成一组，位于内置威胁名单与自定义名单之间；同样只在黑名单模式出现。
  const crawlerGroup = section(src, `v-if="form.ip_acl_mode === 'deny' && crawlerIpLists.length > 0"`, '</el-option-group>')
  assert.match(crawlerGroup, /:label="t\('app\.security\.policies\.common\.groupCrawler'\)"/)
  assert.match(crawlerGroup, /v-for="l in crawlerIpLists"/)
  assert.match(src, /const crawlerIpLists = computed\(\(\) => ipLists\.value\.filter\(\(l\) => l\.system && isCrawlerList\(l\)\)\)/)
  const refSelect = section(src, '<el-select v-model="ipACLListRefs" multiple filterable', '</el-select>')
  const groups = [...refSelect.matchAll(/<el-option-group v-if="([^"]+)"/g)].map((m) => m[1])
  assert.deepEqual(groups, ['form.ip_acl_mode === \'deny\' && builtinIpLists.length > 0', 'form.ip_acl_mode === \'deny\' && crawlerIpLists.length > 0', 'customIpLists.length > 0'], '分组顺序：内置威胁名单 → 搜索引擎爬虫 → 自定义名单')
  // 内置名单仍只在黑名单模式可引用：模式切走时，爬虫名单引用与威胁名单引用一并剥离。
  const strip = section(src, 'watch\(\(\) => form\.value\.ip_acl_mode', 'const ACL_LIST_LABELS')
  assert.match(strip, /new Set\(\[\.\.\.builtinIpLists\.value, \.\.\.crawlerIpLists\.value\]\.map\(\(l\) => l\.id\)\)/)
  // 判别自检：按 system 布尔一刀切的旧分组必须被同一断言判红。
  assert.doesNotMatch('ipLists.value.filter((l) => l.system)', /isCrawlerList/)
  const zhCommon = zhSecurity.app.security.policies.common
  const enCommon = enSecurity.app.security.policies.common
  assert.equal(zhCommon.groupCrawler, '搜索引擎爬虫')
  assert.equal(enCommon.groupCrawler, 'Search engine crawlers')
  // 「内置威胁名单」分组名不变；爬虫组名不得与它混淆。
  assert.equal(zhCommon.groupBuiltin, '内置威胁名单')
  assert.notEqual(zhCommon.groupCrawler, zhCommon.groupBuiltin)
})

test('选项名称与不可选原因 zh/en 同位成对，且只保留仍在使用的词条', () => {
  const zh = zhDefense.app.security.policies.lazyAddressRefs
  const en = enDefense.app.security.policies.lazyAddressRefs
  assert.deepEqual(Object.keys(zh).sort(), Object.keys(en).sort())
  assert.deepEqual(Object.keys(zh).sort(), ['optionCloudServicesOff', 'optionNotInstalled', 'optionRamDiskMissing', 'optionTier1', 'optionTier2', 'optionUnavailable', 'optionUnlicensed'])
  assert.ok('optionRamDiskMissing' in zh && 'optionRamDiskMissing' in en, '中英词条都须含 optionRamDiskMissing，互不缺漏')
  assert.equal(zh.optionRamDiskMissing, '内存盘未挂载')
  assert.equal(en.optionRamDiskMissing, 'RAM disk not mounted')
  assert.equal(zh.optionCloudServicesOff, '云服务已关闭')
  assert.equal(en.optionCloudServicesOff, 'Cloud services off')
  assert.ok(zh.optionTier1.includes('Lazy 地址库') && en.optionTier1.includes('Lazy address library'))
  assert.ok(zh.optionTier2.includes('二级') && en.optionTier2.includes('tier 2'))
  for (const key of Object.keys(zh) as Array<keyof typeof zh>) {
    assert.ok(String(zh[key]).trim() && String(en[key]).trim(), `${key} 为空`)
    assert.doesNotMatch(String(en[key]), /\p{Script=Han}/u, `en ${key} 含汉字`)
  }
})
