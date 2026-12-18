// Lazy 威胁库单类聚合（DESIGN_SPEC §27.50 DS-LIB-4…6）。
// 宿主 SecurityRules 负责社区库与深链；SecurityRuleSets 负责唯一商业行和共享更新弹框。
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { code, section } from './_helpers.ts'

const libraries = (): string => code('src/views/SecurityRuleSets.vue')
const managedDialog = (src = libraries()): string => section(src, '<el-dialog\n  v-model="managedDefenseDialogVisible"', '</el-dialog>')

test('commercial_waf 与 commercial_ip 只合成一个 Lazy 威胁库行，子项名称稳定', () => {
  const src = libraries()
  const rows = section(src, 'const commercialLibraryRow = computed', 'const libRows = computed')
  assert.match(rows, /key: COMMERCIAL_LIBRARY_KEY/)
  assert.match(rows, /name: t\('common\.app\.views\.secRules\.lib\.managedLibrary'\)/)
  assert.match(rows, /commercial: true/)
  assert.match(src, /const COMMERCIAL_LIBRARY_KEY = 'commercial-lazy'/)
  assert.match(src, /const libRows = computed[\s\S]*\.\.\.props\.rows[\s\S]*commercialLibraryRow\.value/)
  assert.doesNotMatch(src, /commercialLibraryRows|key: 'commercial-ip'|key: 'commercial-waf'|key: `commercial-waf-/, '不得再按 IP 或逐规则包生成库行')

  const content = section(src, 'const managedContentRows = computed', 'const managedDefenseErrorLabel')
  assert.match(content, /key: 'waf'[\s\S]*managedWafLibrary/)
  assert.match(content, /key: 'ip'[\s\S]*managedIpLibrary/)
  assert.match(src, /licenseFeatureEnabled\(overview, 'commercial_waf'\)/)
  assert.match(src, /licenseFeatureEnabled\(overview, 'commercial_ip'\)/)
})

test('主行分别展示 WAF 规则与 IP 地址计数，绝不求和不同实体', () => {
  const src = libraries()
  const waf = section(src, 'const managedWafRuleCount = computed', 'const managedIpAddressCount = computed')
  assert.match(waf, /reduce\(\(total, pack\) => total \+ pack\.rule_count, 0\)/)
  const ip = section(src, 'const managedIpAddressCount = computed', 'const managedLibraryCount = computed')
  assert.match(ip, /tier1_count[\s\S]*tier2_count/)
  const count = section(src, 'const managedLibraryCount = computed', 'const managedLatestUpdate = computed')
  assert.match(count, /managedLibraryCounts[\s\S]*rules:[\s\S]*addresses:/)
  assert.doesNotMatch(count, /managedWafRuleCount\.value\s*\+\s*managedIpAddressCount\.value|rules\s*\+\s*addresses/)
  assert.match(count, /commercialLibraryError\.value[\s\S]*'—'/, '读取失败时计数未知，不得显示伪造的零或未安装')
})

test('唯一商业行读写同一个 rule-pack-update，状态未知时不伪造开关', () => {
  const src = libraries()
  assert.match(src, /const MANAGED_DEFENSE_TASK_ID = 'rule-pack-update'/)
  assert.match(src, /task\.id === MANAGED_DEFENSE_TASK_ID/)
  assert.match(src, /managedDefenseTaskLoaded\.value && !managedDefenseTaskError\.value && managedDefenseTask\.value !== null/)
  const rows = section(src, 'const commercialLibraryRow = computed', 'const libRows = computed')
  assert.equal([...rows.matchAll(/autoUpdate: managedDefenseTask\.value\?\.loop_on === true/g)].length, 1)
  assert.equal([...rows.matchAll(/autoUpdateKnown: managedDefenseTaskKnown\.value/g)].length, 1)
  assert.equal([...rows.matchAll(/nextUpdate: managedDefenseNextUpdate\.value/g)].length, 1)
  assert.match(src, /request\.post\(`\/system\/tasks\/\$\{MANAGED_DEFENSE_TASK_ID\}\/toggle`, \{ enabled: val \}\)/)
  assert.match(src, /const previous = managedDefenseTask\.value\.loop_on === true/)
  assert.match(src, /managedDefenseTask\.value\.loop_on = previous/, '失败必须回滚共享任务显示态')
  assert.match(src, /isReadOnly\.value \|\| isSlaveNode\.value \|\| !isAdmin\.value/)
  assert.doesNotMatch(src, /autoUpdate: false, autoUpdateKnown: false/)
})

test('更新弹框只有一个包版本、共享更新动作与日志区，内容行无第二更新流', () => {
  const src = libraries()
  const dialog = managedDialog(src)
  for (const marker of ['managedPackageVersion', 'managedLatestUpdate', 'managedDefenseTaskControlDisabled', 'managedContentRows', 'managedDefenseUpdateLog']) {
    assert.ok(dialog.includes(marker), `共享弹框缺 ${marker}`)
  }
  assert.match(dialog, /managed_defense\?\.policy_version|managedPackageVersion/)
  assert.match(dialog, /task:rule-pack-update/)
  assert.match(dialog, /@click="syncManagedDefense"/)
  assert.equal([...dialog.matchAll(/@click="syncManagedDefense"/g)].length, 1, '只能有一个共享立即更新动作')
  assert.equal([...dialog.matchAll(/<LogToolbarActions\b/g)].length, 1)
  assert.equal([...dialog.matchAll(/<div ref="managedDefenseUpdateLogRef"/g)].length, 1)
  assert.doesNotMatch(dialog, /RuleLibScheduleEditor|schedule_days|schedule_time|rulePackExclusions|RuleExclusionEditor/)
  assert.doesNotMatch(dialog, /content\.(?:update|sync)|updateWaf|updateIp|syncWaf|syncIp/)
  assert.match(src, /await request\.post\('\/license\/sync'\)/)
  assert.match(src, /`\/system\/tasks\/\$\{MANAGED_DEFENSE_TASK_ID\}\/logs`/)
})

test('WAF 排除与 IP 配置都是内容动作；旧策略使用入口彻底移除', () => {
  const src = libraries()
  const dialog = managedDialog(src)
  const content = section(dialog, '<el-table :data="managedContentRows"', '</el-table>')
  assert.match(content, /row\.key === 'waf'[\s\S]*configure-waf-exclusions/)
  assert.match(content, /row\.key === 'ip'[\s\S]*configure-ip-feed/)
  assert.match(content, /managedIpEnabledLabel/)
  assert.doesNotMatch(content, /<el-switch|<RuleExclusionEditor|openLibUsage|managedIpUsage|policyUsage/)
  assert.doesNotMatch(src, /openLibUsage|managedIpUsage|policyUsage/, '两个旧使用/生效入口及词条消费必须删除')
  assert.match(src, /emit\('configure-waf-exclusions'\)/)
  assert.match(src, /emit\('configure-ip-feed'\)/)
  const enabled = section(src, 'const managedIpEnabled = computed', 'const managedContentRows = computed')
  assert.match(enabled, /managedIpConfigLoaded\.value[\s\S]*managedIpConfigError\.value[\s\S]*managedIpConfigEnabled\.value/)
  assert.match(enabled, /managedIpUnknown/)
  assert.doesNotMatch(enabled, /licenseFeatureEnabled|ip_feed\?\.enabled|ip_feed\.enabled|opt_in|legacy/)
  assert.match(content, /:disabled="!managedIpConfigLoaded \|\| managedIpConfigError"/)
  const load = section(src, 'const fetchManagedIpConfig = ', 'const managedIpEnabled = computed')
  assert.match(load, /request\.get<APIResponse<GlobalConfigData>>\('\/config'/)
  assert.match(load, /res\.data\?\.lazy_ip_feed_enabled/)
  assert.match(load, /typeof value !== 'boolean'/, '缺字段不得被伪造为关闭')
  assert.match(src, /onManagedDefenseDialogOpened[\s\S]*fetchManagedIpConfig\(\)/)
  assert.match(src, /onVisible:[\s\S]*managedDefenseDialogVisible\.value[\s\S]*fetchManagedIpConfig\(\)/)
  const contentRows = section(src, 'const managedContentRows = computed', 'const managedDefenseErrorLabel')
  assert.match(contentRows, /licenseFeatureEnabled\(overview, 'commercial_ip'\)/, '授权态保留独立的真实 feature_catalog 来源')
  assert.match(contentRows, /managedIpInstalled\.value/, '安装态独立于运行开关')
})

test('抽取后的库图标颜色归 SecurityRuleSets，父页只保留弹框头深色选择器', () => {
  const child = libraries()
  const parent = code('src/views/security/SecurityRules.vue')
  for (const name of ['crs', 'ip', 'threat', 'crawler']) {
    assert.match(child, new RegExp(`^\\.lib-icon--${name} `, 'm'), `子组件缺 ${name} 图标颜色`)
    assert.doesNotMatch(parent, new RegExp(`^\\.lib-icon--${name} `, 'm'), `父页仍残留 ${name} 普通 scoped 选择器`)
    assert.match(parent, new RegExp(`:deep\\(\\.dh-icon\\.lib-icon--${name}\\)`), `父页弹框头 ${name} 颜色不得误删`)
  }
})

test('首载、首败、刷新失败和日志空/错分流保留，不能用空态冒充错误', () => {
  const src = libraries()
  const load = section(src, 'const fetchCommercialLibraries = ', 'interface ManagedDefenseTaskInfo')
  assert.match(load, /if \(!res\.data\) throw new TypeError\('missing license overview'\)/)
  const failed = section(load, '} catch {', '} finally {')
  assert.match(failed, /commercialLibraryError\.value = true/)
  assert.doesNotMatch(failed, /licenseOverview\.value\s*=/, '刷新失败保留最近成功快照')

  const dialog = managedDialog(src)
  assert.match(dialog, /FormNote v-if="!commercialLibraryLoaded"[^>]*>[\s\S]*managedContentLoading/)
  assert.match(dialog, /FormNote v-else-if="commercialLibraryError"[^>]*:tone="licenseOverview \? 'warning' : 'error'"/)
  assert.match(dialog, /licenseOverview \? 'common\.app\.views\.secRules\.lib\.managedContentRefreshFailed' : 'common\.app\.views\.secRules\.lib\.managedContentLoadFailed'/)
  assert.match(dialog, /<div v-if="licenseOverview" class="dialog-panel dialog-panel--flush">/)
  assert.match(dialog, /<el-text v-if="managedDefenseLogError" type="danger" size="small">/)
  assert.match(dialog, /<pre v-if="managedDefenseUpdateLog" class="update-log-content">/)
  assert.match(dialog, /<EmptyState v-else-if="!managedDefenseLogError" :description="t\('common\.app\.views\.secRules\.updateDialogs\.emptyUpdateLog'\)"/)
  assert.doesNotMatch(dialog, /<EmptyState v-else :description="t\('common\.app\.views\.secRules\.updateDialogs\.emptyUpdateLog'\)"/)
})

test('SecurityRules 只挂载一次共享组件并删除旧商业更新实现', () => {
  const src = code('src/views/security/SecurityRules.vue')
  assert.equal([...src.matchAll(/<SecurityRuleSets\b/g)].length, 1)
  const mount = section(src, '<SecurityRuleSets', '/>')
  assert.match(mount, /:rows="libRows"/)
  assert.match(mount, /:auto-update-saving="autoUpdateSaving"/)
  assert.match(mount, /@open-update="openLibDialog"/)
  assert.match(mount, /@toggle-auto-update="toggleLibAutoUpdate"/)
  assert.match(mount, /@configure-waf-exclusions="openManagedWafExclusions"/)
  assert.match(mount, /@configure-ip-feed="openManagedIpFeed"/)
  assert.doesNotMatch(src, /managedDefenseDialogVisible|commercialLibraryRows|fetchCommercialLibraries|fetchManagedDefenseTask|syncManagedDefense|managedDefenseLogs|MANAGED_DEFENSE_TASK_ID/, '旧任务、弹框、同步与逐包行必须全部退役')
  const rows = section(src, 'const libRows = computed<LibRow[]>', 'const ipLibraryLibRow')
  assert.doesNotMatch(rows, /commercial|managedDefense/)
  assert.match(src, /pageUrl\('security-policies', \{ \[DEEP_LINK_PARAMS\.policyWafExclusions\]: 1 \}\)/)
  assert.match(src, /pageUrl\('security-policies', \{ \[DEEP_LINK_PARAMS\.policyIpFeed\]: 1 \}\)/)
  const links = code('src/utils/deepLink.ts')
  assert.match(links, /policyWafExclusions: 'pack-exclusions'/)
  assert.match(links, /policyIpFeed: 'ip-feed'/)
})

test('Lazy 父子名称、分类计数与配置动作双语成对，后端稳定 key 不变', () => {
  const expectations = {
    zh: ['Lazy 威胁库', 'Lazy 规则库', 'Lazy 地址库', 'WAF 规则 {count} 条', 'IP 地址 {count} 个', '排除规则', '配置 IP 访问控制'],
    en: ['Lazy threat library', 'Lazy rule library', 'Lazy address library', '{count} WAF rules', '{count} IP addresses', 'Exclusion rules', 'Configure IP ACL'],
  } as const
  for (const locale of ['zh', 'en'] as const) {
    const src = code(`src/locales/${locale}/defense.ts`)
    for (const key of ['managedLibrary', 'managedWafLibrary', 'managedIpLibrary', 'managedLibraryCounts', 'managedRuleCount', 'managedIpAddressCount', 'managedPackageVersion', 'managedLastUpdate', 'managedExclusions', 'managedConfigureIp', 'managedIpEnabled', 'managedIpDisabled', 'managedIpUnknown', 'managedContentLoading', 'managedContentLoadFailed', 'managedContentRefreshFailed', 'managedLogLoadFailed', 'managedSyncDone', 'notInstalled']) {
      assert.ok(src.includes(key), `${locale} 缺 ${key}`)
    }
    for (const text of expectations[locale]) assert.ok(src.includes(text), `${locale} 缺文案 ${text}`)
    assert.doesNotMatch(src, /managedIpUsage|policyUsage/)
  }
  const src = libraries()
  assert.match(src, /commercial_waf/)
  assert.match(src, /commercial_ip/)
  assert.match(src, /rule-pack-update/)
})

test('§27.50 条款与守卫成对存在', () => {
  const spec = code('DESIGN_SPEC.md')
  for (const id of ['DS-LIB-4', 'DS-LIB-5', 'DS-LIB-6']) assert.ok(spec.includes(id), `设计规范缺 ${id}`)
})
