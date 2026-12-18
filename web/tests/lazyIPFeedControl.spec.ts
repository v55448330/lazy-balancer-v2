// Lazy 地址库全局启用守卫（DESIGN_SPEC §27.51 DS-IPG-2/3）。
// 这些判据针对旧的只读版本行必须失败：新组件、真实 /config 写点、同步后安装确认与深链均不存在。
import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, member, section } from './_helpers.ts'
import zhDefense from '../src/locales/zh/defense.ts'
import enDefense from '../src/locales/en/defense.ts'

const control = (): string => code('src/components/security/LazyIPFeedControl.vue')
const policies = (): string => code('src/views/security/SecurityPolicies.vue')
const toggle = (): string => member(control(), 'const onToggle = async')

test('DS-IPG-2 阶段 1 以可写全局控制取代只读的全局生效版本区', () => {
  const page = policies()
  const acl = section(page, 'currentStep === WIZARD_STEP.IP_ACL', 'currentStep === WIZARD_STEP.CC')
  assert.match(acl, /<LazyIPFeedControl/)
  assert.match(acl, /:licensed="rulePackCloudFeedLicensed"/)
  assert.match(acl, /:feed="rulePackIpFeed"/)
  assert.match(acl, /:read-only="isReadOnly"/)
  assert.match(acl, /@saved="loadRulePackCatalog"/)
  assert.match(acl, /@feed-refreshed="onLazyIPFeedRefreshed"/)
  assert.doesNotMatch(acl, /cloudFeedLine|cloudFeedGlobalLabel|cloudFeedScopeLine/, '旧只读状态区不得与新控件并存')

  const src = control()
  for (const tag of ['DialogSectionHeader', 'FormRow', 'FormNote', 'StatusTag', 'el-switch']) {
    assert.match(src, new RegExp(`<${tag}\\b`), `缺少标准控件 ${tag}`)
  }
  assert.match(src, /data-testid="managed-ip-feed-status"/)
  assert.match(src, /:model-value="configEnabled"/)
  assert.doesNotMatch(src, /<el-switch[^>]*v-model=/, '保存前不得乐观改写显示值')
})

test('DS-IPG-2 开关只写全局布尔字段；关闭绝不触发同步且保留内容', () => {
  const body = toggle()
  assert.match(body, /request\.put\('\/config', \{ lazy_ip_feed_enabled: desired \}\)/)
  assert.equal((body.match(/request\.put\('/g) ?? []).length, 1)
  assert.match(body, /if \(desired && !feedInstalled\(currentFeed\.value\)\)/, '只有开启且无内容时才进入同步分支')
  assert.match(body, /localError\.value = 'save'[\s\S]*await loadConfig\(\)/, '写失败后回读真实配置')
  assert.doesNotMatch(body, /configEnabled\.value\s*=\s*desired/, '不得在 PUT 前乐观改态')

  const putAt = body.indexOf("request.put('/config'")
  const reloadAt = body.indexOf('await loadConfig()', putAt)
  const savedAt = body.indexOf("emit('saved')", putAt)
  assert.ok(putAt >= 0 && reloadAt > putAt && savedAt > reloadAt, 'PUT 后先重读 /config，再通知父级刷新授权快照')
  assert.match(control(), /lazyIpFeed\.disabledToast/, '关闭提示必须说明已安装内容保留')
})

test('DS-IPG-2 无内容开启：共享同步一次，重取 license，确认版本和时间后才允许 PUT', () => {
  const body = toggle()
  const syncAt = body.indexOf("request.post('/license/sync')")
  const reloadAt = body.indexOf("request.get<APIResponse<LicenseOverview>>('/license'")
  const confirmAt = body.indexOf('if (!feedInstalled(refreshedFeed))')
  const putAt = body.indexOf("request.put('/config'")
  assert.ok(syncAt >= 0, '缺共享同步入口')
  assert.equal((body.match(/request\.post\('\/license\/sync'\)/g) ?? []).length, 1)
  assert.ok(syncAt < reloadAt && reloadAt < confirmAt && confirmAt < putAt, '同步 → 重读 → 安装确认 → PUT 顺序不可变')
  assert.match(body, /if \(!feedInstalled\(refreshedFeed\)\) \{\s*localError\.value = 'syncUnconfirmed'\s*return\s*\}/, '部分同步响应本身不是安装凭据；无确认内容必须 return')
  assert.match(body, /emit\('feed-refreshed', refreshedFeed\)/, '同步后的真实 feed 立即回写父级')
  assert.match(control(), /const feedInstalled = \(feed: IPFeedState \| null\): feed is IPFeedState => Boolean\(feed\?\.version && feed\?\.synced_at\)/)
})

test('DS-IPG-2 只读、未授权、加载中与配置读取失败均双重拦截', () => {
  const disabled = section(control(), 'const switchDisabled = computed', 'const loadConfig = async')
  for (const term of ['props.readOnly', 'saving.value', 'configLoading.value', 'configLoadFailed.value', '!props.licensed']) {
    assert.ok(disabled.includes(term), `switchDisabled 缺 ${term}`)
  }
  assert.match(toggle(), /if \(switchDisabled\.value \|\| desired === configEnabled\.value\) return/)

  const load = member(control(), 'const loadConfig = async')
  assert.match(load, /request\.get<APIResponse<GlobalConfigData>>\('\/config'\)/)
  assert.match(load, /typeof value === 'boolean'/, '只在字段缺失/非布尔时回落')
  assert.match(load, /: false/, '新安装缺字段显式回落 false')
  assert.match(load, /catch \{\s*configLoadFailed\.value = true\s*return false\s*\}/)
  assert.match(control(), /localError\.value = 'load'/, '配置读取失败必须有本地说明，不能伪装成禁用')
})

test('DS-IPG-2 三态与真实版本/分级条数来自 feed，不显示第二份版本', () => {
  const src = control()
  const status = member(src, 'const statusText = computed')
  for (const key of ['notInstalled', 'disabled', 'enabled', 'unknown', 'unlicensed']) {
    assert.match(status, new RegExp(`lazyIpFeed\\.${key}`), `状态缺 ${key}`)
  }
  const version = member(src, 'const feedVersionLine = computed')
  assert.match(version, /common\.cloudFeedLine/)
  for (const field of ['feed.version', 'feed.tier1_count', 'feed.tier2_count']) assert.ok(version.includes(field), `版本行缺 ${field}`)
  assert.equal((policies().match(/common\.cloudFeedLine/g) ?? []).length, 0, '父级不得再渲染重复版本行')
})

test('DS-IPG-2 中英文词条同键同位，覆盖作用域、豁免与关闭保留语义', () => {
  const zh = zhDefense.app.security.policies.lazyIpFeed
  const en = enDefense.app.security.policies.lazyIpFeed
  assert.deepEqual(Object.keys(zh).sort(), Object.keys(en).sort())
  for (const [key, value] of Object.entries(zh)) {
    assert.ok(value.trim(), `zh ${key} 为空`)
    assert.ok(en[key as keyof typeof en].trim(), `en ${key} 为空`)
  }
  assert.ok(zh.scopeNote.includes('阶段 0') && zh.scopeNote.includes('allow') && zh.scopeNote.includes('所有 HTTP 规则'))
  assert.ok(zh.scopeNote.includes('不删除'))
  assert.ok(en.scopeNote.includes('Stage-0') && en.scopeNote.includes('allow') && en.scopeNote.includes('every HTTP rule'))
  assert.ok(en.disabledToast.includes('remains installed'))
})

test('DS-IPG-3 ip-feed=1 在数据与授权加载后直达首个阶段 1 策略的 IP ACL 步', () => {
  const page = policies()
  const open = member(page, 'async function openPolicyStageConfiguration')
  assert.match(open, /policyTypeOf\(p\) === type/)
  assert.match(open, /candidates\.find\(p => p\.enabled\) \?\? candidates\[0\]/, '优先启用策略')
  assert.match(open, /createPolicyType\.value = type/, '无目标阶段策略时进入同类型新建')
  const openAt = open.indexOf('await openDialog(')
  const stepAt = open.indexOf('currentStep.value = step')
  assert.ok(openAt >= 0 && stepAt > openAt, '必须先完成打开再跳步')
  const openFeed = member(page, 'async function openLazyIPFeedConfiguration')
  assert.match(openFeed, /openPolicyStageConfiguration\('stage1', WIZARD_STEP\.IP_ACL\)/)
  assert.match(page, /defineExpose\(\{ openLazyIPFeedConfiguration \}\)/)

  const mounted = member(page, 'onMounted(async')
  assert.match(mounted, /query\.get\(DEEP_LINK_PARAMS\.policyIpFeed\) === '1'/)
  assert.match(mounted, /query\.has\(DEEP_LINK_PARAMS\.policyIpFeed\)/, '读取后消费参数，包括非法值')
  const licenseAt = mounted.indexOf('await loadRulePackCatalog()')
  const openFeedAt = mounted.indexOf('await openLazyIPFeedConfiguration()')
  assert.ok(licenseAt >= 0 && openFeedAt > licenseAt, '深链必须等待 license/feed 快照')
})

test('DS-IPG-3 pack-exclusions=1 复用同一阶段选择器直达 WAF 规则与排除编辑器', () => {
  const mounted = member(policies(), 'onMounted(async')
  assert.match(mounted, /query\.get\(DEEP_LINK_PARAMS\.policyWafExclusions\) === '1'/)
  assert.match(mounted, /query\.has\(DEEP_LINK_PARAMS\.policyWafExclusions\)/)
  assert.match(mounted, /openPolicyStageConfiguration\('stage3', WIZARD_STEP\.WAF_RULES\)/)
  const licenseAt = mounted.indexOf('await loadRulePackCatalog()')
  const openWafAt = mounted.indexOf("await openPolicyStageConfiguration('stage3'")
  assert.ok(licenseAt >= 0 && openWafAt > licenseAt, 'WAF 深链同样等待规则包目录')
})
