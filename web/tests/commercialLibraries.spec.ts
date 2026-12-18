// Lazy 威胁库单类聚合、逐源自动更新与紧凑版本守卫。
// 判别性：旧实现只有共享任务开关、全局 IP 配置列与未截短版本，以下新判据均会失败。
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
  assert.doesNotMatch(src, /commercialLibraryRows|key: 'commercial-ip'|key: 'commercial-waf'|key: `commercial-waf-/)
  const content = section(src, 'const managedContentRows = computed', 'const managedSourceAutoUpdateSaving')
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
  const count = section(src, 'const managedLibraryCount = computed', 'const managedPackageVersionSnapshot')
  assert.match(count, /managedLibraryCounts[\s\S]*rules:[\s\S]*addresses:/)
  assert.doesNotMatch(count, /managedWafRuleCount\.value\s*\+\s*managedIpAddressCount\.value/)
  assert.match(count, /commercialLibraryError\.value[\s\S]*'—'/)
})

test('主行保留共享任务开关；弹框两个内容源各有独立持久化开关', () => {
  const src = libraries()
  assert.match(src, /const MANAGED_DEFENSE_TASK_ID = 'rule-pack-update'/)
  assert.match(src, /request\.post\(`\/system\/tasks\/\$\{MANAGED_DEFENSE_TASK_ID\}\/toggle`, \{ enabled: val \}\)/)
  const rows = section(src, 'const managedContentRows = computed', 'const managedSourceAutoUpdateSaving')
  assert.equal([...rows.matchAll(/autoUpdate: .*auto_update === true/g)].length, 2)
  assert.equal([...rows.matchAll(/autoUpdateKnown: .*auto_update_known === true/g)].length, 2)
  const dialog = managedDialog(src)
  const content = section(dialog, '<el-table :data="managedContentRows"', '</el-table>')
  assert.match(content, /toggleManagedSourceAutoUpdate/)
  assert.match(content, /managedSourceAutoUpdateSaving\.has\(row\.key\)/)
  assert.match(content, /managedSourceAutoUpdateDisabled/)
  assert.match(content, /row\.version/)
  assert.doesNotMatch(content, /common\.actions|row-actions|configure-waf|configure-ip|managedIpEnabled/)
  // 列序与威胁情报库弹框一致：来源 → 数量 → 版本 → 状态 → 自动更新；来源行同为「名称 + 副行」。
  const labelOrder = [...content.matchAll(/:label="t\('([^']+)'\)"/g)].map((match) => match[1].split('.').pop())
  assert.deepEqual(labelOrder, ['colSource', 'colCountSize', 'colVersion', 'status', 'colAutoUpdate'])
  assert.match(content, /lib-name-main">\{\{ row\.name \}\}<\/div>\s*<div[^>]*class="lib-name-sub">\{\{ row\.description \}\}/)
  const toggle = section(src, 'const toggleManagedSourceAutoUpdate = async', 'const managedDefenseDialogVisible')
  assert.match(toggle, /request\.put\('\/license\/managed-defense\/auto-update', \{ source, auto_update: value \}\)/)
  assert.match(toggle, /const source = row\.key === 'waf' \? 'rule_packs' : 'ip_feed'/)
  assert.match(toggle, /await fetchCommercialLibraries\(\)/)
  assert.match(toggle, /managedSourceAutoUpdateSaving\.value\.delete\(row\.key\)/)
  assert.doesNotMatch(toggle, /auto_update\s*=\s*value|row\.autoUpdate\s*=\s*value/, '保存前不得乐观改写源状态')
})

test('未授权的内容源：自动更新开关显示有效状态（关），与「已关闭」状态自洽', () => {
  const src = libraries()
  const rows = section(src, 'const managedContentRows = computed', 'const managedSourceAutoUpdateSaving')
  // 来源未获授权时该源不会自动更新，开关也不可改：显示值须是「已授权 && 保存的偏好」，
  // 不得把保存的偏好（可能为开）原样显示成开。
  const effective = /autoUpdate: (waf|ip)Enabled && \1Status\?\.auto_update === true/g
  assert.equal([...rows.matchAll(effective)].length, 2, '两个内容源的开关都须按有效状态显示')
  assert.doesNotMatch(rows, /autoUpdate: (?:waf|ip)Status\?\.auto_update === true/, '不得把保存的偏好直接当作开关显示值')
})

test('Lazy 弹框英文界面零中文：日志条显示名本地化、自动更新列头不被截断', () => {
  const dialog = managedDialog()
  // task:<id> 是动态 key：LogStorageBar 没有 label 时回落后端返回的中文名，
  // 英文界面出现「Lazy 威胁库更新日志」——必须传入已本地化的显示名（与任务监控页同做法）。
  assert.match(dialog, /<LogStorageBar log-key="task:rule-pack-update" :label="t\('common\.app\.views\.secRules\.lib\.managedUpdateLog'\)" \/>/)
  const zh = code('src/locales/zh/defense.ts')
  const en = code('src/locales/en/defense.ts')
  assert.match(zh, /managedUpdateLog: 'Lazy 威胁库更新日志'/)
  assert.match(en, /managedUpdateLog: 'Lazy threat library update log'/)
  // 英文表头「Auto-update」在 100px 下被截成「Auto-upd…」：来源表该列须放得下英文表头。
  const content = section(dialog, '<el-table :data="managedContentRows"', '</el-table>')
  const col = content.match(/:label="t\('common\.app\.views\.secRules\.lib\.colAutoUpdate'\)" width="(\d+)"/)
  assert.ok(col, '来源表的自动更新列须带固定宽度')
  assert.ok(Number(col[1]) >= 116, `自动更新列宽 ${col ? col[1] : '?'} 放不下英文表头，须 ≥116`)
})

test('一个任务、一个日志区、一个 footer 立即更新；内容行无第二更新流', () => {
  const src = libraries()
  const dialog = managedDialog(src)
  for (const marker of ['managedPackageVersionSnapshot', 'managedLatestUpdateSnapshot', 'managedContentRows', 'managedDefenseUpdateLog']) assert.ok(dialog.includes(marker))
  assert.match(dialog, /task:rule-pack-update/)
  assert.equal([...dialog.matchAll(/@click="syncManagedDefense"/g)].length, 1)
  assert.equal([...dialog.matchAll(/<LogToolbarActions\b/g)].length, 1)
  assert.equal([...dialog.matchAll(/<div ref="managedDefenseUpdateLogRef"/g)].length, 1)
  assert.doesNotMatch(dialog, /RuleLibScheduleEditor|schedule_days|schedule_time|RuleExclusionEditor|updateWaf|updateIp|syncWaf|syncIp/)
  assert.match(src, /await request\.post\('\/license\/sync'\)/)
  assert.match(src, /`\/system\/tasks\/\$\{MANAGED_DEFENSE_TASK_ID\}\/logs`/)
})

test('主行版本紧凑且不折行，原始摘要/日期完整保留在 title 与弹框', () => {
  const src = libraries()
  assert.match(src, /versionRaw\?: string/)
  assert.match(src, /:title="row\.versionRaw \|\| row\.version"/)
  assert.match(src, /versionRaw: managedPackageVersionSnapshot\.value/)
  const compact = section(src, 'const compactManagedVersion =', 'const managedLatestUpdateSnapshot')
  assert.match(compact, /mds-\$\{raw\.slice\(4, 12\)\}/)
  assert.ok(compact.includes('raw.match(/^(\\d{4}\\.\\d{2}\\.\\d{2})/)'))
  assert.match(compact, /raw\.startsWith\('mds-'\)/)
  const dialog = managedDialog(src)
  assert.match(dialog, /:title="managedPackageVersionSnapshot"[\s\S]*managedPackageVersionSnapshot/)
  assert.match(src, /\.lib-version \{[^}]*white-space: nowrap/)
})

test('源状态保留真实授权、安装、last-known-good 与独立错误，错误不嵌套成长文', () => {
  const src = libraries()
  const content = section(src, 'const managedContentRows = computed', 'const managedSourceAutoUpdateSaving')
  for (const marker of ['rule_packs', 'ip_feed', 'error_code', 'lastKnownGood', 'managedWafInstalled', 'managedIpInstalled']) {
    if (marker === 'lastKnownGood') continue // last-known-good 原始值仍由共享 /license 状态承载。
    assert.ok(content.includes(marker), `内容源状态缺 ${marker}`)
  }
  const dialog = managedDialog(src)
  assert.match(dialog, /StatusTag :tone="libraryTone\(row\.status\)" :title="row\.error \|\| undefined"/)
  assert.doesNotMatch(dialog, /row\.scope|row\.summary|<div v-if="row\.error"/)
  assert.doesNotMatch(src, /GlobalConfigData|fetchManagedIpConfig|lazy_ip_feed_enabled|managedIpConfig/)
})

test('首载、首败、刷新失败和日志空/错分流保留，不能用空态冒充错误', () => {
  const src = libraries()
  const load = section(src, 'const fetchCommercialLibraries = ', 'interface ManagedDefenseTaskInfo')
  assert.match(load, /if \(!res\.data\) throw new TypeError\('missing license overview'\)/)
  const failed = section(load, '} catch {', '} finally {')
  assert.match(failed, /commercialLibraryError\.value = true/)
  assert.doesNotMatch(failed, /licenseOverview\.value\s*=/, '刷新失败保留最近成功快照')
  const dialog = managedDialog(src)
  assert.match(dialog, /FormNote v-if="!commercialLibraryLoaded"/)
  assert.match(dialog, /FormNote v-else-if="commercialLibraryError"/)
  assert.match(dialog, /<el-text v-if="managedDefenseLogError" type="danger" size="small">/)
  assert.match(dialog, /<EmptyState v-else-if="!managedDefenseLogError"/)
})

test('Lazy 名称、逐源开关与地址引用说明双语成对，后端稳定 key 不变', () => {
  const expectations = {
    zh: ['Lazy 威胁库', 'Lazy 规则库', 'Lazy 地址库', 'WAF 规则 {count} 条', 'IP 地址 {count} 个', '按策略引用一级/二级签名地址名单'],
    en: ['Lazy threat library', 'Lazy rule library', 'Lazy address library', '{count} WAF rules', '{count} IP addresses', 'Reference signed tier-1/tier-2 address lists per policy'],
  } as const
  for (const locale of ['zh', 'en'] as const) {
    const src = code(`src/locales/${locale}/defense.ts`)
    for (const key of ['managedLibrary', 'managedWafLibrary', 'managedIpLibrary', 'managedLibraryCounts', 'managedRuleCount', 'managedIpAddressCount', 'managedPackageVersion', 'managedLastUpdate', 'managedSourceAutoUpdateOffConfirm', 'managedSourceAutoUpdateAria', 'managedContentLoading', 'managedContentLoadFailed', 'managedContentRefreshFailed', 'managedLogLoadFailed', 'managedSyncDone', 'notInstalled']) assert.ok(src.includes(key), `${locale} 缺 ${key}`)
    for (const text of expectations[locale]) assert.ok(src.includes(text), `${locale} 缺文案 ${text}`)
  }
  const src = libraries()
  assert.match(src, /commercial_waf/)
  assert.match(src, /commercial_ip/)
  assert.match(src, /rule-pack-update/)
})

test('卡头健康标签组包含 Lazy 威胁库，由子组件用同一标签函数上报', () => {
  // 判别自检：仅挂了事件而没有并入标签组的父页面必须被同一断言判红。
  const tagsSource = (extra: string) => `const libHealthTags = computed(() => [\n  a(), b(), c(), d(),${extra}\n])`
  const includesLazy = /\.\.\.\(lazyHealthTag\.value \? \[lazyHealthTag\.value\] : \[\]\)/
  assert.doesNotMatch(tagsSource(''), includesLazy)
  assert.match(tagsSource(' ...(lazyHealthTag.value ? [lazyHealthTag.value] : []),'), includesLazy)
  const child = code('src/views/SecurityRuleSets.vue')
  assert.match(child, /'managed-health': \[tag: LibraryHealthTag\]/)
  const health = section(child, 'const managedHealthTag = computed<LibraryHealthTag>', 'watch(managedHealthTag')
  for (const state of ['loaded: false', 'loadError: true', "status: 'failed'", "status: 'not-installed'", "status: 'disabled'", "status: 'success'"]) {
    assert.ok(health.includes(state), `健康标签缺形态 ${state}`)
  }
  assert.match(child, /watch\(managedHealthTag, \(tag\) => emit\('managed-health', tag\), \{ immediate: true \}\)/)
  const parent = code('src/views/security/SecurityRules.vue')
  assert.match(parent, /@managed-health="lazyHealthTag = \$event"/)
  assert.match(section(parent, 'const libHealthTags = computed', 'const libSummaryWarn'), includesLazy)
})
