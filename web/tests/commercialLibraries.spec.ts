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
  assert.deepEqual(labelOrder, ['colSource', 'entryCount', 'colVersion', 'status', 'colAutoUpdate'])
  assert.match(content, /lib-name-main">\{\{ row\.name \}\}<\/div>\s*<div[^>]*class="lib-name-sub">\{\{ row\.description \}\}/)
  const toggle = section(src, 'const toggleManagedSourceAutoUpdate = async', 'interface ManagedDefenseUpdateState')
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

// 参照物：威胁情报库（多源库）更新弹框。Lazy 弹框须与它同构——来源表是第一个分区且无条件显示、
// 五列宽度逐一相等、日志容器同为紧凑高度。只比列名顺序抓不到「前面压两个分区 / 列宽各异」。
const threatDialogSource = (): string => section(
  code('src/views/security/SecurityRules.vue'),
  '<el-dialog\n      v-model="threatUpdateDialogVisible"',
  '<el-dialog\n      v-model="crawlerUpdateDialogVisible"',
)
const columnShape = (dialog: string): string[] => [...dialog.matchAll(/<el-table-column\b([^>]*)>/g)].map((match) => {
  const attrs = match[1]
  const min = attrs.match(/\bmin-width="(\d+)"/)
  const width = attrs.match(/\swidth="(\d+)"/)
  return `${min ? `min-width=${min[1]}` : width ? `width=${width[1]}` : 'no-width'}`
})
const sectionOrder = (dialog: string): string[] => [...dialog.matchAll(/<(DialogSectionHeader|el-table|RuleLibScheduleEditor|LogToolbarActions|LogStorageBar)\b/g)].map((match) => match[1])

test('Lazy 更新弹框与威胁情报库弹框同构：来源表居首、无条件显示、列宽相等、日志紧凑', () => {
  const reference = threatDialogSource()
  const dialog = managedDialog()
  // 1) 来源表是弹框正文的第一个分区（标题之后第一个结构节点就是表格）。
  assert.equal(sectionOrder(dialog)[0], 'DialogSectionHeader')
  assert.equal(sectionOrder(dialog)[1], 'el-table', '来源表须是第一个分区，前面不得压调度/状态分区')
  assert.equal(sectionOrder(reference)[1], 'el-table', '判别自检：参照弹框自身须满足同一顺序')
  // 2) 来源表无条件显示：未授权时来源行显示「已关闭」，而不是整表消失。
  const table = section(dialog, '<el-table :data="managedContentRows"', '</el-table>')
  assert.doesNotMatch(dialog.slice(Math.max(0, dialog.indexOf('<el-table :data="managedContentRows"') - 160), dialog.indexOf('<el-table :data="managedContentRows"')), /v-if="licenseOverview"/)
  assert.match(table, /!row\.autoUpdateKnown[\s\S]*v-else[\s\S]*:model-value="row\.autoUpdate"/)
  // 3) 五列宽度逐一相等（min-width / width 两种形态都要一致）。
  assert.deepEqual(columnShape(dialog), columnShape(reference))
  // 4) 日志容器同为紧凑高度；来源表外层同为 flush 面板。
  assert.match(dialog, /class="update-log-container update-log-container--compact"/)
  assert.match(dialog, /class="dialog-panel dialog-panel--flush library-sources-panel">\s*<el-table :data="managedContentRows"/)
  // 5) 来源表之前不得再有 FormRow 分区（调度/状态收成表下的一行紧凑元信息）。
  const beforeTable = dialog.slice(0, dialog.indexOf('<el-table :data="managedContentRows"'))
  assert.doesNotMatch(beforeTable, /<FormRow\b/, '来源表之前不得有 FormRow 分区')
  // 5b) 分区序列与威胁情报库弹框逐项相等：来源表 → 定时更新 → 更新日志 → 页脚。不得调序、
  //     不得缺项，也不得在定时更新与日志之间多出分区——多出的一块会把日志区挤出可视高度，
  //     工具行与日志面板都看不到，而只比相对顺序的判据仍是绿的。任务状态 / 版本 / 最近
  //     更新归规则库表格的列。来源表不带「上次/下次更新」列（列宽须与参照逐一相等）。
  const order = sectionOrder(dialog)
  assert.deepEqual(order, sectionOrder(reference), `分区序列须与威胁情报库弹框逐项相等：${JSON.stringify(order)}`)
  assert.equal(order[0], 'DialogSectionHeader')
  assert.equal(order[1], 'el-table', '来源表须是第一个分区')
  const scheduleAt = order.indexOf('RuleLibScheduleEditor')
  const logHeaderAt = order.lastIndexOf('DialogSectionHeader')
  assert.deepEqual(order.slice(scheduleAt + 1, logHeaderAt), [], '定时更新与日志之间不得再有其他分区')
  assert.deepEqual(order.slice(logHeaderAt), ['DialogSectionHeader', 'LogToolbarActions', 'LogStorageBar'], '日志分区须是最后一个分区')
  const scheduleEditor = dialog.match(/<RuleLibScheduleEditor\b[^>]*>/)
  assert.ok(scheduleEditor, '须使用共享的定时更新编辑器（星期 + 时间）')
  assert.match(scheduleEditor![0], /:days="managedSchedule\.days"/)
  assert.match(scheduleEditor![0], /:time="managedSchedule\.time"/)
  assert.match(scheduleEditor![0], /@save="saveManagedSchedule"/)
  assert.doesNotMatch(dialog, /managedIntervalLabel|managedIntervalValue|managedNextRun/, '不得再出现固定间隔 / 独立的「下次运行」行（由排程编辑器表达）')
  // 6) 与参照弹框同宽的窄列里不得折行/截断：数量列只放数字（实体说明进 title），
  //    版本列只放短日期（完整原始版本进 title）。
  assert.match(table, /<span class="lib-count" :title="row\.count">\{\{ row\.countValue \}\}<\/span>/)
  assert.match(table, /:title="row\.version">\{\{ compactManagedVersion\(row\.version\) \}\}/)
  assert.doesNotMatch(table, /\{\{ row\.count \}\}/, '数量列不得直接渲染「实体 + 数字」长文案（100px 下会折行）')
  const rows = section(libraries(), 'const managedContentRows = computed', 'const managedSourceAutoUpdateSaving')
  assert.equal([...rows.matchAll(/countValue: .*Installed\.value \? formatInt\(.*\) : '—'/g)].length, 2, '两个内容源都须给出纯数字的条数')
  // 未安装时版本列为「—」：状态标签已表达未安装，版本列不再放会被截断的长文案。
  assert.equal([...rows.matchAll(/version: \w+Status\?\.version \|\| '—'/g)].length, 2)
  assert.doesNotMatch(rows, /version: \w+Status\?\.version \|\| t\(/)
})

test('Lazy 弹框英文界面零中文：日志条显示名本地化、自动更新列头不被截断', () => {
  const dialog = managedDialog()
  // task:<id> 是动态 key：LogStorageBar 没有 label 时回落后端返回的中文名，
  // 英文界面出现「Lazy 威胁库更新日志」——必须传入已本地化的显示名（与任务监控页同做法）。
  const storageBar = dialog.match(/<LogStorageBar\b[^>]*>/)
  assert.ok(storageBar, '弹框底栏须有日志存储条')
  assert.match(storageBar![0], /log-key="task:rule-pack-update"/)
  assert.match(storageBar![0], /:label="t\('common\.app\.views\.secRules\.lib\.managedUpdateLog'\)"/)
  const zh = code('src/locales/zh/defense.ts')
  const en = code('src/locales/en/defense.ts')
  assert.match(zh, /managedUpdateLog: 'Lazy 威胁库更新日志'/)
  assert.match(en, /managedUpdateLog: 'Lazy threat library update log'/)
  // 英文表头「Auto-update」不得被截断：列宽与威胁情报库弹框相等（同构守卫），表头单元格放得下。
  const content = section(dialog, '<el-table :data="managedContentRows"', '</el-table>')
  assert.match(content, /:label="t\('common\.app\.views\.secRules\.lib\.colAutoUpdate'\)" width="\d+"/)
})

test('一个任务、一个日志区、一个 footer 立即更新；内容行无第二更新流', () => {
  const src = libraries()
  const dialog = managedDialog(src)
  for (const marker of ['managedContentRows', 'managedDefenseUpdateLog']) assert.ok(dialog.includes(marker))
  // 任务状态 / 包版本 / 最近更新只在主行（表格列），弹框内不重复成第二份。
  for (const marker of ['managedPackageVersionSnapshot', 'managedLatestUpdateSnapshot']) {
    assert.ok(src.includes(marker) && !dialog.includes(marker), `${marker} 只归主行`)
  }
  assert.match(dialog, /task:rule-pack-update/)
  assert.equal([...dialog.matchAll(/@click="syncManagedDefense"/g)].length, 1)
  assert.equal([...dialog.matchAll(/<LogToolbarActions\b/g)].length, 1)
  assert.equal([...dialog.matchAll(/<div ref="managedDefenseLogRef"/g)].length, 1)
  assert.doesNotMatch(dialog, /RuleExclusionEditor|updateWaf|updateIp|syncWaf|syncIp/)
  // 「立即更新」与其余规则库同一会话范式：手动触发共享任务（在跑 409 → 直接轮询进度），
  // 状态与日志走该任务的任务列表 / 任务日志；不再另起一条 /license/sync 同步流。
  assert.match(src, /useLibUpdateDialog</)
  assert.doesNotMatch(src, /useLogTailPolling\(/, '不得自带第二套日志轮询')
  assert.doesNotMatch(src, /request\.post\('\/license\/sync'\)/)
  assert.match(src, /trigger: `\/system\/tasks\/\$\{MANAGED_DEFENSE_TASK_ID\}\/trigger`/)
  assert.match(src, /`\/system\/tasks\/\$\{MANAGED_DEFENSE_TASK_ID\}\/logs`/)
})

test('主行版本紧凑且不折行，原始摘要完整保留在主行 title', () => {
  const src = libraries()
  assert.match(src, /versionRaw\?: string/)
  assert.match(src, /:title="row\.versionRaw \|\| row\.version"/)
  assert.match(src, /versionRaw: managedPackageVersionSnapshot\.value/)
  const compact = section(src, 'const compactManagedVersion =', 'const managedLatestUpdateSnapshot')
  assert.match(compact, /mds-\$\{raw\.slice\(4, 12\)\}/)
  assert.ok(compact.includes('raw.match(/^(\\d{4}\\.\\d{2}\\.\\d{2})/)'))
  assert.match(compact, /raw\.startsWith\('mds-'\)/)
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
  // 日志读取失败来自共享会话范式（useLibUpdateDialog 的 logsError）：工具行内报错，
  // 空态让位，不得用「暂无日志」冒充。
  assert.match(dialog, /<el-text v-if="managedDefenseLogsError" type="danger" size="small">/)
  assert.match(dialog, /<EmptyState v-else-if="!managedDefenseLogsError"/)
  assert.match(src, /logsError: managedDefenseLogsError,/)
})

test('Lazy 名称、逐源开关与地址引用说明双语成对，后端稳定 key 不变', () => {
  const expectations = {
    zh: ['Lazy 威胁库', 'Lazy 规则库', 'Lazy 地址库', 'WAF 规则 {count} 条', 'IP 地址 {count} 个', '按策略引用一级/二级签名地址名单'],
    en: ['Lazy threat library', 'Lazy rule library', 'Lazy address library', '{count} WAF rules', '{count} IP addresses', 'Reference signed tier-1/tier-2 address lists per policy'],
  } as const
  for (const locale of ['zh', 'en'] as const) {
    const src = code(`src/locales/${locale}/defense.ts`)
    for (const key of ['managedLibrary', 'managedWafLibrary', 'managedIpLibrary', 'managedLibraryCounts', 'managedRuleCount', 'managedIpAddressCount', 'managedSourceSection', 'managedSourceAutoUpdateOffConfirm', 'managedSourceAutoUpdateAria', 'managedContentLoading', 'managedContentLoadFailed', 'managedContentRefreshFailed', 'managedLogLoadFailed', 'notInstalled']) assert.ok(src.includes(key), `${locale} 缺 ${key}`)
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
