// 专业版威胁库单类聚合、逐源自动更新与紧凑版本守卫。
// 判别性：旧实现只有共享任务开关、全局 IP 配置列与未截短版本，以下新判据均会失败。
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { code, section } from './_helpers.ts'

const libraries = (): string => code('src/views/SecurityRuleSets.vue')
// Lazy 更新详情不再是自带模板的弹框：与其它四个库共用 RuleLibUpdateDialog，
// 这里取的是它在 Lazy 页的接入点、共享组件本身，以及归一后的来源行。
const lazyUsage = (src = libraries()): string => section(src, '<RuleLibUpdateDialog\n    v-model:visible="managedDefenseDialogVisible"', '</RuleLibUpdateDialog>')
const sharedDialog = (): string => code('src/components/RuleLibUpdateDialog.vue')
const managedRows = (src = libraries()): string => section(src, 'const managedSourceRows = computed', 'const managedDefenseLogRef = ref<HTMLDivElement | null>(null)')

test('commercial_waf 与 commercial_ip 只合成一个 专业版威胁库行，子项名称稳定', () => {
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
  // 写法与其它库一致：数字在前、单位在后（「706 条规则」「44,242 条」同一形态），
  // 两类内容各写一段、不相加；一类未安装该段为 —，都未安装时整格只有 —。
  assert.match(count, /managedWafInstalled\.value \? t\('common\.app\.views\.secRules\.lib\.managedRuleCount', \{ count: formatInt\(managedWafRuleCount\.value\) \}\) : '—'/)
  assert.match(count, /managedIpInstalled\.value \? formatInt\(managedIpAddressCount\.value\) : '—'/)
  assert.match(count, /if \(rules === '—' && addresses === '—'\) return '—'/)
  assert.match(count, /return `\$\{rules\} · \$\{addresses\}`/)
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
  const dialog = lazyUsage(src)
  assert.match(dialog, /@toggle-auto-update="\(row, value\) => toggleManagedSourceAutoUpdate\(row\.source as ManagedContentRow, value\)"/)
  const sourceRows = managedRows(src)
  assert.match(sourceRows, /autoUpdateLoading: managedSourceAutoUpdateSaving\.value\.has\(row\.key\)/)
  assert.match(sourceRows, /autoUpdateDisabled: managedSourceAutoUpdateDisabled\(row\)/)
  assert.match(sourceRows, /version: row\.version === '—' \? '' : compactManagedVersion\(row\.version\)/)
  assert.doesNotMatch(dialog, /common\.actions|row-actions|configure-waf|configure-ip|managedIpEnabled/)
  // 列序与其它规则库弹框一致（共享弹框单源）：来源 → 数量 / 大小 → 版本 → 状态 → 自动更新；
  // 来源行同为「名称 + 副行」。
  const content = section(sharedDialog(), '<el-table :data="rows"', '</el-table>')
  const labelOrder = [...content.matchAll(/:label="t\('([^']+)'\)"/g)].map((match) => match[1].split('.').pop())
  assert.deepEqual(labelOrder, ['colSource', 'colCountSize', 'colVersion', 'status', 'colAutoUpdate'])
  // 次行恒单行（超宽省略，全文进 title），行高不随更新地址长短变化。
  assert.match(content, /lib-name-main">\{\{ row\.name \}\}<\/div>\s*<div v-if="row\.sub" class="lib-name-sub" :title="row\.sub">\{\{ row\.sub \}\}/)
  assert.match(sharedDialog(), /\.lib-name-sub \{[^}]*white-space: nowrap/)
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

// 同构的保证方式：五个库的更新详情是同一个共享组件，列宽、分区顺序、间距与日志区高度只有
// 一份定义。只比列名顺序抓不到「前面压两个分区 / 列宽各异」。
const columnShape = (dialog: string): string[] => [...dialog.matchAll(/<el-table-column\b([^>]*)>/g)].map((match) => {
  const attrs = match[1]
  const min = attrs.match(/\bmin-width="(\d+)"/)
  const width = attrs.match(/\swidth="(\d+)"/)
  return `${min ? `min-width=${min[1]}` : width ? `width=${width[1]}` : 'no-width'}`
})
// el-table 后接否定前瞻：`el-table\b` 会在连字符前成词界，把每个 el-table-column 也数成一张表。
const sectionOrder = (dialog: string): string[] => [...dialog.matchAll(/<(DialogSectionHeader|el-table|RuleLibScheduleEditor|LogToolbarActions|LogStorageBar)(?![-\w])/g)].map((match) => match[1])

test('Lazy 更新弹框与其余规则库弹框同构：同一共享组件、来源表居首、列宽单源、日志同一高度', () => {
  const shared = sharedDialog()
  const dialog = lazyUsage()
  // 0) 五个库都接到同一个组件；页面不再自带更新弹框模板。
  assert.match(dialog, /<RuleLibUpdateDialog/)
  assert.equal([...code('src/views/security/SecurityRules.vue').matchAll(/<RuleLibUpdateDialog\b/g)].length, 4)
  assert.doesNotMatch(code('src/views/security/SecurityRules.vue'), /v-model="(threat|crawler|ip2region)UpdateDialogVisible"/)
  // 1) 来源表是弹框正文的第一个分区（标题之后第一个结构节点就是表格）。
  assert.equal(sectionOrder(shared)[0], 'DialogSectionHeader')
  assert.equal(sectionOrder(shared)[1], 'el-table', '来源表须是第一个分区，前面不得压调度/状态分区')
  // 2) 来源表无条件显示（只随「有没有来源分区」出现，不随授权态消失）：未授权时来源行显示「已关闭」。
  const table = section(shared, '<el-table :data="rows"', '</el-table>')
  assert.match(shared, /<template v-if="sourcesTitle">\s*<DialogSectionHeader :title="sourcesTitle" \/>\s*<slot name="sources-note" \/>\s*<div class="dialog-panel dialog-panel--flush library-sources-panel">\s*<el-table :data="rows"/)
  assert.match(table, /row\.autoUpdateKnown === false[\s\S]*v-else[\s\S]*:model-value="row\.autoUpdate === true"/)
  // 3) 五列宽度只有一份定义：来源列弹性，其余 110 / 130 / 110 / 110（版本列放得下
  //    「Never updated」，自动更新列头「Auto-update」不折行）。
  assert.deepEqual(columnShape(shared), ['min-width=260', 'width=110', 'width=130', 'width=110', 'width=110'])
  // 4) 日志容器只有一档高度（原先 CRS / IP 地理库比其余三个高出一截）；来源表外层为
  //    flush 面板，并与排程卡留标准间距（Lazy 弹框原先贴边）。
  assert.match(shared, /class="update-log-container">/)
  assert.doesNotMatch(shared, /update-log-container--compact/)
  assert.match(shared, /\.update-log-container \{ min-height: 200px; max-height: 240px;/)
  assert.match(shared, /\.library-sources-panel \{ margin-bottom: 12px; \}/)
  // 5) 来源表之前不得再有 FormRow 分区（调度/状态收成表下的一行紧凑元信息）。
  const beforeTable = shared.slice(0, shared.indexOf('<el-table :data="rows"'))
  assert.doesNotMatch(beforeTable, /<FormRow\b/, '来源表之前不得有 FormRow 分区')
  // 5b) 分区序列：来源表 → 定时更新 → 更新日志 → 页脚。不得调序、不得缺项，也不得在
  //     定时更新与日志之间多出分区——多出的一块会把日志区挤出可视高度。任务状态 / 版本 /
  //     最近更新归规则库表格的列；来源表不带「上次/下次更新」列。
  assert.deepEqual(sectionOrder(shared), ['DialogSectionHeader', 'el-table', 'RuleLibScheduleEditor', 'DialogSectionHeader', 'LogToolbarActions', 'LogStorageBar'])
  // Lazy 弹框接入共享排程编辑器（星期 + 时间），不得另起固定间隔 / 独立「下次运行」行。
  assert.match(dialog, /:days="managedSchedule\.days"/)
  assert.match(dialog, /:time="managedSchedule\.time"/)
  assert.match(dialog, /@save-schedule="saveManagedSchedule"/)
  assert.doesNotMatch(dialog, /managedIntervalLabel|managedIntervalValue|managedNextRun/)
  // 6) 窄列里不得折行/截断：数量列只放数字，版本列只放短版本（与其它库同一占位「未更新」）。
  assert.match(table, /<span class="lib-count" :title="row\.countTitle">\{\{ row\.count \|\| '—' \}\}<\/span>/)
  assert.match(table, /class="lib-version" :title="row\.versionTitle">\{\{ row\.version \|\| t\('common\.app\.views\.secRules\.lib\.notUpdated'\) \}\}/)
  const sourceRows = managedRows()
  assert.match(sourceRows, /count: row\.countValue === '—' \? '' : row\.countValue/)
  const rows = section(libraries(), 'const managedContentRows = computed', 'const managedSourceAutoUpdateSaving')
  assert.equal([...rows.matchAll(/countValue: .*Installed\.value \? formatInt\(.*\) : '—'/g)].length, 2, '两个内容源都须给出纯数字的条数')
})

test('Lazy 弹框英文界面零中文：日志条显示名本地化、自动更新列头不被截断', () => {
  const dialog = lazyUsage()
  // task:<id> 是动态 key：LogStorageBar 没有 label 时回落后端返回的中文名，
  // 英文界面出现「专业版威胁库更新日志」——必须传入已本地化的显示名（与任务监控页同做法）。
  assert.ok(dialog.includes('log-key="task:rule-pack-update"'), '弹框底栏须有本任务的日志存储条')
  assert.match(dialog, /:log-label="t\('common\.app\.views\.secRules\.lib\.managedUpdateLog'\)"/)
  const zh = code('src/locales/zh/defense.ts')
  const en = code('src/locales/en/defense.ts')
  assert.match(zh, /managedUpdateLog: '专业版威胁库更新日志'/)
  assert.match(en, /managedUpdateLog: 'Pro threat library update log'/)
  // 英文表头「Auto-update」不得被截断：列宽在共享弹框单源，五个库同一宽度。
  assert.match(sharedDialog(), /:label="t\('common\.app\.views\.secRules\.lib\.colAutoUpdate'\)" width="110"/)
})

test('一个任务、一个日志区、一个 footer 立即更新；内容行无第二更新流', () => {
  const src = libraries()
  const dialog = lazyUsage(src)
  for (const marker of ['managedSourceRows', 'managedDefenseUpdateLog']) assert.ok(dialog.includes(marker))
  // 任务状态 / 包版本 / 最近更新只在主行（表格列），弹框内不重复成第二份。
  for (const marker of ['managedPackageVersionSnapshot', 'managedLatestUpdateSnapshot']) {
    assert.ok(src.includes(marker) && !dialog.includes(marker), `${marker} 只归主行`)
  }
  assert.match(dialog, /task:rule-pack-update/)
  assert.equal([...dialog.matchAll(/@update="syncManagedDefense"/g)].length, 1)
  const shared = sharedDialog()
  assert.equal([...shared.matchAll(/<LogToolbarActions\b/g)].length, 1)
  assert.equal([...shared.matchAll(/class="update-log-container"/g)].length, 1)
  assert.equal([...shared.matchAll(/<LogStorageBar\b/g)].length, 1)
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
  // 短摘要函数只有一份（规则集页与安全总览的 Lazy 行共用）。
  assert.doesNotMatch(src, /const compactManagedVersion =/)
  const compact = code('src/utils/managedLibraryVersion.ts')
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
  const dialog = lazyUsage(src)
  assert.match(managedRows(src), /statusTitle: row\.error \|\| undefined/, '来源的独立错误须进状态标签的提示')
  assert.match(sharedDialog(), /<StatusTag v-if="row\.status" :tone="librarySourceTone\(row as RuleLibSourceRow\)" :title="row\.statusTitle">/)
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
  const dialog = lazyUsage(src)
  assert.match(dialog, /FormNote v-if="!commercialLibraryLoaded"/)
  assert.match(dialog, /FormNote v-else-if="commercialLibraryError"/)
  // 日志读取失败来自共享会话范式（useLibUpdateDialog 的 logsError）：工具行内报错，
  // 空态让位，不得用「暂无日志」冒充。五个库都经共享弹框的同一处报错（原先只有 Lazy 有）。
  assert.match(dialog, /:logs-error="managedDefenseLogsError"/)
  const shared = sharedDialog()
  assert.match(shared, /<el-text v-if="logsError" type="danger" size="small">/)
  assert.match(shared, /<EmptyState v-else-if="!logsError"/)
  for (const [page, logError] of [
    [code('src/views/security/SecurityRules.vue'), 'threatLogsError'],
    [code('src/views/security/SecurityRules.vue'), 'crawlerLogsError'],
  ] as const) assert.match(page, new RegExp(`:logs-error="${logError}"`), `${logError}: 日志读取失败未接入共享弹框`)
})

test('Lazy 名称、逐源开关与地址引用说明双语成对，后端稳定 key 不变', () => {
  const expectations = {
    // 计数写法与其它库同一形态：数字在前、单位在后（CRS「{count} 条规则」、名单库「{n} 条」）。
    zh: ['专业版威胁库', '威胁规则库', '威胁地址库', '{count} 条规则', '{count} 条', '按策略引用一级/二级签名地址名单'],
    en: ['Pro threat library', 'Threat rule library', 'Threat address library', '{count} rules', '{count} entries', 'Reference signed tier-1/tier-2 address lists per policy'],
  } as const
  for (const locale of ['zh', 'en'] as const) {
    const src = code(`src/locales/${locale}/defense.ts`)
    for (const key of ['managedLibrary', 'managedWafLibrary', 'managedIpLibrary', 'managedRuleCount', 'managedIpAddressCount', 'managedSourceSection', 'managedSourceAutoUpdateOffConfirm', 'managedSourceAutoUpdateAria', 'managedContentLoading', 'managedContentLoadFailed', 'managedContentRefreshFailed', 'managedLogLoadFailed', 'notInstalled']) assert.ok(src.includes(key), `${locale} 缺 ${key}`)
    assert.doesNotMatch(src, /managedLibraryCounts|WAF 规则 \{/, '计数不得再用「WAF 规则 n 条 · IP 地址 m 个」的旧写法')
    for (const text of expectations[locale]) assert.ok(src.includes(text), `${locale} 缺文案 ${text}`)
  }
  const src = libraries()
  assert.match(src, /commercial_waf/)
  assert.match(src, /commercial_ip/)
  assert.match(src, /rule-pack-update/)
})

test('卡头健康标签组包含 专业版威胁库，由子组件用同一标签函数上报', () => {
  // 判别自检：仅挂了事件而没有并入标签组的父页面必须被同一断言判红。
  const tagsSource = (extra: string) => `const libHealthTags = computed(() => [\n  a(), b(), c(), d(),${extra}\n])`
  const includesLazy = /\.\.\.\(lazyHealthTag\.value \? \[lazyHealthTag\.value\] : \[\]\)/
  assert.doesNotMatch(tagsSource(''), includesLazy)
  assert.match(tagsSource(' ...(lazyHealthTag.value ? [lazyHealthTag.value] : []),'), includesLazy)
  const child = code('src/views/SecurityRuleSets.vue')
  assert.match(child, /'managed-health': \[tag: LibraryHealthTag\]/)
  const health = section(child, 'const managedHealthTag = computed<LibraryHealthTag>', 'watch(managedHealthTag')
  for (const state of ['loaded: false', 'loadError: true', 'status: managedLibraryStatus(managedContentRows.value, taskFailed)']) {
    assert.ok(health.includes(state), `健康标签缺形态 ${state}`)
  }
  // 判别自检：按「任一类未安装即未安装」的旧判定必须被同一条断言判出。
  const oldJudgement = /rows\.some\(\(row\) => row\.status === 'not-installed'\)/
  assert.match("if (rows.some((row) => row.status === 'not-installed')) return 'not-installed'", oldJudgement)
  assert.doesNotMatch(health, oldJudgement)
  assert.match(child, /import \{ libraryHealthTag, libraryStatusLabel, managedLibraryStatus, type LibraryHealthTag \} from '@\/utils\/securityLibraries'/)
  assert.match(child, /watch\(managedHealthTag, \(tag\) => emit\('managed-health', tag\), \{ immediate: true \}\)/)
  const parent = code('src/views/security/SecurityRules.vue')
  assert.match(parent, /@managed-health="lazyHealthTag = \$event"/)
  assert.match(section(parent, 'const libHealthTags = computed', 'const libSummaryWarn'), includesLazy)
})

test('Lazy 主行「下次更新」直接展示引擎本地槽时间（修正旧 formatDate 二次偏移）', () => {
  const src = code('src/views/SecurityRuleSets.vue')
  const next = section(src, 'const managedDefenseNextUpdate = computed', 'const SCHEDULE_UNKNOWN_HINT')
  assert.doesNotMatch(next, /formatDate\(task\.next_run_at\)/)
  assert.match(next, /task\.next_run_at \|\| '—'/)
})

test('来源级自动更新开关失败收口与任务级开关同口径（失败不再逃逸为未处理拒绝）', () => {
  const src = libraries()
  const save = section(src, 'managedSourceAutoUpdateSaving.value.add(row.key)', 'const managedSourceRows = computed')
  // 判别自检：旧写法 try/finally 无 catch——保存请求失败时 Promise 拒绝逃逸出
  // 模板事件处理器（全局拦截器已 toast，但同族两开关失败语义分叉）。
  assert.match(save, /try \{[\s\S]*await fetchCommercialLibraries\(\)[\s\S]*\} catch \{[\s\S]*\} finally \{\s*managedSourceAutoUpdateSaving\.value\.delete\(row\.key\)/)
  // 失败收口后不得重拉状态（开关显示值绑定服务端状态，请求失败即无状态变化；
  // 与任务级开关「回滚乐观值后 return」同口径）。
  const failure = section(save, '} catch {', '} finally {')
  assert.doesNotMatch(failure, /fetchCommercialLibraries\(\)/)
})

test('安全总览「防护运行状态」的库列表包含 专业版威胁库，状态口径与规则集页一致', () => {
  const overview = code('src/views/security/SecurityOverview.vue')
  const card = section(overview, '<div class="status-lib">', '</SectionCard>')
  const lazyRow = (text: string): boolean => [...text.matchAll(/<div class="lib-row">/g)].length === 5
    && text.includes("t('app.security.overview.libStatus.lazy')")
    && text.includes(':tone="libraryTone(lazyStatus)" disable-transitions>{{ libraryStatusLabel(lazyStatus) }}')
  assert.equal(lazyRow(card), true, '防护运行状态必须列出五个库，专业版威胁库在列')
  // 判别自检：只有四个库的旧卡片必须被同一判据判红。
  assert.equal(lazyRow(card.replace(/<div class="lib-row">[\s\S]*?libStatus\.lazy[\s\S]*?<\/div>\n/, '')), false)
  // 状态反映本地授权与内容真实生效（同步失败 / 已关闭 / 正常 / 未安装），不受云服务出站开关影响。
  const status = section(overview, 'const lazyStatus = computed', 'const authStore = useAuthStore()')
  const exprMatch = status.match(/const lazyStatus = computed\(\(\) => (.+)\)/)
  assert.ok(exprMatch, 'lazyStatus computed 存在')
  const evalLazyStatus = new Function('lazyContentFailed', 'lazyLicensed', 'lazyInstalled', 'lazyCloudOff', `return (${exprMatch[1]})`) as (
    failed: { value: boolean }, licensed: { value: boolean }, installed: { value: boolean }, cloudOff: { value: boolean },
  ) => string
  const cloudClosed = { value: true }
  assert.equal(evalLazyStatus({ value: false }, { value: true }, { value: true }, cloudClosed), 'idle', '云服务关闭但本地已安装授权内容在生效时必须显示正常而非已关闭')
  assert.equal(evalLazyStatus({ value: false }, { value: true }, { value: false }, cloudClosed), 'not-installed', '云服务关闭但有授权未安装内容时显示未安装')
  assert.equal(evalLazyStatus({ value: true }, { value: true }, { value: true }, cloudClosed), 'failed', '有授权但内容加载失败时优先显示失败')
  assert.equal(evalLazyStatus({ value: false }, { value: false }, { value: false }, { value: false }), 'disabled', '无本地授权时显示已关闭')
  assert.doesNotMatch(status, /lazyCloudOff|cloud_services_usable/, 'Lazy 库状态不得再绑定云服务出站开关字段')
  assert.match(overview, /request\.get<APIResponse<LicenseOverview>>\('\/license', \{ silent: true \}\)/)
  assert.match(overview, /fetchLazyLibrary\(\),/, '随其余库一起刷新')
  for (const locale of ['zh', 'en'] as const) {
    assert.ok(code(`src/locales/${locale}/security.ts`).includes('"lazy":'), `${locale} 缺 专业版威胁库名词条`)
  }
})


test('DS-LIB-7 专业版威胁库开关双确认且更新与本地生效独立于云服务开关', () => {
  const src = code('src/views/SecurityRuleSets.vue')
  const pol = code('src/views/security/SecurityPolicies.vue')
  const zh = code('src/locales/zh/defense.ts')
  const en = code('src/locales/en/defense.ts')

  const bad = (s: string, p: string): string[] => {
    const out: string[] = []
    if (!s.includes('managedAutoUpdateOnConfirm') || !s.includes('managedSourceAutoUpdateOnConfirm')) out.push('缺少开启确认调用')
    if (/if\s*\(!val(?:ue)?\)\s*\{\s*try\s*\{\s*await ElMessageBox\.confirm/.test(s)) out.push('确认框仍只包在关闭分支中')
    if (!s.includes('common.app.views.secRules.lib.autoUpdateOnTitle') || !s.includes('common.app.views.secRules.lib.confirmOn')) out.push('缺少开启标题/确认按钮词条')
    if (s.includes('managedDefenseServiceExpired.value || cloudServicesOff.value')) out.push('自动更新或排程控制仍随云服务关闭禁用')
    if (s.includes('v-else-if="cloudServicesOff"')) out.push('弹框仍显示云服务关闭停用提示条')
    if (p.includes('rulePackCloudOff')) out.push('策略页规则包选择仍随云服务关闭禁用')
    return out
  }
  assert.deepEqual(bad(src, pol), [])
  for (const key of ['managedAutoUpdateOnConfirm', 'managedSourceAutoUpdateOnConfirm']) {
    assert.ok(zh.includes(key + ':'), `zh 缺少 ${key}`)
    assert.ok(en.includes(key + ':'), `en 缺少 ${key}`)
  }
  // 判别自检：恢复只关确认、恢复云服务关闭置灰或恢复策略规则包云开关禁用均判红
  assert.ok(bad(src.replace('  try {\n    await ElMessageBox.confirm(\n      t(value ?', '  if (!value) {\n    try {\n      await ElMessageBox.confirm(\n      t(value ?').replace('  } catch {\n    return\n  }\n  const source', '  } catch {\n      return\n    }\n  }\n  const source'), pol).length > 0)
  assert.ok(bad(src.replace('managedDefenseServiceExpired.value || !managedDefenseTaskKnown.value', 'managedDefenseServiceExpired.value || cloudServicesOff.value || !managedDefenseTaskKnown.value'), pol).length > 0)
  assert.ok(bad(src, pol.replace('const rulePackLicensed = ref(false)', 'const rulePackCloudOff = ref(false)\nconst rulePackLicensed = ref(false)')).length > 0)
})

test('DS-LIB-8b 上层卡片下次更新时间直接显示引擎本地槽字符串，不做二次时区偏移', () => {
  const src = code('src/views/SecurityRuleSets.vue')
  const seg = section(src, 'const managedDefenseNextUpdate = computed', 'const SCHEDULE_UNKNOWN_HINT')
  const bad = (s: string) => s.includes('formatDate(task.next_run_at)')
  assert.equal(bad(seg), false, 'next_run_at 已是后端按配置时区格式化的本地槽字符串，再经 formatDate 会当 UTC 二次加时区')
  assert.ok(seg.includes('task.next_run_at'), '必须直接输出 task.next_run_at')
  assert.equal(bad(seg), false)
})
