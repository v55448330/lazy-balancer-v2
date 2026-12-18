// 社区规则库与托管防护内容统一呈现（DESIGN_SPEC §27.47 DS-LIB-2 / DS-IPG-1）。
// SecurityRules 只展示已安装元数据；SecurityPolicies 是唯一策略使用/排除编辑面。
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { code, section } from './_helpers.ts'

const rules = (): string => code('src/views/security/SecurityRules.vue')

test('托管包与全局 IP 情报作为附加行进入既有库表，不替换社区库', () => {
  const src = rules()
  assert.match(src, /request\.get<APIResponse<LicenseOverview>>\('\/license'/)
  const rows = section(src, 'const libRows = computed<LibRow[]>', 'const ipLibraryLibRow')
  assert.match(rows, /rows\.push\(\.\.\.commercialLibraryRows\.value\)/)
  for (const community of ["key: 'crs'", "key: 'ip2region'", "key: 'threat'", "key: 'crawler'"]) {
    assert.ok(rows.includes(community), `社区库行被移除：${community}`)
  }
  const commercial = section(src, 'const commercialLibraryRows = computed', 'const libRows = computed')
  assert.match(commercial, /overview\?\.rule_packs/)
  assert.match(commercial, /overview\?\.ip_feed/)
  assert.match(commercial, /pack\.version/)
  assert.match(commercial, /pack\.rule_count/)
  assert.match(commercial, /commercial: true/)
  assert.match(commercial, /licenseFeatureEnabled\(overview, 'commercial_waf'\)/)
  assert.match(commercial, /licenseFeatureEnabled\(overview, 'commercial_ip'\)/)
  assert.match(commercial, /managed_defense\?\.rule_packs\?\.error_code/)
  assert.match(commercial, /managed_defense\?\.ip_feed\?\.error_code/)
})

test('商业行读取并写回同一个 rule-pack-update 循环，状态未知时不得伪造开关', () => {
  const src = rules()
  const commercial = section(src, 'const commercialLibraryRows = computed', 'const libRows = computed')
  assert.doesNotMatch(commercial, /autoUpdate: false, autoUpdateKnown: false/, '商业行不得继续硬编码未知/关闭')
  assert.equal([...commercial.matchAll(/autoUpdate: managedDefenseTask\.value\?\.loop_on === true/g)].length, 3, '空 WAF、逐包 WAF 与 IP 三处共用 loop_on')
  assert.equal([...commercial.matchAll(/autoUpdateKnown: managedDefenseTaskKnown\.value/g)].length, 3)
  assert.equal([...commercial.matchAll(/nextUpdate: managedDefenseNextUpdate\.value/g)].length, 3)
  assert.match(src, /request\.get<APIResponse<\{ tasks: ManagedDefenseTaskInfo\[\] \}>>\('\/system\/tasks'/)
  assert.match(src, /task\.id === MANAGED_DEFENSE_TASK_ID/)
  assert.match(src, /managedDefenseTaskLoaded\.value && !managedDefenseTaskError\.value && managedDefenseTask\.value !== null/)

  const toggle = section(src, 'const toggleLibAutoUpdate = ', 'const toggleManagedDefenseAutoUpdate')
  assert.match(toggle, /const savingKey = libAutoUpdateSavingKey\(row\)/)
  assert.match(src, /row\.commercial \? MANAGED_DEFENSE_AUTO_UPDATE_KEY : row\.key/, '逐包 WAF 与 IP 在保存中也必须使用同一个 pending key')
  assert.match(src, /request\.post\(`\/system\/tasks\/\$\{MANAGED_DEFENSE_TASK_ID\}\/toggle`, \{ enabled: val \}\)/)
  assert.match(toggle, /managedAutoUpdateOffConfirm/)
  assert.match(toggle, /if \(row\.commercial\) await fetchManagedDefenseTask\(\)/)
  assert.match(src, /isReadOnly\.value \|\| isSlaveNode\.value \|\| !isAdmin\.value/, '只读、从节点与非管理员均不得写任务')
})

test('更新详情与使用入口分离：共享弹框复用任务日志和真实同步，不新增排程编辑器', () => {
  const src = rules()
  const dialog = section(src, '<el-dialog\n      v-model="managedDefenseDialogVisible"', '    <el-dialog\n      v-model="crawlerUpdateDialogVisible"')
  assert.match(dialog, /managedIntervalValue/)
  assert.match(dialog, /managedScheduleHint/)
  assert.match(dialog, /managedDefenseTaskControlDisabled/)
  assert.match(dialog, /task:rule-pack-update/)
  assert.match(dialog, /\/license\/sync|syncManagedDefense/)
  assert.match(dialog, /managedContentRows/)
  assert.doesNotMatch(dialog, /RuleLibScheduleEditor|schedule_days|schedule_time/, '固定 6 小时任务不得伪装成星期/时间排程')
  assert.match(src, /request\.get<APIResponse<\{ content: string; truncated\?: boolean \}>>\(`\/system\/tasks\/\$\{MANAGED_DEFENSE_TASK_ID\}\/logs`/)
  assert.match(src, /await request\.post\('\/license\/sync'\)/)

  const open = section(src, 'const openLibDialog = ', 'const openLibUsage')
  assert.match(open, /if \(row\.commercial\)[\s\S]*openManagedDefenseDialog\(\)/)
  const usage = section(src, 'const openLibUsage = ', 'const threatUpdateLogRef')
  assert.match(usage, /authStore\.setCurrentPage\('security-policies'\)/)
  assert.match(src, /row\.key === 'commercial-ip' \? t\('common\.app\.views\.secRules\.lib\.managedIpUsage'\) : t\('common\.app\.views\.secRules\.lib\.policyUsage'\)/)
  assert.ok(!src.includes('/rule-packs') && !src.includes('rulePackExclusions'), '规则库页不得出现第二份策略编辑')
  const policies = code('src/views/security/SecurityPolicies.vue')
  assert.match(policies, /request\.put\(`\/security\/policies\/\$\{editingId\.value\}\/rule-packs`/)
  assert.match(policies, /rulePackExclusions/)
})

test('空 WAF 聚合行使用 Lazy 情报规则库，IP 使用状态落在 IP 访问控制步骤', () => {
  const src = rules()
  const commercial = section(src, 'const commercialLibraryRows = computed', 'const libRows = computed')
  const emptyWaf = section(commercial, 'if (packs.length === 0)', '} else {')
  assert.match(emptyWaf, /name: t\('common\.app\.views\.secRules\.lib\.managedWafLibrary'\)/)
  assert.doesNotMatch(emptyWaf, /name: t\('common\.app\.views\.secRules\.lib\.managedDefenseService'\)/)

  const policies = code('src/views/security/SecurityPolicies.vue')
  const acl = section(policies, 'currentStep === WIZARD_STEP.IP_ACL', 'currentStep === WIZARD_STEP.CC')
  assert.match(acl, /data-testid="managed-ip-feed-status"/)
  assert.match(acl, /app\.settings\.license\.managedDefense\.ipFeed/)
  assert.match(acl, /cloudFeedGlobalLabel/)
  assert.match(acl, /cloudFeedLine/)
  assert.match(acl, /:hint="cloudFeedScopeLine"/)
  assert.doesNotMatch(acl, /ipACLListRefs[^\n]*cloudFeed|cloudFeedLine[^\n]*ipACLListRefs/, '全局情报不得伪装成黑名单引用')
})

test('托管内容首载、首败与刷新失败分流：无快照不显示未安装，刷新失败保留旧内容', () => {
  const src = rules()
  const load = section(src, 'const fetchCommercialLibraries = ', 'interface ManagedDefenseTaskInfo')
  assert.match(load, /if \(!res\.data\) throw new TypeError\('missing license overview'\)/)
  assert.match(load, /licenseOverview\.value = res\.data/)
  const failed = section(load, '} catch {', '} finally {')
  assert.match(failed, /commercialLibraryError\.value = true/)
  assert.doesNotMatch(failed, /licenseOverview\.value\s*=/, '刷新失败不得清空已安装内容快照')

  const rows = section(src, 'const managedContentRows = computed', 'const managedDefenseErrorLabel')
  assert.match(rows, /if \(!overview\) return \[\]/, '无授权快照时不得合成两条空版本行')
  const dialog = section(src, '<el-dialog\n      v-model="managedDefenseDialogVisible"', '    <el-dialog\n      v-model="crawlerUpdateDialogVisible"')
  assert.match(dialog, /FormNote v-if="!commercialLibraryLoaded"[^>]*>[\s\S]*managedContentLoading/, '首次加载必须有独立加载态')
  assert.match(dialog, /FormNote v-else-if="commercialLibraryError"[^>]*:tone="licenseOverview \? 'warning' : 'error'"/)
  assert.match(dialog, /licenseOverview \? 'common\.app\.views\.secRules\.lib\.managedContentRefreshFailed' : 'common\.app\.views\.secRules\.lib\.managedContentLoadFailed'/, '首败与有旧快照的刷新失败必须分流')
  assert.match(dialog, /<div v-if="licenseOverview" class="dialog-panel dialog-panel--flush">/, 'null/错误快照不得进入 Not installed 渲染分支')
})

test('日志失败不把无缓存冒充为空；非空旧日志仍保留并独立显示错误', () => {
  const src = rules()
  const dialog = section(src, '<el-dialog\n      v-model="managedDefenseDialogVisible"', '    <el-dialog\n      v-model="crawlerUpdateDialogVisible"')
  const toolbar = section(dialog, '<div class="log-toolbar">', '</div>')
  assert.match(toolbar, /<el-text v-if="managedDefenseLogError" type="danger" size="small">/, '错误必须独立于日志是否为空')
  assert.ok(toolbar.includes('managedLogLoadFailed'))
  assert.match(dialog, /<pre v-if="managedDefenseUpdateLog" class="update-log-content">/, '已有日志继续展示')
  assert.match(dialog, /<EmptyState v-else-if="!managedDefenseLogError" :description="t\('common\.app\.views\.secRules\.updateDialogs\.emptyUpdateLog'\)"/, '失败且无缓存时不得显示“暂无日志”')
  assert.doesNotMatch(dialog, /<EmptyState v-else :description="t\('common\.app\.views\.secRules\.updateDialogs\.emptyUpdateLog'\)"/)
})

test('统一服务命名与全局情报说明双语成对，pack/source ID 保持数据契约', () => {
  for (const locale of ['zh', 'en'] as const) {
    const src = code(`src/locales/${locale}/defense.ts`)
    for (const key of ['managedDefenseService', 'managedWafLibrary', 'managedWafLibraryScope', 'managedIpLibrary', 'managedIpLibraryScope', 'managedIpUsage', 'policyUsage', 'managedScheduleHint', 'managedIntervalValue', 'managedAutoUpdateOffConfirm', 'managedContentLoading', 'managedContentLoadFailed', 'managedContentRefreshFailed', 'managedLogLoadFailed', 'managedSyncDone', 'cloudFeedGlobalLabel', 'cloudFeedScopeLine', 'notInstalled']) {
      assert.ok(src.includes(key), `${locale} 缺 ${key}`)
    }
  }
  const src = rules()
  assert.match(src, /key: 'commercial-ip'/)
  assert.match(src, /key: `commercial-waf-\$\{pack\.pack_id\}`/)
  assert.match(src, /managedIpLibraryScope/)
})
