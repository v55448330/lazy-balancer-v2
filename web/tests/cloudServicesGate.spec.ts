// 云服务是云端功能的统一前置门（2026-12-19 约定）。
//
// 条款 → 断言映射：
//   DS-DG-17 关闭云服务先经影响确认弹框      → test 1（弹框只发确认事件；宿主确认后才写开关）
//   DS-C-10  云服务入口在系统维护卡片并常显状态 → tests/panelShellRevision.spec.ts
//   DS-LIC-4  被开关关住时入口置灰并说明原因   → test 2（设置页、云备份、在线升级、规则集、策略编辑器、总览）
//
// 运行：cd web && npm test

import assert from 'node:assert/strict'
import test from 'node:test'

import { code, repoCode, section } from './_helpers.ts'
import zhSettings from '../src/locales/zh/settings.ts'
import enSettings from '../src/locales/en/settings.ts'
import { cloudServiceTone } from '../src/utils/statusTone.ts'

test('DS-DG-17：关闭云服务先经影响确认弹框，弹框只发确认事件、不写开关', () => {
  const dialog = code('src/components/settings/CloudServiceOffDialog.vue')
  assert.match(dialog, /<DialogHeader :icon="Connection" :title="t\('app\.settings\.cloudOff\.title'\)" :subtitle="t\('app\.settings\.cloudOff\.intro'\)" \/>/)
  assert.match(dialog, /<el-form label-position="left" label-width="auto" @submit\.prevent>/)
  assert.match(dialog, /<el-form-item v-for="item in items" :key="item\.key" :label="item\.name">/)
  assert.match(dialog, /<StatusTag :tone="boolTone\(item\.active\)">\{\{ item\.state \}\}<\/StatusTag>/, '当前状态标签：在用 = success，未在用 = info')
  // 后果说明一律下置在状态标签之下：文案短就并排、长才换行会让各行形态不一致。
  assert.match(dialog, /<FormNote :text="item\.effect" hint-layout="below" \/>/, '后果是字段说明，且固定下置在状态标签之下（不自造说明类）')
  // 每个分区最多一条分区级说明块：授权说明是唯一一条。
  assert.equal((dialog.match(/<FormNote\b[^>]*\sblock\b/g) ?? []).length, 1)
  assert.match(dialog, /t\('app\.settings\.cloudOff\.licenseNote'\)/)
  assert.match(dialog, /<el-button size="default" type="danger" :loading="busy" @click="emit\('confirm'\)">/)
  // 弹框不出现任何写接口：开关的唯一写点在宿主。
  assert.doesNotMatch(dialog, /request\.(put|post)|cloud-opt-in/)

  const host = code('src/views/settings/BasicSettings.vue')
  const setOptIn = section(host, 'const setCloudOptIn = ', 'const cloudOffVisible = ref(false)')
  assert.match(setOptIn, /cloudOffVisible\.value = true/)
  assert.doesNotMatch(setOptIn, /persistCloudOptIn\(false\)/, '未经确认不得直接写关闭')
  const confirm = section(host, 'const confirmCloudOff = ', 'const cloudOffItems = computed')
  assert.match(confirm, /await persistCloudOptIn\(false\)[\s\S]*cloudOffVisible\.value = false/)
  assert.match(host, /<CloudServiceOffDialog[\s\S]*:items="cloudOffItems"[\s\S]*@confirm="confirmCloudOff"/)

  // 2026-12-20 约定（DS-DG-20）：状态标签只放状态词，后果说明以「关闭后将…」开头；
  // 此刻未在用的项说明「当前…，不受影响」，不对没开的功能说「关闭后将…」。
  const cloudOff = zhSettings.app.settings.cloudOff
  for (const state of Object.values(cloudOff.states)) assert.doesNotMatch(state, /，|将/, `状态词只表示状态：${state}`)
  for (const effect of [cloudOff.items.connectionEffect, cloudOff.items.lazyLibraryEffect, cloudOff.items.cloudBackupEffect, cloudOff.items.crowdEffect, cloudOff.items.reportsEffect]) {
    assert.match(effect, /^关闭后将/, `后果说明写明是关闭之后：${effect}`)
  }
  // 2026-12-21 约定：版本检查与在线升级不以云服务为前置——关闭影响弹框不得宣称
  // 升级随之不可用，且要如实说明它们不受影响（zh/en 成对）。
  const staleCopy = '关闭后将停止规则命中统计上报与新版本检查，在线升级不可用'
  const upgradeUnavailable = /升级.{0,8}不可用|不可用.{0,8}升级|停止[^；。]*升级|升级[^；。]*停止/
  assert.match(staleCopy, upgradeUnavailable, '判别自检：旧文案（宣称升级不可用）必须被同一判据判红')
  for (const [localeName, localeSettings] of [['zh', zhSettings], ['en', enSettings]] as const) {
    const label = localeSettings.app.settings.cloudOff.items.reports
    const effect = localeSettings.app.settings.cloudOff.items.reportsEffect
    assert.doesNotMatch(`${label} ${effect}`, upgradeUnavailable, `${localeName} 关闭影响不得把版本检查/在线升级说成受影响`)
    assert.doesNotMatch(`${label} ${effect}`, /新版本检查|new-version checks/iu, `${localeName} 不得把新版本检查列入停止清单`)
    assert.doesNotMatch(label, /version checks/iu, `${localeName} 条目名不得再宣称版本检查受管`)
    assert.match(effect, localeName === 'zh' ? /版本检查与在线升级不依赖云服务/ : /version checks and online upgrade do not depend on cloud services/i, `${localeName} 必须如实说明升级不受影响`)
  }
  const idleKeys = ['disconnected', 'notInstalled', 'off']
  assert.deepEqual(Object.keys(cloudOff.idleEffects).sort(), idleKeys, '未在用项的说明齐备')
  assert.deepEqual(Object.keys(enSettings.app.settings.cloudOff.idleEffects).sort(), idleKeys, '中英成对')
  const items = section(host, 'const cloudOffItems = computed', 'const confirmCloudConsent')
  assert.match(items, /effect: active \? effect : idleEffect/, '未在用的项显示「当前…，不受影响」')

  // 判别自检：状态标签带「将断开」的旧写法必须被同一判据判红。
  assert.match('已连接，将断开', /，|将/)

  // 判别自检：把关闭改回「直接写开关」必须被同一判据判红。
  const directWrite = setOptIn.replace('cloudOffVisible.value = true', 'await persistCloudOptIn(false)')
  assert.match(directWrite, /persistCloudOptIn\(false\)/)
})

test('DS-LIC-10（取代 DS-LIC-4 专业版库部分）：云服务只置灰外发/远控，专业版威胁库不受云服务关闭置灰', () => {
  const host = code('src/views/settings/BasicSettings.vue')
  assert.ok(host.includes('const cloudServicesOff = computed(() => licenseSnapshotConfirmed.value && licenseOverview.value.cloud_services_usable === false)'))
  const syncFn = section(host, 'const sync = async ', 'syncing.value = true')
  assert.ok(!syncFn.includes('cloudServicesOff'), '立即同步函数不得被云服务开关拦截')
  assert.ok(host.includes('<CloudBackupPanel'))

  const items = section(host, 'const cloudOffItems = computed', 'const PRO_ONBOARDING_STORAGE_KEY')
  for (const key of ['connection', 'cloudBackup', 'crowd', 'reports']) {
    assert.ok(items.includes(`item('${key}'`), `影响清单应含 ${key}`)
  }
  assert.ok(!items.includes("item('lazyLibrary'"), '影响清单不得再把专业版威胁库列为关闭影响项')

  const card = code('src/components/settings/LicenseCard.vue')
  assert.ok(!card.includes('status.update_service_expired || cloudServicesOff'), '授权卡立即同步按钮不得被云服务开关禁用')
  assert.ok(card.includes("if (cloudServicesOff.value) return t('app.settings.license.crowdCloudOffHint')"), '威胁数据共享仍随云服务关闭置灰')
  assert.ok(card.includes('<FormNote v-if="!managedDefenseLicensed" block>'), '托管库提示只按未授权显示')

  const backup = code('src/components/settings/CloudBackupPanel.vue')
  assert.ok(backup.includes('v-else-if="cloudServicesOff"'), '云备份面板仍随云服务关闭提示')

  assert.doesNotMatch(code('src/components/settings/AppUpgradePanel.vue'), /cloudServicesOff/)

  const rules = code('src/views/SecurityRuleSets.vue')
  for (const name of ['managedDefenseTaskControlDisabled', 'managedDefenseSyncDisabled', 'managedScheduleControlDisabled']) {
    const line = section(rules, `const ${name} = computed`, '\n')
    assert.ok(!line.includes('cloudServicesOff'), `${name} 不得随云服务关闭置灰`)
  }
  assert.ok(!rules.includes('managedDefenseServiceExpired.value || cloudServicesOff.value'), '逐源自动更新开关不得随云服务关闭置灰')

  const policies = code('src/views/security/SecurityPolicies.vue')
  assert.ok(!policies.includes('rulePackCloudOff'), '策略页规则包选择不得随云服务关闭禁用')
})

test('隐私文本升版（DS-LIC-7）：版本号不写死；确认记录落后时暂停并引导重新确认，确认后恢复', () => {
  const host = code('src/views/settings/BasicSettings.vue')
  assert.doesNotMatch(host, /consent_version: 'v\d+'|text-version="v\d+"/, '文本版本随隐私文本递增，界面不得写死')
  assert.match(host, /consent_version: licenseOverview\.value\.consent_text_version/, '开启请求携带 /license 给出的当前文本版本')
  assert.match(host, /:text-version="licenseOverview\.consent_text_version \?\? ''"/, '勾选确认框显示当前文本版本')
  // 确认记录落后且云服务可用时自动弹框；离线授权节点没有可操作开关（后端拒绝
  // 确认且会收敛残留开启值），不得弹框形成「确认必败」循环。
  assert.match(host, /licenseOverview\.value\.consent_stale && cloudManagementLicensed\.value && licenseOverview\.value\.cloud_opt_in_available !== false && !cloudConsentVisible\.value\) openCloudConsentDialog\(false\)/, '确认记录落后且云服务可用时自动弹出确认框')
  assert.match(host, /cloud_opt_in_available !== false/, '判别自检：离线节点（可用性投影 false）不得进入自动弹框')
  const label = section(host, 'const cloudServiceLabel = computed', 'const licenseLoadFailed')
  assert.match(label, /consent_stale\) return t\('app\.settings\.cloudService\.stateStale'\)/, '开关开着但确认落后显示「待重新确认」，不是「未开启」')
  for (const file of ['src/locales/zh/settings.ts', 'src/locales/en/settings.ts']) assert.match(code(file), /"stateStale": "[^"]+"/, `${file}: 待重新确认词条`)
  for (const file of ['src/locales/zh/privacy.ts', 'src/locales/en/privacy.ts']) assert.match(code(file), /introUpdated: '[^']+'/, `${file}: 升版后的确认框引言`)
  assert.match(code('src/components/settings/PrivacyConsentDialog.vue'), /t\(updated \? `\$\{scope\}\.introUpdated` : `\$\{scope\}\.intro`\)/, '文本更新后确认框换用引言')
  // 判别自检：把写死的版本号放回去，上面的断言必须红。
  assert.match(host.replace('consent_version: licenseOverview.value.consent_text_version', "consent_version: 'v1'"), /consent_version: 'v1'/)
  // 状态色：确认落后转警示色，其余口径不变。
  assert.equal(cloudServiceTone(true, true, true), 'warning')
  assert.equal(cloudServiceTone(true, true), 'success')
  assert.equal(cloudServiceTone(true, false), 'primary')
  assert.equal(cloudServiceTone(false, true, true), 'info')
})

test('隐私明细与真实心跳字段一致（运行与纳管一节）：CloudNodeMetrics 全部键与节点子键双向对账，不列未上报字段', () => {
  const wireSrc = repoCode('internal/services/taskengine_wire_lazysoft.go')
  const metricsStruct = section(wireSrc, 'type CloudNodeMetrics struct {', '\n}\n')
  const metricTags = [...metricsStruct.matchAll(/json:"([^",]+)/g)].map((m) => m[1]).filter((t) => t && t !== '-')
  assert.ok(metricTags.length >= 30, `CloudNodeMetrics json tags should be complete, got ${metricTags.length}`)
  const nodeStruct = section(wireSrc, 'type CloudHeartbeatNode struct {', '\n}\n')
  const nodeTags = [...nodeStruct.matchAll(/json:"([^",]+)/g)].map((m) => m[1]).filter((t) => t && t !== '-')

  for (const file of ['src/locales/zh/privacy.ts', 'src/locales/en/privacy.ts']) {
    const telemetry = section(code(file), "telemetry: {", "backup: {")
    const fields = telemetry.match(/fields: '([^']*)'/)?.[1].split(',').map((f) => f.trim()) ?? []
    for (const sent of metricTags) assert.ok(fields.includes(sent), `${file}: 心跳 metrics 会发送 ${sent}，明细必须列出`)
    const detail = section(telemetry, "detail: '", "\n")
    for (const sub of nodeTags) assert.ok(detail.includes(sub), `${file}: nodes 明细说明须列出子键 ${sub}`)
    // 心跳里不存在的字段不得出现在明细里（多披露同样是失实）。
    for (const absent of ['uptime_seconds', 'node_mode', 'tasks', 'ip_feed', 'release']) assert.ok(!fields.includes(absent), `${file}: 心跳不发送 ${absent}`)
    const diag = section(code(file), 'diagnostics: {', 'security: {')
    assert.doesNotMatch(diag, /回执不含 IP|contains no IPs/, `${file}: 不得再声称诊断回执不含 IP`)
  }
})
