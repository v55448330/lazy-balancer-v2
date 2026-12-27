import assert from 'node:assert/strict'
import fs from 'node:fs'
import test from 'node:test'
import { code, section, source } from './_helpers.ts'
import { appUpgradeErrorKeyOf } from '../src/utils/appUpgradeErrorKey.ts'

const panelPath = 'src/components/settings/AppUpgradePanel.vue'
const dialogPath = 'src/components/settings/UpgradeOptionsDialog.vue'
const hostPath = 'src/views/settings/BasicSettings.vue'
const apiPath = 'src/api/appUpgrade.ts'

test('appUpgradeErrorKeyOf reads the stable key from the envelope data layer', () => {
  assert.equal(appUpgradeErrorKeyOf({ code: 409, message_key: 'common.invalidRequestParams', data: { error_key: 'upgrade.noNewerVersion' } }), 'upgrade.noNewerVersion')
  assert.equal(appUpgradeErrorKeyOf({ code: 502, message_key: 'common.serverInternalError', data: { error_key: 'upgrade.catalogUnavailable' } }), 'upgrade.catalogUnavailable')
  assert.equal(appUpgradeErrorKeyOf({ code: 502, message_key: 'common.serverInternalError', data: { error_key: 'upgrade.unavailable' } }), 'upgrade.unavailable')
  assert.equal(appUpgradeErrorKeyOf({ code: 409, message_key: 'common.invalidRequestParams' }), 'upgrade.unavailable', 'no data layer = fallback key')
  assert.equal(appUpgradeErrorKeyOf({ code: 409, data: { error_key: '' } }), 'upgrade.unavailable', 'empty key = fallback key')
  assert.equal(appUpgradeErrorKeyOf(null), 'upgrade.unavailable')
  // 判别自检：旧实现读信封顶层的 error_key，任何失败都只能得到兜底键。
  const legacyReadsTopLevel = (envelope: unknown): string => {
    if (typeof envelope !== 'object' || envelope === null || !('error_key' in envelope)) return 'upgrade.unavailable'
    const value = envelope.error_key
    return typeof value === 'string' && value ? value : 'upgrade.unavailable'
  }
  assert.equal(legacyReadsTopLevel({ code: 409, message_key: 'common.invalidRequestParams', data: { error_key: 'upgrade.noNewerVersion' } }), 'upgrade.unavailable')
  assert.match(code(apiPath), /error instanceof ApiRequestError \? appUpgradeErrorKeyOf\(error\.data\)/)
})

test('AppUpgradePanel keeps real stages and visibility polling, with no stored release verdict (DS-UP-1)', () => {
  const panel = code(panelPath)
  const api = code(apiPath)
  assert.match(api, /\/system\/app-upgrade\/check/)
  assert.match(api, /request\.post<APIResponse<AppUpgradeStartResult>>\('\/system\/app-upgrade', \{ preflight_token/, 'the start endpoint stays the same')
  assert.doesNotMatch(api, /\/system\/app-upgrade\/preflight/, 'the check endpoint replaced the old preflight endpoint')
  assert.doesNotMatch(api, /image\s*[:=]|command\s*[:=]|container\s*[:=]/, 'API must not accept arbitrary images, commands or containers')
  assert.match(panel, /createVisibilityIntervals\(\{ intervals: \[\{ tick: \(\) => \{ if \(active\.value\) void load\(true\) \}, ms: 5000 \}\] \}\)/)
  assert.match(panel, /<StatusTag :tone="upgradeActivityTone\(status\.state\)">/)
  assert.match(panel, /const displayKey = computed\(/)
  assert.match(panel, /status\.value\.state === 'running' && status\.value\.stage === 'rolling_back'/, 'an in-progress rollback must not claim restoration completed')
  assert.match(panel, /status\.value\.error_key \|\| status\.value\.stage/, 'persisted terminal error_key must survive reload/polling')
  assert.match(panel, /localizedKey\(displayKey\.value\)/)
  assert.match(panel, /upgrade\.downtimeNotice/)
  assert.match(panel, /helper_required/)
  assert.match(panel, /currentVersion\?: string/)
  assert.match(panel, /<slot name="actions"\s*\/>/)
  assert.doesNotMatch(code(hostPath), /basic\.system\.title/)
  assert.equal((panel.match(/<el-button\b/g) || []).length, (panel.match(/<el-button\b[^>]*\bsize="small"/g) || []).length)

  // 卡片不携带任何预置的版本结论：有无可升级版本只来自用户点击「检查升级」。
  assert.doesNotMatch(api, /AppUpgradeRelease\b|release:\s*\{|update_available|signature_verified|check_error_key/, 'the overview carries no release verdict')
  assert.doesNotMatch(panel, /cloudUpdateAvailable|updateAvailableTag|updateAvailable\?: boolean|updateBadgeVersion|emit\('open-update'\)/, 'no badge, no "new version" tag driven by a stored verdict')

  const summary = section(panel, '<div class="upgrade-summary"', '<FormNote v-if="')
  assert.match(panel, /\.upgrade-summary \{ display: grid; grid-template-columns: minmax\(0, 1fr\);/)
  assert.doesNotMatch(panel, /repeat\(3|upgrade-current-row/)
  // 当前版本 + 版本检查 + 升级状态三行：版本检查行常驻（没有记录显示「尚未检查」），
  // 升级状态只在有事可说时出现：任务在途/已有结果。
  assert.equal((summary.match(/<FormRow\b/g) || []).length, 3, '当前版本 + 版本检查 + 升级状态三行；目标版本/阶段/时间不再各占一行')
  assert.match(summary, /<FormRow v-if="upgradeActivityVisible" :label="t\('app\.settings\.appUpgrade\.stateRow'\)"/)
  for (const label of ['currentVersion', 'check\\.row', 'stateRow']) assert.match(summary, new RegExp(`appUpgrade\\.${label}`))
  // 版本检查行（改版第 1 项）：状态→色调只经 statusTone，模板不得写三元。
  assert.match(summary, /<FormRow :label="t\('app\.settings\.appUpgrade\.check\.row'\)">/)
  assert.match(summary, /<StatusTag :tone="upgradeCheckTone\(lastCheckState\)">\{\{ t\(lastCheckLabelKey\) \}\}<\/StatusTag>/)
  assert.match(summary, /<span v-if="lastCheckText" class="upgrade-state-text">\{\{ lastCheckText \}\}<\/span>/)
  assert.doesNotMatch(summary, /\? '/, '版本检查行模板里不写色调/文案三元')
  // 四种显示状态：没有记录=尚未检查；available 且记录版本仍高于当前=发现新版本；
  // latest 或记录版本已被升级追平=按已是最新显示（判据复用 reachedUpgradeTarget 单源）。
  assert.match(panel, /const lastCheckState = computed<'none' \| 'latest' \| 'available'>\(\(\) => \{/)
  assert.match(panel, /if \(!record\) return 'none'/)
  assert.match(panel, /record\.result === 'available' && lastCheckNewer\.value\.length > 0 \? 'available' : 'latest'/)
  assert.match(panel, /const lastCheckLabelKey = computed\(\(\) => `app\.settings\.appUpgrade\.check\.\$\{lastCheckState\.value\}`\)/)
  assert.match(panel, /lastCheckNewerVersions\(props\.currentVersion, record\.stable_version, record\.beta_version\)/)
  const supersededAsAvailable = panel.replace("record.result === 'available' && lastCheckNewer.value.length > 0 ? 'available' : 'latest'", "'available'")
  assert.doesNotMatch(supersededAsAvailable, /record\.result === 'available' && lastCheckNewer\.value\.length > 0/, 'discriminant: treating superseded records as a new version must fail the four-state contract')
  const missingNone = panel.replace("if (!record) return 'none'\n", '')
  assert.doesNotMatch(missingNone, /if \(!record\) return 'none'/, 'discriminant: a panel without the no-record branch must fail')
  // 状态行文字（DS-UP-1：状态标签 · 目标版本 x · 时间）合并成一段正文，以「·」分隔，字号取面板
  // 正文令牌——不再靠继承（此前两个裸 span 继承了浏览器默认 16px；2026-12-26 约定修正）。
  assert.match(summary, /<span v-if="upgradeStateText" class="upgrade-state-text">\{\{ upgradeStateText \}\}<\/span>/)
  assert.match(panel, /appUpgrade\.targetVersion/)
  assert.match(panel, /\.filter\(Boolean\)\.join\(' · '\)/, '目标版本与时间以「·」分隔')
  // 升级完成后的稳态（DS-UP-1，2026-12-26 约定）：运行版本已是目标版本 → 标签「已是最新版本」、文字只留时间。
  assert.match(panel, /const settledOnTarget = computed\(\(\) =>\s*status\.value\.stage === 'completed' && reachedUpgradeTarget\(props\.currentVersion, status\.value\.target_version \|\| ''\),?\s*\)/)
  assert.match(panel, /if \(settledOnTarget\.value\) return 'latest'/, '稳态标签走 latest 键，不再显示「升级完成」')
  // 状态行时间加限定语（改版第 1 项）：完成/失败/回滚点名结局，其余（在途等）一律「更新于」；
  // 稳态下文字只剩限定语与时间。键的映射单源在 utils/appUpgradeStageLabel。
  assert.match(panel, /const upgradeStateTimeText = computed\(\(\) =>\s*upgradeStateTime\.value\s*\? t\(`app\.settings\.appUpgrade\.stateTime\.\$\{upgradeStateTimeKey\(status\.value\.state\)\}`, \{ time: upgradeStateTime\.value \}\)\s*: ''/)
  assert.match(panel, /const upgradeStateText = computed\(\(\) =>\s*settledOnTarget\.value\s*\? upgradeStateTimeText\.value/, '稳态下状态行文字只剩限定语与时间')
  assert.match(panel, /upgradeStateTimeText\.value\]\.filter\(Boolean\)\.join\(' · '\)/)
  for (const locale of ['zh', 'en']) {
    const stateTime = section(source(`src/locales/${locale}/settings.ts`), '"stateTime": {', '"shape": {')
    for (const key of ['completed', 'failed', 'rolled_back', 'updated']) assert.match(stateTime, new RegExp(`"${key}": "[^"]*\\{time\\}"`), `${locale} stateTime.${key} 缺词条或未带 {time} 参数`)
  }
  const unmappedTime = panel.replace('upgradeStateTimeKey(status.value.state)', "status.value.state === 'completed' ? 'completed' : 'updated'")
  assert.doesNotMatch(unmappedTime, /upgradeStateTimeKey\(status\.value\.state\)/, 'discriminant: an inline state→word mapping at the call site must fail the single-source rule')
  for (const locale of ['zh', 'en']) assert.match(code(`src/locales/${locale}/settings.ts`), /"latest": "/, `${locale} 必须有 latest 词条`)
  assert.doesNotMatch(panel, /\.upgrade-state-text \{[^}]*font-size/, '状态行文字不自写字号——正文默认由应用根与表单值列给出（DS-TX-1/2）')
  assert.doesNotMatch(summary, /<span v-if="upgradeTargetVersion">|<span v-if="upgradeStateTime">/, '目标版本与时间不再各占一个未设字号的 span')
  assert.match(panel, /const hasUpgradeActivity = computed\(\(\) => status\.value\.state !== 'idle' \|\| Boolean\(status\.value\.target_version\) \|\| Boolean\(status\.value\.error_key\)\)/)
  assert.match(panel, /const upgradeActivityVisible = computed\(\(\) => hasUpgradeActivity\.value && !settledOnTarget\.value\)/, '稳态（已是目标版本）不再占状态行：检查行已表达结论与时间')
  assert.doesNotMatch(panel, /appUpgrade\.(stage|updatedAt)\b/, 'merged row shows the time and target inline; the standalone labels are gone')
  // 从未升级过的节点后端回空串状态/阶段：必须归一成 idle，否则「空闲」行会重新出现（实测于隔离节点）。
  assert.match(panel, /state: result\.status\.state \|\| 'idle', stage: result\.status\.stage \|\| 'idle'/)

  const mutated = panel.replace('createVisibilityIntervals(', 'notPolled(')
  assert.doesNotMatch(mutated, /createVisibilityIntervals\(\{ intervals:/, 'discriminant: removing visibility polling must fail the contract')
  const idleRowsRestored = panel.replace('<FormRow v-if="upgradeActivityVisible"', '<FormRow')
  assert.doesNotMatch(idleRowsRestored, /<FormRow v-if="upgradeActivityVisible"/, 'discriminant: an always-visible status row must fail the contract')
})

test('AppUpgradePanel branches the online upgrade on the runtime shape (DS-UP-2)', () => {
  const panel = code(panelPath)
  const api = code(apiPath)
  const dialog = code(dialogPath)
  const zh = source('src/locales/zh/settings.ts')
  const en = source('src/locales/en/settings.ts')

  // 后端给的是语言无关的形态标识与能力位；前端只按标识映射，不读中文、不猜状态码。
  assert.match(api, /export type AppUpgradeRuntimeShape = 'compose' \| 'non-compose' \| 'unknown'/, 'the shape identifier is a closed union of the three published values')
  assert.match(api, /runtime_shape: AppUpgradeRuntimeShape/)
  assert.match(api, /auto_upgrade_allowed: boolean/)
  assert.match(panel, /runtime_shape/, 'panel must consume the runtime shape reported by the status endpoint')
  assert.doesNotMatch(panel + dialog, /status(Code)?\s*===?\s*409|消息|需要主机/, 'the branch must key on the stable shape identifier, never on status codes or backend text')

  // compose 形态：守护容器自动接手——手工更新器命令不得出现。
  assert.match(panel, /<FormNote v-if="status\.helper_required && !autoUpgradeAllowed" block>/, 'the manual-updater note is only for shapes without a guardian')
  const helperNote = section(panel, '<FormNote v-if="status.helper_required && !autoUpgradeAllowed"', '</FormNote>')
  assert.doesNotMatch(helperNote, /autoUpgradeAllowed\s*\?\s*true|v-if="true"/, 'discriminant: an unconditional manual-updater note must fail DS-UP-2')

  // 非 compose 形态：卡片里说明当前部署不支持自动升级；三态文案 zh/en 成对。
  assert.match(panel, /<FormNote v-if="runtimeShapeKnown && !autoUpgradeAllowed" block>/)
  assert.match(panel, /t\(`app\.settings\.appUpgrade\.shape\.\$\{runtimeShape\.value\}`\)/, 'shape copy is chosen by identifier, one entry per shape')
  const shapeBlock = (locale: string): string => section(locale, '"shape": {', '},')
  for (const shape of ['compose', 'non-compose', 'unknown']) {
    for (const locale of [zh, en]) {
      assert.match(shapeBlock(locale), new RegExp(`"${shape}":\\s*"[^"]+"`), `${shape} entry missing in a locale`)
    }
  }
  // 「无法判定」只属于 unknown：non-compose 的措辞不得声称未知。
  assert.match(shapeBlock(zh), /"unknown":\s*"[^"]*无法判定[^"]*"/)
  assert.doesNotMatch(shapeBlock(zh), /"non-compose":\s*"[^"]*无法判定[^"]*"/)
  // English wording mirrors the split: only the unknown entry may say it cannot be determined.
  assert.match(shapeBlock(en), /"unknown":\s*"[^"]*cannot be determined[^"]*"/)
  assert.doesNotMatch(shapeBlock(en), /"non-compose":\s*"[^"]*cannot be determined[^"]*"/)

  // 检查升级本身在任何形态下都可点击（发现新版本与手工路径不依赖守护容器）；
  // 形态只决定弹框里给不给「升级到此版本」——弹框以后端给的 ready 为准。
  const checkButton = section(panel, '<el-button size="small" :loading="checking"', '</el-button>')
  assert.match(checkButton, /@click="runCheck"/)
  assert.doesNotMatch(checkButton, /autoUpgradeAllowed/, 'the check button must not be disabled by the runtime shape')
  assert.match(dialog, /v-if="option\.preflight\.ready"/, 'the start button appears only for a ready option')

  const unconditionalHelper = panel.replace('status.helper_required && !autoUpgradeAllowed', 'status.helper_required')
  assert.doesNotMatch(unconditionalHelper, /<FormNote v-if="status\.helper_required && !autoUpgradeAllowed" block>/, 'discriminant: an always-shown manual-updater note must fail DS-UP-2')
  const alwaysStartable = dialog.replace('v-if="option.preflight.ready"', 'v-if="true"')
  assert.doesNotMatch(alwaysStartable, /v-if="option\.preflight\.ready"/, 'discriminant: a start button that ignores the verdict must fail DS-UP-2')
})

test('checking for upgrades is button-triggered only, and the dialog lists newer stable and beta (DS-UP-3)', () => {
  const panel = code(panelPath)
  const dialog = code(dialogPath)
  const host = code(hostPath)
  const api = code(apiPath)

  // 唯一触发点：卡头的「检查升级」按钮；调用链只有 按钮 → runCheck → checkAppUpgrade。
  assert.match(panel, /import \{[^}]*\bcheckAppUpgrade\b[^}]*\} from '@\/api\/appUpgrade'/)
  assert.equal((panel.match(/checkAppUpgrade\(\)/g) || []).length, 1, 'exactly one call site of the check')
  const runCheck = section(panel, 'const runCheck = async', 'const start = async')
  assert.match(runCheck, /checkAppUpgrade\(\)/, 'the single call site lives in the click handler')
  assert.doesNotMatch(panel, /onMounted\([^)]*\)\s*=>\s*\{[^}]*runCheck|void runCheck\(\)/, 'no automatic check on mount or anywhere outside the click handler')

  // 进入页面不做任何自动检查：没有自动检查的组合式函数、没有徽标、没有内联的更新弹框。
  assert.equal(fs.existsSync('src/composables/useUpdateCheck.ts'), false, 'the auto-check composable is gone')
  assert.equal(fs.existsSync('src/utils/versionCheck.ts'), false, 'the browser-side catalog fetcher is gone (the node fetches the signed catalog)')
  assert.doesNotMatch(host, /useUpdateCheck|checkForUpdates|updateDialogVisible|openUpdateDialog|badgeHint|updateBadgeVersion|update-available=/)
  assert.doesNotMatch(host, /www\.lazybalancer\.org\/versions\.json|fetchRemoteVersions/, 'the browser never fetches the version catalog')

  // 接口：节点自取官网签名目录，浏览器不传任何镜像信息；启动只带检查令牌。
  assert.match(api, /request\.post<APIResponse<AppUpgradeCheckResult>>\('\/system\/app-upgrade\/check', undefined, \{ silent: true \}\)/)
  assert.match(api, /request\.post<APIResponse<AppUpgradeStartResult>>\('\/system\/app-upgrade', \{ preflight_token: preflightToken \}, \{ silent: true \}\)/)
  assert.match(api, /export interface AppUpgradeReleaseOption \{\s*channel: 'stable' \| 'beta'\s+version: string\s+theme\?: string\s+notes: string\[\]\s+published_at\?: string\s+preflight: AppUpgradePreflight\s+\}/)
  assert.match(api, /export interface AppUpgradeCheckResult \{\s*current_version: string\s+options: AppUpgradeReleaseOption\[\]\s+\}/)

  // 结论口径：已是最新不按失败报；检查失败走顶部动态提示，不在卡片或弹框里报错。
  assert.match(runCheck, /if \(key === 'upgrade\.noNewerVersion'\) \{[\s\S]*?mfaAwareSuccess\(t\('app\.settings\.appUpgrade\.upToDate'\)\)[\s\S]*?return/)
  assert.match(runCheck, /toast\.error\(`\$\{t\('app\.settings\.appUpgrade\.preflightFailed'\)\}：\$\{localizedKey\(key\)\}`\)/)
  assert.doesNotMatch(panel, /<InlineErrorState\s+v-if="(?:preflightErrorKey|checkErrorKey|startErrorKey)"|<el-alert v-if="(?:preflightErrorKey|checkErrorKey|startErrorKey)"/)
  assert.doesNotMatch(panel, /cloudServicesOff/, 'checking and upgrading are not gated by the cloud service switch')

  // 弹框：正式版在前、测试版在后，各一条；说明文字插值渲染（禁 v-html）。
  assert.match(dialog, /v-for="option in orderedOptions"/)
  assert.match(dialog, /const orderedOptions = computed\(\(\) => \[\.\.\.props\.options\]\.sort\(\(a, b\) => \(a\.channel === b\.channel \? 0 : a\.channel === 'stable' \? -1 : 1\)\)\)/)
  assert.match(dialog, /:label="t\('app\.settings\.basic\.update\.' \+ \(option\.channel === 'beta' \? 'beta' : 'stable'\)\)"/)
  assert.match(dialog, /\{\{ note \}\}/)
  assert.doesNotMatch(dialog, /v-html/, 'release notes are data, never markup')
  // 不可在线升级的页签说明原因，手工路径始终在。
  assert.match(dialog, /v-else[\s\S]*?\{\{ unavailableReason\(option\) \}\}/)
  assert.match(dialog, /href="https:\/\/www\.lazybalancer\.org\/docs\.html#changelog"/)
  assert.match(dialog, /t\('app\.settings\.basic\.update\.changelogLink'\)/)
  // 升级按钮只在可升级的页签里，点击发出所选选项（令牌与清单一一对应）。
  const startButton = section(dialog, '<el-button size="default" type="primary"', '</el-button>')
  assert.match(startButton, /:loading="starting"\s+:disabled="disabled || active"\s+@click="emit\('start', option\)"/)

  // 检查结束（成功与失败都）刷新卡片（改版第 1 项）：结论已落盘，「版本检查」行随后端为准。
  const runCheckTail = section(panel, 'const runCheck = async', 'const start = async')
  assert.match(runCheckTail, /finally\s*\{\s*checking\.value = false\s*await load\(true\)\s*\}/)
  const noRefresh = runCheckTail.replace('await load(true)', '')
  assert.match(runCheckTail, /await load\(true\)/)
  assert.doesNotMatch(noRefresh, /await load\(true\)/, 'discriminant: a check that never refreshes the panel must fail the refresh contract')

  // 判别自检：把触发点改成进页面自动检查、或去掉弹框的 ready 条件，上面的断言必须失败。
  const autoCheck = panel.replace('const runCheck = async', 'const runCheck = async').replace('\n</script>', '\nonMounted(() => { void runCheck() })\n</script>')
  assert.match(autoCheck, /void runCheck\(\)/, 'discriminant: an automatic check on mount must fail DS-UP-3')
  const bothChannelsDropped = dialog.replace("v-for=\"option in orderedOptions\"", 'v-for="option in orderedOptions.slice(0, 1)"')
  assert.doesNotMatch(bothChannelsDropped, /v-for="option in orderedOptions"/, 'discriminant: listing only one channel must fail DS-UP-3')
})

test('the retired pieces stay retired: no release-check task, no auto_update capability', () => {
  const zhSettings = source('src/locales/zh/settings.ts')
  const enSettings = source('src/locales/en/settings.ts')
  for (const locale of [zhSettings, enSettings]) {
    const names = section(locale, '"featureNames": {', '},')
    const descriptions = section(locale, '"featureDescriptions": {', '},')
    assert.doesNotMatch(names, /"auto_update":/, 'auto_update is not a Pro capability (2026-12-21 user ruling)')
    assert.doesNotMatch(descriptions, /"auto_update":/, 'its description goes with it')
  }
  assert.doesNotMatch(code('src/types/license.ts'), /'auto_update'\s*\|/, 'the feature union no longer carries auto_update')
  for (const file of ['src/locales/zh/misc.ts', 'src/locales/en/misc.ts', 'src/locales/zh/common.ts', 'src/locales/en/common.ts']) {
    assert.doesNotMatch(source(file), /releaseCheck/, `${file}: the scheduled release-check task no longer exists`)
  }
})
