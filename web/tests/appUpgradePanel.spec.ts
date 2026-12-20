import assert from 'node:assert/strict'
import test from 'node:test'
import { code, section, source } from './_helpers.ts'
import { appUpgradeErrorKeyOf } from '../src/utils/appUpgradeErrorKey.ts'

const panelPath = 'src/components/settings/AppUpgradePanel.vue'
const apiPath = 'src/api/appUpgrade.ts'

test('appUpgradeErrorKeyOf reads the stable key from the envelope data layer', () => {
  assert.equal(appUpgradeErrorKeyOf({ code: 409, message_key: 'common.invalidRequestParams', data: { error_key: 'upgrade.noNewerVersion' } }), 'upgrade.noNewerVersion')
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

test('AppUpgradePanel keeps signed preflight, real stages and visibility polling', () => {
  const panel = code(panelPath)
  const api = code(apiPath)
  assert.match(api, /\/system\/app-upgrade\/preflight/)
  assert.match(api, /\/system\/app-upgrade/)
  assert.doesNotMatch(api, /image\s*[:=]|command\s*[:=]|container\s*[:=]/, 'API must not accept arbitrary images, commands or containers')
  assert.match(panel, /createVisibilityIntervals\(\{ intervals: \[\{ tick: \(\) => \{ if \(active\.value\) void load\(true\) \}, ms: 5000 \}\] \}\)/)
  assert.match(panel, /<StatusTag :tone="upgradeActivityTone\(cloudUpdateAvailable, status\.state\)">/)
  assert.match(panel, /const displayKey = computed\(/)
  assert.match(panel, /status\.value\.state === 'running' && status\.value\.stage === 'rolling_back'/, 'an in-progress rollback must not claim restoration completed')
  assert.match(panel, /status\.value\.error_key \|\| status\.value\.stage/, 'persisted terminal error_key must survive reload/polling')
  assert.match(panel, /localizedKey\(displayKey\.value\)/)
  assert.match(panel, /upgrade\.downtimeNotice/)
  assert.match(panel, /helper_required/)
  assert.match(panel, /currentVersion\?: string/)
  assert.match(panel, /updateAvailable\?: boolean/)
  assert.match(panel, /updateBadgeVersion\?: string/)
  assert.match(panel, /emit\('open-update'\)/)
  assert.match(panel, /<slot name="actions"\s*\/>/)
  assert.doesNotMatch(code('src/views/settings/BasicSettings.vue'), /basic\.system\.title/)
  assert.equal((panel.match(/<el-button\b/g) || []).length, (panel.match(/<el-button\b[^>]*\bsize="small"/g) || []).length)

  const summary = section(panel, '<div class="upgrade-summary"', '<FormNote v-if="')
  assert.match(panel, /\.upgrade-summary \{ display: grid; grid-template-columns: minmax\(0, 1fr\);/)
  assert.doesNotMatch(panel, /repeat\(3|upgrade-current-row/)
  // 升级状态合并为一行，且只在有事可说时出现：任务在途/已有结果，或云端清单提示有新版本。
  assert.equal((summary.match(/<FormRow\b/g) || []).length, 2, '当前版本 + 升级状态两行；目标版本/阶段/时间不再各占一行')
  assert.match(summary, /<FormRow v-if="upgradeActivityVisible" :label="t\('app\.settings\.appUpgrade\.stateRow'\)"/)
  for (const label of ['currentVersion', 'stateRow', 'targetVersion']) assert.match(summary, new RegExp(`appUpgrade\\.${label}`))
  assert.match(panel, /cloudUpdateAvailable\.value \? t\('app\.settings\.appUpgrade\.updateAvailableTag'\)/)
  assert.match(panel, /const hasUpgradeActivity = computed\(\(\) => status\.value\.state !== 'idle' \|\| Boolean\(status\.value\.target_version\) \|\| Boolean\(status\.value\.error_key\)\)/)
  assert.match(panel, /const cloudUpdateAvailable = computed\(\(\) => !hasUpgradeActivity\.value && overview\.value\.release\.update_available === true\)/)
  assert.doesNotMatch(panel, /appUpgrade\.(stage|updatedAt)\b/, 'merged row shows the time and target inline; the standalone labels are gone')
  // 从未升级过的节点后端回空串状态/阶段：必须归一成 idle，否则「空闲」行会重新出现（实测于隔离节点）。
  assert.match(panel, /state: result\.status\.state \|\| 'idle', stage: result\.status\.stage \|\| 'idle'/)

  // 检查升级：官网目录读不到必须在提示里说明；云端回「无新版本」不按失败报。
  assert.match(panel, /const catalogReachable = versions !== null/)
  // 官网目录里该通道没有比当前新的版本（含暂无条目）= 已是最新；只有目录确实有新版本才说「云端尚未跟上」。
  assert.match(panel, /const catalogHasNewer = Boolean\(versions && latest && currentParsed && isNewer\(latest\.version, resolvedCurrentVersion\.value\)\)/)
  assert.match(panel, /if \(versions && currentParsed && !catalogHasNewer\) \{/)
  assert.match(panel, /\} else if \(catalogHasNewer\) \{\s*toast\.warning\(t\('app\.settings\.appUpgrade\.catalogNewerCloudPending', \{ version: latest\?\.version \?\? '' \}\)\)/)
  assert.match(panel, /if \(key === 'upgrade\.noNewerVersion'\) \{/)
  assert.match(panel, /if \(!catalogReachable\) \{\s*toast\.warning\(t\('app\.settings\.appUpgrade\.catalogUnreachableCloudNoRelease'\)\)/)
  assert.match(panel, /toast\.warning\(t\('app\.settings\.appUpgrade\.cloudNoNewRelease'\)\)/)
  assert.match(panel, /catalogReachable \? '' : t\('app\.settings\.appUpgrade\.catalogUnreachablePrefix'\)/)

  const mutated = panel.replace('createVisibilityIntervals(', 'notPolled(')
  assert.doesNotMatch(mutated, /createVisibilityIntervals\(\{ intervals:/, 'discriminant: removing visibility polling must fail the contract')
  const idleRowsRestored = panel.replace('<FormRow v-if="upgradeActivityVisible"', '<FormRow')
  assert.doesNotMatch(idleRowsRestored, /<FormRow v-if="upgradeActivityVisible"/, 'discriminant: an always-visible status row must fail the contract')
})

test('AppUpgradePanel branches the upgrade entry on the runtime shape (DS-UP-2)', () => {
  const panel = code(panelPath)
  const api = code(apiPath)
  const zh = source('src/locales/zh/settings.ts')
  const en = source('src/locales/en/settings.ts')

  // 后端给的是语言无关的形态标识与能力位；前端只按标识映射，不读中文、不猜状态码。
  assert.match(api, /export type AppUpgradeRuntimeShape = 'compose' \| 'non-compose' \| 'unknown'/, 'the shape identifier is a closed union of the three published values')
  assert.match(api, /runtime_shape: AppUpgradeRuntimeShape/)
  assert.match(api, /auto_upgrade_allowed: boolean/)
  assert.match(panel, /runtime_shape/, 'panel must consume the runtime shape reported by the status endpoint')
  assert.doesNotMatch(panel, /status(Code)?\s*===?\s*409|消息|需要主机/, 'the branch must key on the stable shape identifier, never on status codes or backend text')

  // compose 形态：守护容器自动接手——手工更新器命令不得出现。
  const helperNote = section(panel, '<FormNote v-if="status.helper_required && !autoUpgradeAllowed"', '</FormNote>')
  assert.match(panel, /<FormNote v-if="status\.helper_required && !autoUpgradeAllowed" block>/, 'the manual-updater note is only for shapes without a guardian')
  assert.doesNotMatch(helperNote, /autoUpgradeAllowed\s*\?\s*true|v-if="true"/, 'discriminant: an unconditional manual-updater note must fail DS-UP-2')

  // 非 compose 形态：摘要下方说明当前部署不支持自动升级；三态文案 zh/en 成对。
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

  // 检查升级按钮在不可自动升级的形态下禁用并说明原因。
  // 判别自检（R-1）：把任一形态条件去掉，上面的断言必须失败——否则守卫是空转的。
  const unconditionalHelper = panel.replace('status.helper_required && !autoUpgradeAllowed', 'status.helper_required')
  assert.doesNotMatch(unconditionalHelper, /<FormNote v-if="status\.helper_required && !autoUpgradeAllowed" block>/, 'discriminant: an always-shown manual-updater note must fail DS-UP-2')
  const alwaysEnabledPreflight = panel.replace(' || !autoUpgradeAllowed"', '"')
  assert.doesNotMatch(alwaysEnabledPreflight, /:disabled="[^"]*!autoUpgradeAllowed[^"]*"/, 'discriminant: a preflight button that ignores the shape must fail DS-UP-2')

  const preflightEntry = section(panel, '<el-tooltip :disabled="autoUpgradeAllowed"', '</el-tooltip>')
  assert.match(preflightEntry, /:content="shapeHint"/, 'the disabled preflight button must still explain why (tooltip keyed on the shape copy)')
  assert.match(preflightEntry, /:show-after="200"/, 'tooltip follows DS-NT-5 (show-after 200)')
  assert.match(preflightEntry, /:disabled="[^"]*!autoUpgradeAllowed[^"]*"/, 'the preflight button must be disabled when auto-upgrade is not allowed')
})

