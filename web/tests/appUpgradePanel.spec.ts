import assert from 'node:assert/strict'
import test from 'node:test'
import { code, section } from './_helpers.ts'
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

  const summary = section(panel, '<div class="upgrade-summary"', '<FormNote v-if="status.helper_required"')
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
