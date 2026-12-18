import assert from 'node:assert/strict'
import test from 'node:test'
import { code, section } from './_helpers.ts'

const panelPath = 'src/components/settings/AppUpgradePanel.vue'
const apiPath = 'src/api/appUpgrade.ts'

test('AppUpgradePanel keeps signed preflight, real stages and visibility polling', () => {
  const panel = code(panelPath)
  const api = code(apiPath)
  assert.match(api, /\/system\/app-upgrade\/preflight/)
  assert.match(api, /\/system\/app-upgrade/)
  assert.doesNotMatch(api, /image\s*[:=]|command\s*[:=]|container\s*[:=]/, 'API must not accept arbitrary images, commands or containers')
  assert.match(panel, /createVisibilityIntervals\(\{ intervals: \[\{ tick: \(\) => \{ if \(active\.value\) void load\(true\) \}, ms: 5000 \}\] \}\)/)
  assert.match(panel, /stateTone\(status\.state\)/)
  assert.match(panel, /const displayKey = computed\(/)
  assert.match(panel, /status\.value\.state === 'running' && status\.value\.stage === 'rolling_back'/, 'an in-progress rollback must not claim restoration completed')
  assert.match(panel, /status\.value\.error_key \|\| status\.value\.stage/, 'persisted terminal error_key must survive reload/polling')
  assert.match(panel, /localizedKey\(displayKey\)/)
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
  assert.equal((summary.match(/<FormRow\b/g) || []).length, 4, '当前/目标版本、阶段与更新时间都必须是完整标签值行')
  for (const label of ['currentVersion', 'targetVersion', 'stage', 'updatedAt']) assert.match(summary, new RegExp(`appUpgrade\\.${label}`))

  const mutated = panel.replace('createVisibilityIntervals(', 'notPolled(')
  assert.doesNotMatch(mutated, /createVisibilityIntervals\(\{ intervals:/, 'discriminant: removing visibility polling must fail the contract')
})
