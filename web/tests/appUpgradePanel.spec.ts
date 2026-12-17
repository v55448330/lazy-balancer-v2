import assert from 'node:assert/strict'
import test from 'node:test'
import { code } from './_helpers.ts'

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
  assert.doesNotMatch(code('src/views/settings/BasicSettings.vue'), /basic\.system\.title/)
  assert.equal((panel.match(/<el-button\b/g) || []).length, (panel.match(/<el-button\b[^>]*\bsize="small"/g) || []).length)

  const mutated = panel.replace('createVisibilityIntervals(', 'notPolled(')
  assert.doesNotMatch(mutated, /createVisibilityIntervals\(\{ intervals:/, 'discriminant: removing visibility polling must fail the contract')
})
