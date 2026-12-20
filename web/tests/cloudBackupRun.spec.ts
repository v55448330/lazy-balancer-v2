// 云备份「立即备份」的落定判定回归守卫
//   触发后按任务运行态停转圈（不是只等「上次备份时间」推进）；落定后按这次运行
//   有没有留痕给结果：成功出新行、失败提示原因、没有执行指向任务监控。
//
// 运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, section } from './_helpers.ts'
import { cloudBackupRunOutcome } from '../src/utils/cloudBackupStatus.ts'
import zhSettings from '../src/locales/zh/settings.ts'
import enSettings from '../src/locales/en/settings.ts'

test('一次运行的结果按「上次备份时间」是否越过触发前的值判定', () => {
  const before = '2026-12-20 07:00:00'
  // 状态都没读到：不得说成成功
  assert.equal(cloudBackupRunOutcome(null, before), 'not-run')
  // 时间没推进：这次运行没有留痕（未执行 / 被中止）
  assert.equal(cloudBackupRunOutcome({ last_run_at: before, last_result: 'success' }, before), 'not-run')
  // 时间推进：按结果分成功 / 失败；结果码缺失按失败（不得报成功）
  assert.equal(cloudBackupRunOutcome({ last_run_at: '2026-12-20 08:00:00', last_result: 'success' }, before), 'success')
  assert.equal(cloudBackupRunOutcome({ last_run_at: '2026-12-20 08:00:00', last_result: 'failed' }, before), 'failed')
  assert.equal(cloudBackupRunOutcome({ last_run_at: '2026-12-20 08:00:00' }, before), 'failed')
  // 首次备份：触发前没有「上次」
  assert.equal(cloudBackupRunOutcome({ last_run_at: '2026-12-20 08:00:00', last_result: 'success' }, undefined), 'success')
})

test('面板：轮询按任务运行态落定；失败、未执行、超时各有一句提示，原因按稳定键渲染', () => {
  const panel = code('src/components/settings/CloudBackupPanel.vue')
  const poll = section(panel, 'const pollRunUntilSettled', 'onMounted(')
  assert.match(poll, /if \(applied && status\.value\?\.running === false\) return 'settled'/, '任务不在运行即落定')
  assert.match(poll, /applied = await refreshHistory\(\)[\s\S]{0,400}if \(disposed \|\| props\.disabled \|\| props\.cloudServicesOff\) return 'aborted'/, '请求在途时关掉弹框：不拿触发前的旧状态判定落定')
  assert.doesNotMatch(poll, /lastRun !== lastRunBefore/, '不得只靠「上次备份时间」推进判定落定')
  const run = section(panel, 'const runNow = async', 'const showRecoveryKey')
  assert.match(run, /cloudBackupRunOutcome\(status\.value, lastRunBefore\)/)
  assert.match(run, /toast\.error\(t\('app\.settings\.cloudBackup\.runFailed', \{ reason: lastFailureReason\.value \|\| t\('app\.settings\.cloudBackup\.lastFailed'\) \}\)\)/)
  assert.match(run, /toast\.warning\(t\('app\.settings\.cloudBackup\.runNotCompleted'\)\)/)
  assert.match(run, /settle === 'timeout'[\s\S]{0,80}toast\.info\(t\('app\.settings\.cloudBackup\.runStillRunning'\)\)/)
  assert.match(panel, /storedMessageText\(\{ message_key: key \}\)/, '失败原因经 apiMessages 按稳定键渲染')
  assert.match(panel, /app\.settings\.cloudBackup\.lastFailedWithReason/, '「上次备份」失败时带原因')
  // 词条中英成对
  const zh = zhSettings.app.settings.cloudBackup
  const en = enSettings.app.settings.cloudBackup
  for (const key of ['runFailed', 'runNotCompleted', 'runStillRunning', 'lastFailedWithReason'] as const) {
    assert.ok(zh[key] && en[key], `词条 ${key} 中英必须成对`)
  }
  assert.deepEqual(Object.keys(zh).sort(), Object.keys(en).sort(), '云备份词条键集中英对等')
})
