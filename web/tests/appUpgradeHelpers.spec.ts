import assert from 'node:assert/strict'
import test from 'node:test'
import { appUpgradeStageLabel } from '../src/utils/appUpgradeStageLabel.ts'
import { releaseChannelTone, upgradeActivityTone } from '../src/utils/statusTone.ts'

// 升级域的两个纯函数：稳定键 → 界面文案，发布通道 / 升级状态 → 语义色。

test('appUpgradeStageLabel：有词条按键取文案，没有词条原样显示键，空值按 idle', () => {
  const table: Record<string, string> = {
    'app.settings.appUpgrade.stages.idle': '空闲',
    'app.settings.appUpgrade.stages.queued': '等待执行',
    'app.settings.appUpgrade.stages.upgrade.healthGateFailed': '新版本健康门禁失败，已回滚原版本',
  }
  const t = (key: string): string => table[key] ?? key
  const te = (key: string): boolean => key in table
  assert.equal(appUpgradeStageLabel('idle', t, te), '空闲')
  assert.equal(appUpgradeStageLabel('queued', t, te), '等待执行')
  // 后端的稳定键（阶段 / 检查项 / 失败原因）与前端阶段表同一命名空间。
  assert.equal(appUpgradeStageLabel('upgrade.healthGateFailed', t, te), '新版本健康门禁失败，已回滚原版本')
  // 没有词条：显示键本身，不显示空白或报错。
  assert.equal(appUpgradeStageLabel('upgrade.someFutureKey', t, te), 'upgrade.someFutureKey')
  // 空值：从未升级过的节点后端回空串状态，按 idle 取文案。
  assert.equal(appUpgradeStageLabel('', t, te), '空闲')
})

test('releaseChannelTone：测试版 warning、正式版 success；未知或空值按正式版', () => {
  assert.equal(releaseChannelTone('beta'), 'warning')
  assert.equal(releaseChannelTone('stable'), 'success')
  assert.equal(releaseChannelTone('nightly'), 'success')
  assert.equal(releaseChannelTone(undefined), 'success')
})

test('upgradeActivityTone：随升级任务状态取色，空状态按 info', () => {
  assert.equal(upgradeActivityTone('running'), 'success')
  assert.equal(upgradeActivityTone('success'), 'success')
  assert.equal(upgradeActivityTone('failed'), 'danger')
  // 从未升级过的节点：后端回空串状态，按中性色，不得猜成成功。
  assert.equal(upgradeActivityTone(''), 'info')
  assert.equal(upgradeActivityTone('someFutureState'), 'info')
})
