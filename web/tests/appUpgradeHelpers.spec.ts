import assert from 'node:assert/strict'
import test from 'node:test'
import { appUpgradeStageLabel, reachedUpgradeTarget } from '../src/utils/appUpgradeStageLabel.ts'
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

test('reachedUpgradeTarget：运行版本等于目标版本或版本号前三段更新才算已到目标；缺值、更低、同号异通道都不算', () => {
  // 升级刚完成：运行版本就是目标版本。
  assert.equal(reachedUpgradeTarget('v2.5.2-beta', 'v2.5.2-beta'), true)
  // 之后又部署了更新的版本（手工或再次升级）：同样是「已是最新版本」的稳态。
  assert.equal(reachedUpgradeTarget('v2.5.3-beta', 'v2.5.2-beta'), true)
  assert.equal(reachedUpgradeTarget('v2.6.0', 'v2.5.9'), true)
  // 升级没留住（被旧镜像覆盖、或被强制成旧版本号）：不得冒充「已是最新版本」。
  assert.equal(reachedUpgradeTarget('v2.5.1-beta', 'v2.5.2-beta'), false)
  // 同号不同通道：v2.5.2 低于 v2.5.2-beta（语义化版本：预发布高于同号正式版）。
  assert.equal(reachedUpgradeTarget('v2.5.2', 'v2.5.2-beta'), false)
  // 缺值或认不出版本号：保守判否。
  assert.equal(reachedUpgradeTarget('', 'v2.5.2-beta'), false)
  assert.equal(reachedUpgradeTarget('v2.5.2-beta', ''), false)
  assert.equal(reachedUpgradeTarget('latest', 'v2.5.2-beta'), false)
})
