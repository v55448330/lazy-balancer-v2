import assert from 'node:assert/strict'
import test from 'node:test'
import { appUpgradeStageLabel, lastCheckNewerVersions, reachedUpgradeTarget, upgradeStateTimeKey } from '../src/utils/appUpgradeStageLabel.ts'
import { releaseChannelTone, upgradeActivityTone, upgradeCheckTone } from '../src/utils/statusTone.ts'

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

test('upgradeStateTimeKey：完成/失败/回滚各点名结局，其余（在途、取消、空值）一律「更新于」', () => {
  assert.equal(upgradeStateTimeKey('completed'), 'completed')
  assert.equal(upgradeStateTimeKey('failed'), 'failed')
  assert.equal(upgradeStateTimeKey('rolled_back'), 'rolled_back')
  assert.equal(upgradeStateTimeKey('running'), 'updated')
  assert.equal(upgradeStateTimeKey('queued'), 'updated')
  assert.equal(upgradeStateTimeKey('canceled'), 'updated')
  assert.equal(upgradeStateTimeKey(''), 'updated')
})

test('lastCheckNewerVersions：只留仍高于当前运行版本的记录（IsNewerVersion 同语义），正式版在前、去重、缺值丢弃', () => {
  // 两个通道都比当前新：正式版在前。
  assert.deepEqual(lastCheckNewerVersions('v2.5.1-beta', 'v2.5.2', 'v2.5.2-beta'), ['v2.5.2', 'v2.5.2-beta'])
  // 检查之后已经升级过（记录版本都不高于当前）：空列表 → 卡片按「已是最新版本」显示。
  assert.deepEqual(lastCheckNewerVersions('v2.5.2', 'v2.5.2', 'v2.5.2-beta'), [])
  // beta 节点转正路径：同号正式版高于预发布，仍算新版本。
  assert.deepEqual(lastCheckNewerVersions('v2.5.2-beta', 'v2.5.2', 'v2.5.2-beta'), ['v2.5.2'])
  // 只有 beta 比当前新。
  assert.deepEqual(lastCheckNewerVersions('v2.5.2', 'v2.5.2', 'v2.5.3-beta'), ['v2.5.3-beta'])
  // 两通道同版本串：去重成一条。
  assert.deepEqual(lastCheckNewerVersions('v2.5.1', 'v2.5.2', 'v2.5.2'), ['v2.5.2'])
  // 空串/空白丢弃。
  assert.deepEqual(lastCheckNewerVersions('v2.5.1', '', '  '), [])
  // 任一侧认不出（手工部署的怪串）：保守按不算新版本（后端 IsNewerVersion 同口径）。
  assert.deepEqual(lastCheckNewerVersions('latest', 'v2.5.2', ''), [])
})

test('upgradeCheckTone：尚未检查=info、已是最新=success、发现新版本=warning', () => {
  assert.equal(upgradeCheckTone('none'), 'info')
  assert.equal(upgradeCheckTone('latest'), 'success')
  assert.equal(upgradeCheckTone('available'), 'warning')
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
