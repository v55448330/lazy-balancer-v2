// 授权与云备份面板的异步/失败态回归守卫（PanelUXReview）。
// node --test 无 .vue 装载器；按本套件既有约定限段钉住真实状态机的写回顺序，
// 并对关键世代守卫做变异自检，避免断言本身随实现一起被删仍假绿。
import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, section } from './_helpers.ts'

const basic = (): string => code('src/views/settings/BasicSettings.vue')
const cloud = (): string => code('src/components/settings/CloudBackupPanel.vue')
const licenseLoader = (src: string): string => section(src, 'const loadLicenseSnapshot = async', 'const activating = ref')

const assertLatestLicenseGeneration = (src: string): void => {
  const load = licenseLoader(src)
  assert.match(load, /const generation = \+\+licenseSnapshotGeneration/, '每次快照读取必须取得新世代')
  const response = load.indexOf('await request.get')
  const guard = load.indexOf('if (generation !== licenseSnapshotGeneration) return')
  assert.ok(response >= 0 && guard > response, '响应落地后、任何状态写回前必须核对世代')
  for (const write of ['licenseOverview.value =', 'crowdState.value =', 'licenseSnapshotConfirmed.value = true']) {
    assert.ok(load.indexOf(write) > guard, `${write} 不得绕过最新世代守卫`)
  }
  const failed = section(load, '} catch {', '\n  return pro')
  assert.match(failed, /if \(generation !== licenseSnapshotGeneration\) return/, '旧请求失败不得覆盖新请求状态')
}

test('授权快照只允许最新世代写回 license/crowd/确认状态（含变异自检）', () => {
  const src = basic()
  assertLatestLicenseGeneration(src)
  assert.throws(
    () => assertLatestLicenseGeneration(src.replace('if (generation !== licenseSnapshotGeneration) return', '')),
    /响应落地后|不得绕过最新世代守卫/,
    '删除首个世代守卫必须让守卫测试变红',
  )
})

test('授权读取失败保留最后确认快照；首次失败不把 activation_supported 未知说成 false', () => {
  const src = basic()
  const load = licenseLoader(src)
  const failed = section(load, '} catch {', '\n  return pro')
  for (const forbidden of ['licenseOverview.value =', 'crowdState.value =']) {
    assert.doesNotMatch(failed, new RegExp(forbidden.replace(/[.*]/g, '\\$&')), `失败分支不得重置 ${forbidden}`)
  }
  assert.match(failed, /licenseLoadFailed\.value = true/)
  assert.match(src, /const licenseSnapshotConfirmed = ref\(false\)/)
  assert.match(load, /licenseSnapshotConfirmed\.value = true/, '只有成功响应才能确认快照')
  assert.match(code('src/components/settings/LicenseCard.vue'), /v-if="snapshotConfirmed && !status\.activation_supported"/, '未知激活能力不得显示为不支持')
})

test('首次授权读取失败：授权版本与状态为未知，不确认 Community/未激活', () => {
  const src = code('src/components/settings/LicenseCard.vue')
  assert.match(src, /const licenseEditionLabel = computed\(\(\) => !props\.snapshotConfirmed \? t\('app\.settings\.license\.editionUnknown'\) : isProLicense\.value/)
  assert.match(src, /<StatusTag :tone="licenseEditionTone\(licenseEditionForTone, status\.active\)">\{\{ licenseEditionLabel \}\}<\/StatusTag>/)
  assert.match(src, /const licenseEditionForTone = computed\(\(\) => props\.snapshotConfirmed \? status\.value\.edition : null\)/)
  const note = section(src, 'const stateNote = computed', 'const termLabel =')
  assert.match(note, /if \(!props\.snapshotConfirmed\) return t\('app\.settings\.license\.stateUnknown'\)/)
  for (const locale of ['zh', 'en'] as const) {
    const localeSource = code(`src/locales/${locale}/settings.ts`)
    assert.ok(localeSource.includes('"editionUnknown":') && localeSource.includes('"stateUnknown":'), `${locale} 缺授权未知词条`)
  }
})

test('首次授权读取失败：能力显示 Unknown，不冒充社区预览或专业版禁用项', () => {
  const src = code('src/components/settings/LicenseCard.vue')
  const state = section(src, 'const featureStateLabel =', 'const featureLabel =')
  assert.match(state, /if \(!props\.snapshotConfirmed\) return t\('app\.settings\.license\.featureUnknown'\)/)
  assert.match(state, /if \(!isProLicense\.value\) return t\('app\.settings\.license\.featurePreview'\)/)
  for (const locale of ['zh', 'en'] as const) {
    assert.ok(code(`src/locales/${locale}/settings.ts`).includes('"featureUnknown":'), `${locale} 缺 featureUnknown`)
  }
})

test('首次授权读取失败：云连接为 not_configured，不得断言已停用', () => {
  const src = code('src/components/settings/LicenseCard.vue')
  const connection = section(src, 'const cloudConnection = computed', 'const cloudConnectionLabel =')
  assert.match(connection, /if \(!props\.snapshotConfirmed\) return \{[\s\S]*?state: 'not_configured' as (?:const|CloudConnectionState)/)
})

test('首次授权读取失败：云端页签内动作函数级拒绝，快照确认前不渲染表单', () => {
  const src = basic()
  assert.match(src, /<CloudBackupPanel\s[^>]*:licensed="isProLicense"/, '云端页签的可用性取自已确认的专业版判定')
  const panel = cloud()
  for (const [start, end] of [
    ['const saveSettings = async', 'const runNow = async'],
    ['const runNow = async', 'const showRecoveryKey = async'],
    ['const showRecoveryKey = async', 'const copyRecoveryKey = async'],
  ] as const) {
    assert.match(section(panel, start, end), /!props\.licensed/, `${start} 函数体复查授权`)
  }
  assert.match(panel, /<FormNote v-if="!licensed" block><p>\{\{ t\('app\.settings\.cloudBackup\.proHint'\) \}\}<\/p><\/FormNote>/, '未确认专业版时只有说明，没有表单与动作')
  assert.doesNotMatch(src, /licenseLoaded/, '已尝试读取不等于快照已确认，不得保留会误开门禁的 licenseLoaded')
  assert.doesNotMatch(src, /openCloudBackupDialog/, '独立的云备份入口已并入备份与还原弹框的云端页签')
  // 判别自检：去掉函数门必须判红。
  assert.doesNotMatch('const runNow = async (): Promise<void> => {\n  running.value = true', /!props\.licensed/)
})
test('离开云端页签作废恢复密钥在途请求，旧响应/错误/收尾均不得写入', () => {
  const src = cloud()
  const load = section(src, 'const showRecoveryKey = async', 'const copyRecoveryKey = async')
  assert.match(load, /const generation = \+\+recoveryGeneration/)
  const response = load.indexOf('await request.get')
  const guard = load.indexOf('if (generation !== recoveryGeneration || disposed) return')
  assert.ok(response >= 0 && guard > response, '密钥响应写回前必须核对组件仍在挂载')
  assert.ok(load.indexOf('recoveryKeyValue.value =') > guard, '旧响应不得重新填入一次性恢复密钥')
  const failed = section(load, '} catch (error) {', '} finally {')
  assert.match(failed, /if \(generation !== recoveryGeneration \|\| disposed\) return/, '旧请求错误不得在卸载后提示')
  const finished = section(load, '} finally {', '\n  }')
  assert.match(finished, /if \(generation === recoveryGeneration\) recoveryLoading\.value = false/, '旧请求不得清除新请求在途态')

  // 页签切走或弹框关闭即卸载（不是隐藏）：卸载推进世代并丢弃一次性密钥，在途请求随之作废。
  assert.match(basic(), /<CloudBackupPanel\s+v-if="backupTab === 'cloud'"/)
  const unmount = section(src, 'onUnmounted(() => {', 'defineExpose(')
  assert.match(unmount, /disposed = true/, '卸载必须让在途响应失效')
  assert.match(unmount, /recoveryGeneration\+\+/)
  assert.match(unmount, /recoveryKeyValue\.value = ''/)
})

test('云端历史读取失败使用紧凑错误态与错误空态，不冒充暂无备份', () => {
  const src = cloud()
  assert.match(src, /const emptyText = computed\(\(\) => t\(loadFailed\.value \? 'app\.settings\.cloudBackup\.restoreLoadFailed' : 'app\.settings\.cloudBackup\.restoreEmpty'\)\)/)
  const body = src.slice(0, src.indexOf('<script'))
  // 空态文案经共用历史表的 emptyText 下发（历史表与本地页签同一份）。
  assert.match(body, /<BackupHistoryTable[\s\S]*?:empty-text="emptyText"/)
  assert.match(code('src/components/settings/BackupHistoryTable.vue'), /<EmptyState :description="emptyText"/)
  for (const locale of ['zh', 'en'] as const) {
    assert.ok(code(`src/locales/${locale}/settings.ts`).includes('"restoreLoadFailed":'), `${locale} 缺 restoreLoadFailed`)
  }
})

test('Lazy 威胁库读取失败时包版本未知，只有成功响应确认缺失才显示未安装', () => {
  const src = code('src/views/SecurityRuleSets.vue')
  const version = section(src, 'const managedPackageVersionSnapshot = computed', 'const managedLatestUpdateSnapshot = computed')
  assert.match(version, /managedPackageVersionSnapshot = computed[\s\S]*if \(!licenseOverview\.value\) return '—'/, '首次 /license 失败或无快照不得声称未安装')
  assert.match(version, /managedPackageVersionSnapshot = computed[\s\S]*licenseOverview\.value\.managed_defense\?\.policy_version/)
  assert.match(version, /managedWafInstalled\.value \|\| managedIpInstalled\.value \? '—' : t\('common\.app\.views\.secRules\.lib\.notInstalled'\)/, '内容已安装但聚合版本缺失时只能显示未知')
  assert.match(version, /managedPackageVersion = computed[\s\S]*commercialLibraryError\.value \? '—' : compactManagedVersion\(managedPackageVersionSnapshot\.value\)/)
  const row = section(src, 'const commercialLibraryRow = computed', 'const libRows = computed')
  assert.match(row, /version: managedPackageVersion\.value/)
  // 包版本 / 最近更新只在主行（弹框与其余规则库更新弹框同形，不重复成第二份分区）：
  assert.match(row, /lastChecked: managedLatestUpdate\.value/, '刷新失败时主行仍展示最近成功读取的更新时间')
  assert.doesNotMatch(section(src, 'v-model:visible="managedDefenseDialogVisible"', '</RuleLibUpdateDialog>'), /managedPackageVersionSnapshot|managedLatestUpdateSnapshot/)
})
