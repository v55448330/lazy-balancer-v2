// 云备份面板与状态契约只声明后端真实下发的键（DESIGN_SPEC §27.46 DS-IM-9：
// 云端页签由 CloudBackupPanel 承载；I18N.md §0：后端只给键与数据，契约不得预留
// 永不下发的字段）。云端接口不提供用量与配额读数，恢复密钥也只随生成响应出现
// 一次——这些字段一旦回到契约，就会出现永不渲染的死界面或假可用状态。
import { test } from 'node:test'
import assert from 'node:assert/strict'

import { repoCode } from './_helpers.ts'

const licenseTypes = (): string => repoCode('web/src/types/license.ts')
const panel = (): string => repoCode('web/src/components/settings/CloudBackupPanel.vue')

test('云备份状态契约不再声明后端从不下发的用量与密钥字段', () => {
  // 判别自检：删除前契约含 cloud_usage_bytes / cloud_quota_bytes / recovery_key_issued
  // 三个零供给字段，本断言对旧代码必红。
  assert.doesNotMatch(licenseTypes(), /cloud_usage_bytes/)
  assert.doesNotMatch(licenseTypes(), /cloud_quota_bytes/)
  assert.doesNotMatch(licenseTypes(), /recovery_key_issued/)
  // 面板不得再消费这些字段或引用已删除的用量词条。
  assert.doesNotMatch(panel(), /cloud_usage_bytes|cloud_quota_bytes|usageLabel|usageValue/)
  // 真实下发的键仍保留：契约删除不得误伤供给面；云服务开关是活状态字段，继续存在。
  assert.match(licenseTypes(), /backups\?: CloudBackupItem\[\]/)
  assert.match(licenseTypes(), /backups_error_key\?: string/)
  assert.match(licenseTypes(), /cloud_opt_in: boolean/)
  assert.match(panel(), /cloudBackup\.historySummary/)
})

test('云端用量词条从两种语言成对删除', () => {
  // 判别自检：删除前 zh/en settings.ts 都有 usageValue，本断言对旧代码必红。
  assert.doesNotMatch(repoCode('web/src/locales/zh/settings.ts'), /usageValue/)
  assert.doesNotMatch(repoCode('web/src/locales/en/settings.ts'), /usageValue/)
})
