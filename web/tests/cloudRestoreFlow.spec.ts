import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, member, section } from './_helpers.ts'
import zhRestore from '../src/locales/zh/restore.ts'
import enRestore from '../src/locales/en/restore.ts'

const leafKeys = (value: unknown, prefix = ''): string[] => {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return [prefix]
  return Object.entries(value).flatMap(([key, child]) => leafKeys(child, prefix ? `${prefix}.${key}` : key))
}

test('旧云恢复内联表单退场：云备份管理只打开共享还原流程', () => {
  const cloud = code('src/components/settings/CloudBackupPanel.vue')
  const management = cloud.slice(0, cloud.indexOf('<script'))
  for (const oldInline of [
    'cloudRestorePreview', 'cloudRestoreKey', 'confirmCloudRestore',
    'restorePreviewHeading', 'cloud-restore-key', 'cloud-restore-actions',
  ]) {
    assert.ok(!management.includes(oldInline), `云备份管理弹框不得保留旧内联恢复实现：${oldInline}`)
  }
  assert.match(cloud, /<CloudRestoreDialog\b/)
  assert.match(cloud, /<BackupHistoryTable[\s\S]*?@restore="openCloudRestore"/, '历史行只负责选择备份并打开共享流程（历史表与本地页签共用）')
  const open = member(cloud, 'const openCloudRestore = ')
  assert.match(open, /const item = itemOf\(view\)[\s\S]*?restoreBackup\.value = item[\s\S]*?restoreVisible\.value = true/, '打开共享流程前按视图行找回云端备份')

  const restore = code('src/components/settings/CloudRestoreDialog.vue')
  assert.match(restore, /<RestoreFlowDialog\b/)
  assert.match(restore, /createImportPreviewSession|useBackupRestoreFlow/, '云端分类切换与本地共用预览会话')
  assert.doesNotMatch(restore, /console\.(?:log|warn|error)\([^\n]*recovery/i, '恢复密钥不得进入日志')
})

test('本地、服务器与云端还原共用同一预览分类冲突确认结果组件', () => {
  const local = code('src/components/settings/LocalBackupRestoreDialog.vue')
  const cloud = code('src/components/settings/CloudRestoreDialog.vue')
  const shared = code('src/components/settings/RestoreFlowDialog.vue')
  assert.match(local, /<RestoreFlowDialog\b/)
  assert.match(cloud, /<RestoreFlowDialog\b/)
  assert.match(shared, /<RestoreResultDialog\b/)

  const previewAt = shared.indexOf('class="import-summary restore-summary"')
  const sectionsAt = shared.indexOf('class="import-sections"')
  const conflictsAt = shared.indexOf('class="import-warnings import-conflicts"')
  const confirmAt = shared.indexOf("$emit('confirm')")
  assert.ok(sectionsAt > 0 && previewAt > sectionsAt && conflictsAt > previewAt && confirmAt > conflictsAt,
    '交互顺序必须是分类预览→冲突/警告→最终确认')
  const flow = code('src/composables/useBackupRestoreFlow.ts')
  assert.match(flow, /importConfirmMessage/, '所有数据源的最终覆盖确认共用同一分类文案')
  const toggle = section(flow, 'const toggleSection', 'const showTransferInterruption')
  assert.match(toggle, /if \(!selectableSections\.value\.includes\(key\)\) return/, 'V1 与备份未包含的分类不得进入提交选择')
  assert.match(toggle, /sections\.value\.length === 0 && previewSession && preview\.value/, '0 分类时仅清理已有预览会话留下的校验错误')
  assert.match(toggle, /error: undefined, error_node: undefined/, '未选择分类不得与陈旧校验错误同时展示')
})

test('云端预览与实际恢复携带相同分类，恢复密钥仅留在请求体', () => {
  const cloud = code('src/components/settings/CloudRestoreDialog.vue')
  const preview = section(cloud, 'const validate', 'const restore')
  const restore = section(cloud, 'const restore', '  flow.begin({')
  for (const request of [preview, restore]) {
    assert.match(request, /sections=\$\{encodeURIComponent\(sections\.join\(','\)\)\}/)
    assert.match(request, /backup_id: props\.backup\.backup_id/)
    assert.match(request, /recovery_key: recoveryKey\.value\.trim\(\)/)
    assert.doesNotMatch(request, /recovery_key=.*encodeURIComponent/, '密钥不得进入 URL 查询串')
  }
  assert.match(preview, /\/settings\/cloud-backup\/restore\/preview/)
  assert.match(restore, /\/settings\/cloud-backup\/restore\?/)
})

test('restore 词条模块中英叶键完全对等并接入 i18n 单例', () => {
  assert.deepEqual(leafKeys(enRestore), leafKeys(zhRestore))
  const entry = code('src/i18n/index.ts')
  assert.match(entry, /import zhRestore from '\.\.\/locales\/zh\/restore\.ts'/)
  assert.match(entry, /import enRestore from '\.\.\/locales\/en\/restore\.ts'/)
  assert.match(entry, /zhRestore as Tree/)
  assert.match(entry, /enRestore as Tree/)
})
