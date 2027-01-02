import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, section } from './_helpers.ts'
import zhSettings from '../src/locales/zh/settings.ts'
import enSettings from '../src/locales/en/settings.ts'

const panel = (): string => code('src/components/settings/CloudBackupPanel.vue')

test('云备份恢复密钥 409 大小写修复且不再静默吞掉', () => {
  const src = panel()
  assert.doesNotMatch(src, /'cloudBackup\.recoveryKeyShownOnce'/, '旧的大小写错误键名必须移除')
  assert.match(src, /'cloudbackup\.recoveryKeyShownOnce'/, '必须匹配后端真实键 cloudbackup.recoveryKeyShownOnce')
  assert.ok(src.includes('isRecoveryKeyShownOnceError'), '409 判断收敛为单源 helper')
  const branch = section(src, 'const isRecoveryKeyShownOnceError', 'const showRecoveryKey')
  assert.match(branch, /error\.status === 409/)
  // 判别自检：旧大写键字符串不得再命中新匹配。
  const oldKey = 'cloudBackup.recoveryKeyShownOnce'
  assert.notEqual(oldKey, 'cloudbackup.recoveryKeyShownOnce')
  assert.doesNotMatch(src, /recoveryKeyShownOnceHint/, '409 时不再同时弹顶部 recoveryKeyShownOnceHint 重复提示')
  assert.doesNotMatch(src, /shownOnceNotice/, '首次开启遇 409 不再同时弹 shownOnceNotice 重复提示')
  assert.doesNotMatch(src.slice(0, src.indexOf('<script')), /recovery-key-manage/, '外层云备份面板不再常驻重复的「重置备份恢复密钥」按钮')
})

test('首次开启云备份保存成功后自动触发密钥向导，409 打开已存在提示与重置入口', () => {
  const src = panel()
  const save = section(src, 'const saveSettings = async', 'const runNow = async')
  assert.match(save, /const wasEnabled = status\.value\?\.enabled === true/, '初值必须取服务端已保存状态而非已被开关改写的表单属性')
  assert.match(save, /const willEnable = form\.value\.enabled === true/)
  assert.ok(save.indexOf('const wasEnabled') < save.indexOf('request.put'), '保存前必须捕获 enabled 初值')
  assert.ok(save.indexOf('const willEnable') < save.indexOf('request.put'), '保存前必须捕获本次提交目标态')
  assert.match(save, /if \(!wasEnabled && willEnable\) await promptInitialRecoveryKey\(\)/)

  const prompt = section(src, 'const promptInitialRecoveryKey = async', 'const closeKeyWizard')
  assert.match(prompt, /request\.get<APIResponse<\{ recovery_key: string \}>>\('\/settings\/cloud-backup\/recovery-key', \{ silent: true \}\)/)
  assert.match(prompt, /openKeyWizard\(res\.data\.recovery_key\)/)
  assert.match(prompt, /isRecoveryKeyShownOnceError\(error\)/)
  assert.match(prompt, /keyExistsVisible\.value = true/)

  const existsDlg = section(src.slice(0, src.indexOf('<script')), 'v-model="keyExistsVisible"', '</el-dialog>')
  assert.match(existsDlg, /t\('app\.settings\.cloudBackup\.keyExistsTitle'\)/)
  assert.match(existsDlg, /keyExistsContinueBtn/)
  assert.match(existsDlg, /requestResetRecoveryKey/)
})

test('恢复密钥向导弹框具备复制、下载、强制勾选离线保存确认才可完成关闭', () => {
  const src = panel()
  const tpl = src.slice(0, src.indexOf('<script'))
  const wizard = section(tpl, 'v-model="keyWizardVisible"', '</el-dialog>')
  assert.match(wizard, /width="min\(640px, 94vw\)"/)
  assert.match(wizard, /append-to-body/)
  assert.match(wizard, /DialogHeader/)
  assert.match(wizard, /cloudBackup\.keyWizardNote/)
  assert.match(wizard, /@click="copyRecoveryKey"/)
  assert.match(wizard, /@click="downloadRecoveryKey"/)
  assert.match(wizard, /lazy-balancer|keyWizardDoneBtn/)
  assert.match(wizard, /el-checkbox v-model="keySavedAck"/)
  assert.match(wizard, /:disabled="!keySavedAck"[\s\S]*?@click="closeKeyWizard"/)
  assert.match(wizard, /:show-close="false"/)
  assert.match(wizard, /:close-on-press-escape="false"/)

  const closeFn = section(src, 'const closeKeyWizard =', 'const downloadRecoveryKey')
  assert.match(closeFn, /if \(!keySavedAck\.value\) return/, '未勾选确认时关闭函数必须早退')

  const dl = section(src, 'const downloadRecoveryKey =', 'const requestResetRecoveryKey')
  assert.match(dl, /new Blob\(/)
  assert.match(dl, /URL\.createObjectURL\(blob\)/)
  assert.match(dl, /URL\.revokeObjectURL\(url\)/)
  assert.match(dl, /'lazy-balancer-backup-recovery-key\.txt'/)
  assert.match(dl, /downloaded\.value = true/)

  // 判别自检：不带 disabled 守卫的假向导弹框不满足钉测正则。
  const fake = `<el-button @click="closeKeyWizard">done</el-button>`
  assert.doesNotMatch(fake, /:disabled="!keySavedAck"/)
})

test('重置备份恢复密钥走确认与后端 reset 接口并重新打开向导', () => {
  const src = panel()
  const resetFn = section(src, 'const requestResetRecoveryKey = async', 'const restoreVisible')
  assert.match(resetFn, /ElMessageBox\.confirm\(t\('app\.settings\.cloudBackup\.resetKeyConfirm'\)/)
  assert.match(resetFn, /request\.post<APIResponse<\{ recovery_key: string \}>>\('\/settings\/cloud-backup\/recovery-key\/reset', \{ confirm: true \}\)/)
  assert.match(resetFn, /openKeyWizard\(res\.data\?\.recovery_key/)
  assert.match(src, /t\('app\.settings\.cloudBackup\.resetKeyBtn'\)/)
})

test('云备份恢复密钥新增词条 zh/en 成对存在', () => {
  const zh = zhSettings.app.settings.cloudBackup
  const en = enSettings.app.settings.cloudBackup
  const keys = [
    'recoveryKeyShownOnceHint', 'keyWizardTitle', 'keyWizardNote', 'downloadKeyBtn', 'downloadKeyDone',
    'keySavedAckLabel', 'keyWizardDoneBtn', 'keyExistsTitle', 'keyExistsNote', 'keyExistsContinueBtn',
    'resetKeyBtn', 'resetKeyConfirm', 'recoveryKeyFetchFailed',
  ] as const
  for (const k of keys) {
    assert.equal(typeof zh[k], 'string', `zh cloudBackup.${k} 缺失`)
    assert.equal(typeof en[k], 'string', `en cloudBackup.${k} 缺失`)
    assert.ok(zh[k].length > 0 && en[k].length > 0)
    assert.doesNotMatch(zh[k] + en[k], /[「」]/, `词条不得使用直角引号: ${k}`)
  }
  assert.doesNotMatch(en.keyWizardNote, /[一-龥]/, '英文词条不得含汉字')
})
