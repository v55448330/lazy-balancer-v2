// 设置页写操作/失败态契约：
//   A. 删除自动备份后走 quiet 刷新（不得整体覆盖未保存的表单编辑）
//   B. 备份行「还原/删除」有在途门（占位先于确认框，防叠框/并发提交）
//   C. 管理面板证书解析失败在弹框内常驻可见（含只选一半材料的原因）
//   D. 访问日志格式区分前端字符上限与后端 UTF-8 字节门（16KiB / 200 行）
//
// 运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, goConstExpr, goConstInt, member, repoCode, section } from './_helpers.ts'
import { patternByteLength } from '../src/utils/customRuleLimits.ts'

const page = code('src/views/settings/BasicSettings.vue')

test('DS-P-14 窄屏解除列容器并按基础、Caddy、版本、维护排序', () => {
  const media = section(page, '@media (max-width: 1280px)', '</style>')
  assert.match(media, /\.basic-settings-column\s*\{\s*display:\s*contents;\s*\}/)
  assert.match(media, /\.basic-settings-form-card\s*\{\s*grid-area:\s*basic;\s*\}/)
  assert.match(media, /\.basic-settings-upgrade-card\s*\{\s*grid-area:\s*upgrade;\s*\}/)
  assert.match(media, /\.basic-settings-maintenance-card\s*\{\s*grid-area:\s*maintenance;\s*\}/)

  const shell = code('src/views/Settings.vue')
  const shellMedia = section(shell, '@media (max-width: 1280px)', '</style>')
  assert.match(shellMedia, /grid-template-columns:\s*minmax\(0,\s*1fr\)/)
  assert.match(shellMedia, /grid-template-areas:\s*"basic"\s+"caddy"\s+"upgrade"\s+"maintenance"/)
  assert.match(shellMedia, /\.basic-settings-caddy-card\s*\{\s*grid-area:\s*caddy;\s*\}/)
})

test('A 删除备份后的刷新不得覆盖未保存的自动备份表单', () => {
  const del = section(page, 'const deleteAutoBackup = async', 'const emptyLicenseOverview =')
  assert.match(del, /await fetchAutoBackup\(true\)/, '缺省 quiet=false 会用服务端值整体覆盖表单')
  assert.doesNotMatch(del, /await fetchAutoBackup\(\)/)
})

test('B 备份行还原/删除有在途门（占位先于打开弹框/确认、按钮联动 loading/disabled）', () => {
  assert.match(page, /const restoringBackupId = ref<number \| null>\(null\)/)
  assert.match(page, /const deletingBackupId = ref<number \| null>\(null\)/)
  assert.match(page, /const autoBackupActionBusy = computed\(\(\) => restoringBackupId\.value !== null \|\| deletingBackupId\.value !== null\)/)

  // 还原=打开导入弹框（服务器备份）：占位先于打开弹框（双击不得叠两个弹框、
  // 并发提交两次整库覆盖），在途态随导入弹框关闭释放。
  const restore = section(page, 'const restoreAutoBackup = ', 'const deleteAutoBackup = async')
  const guard = restore.indexOf('if (backupDisabled.value || autoBackupActionBusy.value) return')
  const occupy = restore.indexOf('restoringBackupId.value = row.id')
  const open = restore.indexOf('triggerImport(row)')
  assert.ok(guard > 0 && occupy > guard && open > occupy, '占位必须先于打开弹框')
  assert.match(section(page, 'watch\(importDialogVisible', '\n\}\)'), /if \(!visible\) restoringBackupId\.value = null/, '在途态必须在导入弹框关闭时释放')

  const del = member(page, 'const deleteAutoBackup = async')
  assert.match(del, /if \(backupDisabled\.value \|\| autoBackupActionBusy\.value\) return/)
  // 无界通配能从占位匹配到其后任意处的 confirm 字面量（含 helper 定义/提前
  // 插入的确认）：改首次出现的位置序——占位必须先于首次确认调用。
  const occupyAt = del.indexOf('deletingBackupId.value = row.id')
  const confirmAt = del.indexOf('ElMessageBox.confirm')
  assert.ok(occupyAt > 0 && confirmAt > occupyAt, '删除同样占位先于确认（首次确认不得先于占位）')
  assert.match(del, /finally \{\s*deletingBackupId\.value = null/)

  // 按钮在共用历史表（BackupHistoryTable）：在途态与禁用态由宿主经 props 下发，动作经事件回到上面的两个函数。
  const table = code('src/components/settings/BackupHistoryTable.vue')
  assert.match(table, /:loading="restoringId === asRow\(row\)\.id"/, '还原按钮须呈在途态')
  assert.match(table, /:loading="deletingId === asRow\(row\)\.id"/, '删除按钮须呈在途态')
  assert.match(table, /:disabled="busy \|\| disabled" @click="emit\('restore'/)
  assert.match(table, /:disabled="busy \|\| disabled" @click="emit\('delete'/)
  assert.match(page, /<BackupHistoryTable[\s\S]*?:busy="autoBackupActionBusy"[\s\S]*?:disabled="backupDisabled"[\s\S]*?:restoring-id="restoringBackupId"[\s\S]*?:deleting-id="deletingBackupId"[\s\S]*?@restore="onHistoryRestore"[\s\S]*?@delete="onHistoryDelete"/)
  const onRestore = member(page, 'const onHistoryRestore = ')
  assert.match(onRestore, /restoreAutoBackup\(row\)/)
  const onDelete = member(page, 'const onHistoryDelete = ')
  assert.match(onDelete, /deleteAutoBackup\(row\)/)
})

test('C 管理面板证书解析失败在弹框内常驻可见，重选文件即清除', () => {
  const page = code('src/components/security/PanelTlsSettings.vue')
  assert.match(page, /inspectError: string/, '弹框表单须带失败原因字段')
  assert.match(page, /class="info-note-desc">\{\{ adminTlsForm\.inspectError \}\}<\/el-text>/, '原因必须渲染在弹框内')
  const inspect = section(page, 'const onTlsFile = async', 'const notifyTlsRestarting')
  assert.match(inspect, /adminTlsForm\.value\.inspectError = ''/, '重选文件须清除旧原因')
  assert.match(inspect, /adminTlsForm\.value\.inspectError = t\('app\.settings\.basic\.tls\.parseFail'\)/, 'catch 必须写原因（不再只把 certInfo 置空）')
  // 只选一半材料时也有可见原因（解析中/解析失败/配对缺失不可同形）
  assert.match(page, /const adminTlsMissingPairHint = computed\(/)
  assert.match(page, /app\.settings\.basic\.tls\.needKeyFirst/)
  assert.match(page, /app\.settings\.basic\.tls\.needCertFirst/)
})

test('D 访问日志格式：maxlength 是字符上限，后端按 UTF-8 字节拒绝', () => {
  // 字节/行数上限提取走 goConstExpr/goConstInt 单源（缺失即抛错）。
  const byteLimit = goConstExpr('internal/handlers/caddy.go', 'maxAccessLogFormatBytes')
  const lineLimit = goConstInt('internal/handlers/caddy.go', 'maxAccessLogFormatLines')

  const settings = code('src/views/settings/CaddyGlobalSettings.vue')
  const input = section(settings, 'v-model="settings.access_log_format"', '/>')
  assert.match(input, new RegExp(`maxlength="${byteLimit}"`), 'maxlength 仅作为同数值的宽松字符上限')
  assert.match(input, /show-word-limit/)
  assert.ok(code('src/locales/zh/settings.ts').includes(`最多 ${lineLimit} 行、${byteLimit / 1024} KiB（后端按 UTF-8 字节计）`), '提示必须明确真正拒绝口径是 UTF-8 字节')
  assert.match(settings, /app\.settings\.caddy\.accessLog\.mappingLimitHint/)

  // 字节口径断言必须消费产品的字节门函数（utils/customRuleLimits 的 patternByteLength，
  // 与后端 len(string) 同口径）：自造 TextEncoder 期望钉的是运行时 API 而非产品代码，
  // 产品字节计数被改坏也不会红。
  const byteLength = patternByteLength
  assert.equal(byteLength('a'.repeat(byteLimit)), byteLimit, 'ASCII 恰 16 KiB')
  assert.equal(byteLength('a'.repeat(byteLimit + 1)), byteLimit + 1, 'ASCII 超 1 字节')
  const chinese = '界'.repeat(byteLimit)
  assert.equal(chinese.length, byteLimit, '中文仍能占满前端字符上限')
  assert.equal(byteLength(chinese), byteLimit * 3, '相同字符数已是三倍 UTF-8 字节')
  assert.ok(byteLength(chinese) > byteLimit, '中文超字节形态必须落入后端拒绝面')
  const emoji = '😀'.repeat(byteLimit / 2)
  assert.equal(emoji.length, byteLimit)
  assert.equal(byteLength(emoji), byteLimit * 2)
  const handlers = repoCode('internal/handlers/caddy.go')
  const validator = section(handlers, 'func validateAccessLogFormatSize', '\n}')
  assert.match(validator, /len\(format\); n > maxAccessLogFormatBytes/, 'Go len(string) 必须执行 UTF-8 字节门')
})

test('E 重启提示弹框走 h() 组合，不再引入 HTML 字符串汇点', () => {
  const page = code('src/components/security/PanelTlsSettings.vue')
  // dangerouslyUseHTMLString 是注入面：一旦后续把节点名/后端 message 并入同一
  // 模板即成 XSS，且 ESLint 不拦。同文件其余多行提示均为 h() 组合，此处同范式。
  assert.doesNotMatch(page, /dangerouslyUseHTMLString/, '设置页不得再用 HTML 字符串弹框')
  const notice = section(page, 'const notifyTlsRestarting = (toHttps: boolean) => {', 'const confirmAdminTls')
  assert.match(notice, /ElMessageBox\.alert\(\s*h\('div', \[/, '重启提示必须用 h() 组合消息体')
  assert.match(
    notice,
    /h\('a', \{ href: target, target: '_blank', rel: 'noopener noreferrer'/,
    '目标链接必须是 VNode 且保留 noopener noreferrer',
  )
})
