import { test } from 'node:test'
import assert from 'node:assert/strict'
import { code, matchBrace, section } from './_helpers.ts'

const page = () => code('src/views/settings/BasicSettings.vue')

test('导出弹框是唯一确认面，确认导出后直接开始下载', () => {
  const source = page()
  const dialog = section(source, '<el-dialog v-model="exportDialogVisible"', '</el-dialog>')
  assert.match(dialog, /app\.settings\.basic\.export\.packageNote/)
  assert.match(dialog, /app\.settings\.basic\.export\.confirmExport/)
  const body = section(source, 'const exportBackup = async', 'interface AutoBackupRow {')
  assert.doesNotMatch(body, /ElMessageBox\.confirm\(/, '弹框主按钮已经确认，不得再弹同义确认')
  assert.ok(body.indexOf('exporting.value = true') < body.indexOf("request.get<Blob>('/config/export'"), '确认后直接进入导出在途态')
})

test('自动备份保存与立即备份都先占位再确认，取消也释放在途态', () => {
  for (const [fn, saving] of [['saveAutoBackupSettings', 'autoBackupSaving'], ['runAutoBackupNow', 'autoBackupRunning']] as const) {
    const body = section(page(), `const ${fn} = async`, '\nconst ')
    const busyAt = body.indexOf(`${saving}.value = true`)
    const confirmAt = body.indexOf('await ElMessageBox.confirm(')
    assert.ok(busyAt > 0 && confirmAt > busyAt, `${fn} 必须先占位再确认（确认悬挂期即防重）`)
    assert.ok(confirmAt < body.indexOf('request.'), `${fn} 确认必须先于写请求`)
    assert.match(body, new RegExp(`finally \\{\\s*${saving}\\.value = false`), `${fn} 取消与请求结束都必须释放在途态`)
    const cancelAt = body.indexOf('catch { return', busyAt)
    const resetAt = body.search(new RegExp(`finally \\{\\s*${saving}\\.value = false`))
    assert.ok(cancelAt > 0 && resetAt > cancelAt, `${fn} 取消分支必须与占位复位同属一个受保护块`)
    assert.doesNotMatch(body.slice(cancelAt, resetAt), /try \{/, `${fn} 取消分支与 finally 之间不得另起 try（拆层会让取消绕过占位复位）`)
  }
})

test('面板证书确认函数与弹框不追加二次确认框，弹框内保留静态说明（迁移至 PanelTlsSettings）', () => {
  const source = code('src/components/security/PanelTlsSettings.vue')
  const body = section(source, 'const confirmAdminTls =', 'loadAdminTls()')
  assert.doesNotMatch(body, /ElMessageBox\.confirm\(/, '本地暂存不得追加危险操作确认')
  assert.match(section(source, '<el-dialog v-model="adminTlsDialogVisible"', '</el-dialog>'), /info-note-bar/)
})

test('基础设置只在预览有变更时弹保存确认；面板证书变更由场景弹框独立判脏保存', () => {
  const body = section(page(), 'const handleSave = async', '</script>')
  const gate = body.indexOf('if (preview.data?.changed) {')
  assert.ok(gate > 0, '保存确认必须由「预览无变更不弹」的实际变更门控')
  assert.doesNotMatch(body, /tlsPending/, '基础设置 handleSave 不再承担面板证书提交')
  assert.doesNotMatch(body.slice(0, gate), /ElMessageBox\.confirm\(/, '无变更路径不得提前弹确认框')
  const gated = section(body, 'if (preview.data?.changed) {', "const saveResp = await request.put('/config', payload)")
  assert.match(gated, /ElMessageBox\.confirm\(/, '确认必须在变更门内')
  assert.ok(
    body.indexOf("request.post<ConfigPreviewResponse>('/config/preview'") < gate,
    '变更判定必须取自保存预览接口，不得本地猜测',
  )
  const tls = code('src/components/security/PanelTlsSettings.vue')
  const saveTls = section(tls, 'const saveIfDirty = async', 'defineExpose')
  assert.match(saveTls, /const tlsPending = adminTlsDirty\.value/, '场景弹框保存面板证书前必须判脏')
})

test('创建 API 密钥先占位再确认明文与权限范围', () => {
  const body = section(code('src/views/Keys.vue'), 'async function createKey', 'const saveFeatures')
  const busyAt = body.indexOf('creating.value = true')
  const confirmAt = body.indexOf('await ElMessageBox.confirm(')
  assert.ok(busyAt > 0 && confirmAt > busyAt, '创建密钥必须先占位再确认')
  assert.ok(confirmAt < body.indexOf("request.post<CreateAPIKeyResponse>('/users/me/api-keys'"), '确认必须先于创建请求')
  assert.match(body, /t\('common\.app\.views\.keys\.createConfirmMsg'/)
  assert.ok(code('src/locales/zh/views.ts').includes('明文仅展示一次'), '明文一次性警示必须在 zh 母本词条中')
  assert.match(body, /if \(nodeWriteBlocked\.value \|\| creating\.value\) return/, '确认悬挂期的第二击必须被入口门挡下')
  assert.match(body, /finally \{\s*creating\.value = false/, '取消与请求结束都必须释放占位')
})

test('停用 OIDC（清空配置）的分支才说明认证入口影响；保存启用不叠加', () => {
  // 「暂停使用」入口已撤销：未启用的保存会把配置整份清空，停用统一走 save 的 !form.enabled 分支。
  const body = section(code('src/views/settings/OIDCSettings.vue'), 'const save = async () => {', 'const remove = async')
  const disabling = section(body, 'if (!form.enabled) {', 'saving.value = true')
  assert.match(disabling, /await ElMessageBox\.confirm\(/)
  assert.match(disabling, /app\.settings\.oidc\.messages\.disableConfirm/)
  assert.match(disabling, /request\.put\('\/settings\/oidc', \{ enabled: false \}\)/)
  // 启用路径只有「更新 / 保存并启用」一个确认，文案不得是停用文案。
  const enabling = body.slice(body.indexOf('saving.value = true'))
  assert.doesNotMatch(enabling, /disableConfirm/, '启用保存不得复用停用确认')
})

test('IP 快捷写入的确认链单源在 useIpListAdd（共享链行为由组件契约 spec 钉）', () => {
  // 共享写入链 / 无直接 POST / 完成才收起面板这一组不变量由
  // securityComponentContracts.spec 完整钉住——同一不变量两处维护，实现挪动时
  // 会一处改一处漏。本文件只钉它独有的独立点：确认链确实长在 useIpListAdd 里。
  assert.match(code('src/composables/useIpListAdd.ts'), /ElMessageBox\.confirm\(/)
})

test('API 密钥功能配置先占位再确认权限与访问范围变更', () => {
  const body = section(code('src/views/Keys.vue'), 'const saveFeatures = async', 'const deleteKey')
  const busyAt = body.indexOf('featureSaving.value = true')
  const confirmAt = body.indexOf('await ElMessageBox.confirm(')
  assert.ok(busyAt > 0 && confirmAt > busyAt, '功能配置保存必须先占位再确认')
  assert.ok(confirmAt < body.indexOf('request.patch('), '确认必须先于保存请求')
  assert.match(body, /t\('common\.app\.views\.keys\.featureSaveConfirmMsg'/)
  assert.ok(code('src/locales/zh/views.ts').includes('MCP 开关、只读权限、过期时间和 IP 白名单'), '权限范围警示必须在 zh 母本词条中')
  assert.match(body, /finally \{\s*featureSaving\.value = false/, '取消与请求结束都必须释放占位')
})

test('规则库定时更新保存直接提交并显示在途态', () => {
  const page = code('src/views/security/SecurityRules.vue')
  assert.doesNotMatch(page, /const confirmScheduleSave\s*=/, '可再次修改的排程保存不需要统一确认函数')
  for (const [fn, saving] of [
    ['saveCRSSchedule', 'savingCRSSchedule'],
    ['saveIP2RegionSchedule', 'savingIP2RegionSchedule'],
    ['saveThreatSchedule', 'savingThreatSchedule'],
    ['saveCrawlerSchedule', 'savingCrawlerSchedule'],
  ] as const) {
    const body = section(page, `const ${fn} = async`, '\nconst ')
    assert.doesNotMatch(body, /confirmScheduleSave|ElMessageBox\.confirm\(/, `${fn} 不得追加确认`)
    assert.ok(body.indexOf(`${saving}.value = true`) < body.indexOf('request.put('), `${fn} 必须先进入在途态再保存`)
  }
})

test('只有关闭规则库自动更新的分支才确认停止后续更新', () => {
  const page = code('src/views/security/SecurityRules.vue')
  for (const [fn, busyMarker] of [
    ['toggleSourceFlag', 'const requestSeq ='],
    ['toggleLibAutoUpdate', 'autoUpdateSaving.value.add'],
  ] as const) {
    const body = section(page, `const ${fn} = async`, '\nconst ')
    const disabling = section(body, 'if (!val) {', busyMarker)
    assert.match(disabling, /await ElMessageBox\.confirm\(/, `${fn} 关闭分支缺确认`)
    assert.match(disabling, /t\('(app\.security|common\.app\.views)\./, `${fn} 关闭分支文案不完整`)
  }
})

test('创建或编辑用户先占位再确认账号与权限变更', () => {
  const body = section(code('src/views/Users.vue'), 'const handleSubmit = async', 'const editUser')
  const busyAt = body.indexOf('submitting.value = true')
  const confirmAt = body.indexOf('await ElMessageBox.confirm(')
  assert.ok(busyAt > 0 && confirmAt > busyAt, '用户保存必须先占位再确认')
  assert.ok(confirmAt < body.indexOf('request.put('), '确认必须先于用户写请求')
  assert.match(body, /finally \{\s*submitting\.value = false/, '取消与请求结束都必须释放占位')
})

test('OIDC 行无可编辑字段时编辑入口按行禁用并给原因（不发空载荷保存）', () => {
  // OIDC 目标：显示名/密码只读（IdP 管理）、用户名编辑态恒锁，角色仅「本人或初
  // 始化管理员」才锁——两种形态（OIDC+本人 / OIDC+初始化管理员）弹框内没有任何
  // 可编辑字段，保存只会发空载荷并回「更新成功」。编辑入口按行禁用+tooltip 给
  // 原因（与同列重置密码/删除的显式禁用同口径）；本地账号行与可改角色的 OIDC 行
  // 不受影响。
  const users = code('src/views/Users.vue')
  const helper = section(users, 'const oidcEditLockedFor', 'const switchingIds')
  assert.match(helper, /row\.auth_provider === 'oidc'/, '仅 OIDC 来源行')
  assert.match(helper, /row\.id === authStore\.user\?\.id/, '覆盖 OIDC+本人')
  assert.match(helper, /row\.is_setup_admin/, '覆盖 OIDC+初始化管理员')
  const actions = section(users, '<el-table-column :label="t(\'common.app.views.users.actions\')"', '</el-table-column>')
  assert.match(
    actions,
    /:disabled="isReadOnly \|\| oidcEditLockedFor\(row as UserListItem\) \|\| submitting"/,
    '编辑按钮须按无可编辑字段的行禁用',
  )
  assert.match(actions, /t\('common\.app\.views\.users\.oidcNoEditableFields'\)/, 'tooltip 必须给禁用原因')
  assert.ok(code('src/locales/zh/views.ts').includes('本行没有可编辑字段'), '禁用原因原文必须在 zh 母本词条中')
  assert.ok(code('src/locales/en/views.ts').includes('no editable fields'), 'en 禁用原因须同批登记')
  // R-1 判别自检：旧实现（编辑按钮仅 isReadOnly || submitting，任何行都可点）必须判红。
  assert.equal(
    /:disabled="isReadOnly \|\| oidcEditLockedFor[^"]*"/.test('<el-button :disabled="isReadOnly || submitting" @click="editUser(row)">'),
    false,
  )
})

test('重置密码由专用新密码弹框一次确认并提示会话吊销', () => {
  const body = section(code('src/views/Users.vue'), 'const resetPassword = async', 'const resetMfa')
  assert.doesNotMatch(body, /ElMessageBox\.confirm\(/, '专用重置弹框之后不得再弹同义确认')
  assert.match(body, /message: t\('common\.app\.views\.users\.resetPwdMessage'\)/)
  assert.ok(code('src/locales/zh/views.ts').includes('重置后该用户的全部登录会话将被吊销'), '会话吊销警示必须在 zh 母本词条中')
  assert.match(body, /confirmText: t\('common\.app\.views\.users\.confirmReset'\)/)
  assert.ok(code('src/locales/zh/views.ts').includes("'confirmReset': '确认重置'"), '重置按钮原文必须在 zh 母本词条中')
  assert.match(body, /if \(!r\.ok\) return/, '弹框取消/关闭不得落成重置请求')
  assert.ok(body.indexOf('newPassword = r.newPwd') < body.indexOf("request.post(`/users/${row.id}/reset-password`"), '密码表单确认必须先于重置请求')
})

test('个人资料仅修改密码时确认，普通资料保存直接提交', () => {
  const body = section(code('src/components/ProfileDialog.vue'), 'const saveProfile = async', 'const confirmMfaAction')
  const passwordBranch = section(body, 'if (passwordChanged) {', 'await request.patch')
  assert.match(passwordBranch, /await ElMessageBox\.confirm\(/, '修改密码仍需确认重新登录')
  assert.match(passwordBranch, /t\('common\.app\.views\.profile\.passwordChangeConfirmMsg'\)/)
  assert.ok(code('src/locales/zh/views.ts').includes('保存后需要重新登录'), '重登录警示必须在 zh 母本词条中')
  // 结构负钉：仅改显示名不得追加确认——确认框只允许出现在密码分支（上面已钉
  // passwordBranch），整段不得有第二处 confirm（裸中文负钉 i18n 后空转）。
  assert.equal([...body.matchAll(/ElMessageBox\.confirm\(/g)].length, 1, '保存流只允许密码分支一处确认')
  const busyAt = body.indexOf('saving.value = true')
  const confirmAt = body.indexOf('await ElMessageBox.confirm(')
  assert.ok(busyAt > 0 && busyAt < confirmAt, '必须先占位再弹密码确认（确认悬挂期即防重）')
  assert.ok(body.indexOf('await request.patch') > confirmAt, '确认必须先于资料写请求')
  assert.match(body, /finally \{\s*saving\.value = false/, '取消与请求结束都必须释放在途态')
  const cancelAt = body.indexOf('catch { return }')
  const resetAt = body.search(/finally \{\s*saving\.value = false/)
  assert.ok(cancelAt > 0 && resetAt > cancelAt, '取消分支必须与占位复位同属一个受保护块')
  assert.doesNotMatch(body.slice(cancelAt, resetAt), /try \{/, '取消分支与 finally 之间不得另起 try（拆层会让取消绕过占位复位）')
})

test('MFA 动态码直接验证启用，恢复码确认后才允许关闭', () => {
  const page = code('src/components/MfaBindingWizard.vue')
  const activate = section(page, 'const activate = async', 'const copyRecovery')
  assert.doesNotMatch(activate, /ElMessageBox\.confirm\(/, '六位动态码与验证按钮已经表达启用意图')
  assert.ok(activate.indexOf('loading.value = true') < activate.indexOf("request.post<APIResponse<{ recovery_codes"), '启用请求前必须进入在途态')
  const recovery = section(page, 'const confirmRecoverySaved = async', '</script>')
  const confirmAt = recovery.indexOf('await ElMessageBox.confirm(')
  const emitAt = recovery.indexOf("emit('update:modelValue', false)")
  assert.ok(confirmAt > 0 && emitAt > confirmAt, '恢复码必须确认已保存后才关闭')
  assert.match(recovery, /t\('common\.app\.views\.mfa\.confirmSavedMessage'\)/)
  assert.ok(code('src/locales/zh/views.ts').includes('确认已复制并妥善保存恢复代码'), '恢复码确认原文必须在 zh 母本词条中')
  assert.match(recovery, /catch \{\s*\}/, '取消或返回检查不得关闭恢复码弹框')
  assert.match(page, /@click="confirmRecoverySaved"/)
})

test('证书重签先占位再确认，取消后也释放在途标记', () => {
  const body = section(code('src/views/settings/CertJobs.vue'), 'const retryJob = async', 'const viewLogs')
  const busyAt = body.indexOf('retryingJobIds.value = new Set(retryingJobIds.value).add(row.id)')
  const confirmAt = body.indexOf('await ElMessageBox.confirm(')
  assert.ok(busyAt > 0 && confirmAt > busyAt, '重签必须先占位再弹出确认')
  assert.ok(confirmAt < body.indexOf('request.post('), '确认必须先于重签请求')
  // finally 按花括号配对取块：无界 `[\s\S]*` 会匹配到后续嵌套函数里的 finally，
  // 真 finally 不再释放占位也恒绿。释放必须在外层 finally 块内。
  const finallyAt = body.indexOf('\n  } finally {')
  assert.ok(finallyAt > 0, '缺外层 finally')
  const finallyOpen = body.indexOf('{', finallyAt + 4)
  const finallyBlock = body.slice(finallyOpen + 1, matchBrace(body, finallyOpen))
  assert.match(finallyBlock, /nextRetryingIds\.delete\(row\.id\)/, '取消与请求结束都必须在外层 finally 释放占位')
})

test('MFA 重置与关闭在写操作验证开启时不再先弹验证码', () => {
  const page = code('src/components/ProfileDialog.vue')
  assert.match(page, /v-if="!mfaWriteGuard"/, '专用验证码输入只在写操作验证关闭时出现')
  const body = section(page, 'const confirmMfaAction = async', 'const onMfaActivated')
  assert.match(body, /mfaWriteGuard\.value \? '' : mfaCode\.value/, '守卫开启时提交空码，由全局 step-up 统一验码')
})
