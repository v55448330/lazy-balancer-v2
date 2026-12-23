import { test } from 'node:test'
import assert from 'node:assert/strict'
import ts from 'typescript'
import zhRestore from '../src/locales/zh/restore.ts'
import {
  BACKUP_SECTIONS,
  BACKUP_SECTION_TABLES,
  LEGACY_SECTION_ALIASES,
  backupSectionsInSummary,
  importConfirmMessage,
  normalizeBackupSectionKeys,
} from '../src/utils/backupSections.ts'
import { code, elementSlice, goConstExpr, member, openTags, registerModuleHooks, repoCode, section } from './_helpers.ts'
import { dataModule, STUB_ELEMENT } from './_stubs.ts'
import type { RestoreAdapter, RestorePreview } from '../src/composables/useBackupRestoreFlow.ts'

registerModuleHooks({
  'element-plus': STUB_ELEMENT,
  'vue-i18n': dataModule(`export const useI18n = () => ({ t: (key) => key })`),
  '@/composables/useSettingsLeaveGuard': dataModule(`export const confirmLeavingSettingsPage = async () => false`),
  '@/stores/auth': dataModule(`export const useAuthStore = () => ({ currentPage: 'settings', setCurrentPage: () => {} })`),
  '@/utils/feedback': dataModule(`export const toast = { warning: () => {}, error: () => {} }`),
  '@/utils/api': dataModule(`export const suspendSessionExpiredHandling = () => {}`),
})

// 设置页备份面回归守卫：导入入口/超大文件拒绝、lbbak Blob 直传、还原复用导入弹框、
// 下次备份调度口径、立即备份的卸载收尾，以及备份四分类前后端单源一致性。
const page = code('src/views/settings/BasicSettings.vue')
const cloud = code('src/components/settings/CloudBackupPanel.vue')
const local = code('src/components/settings/LocalBackupRestoreDialog.vue')
const shared = code('src/components/settings/RestoreFlowDialog.vue')
const flow = code('src/composables/useBackupRestoreFlow.ts')

test('DS-IM-9 备份与还原弹框：本地与云端是结构相同的两个页签，云端经共享页签组件承载', () => {
  const backupRow = section(page, "t('app.settings.basic.system.backup')", "t('app.settings.basic.system.cloudService')")
  assert.match(backupRow, /@click="openAutoBackupDialog"/)
  assert.doesNotMatch(backupRow, /cloudBackup\.card|openCloudBackupDialog/, '配置备份行不再有独立的云备份按钮')
  assert.doesNotMatch(page, /<SectionCard[^>]*cloudBackup\.card/)
  const dialog = section(page, '<el-dialog v-model="autoBackupVisible"', '</el-dialog>')
  assert.match(dialog, /<el-tabs v-model="backupTab" class="backup-tabs">/)
  assert.match(dialog, /<el-tab-pane :label="t\('app\.settings\.basic\.autoBackup\.tabLocal'\)" name="local">/)
  assert.match(dialog, /<el-tab-pane :label="t\('app\.settings\.basic\.autoBackup\.tabCloud'\)" name="cloud">/)
  // 属性序与字面空隙不是契约：按「标签 + 属性集」判定；云端页签首次显示才挂载。
  const panelTags = openTags(dialog, 'CloudBackupPanel')
  assert.equal(panelTags.length, 1, '云备份页签组件必须唯一')
  for (const attr of ['v-if="backupTab === \'cloud\'"', 'ref="cloudBackupPanel"', ':licensed="isProLicense"', ':disabled="backupDisabled"', ':cloud-services-off="cloudServicesOff"']) {
    assert.ok(panelTags[0]!.includes(attr), `CloudBackupPanel 缺 ${attr}`)
  }
  // 两个页签同一结构：备份计划标题 + 表单 + 历史区（标题行给出上次 / 下次备份）。
  const localPane = section(dialog, 'name="local">', 'name="cloud">')
  assert.match(localPane, /<DialogSectionHeader :title="t\('app\.settings\.basic\.autoBackup\.planHeading'\)" \/>/)
  assert.match(localPane, /<section class="auto-backup-list-section">/)
  for (const marker of ['v-model:plan="form"', 'formSections', 'backups', 'runNow', 'showRecoveryKey', 'recoveryKeyValue', 'openCloudRestore', 'openDownload', 'deleteBackup', 'CloudRestoreDialog']) {
    assert.ok(cloud.includes(marker), `云备份页签组件缺 ${marker}`)
  }
  assert.match(cloud, /<DialogSectionHeader :title="t\('app\.settings\.basic\.autoBackup\.planHeading'\)" \/>/)
  assert.match(cloud, /<section class="cloud-backup-list-section">/)
  assert.match(cloud, /normalizeCloudBackupStatus\(data\)/, '页签必须消费嵌套 state 的统一归一函数')
  // 开关行标签两个页签同词（DS-IM-11）：label-width="auto" 的标签列随最长标签变化，
  // 云端页签覆写标签会让两个页签的控件列错位。
  const planForm = code('src/components/settings/BackupPlanForm.vue')
  assert.match(planForm, /<el-form-item :label="t\('app\.settings\.basic\.autoBackup\.enable'\)">/)
  const overridesLabel = (src: string) => /enable-label|enableLabel/.test(src)
  assert.ok(overridesLabel('<BackupPlanForm :enable-label="t(\'x\')" />'), '判别自检：带 enable-label 的旧写法必须被判出')
  assert.ok(!overridesLabel(planForm) && !overridesLabel(cloud), '两个页签都不得覆写开关行标签')
  // 页签挂载即读一次；卸载后在途响应不得落地。
  assert.match(cloud, /onMounted\(\(\) => \{\s*void fetchStatus\(\)/)
  assert.match(cloud, /if \(disposed\) return/)
  for (const [start, end] of [
    ['const saveSettings = async', 'const runNow = async'],
    ['const runNow = async', 'const showRecoveryKey = async'],
    ['const showRecoveryKey = async', 'const copyRecoveryKey = async'],
    ['const openDownload = ', 'const downloadToFile = async'],
  ] as const) {
    const fn = section(cloud, start, end)
    assert.match(fn, /!props\.licensed/, `${start} 缺专业版函数门`)
    assert.match(fn, /props\.disabled/, `${start} 缺主节点/只读函数门`)
  }
  // 下载：取回并在本节点解密，落为与本地备份同格式的文件。
  const download = section(cloud, 'const downloadToFile = async', 'defineExpose(')
  assert.match(download, /request\.post<Blob>\(\s*'\/settings\/cloud-backup\/download'/)
  assert.match(download, /responseType: 'blob'/)
  assert.match(download, /saveBlob\(blob, `cloud-\$\{item\.backup_id\.replace\(\/\[\^\\w\.-\]\/g, ''\)\}\.lbbak`\)/)
  // 页脚随页签切换：云端动作经组件暴露的方法调用，禁用态读组件的 blocked。
  // 页脚里有嵌套的 <template v-if>，直接取从页脚插槽起到弹框结束的整段。
  const footer = dialog.slice(dialog.indexOf('<template #footer>'))
  assert.match(footer, /<template v-if="backupTab === 'local'">/)
  assert.match(footer, /@click="cloudBackupPanel\?\.runNow\(\)"/)
  assert.match(footer, /@click="cloudBackupPanel\?\.showRecoveryKey\(\)"/)
  assert.match(footer, /@click="cloudBackupPanel\?\.saveSettings\(\)"/)
  assert.equal((footer.match(/:disabled="cloudBackupPanel\?\.blocked"/g) ?? []).length, 2, '云端页脚的立即备份 / 恢复密钥共用同一禁用态（关闭不受限）')
  assert.equal((footer.match(/:disabled="cloudBackupPanel\?\.saveDisabled"/g) ?? []).length, 1, '保存另需备份范围至少选一类（与本地页签同口径）')
  // 判别自检：把云备份做回配置备份行的第四个按钮必须判红。
  assert.match('<div><el-button @click="openCloudBackupDialog">{{ t(\'app.settings.cloudBackup.card\') }}</el-button></div>', /cloudBackup\.card|openCloudBackupDialog/)
})

test('新文件入口先清旧内容，超大拒绝不可回用旧备份', () => {
  const body = section(local, 'const handleFile', 'const onResultClose')
  const oversized = body.indexOf('if (file.size > IMPORT_MAX_BYTES)')
  assert.ok(oversized > 0)
  const beforeReject = body.slice(0, oversized)
  // 新选择立即 begin 空载荷的占位适配器（旧预览即刻失效，超大文件不可回用旧备份），
  // 读取代际号同步递增——迟到读取不得落地。
  for (const reset of ['flow.begin(fileAdapter({ name: file.name, payload:', 'const readSeq = ++fileReadSeq']) {
    assert.ok(beforeReject.includes(reset), `missing pre-reject reset: ${reset}`)
  }
  assert.match(local, /const IMPORT_MAX_BYTES = 128 \* 1024 \* 1024/)
  assert.doesNotMatch(body, /48MB|48 \* 1024/)
})

test('还原数据源不可变：适配器捕获提交时 payload，迟到读取不得覆盖新选择', () => {
  // 判别自检（连续选择两份备份的竞态）：旧实现把读取结果先写入共享
  // fileContent/fileIsLbbak 再查序号——旧文件的迟到读取会覆盖新选择，预览显示
  // 新文件名、还原发送旧文件内容。共享可变文件状态必须清零。
  const adapter = section(local, 'const fileAdapter', 'const releaseFile')
  assert.match(adapter, /const fileAdapter = \(source: LocalFileSource\): RestoreAdapter =>/)
  assert.match(adapter, /source\.payload/)
  assert.match(adapter, /source\.isLbbak/)
  assert.doesNotMatch(adapter, /fileContent\.value|fileIsLbbak\.value/, '适配器不得再读共享可变文件状态')
  assert.match(local, /interface LocalFileSource[\s\S]*?payload: string \| Blob/, '数据源快照必须以不可变形状声明')
  const handle = section(local, 'const handleFile', 'const onResultClose')
  // BOM/格式/payload 全部落局部值，序号检查先于携带真实内容的 flow.begin。
  assert.match(handle, /const payload: string \| Blob = isLbbak \? file\.slice\(bomLen\) : await file\.slice\(bomLen\)\.text\(\)/)
  assert.match(handle, /flow\.begin\(fileAdapter\(\{ name: file\.name, payload, isLbbak, fingerprint \}\), false\)/)
  const seqAt = handle.indexOf('if (readSeq !== fileReadSeq) return')
  const beginAt = handle.indexOf('flow.begin(fileAdapter({ name: file.name, payload, isLbbak')
  assert.ok(seqAt > 0 && beginAt > seqAt, '序号检查必须先于携带真实内容的 flow.begin')
  assert.doesNotMatch(local, /const fileContent = ref|const fileIsLbbak = ref/, '共享可变文件 ref 已删除，不得回潮')
})

test('导入大小上限与后端 maxConfigImportBytes 同源', () => {
  const goBytes = goConstExpr('internal/handlers/config_import_v1.go', 'maxConfigImportBytes')
  const pageBytes = /const IMPORT_MAX_BYTES = (\d+) \* 1024 \* 1024/.exec(local)
  assert.ok(pageBytes, '前端导入上限常量未解析')
  assert.equal(Number(pageBytes[1]) * 1024 * 1024, goBytes, '前后端导入上限漂移会让超限文件在错误的一侧被拦')
})

test('lbbak 以 Blob 直传，不复制成第二个 ArrayBuffer', () => {
  const body = section(local, 'const handleFile', 'const onResultClose')
  assert.match(body, /const payload: string \| Blob = isLbbak \? file\.slice\(bomLen\)/)
  assert.doesNotMatch(body, /file\.slice\(bomLen\)\.arrayBuffer\(\)/)
  assert.match(local, /payload: string \| Blob/, '直传形状收在数据源快照类型上')
})

test('还原入口打开导入弹框（服务器备份），失败行不显示下载', () => {
  const restore = section(page, 'const restoreAutoBackup', 'const deleteAutoBackup')
  assert.match(restore, /triggerImport\(row\)/, '还原=打开导入弹框，数据源是该行服务器备份')
  assert.doesNotMatch(restore, /ElMessageBox|autoBackupScopeText|restoreConfirm/, '不再有单独的还原确认框')
  // 属性序与字面空隙不是契约（格式工具栏/换行重排即批量假红）：按「标签 + 属性集」
  // 判定，按钮身份由 @click 处理器认领。下载按钮在共用历史表 BackupHistoryTable 内。
  const table = code('src/components/settings/BackupHistoryTable.vue')
  const downloads = openTags(table, 'el-button').filter((tag) => tag.includes("@click=\"emit('download'"))
  assert.equal(downloads.length, 1, '备份行的下载按钮必须唯一')
  const [download] = downloads
  assert.match(download, /\bv-if="asRow\(row\)\.status === 'success'"/, '只有成功行显示下载')
  assert.match(download, /(?:^|\s)link(?=\s|\/?>)/, 'link 形态按钮')
  assert.match(download, /\btype="primary"/)
  assert.match(download, /\bsize="small"/)
  assert.match(download, /:disabled="busy"/, '执行中必须禁用')
  assert.match(elementSlice(table, table.indexOf(download), 'el-button'), />\{\{ t\('app\.settings\.basic\.autoBackup\.download'\) \}\}<\/el-button>/, '按钮文案(调用点钉键)')
  assert.ok(code('src/locales/zh/settings.ts').includes('"download": "下载"'), 'zh 母本须保留「下载」原文')
})

test('DS-IM-11 本地与云端页签共用同一份计划表单与历史表，云端只多恢复密钥与取回', () => {
  const dialog = section(page, '<el-tabs v-model="backupTab" class="backup-tabs">', '</el-tabs>')
  const localPane = section(dialog, 'name="local">', 'name="cloud">')
  assert.match(localPane, /<BackupPlanForm v-model:plan="autoBackupForm" v-model:sections="autoBackupSections" :saving="autoBackupSaving" \/>/)
  assert.match(localPane, /<BackupHistoryTable[\s\S]*?:rows="autoBackupHistoryRows"[\s\S]*?@delete="onHistoryDelete"/)
  assert.doesNotMatch(localPane, /<el-form[\s\S]*?v-model="autoBackupForm/, '本地页签不再内联第二份计划表单')
  assert.doesNotMatch(localPane, /<el-table/, '本地页签不再内联第二份历史表')
  assert.match(cloud, /<BackupPlanForm[\s\S]*?v-model:plan="form"[\s\S]*?v-model:sections="formSections"/)
  assert.match(cloud, /<BackupHistoryTable[\s\S]*?:rows="historyRows"[\s\S]*?@delete="deleteBackup"/)
  // 两个页签是同一张表：云端不设节点列（云备份任务只在主节点执行），列与列宽完全相同。
  const historyTable = code('src/components/settings/BackupHistoryTable.vue')
  assert.doesNotMatch(historyTable, /showNode|show-node|nodeName/, '历史表不得有为云端单独开的列')
  assert.doesNotMatch(cloud, /show-node/, '云端页签不得给历史表加列')
  // 两个页签的动作集合相同：下载 / 还原 / 删除。
  for (const action of ['download', 'restore', 'delete']) assert.match(cloud, new RegExp(`@${action}="`), `云端历史缺 ${action} 动作`)
  assert.doesNotMatch(cloud, /interval_hours|intervalLabel|CLOUD_BACKUP_INTERVALS|CLOUD_BACKUP_KEEP/, '云端不再有第二套间隔 / 份数下拉')
  assert.match(cloud, /request\.put\('\/settings\/cloud-backup', \{ \.\.\.form\.value, sections: formSections\.value \}\)/, '云端保存的是与本地同组的计划字段')
  assert.match(cloud, /request\.delete\(`\/settings\/cloud-backup\/\$\{encodeURIComponent\(item\.backup_id\)\}`\)/, '删除经节点接口转发到云端')
  // 判别自检：旧的「间隔下拉 + 独立云端表单」写法必须被同一判据判红。
  assert.match('form.interval_hours CLOUD_BACKUP_KEEP', /interval_hours|CLOUD_BACKUP_KEEP/)
  // 立即备份在任务引擎里异步执行：触发后必须轮询到本次运行落定再刷新历史（否则要重开
  // 弹框才看得到新行，与本地页签「点完即出新行」不一致）；轮询只刷新运行态与历史，
  // 不回填表单（会覆盖未保存的编辑）。
  const run = section(cloud, 'const runNow = async', 'const showRecoveryKey = async')
  assert.match(run, /const lastRunBefore = status\.value\?\.last_run_at\s+await request\.post\('\/settings\/cloud-backup\/run'\)[\s\S]*?await pollRunUntilSettled\(\)[\s\S]*?cloudBackupRunOutcome\(status\.value, lastRunBefore\)/, '立即备份后轮询到落定，再按这次运行有没有留痕给结果')
  const refresh = member(cloud, 'const refreshHistory = async')
  assert.match(refresh, /applyRunState\(res\.data\)/)
  assert.doesNotMatch(refresh, /form\.value\s*=/, '轮询刷新不得回填表单')
  assert.match(refresh, /listLoading\.value\) return false/, '读取在途时跳过本轮，不叠加请求')
  assert.match(refresh, /if \(disposed\) return false/, '卸载后在途响应不落地，也不算已应用')
  assert.match(refresh, /applyRunState\(res\.data\)\s+return true/, '只有真的应用了响应才算一轮生效')
  const poll = member(cloud, 'const pollRunUntilSettled = async')
  assert.match(poll, /applied = await refreshHistory\(\)[\s\S]*?if \(disposed \|\| props\.disabled \|\| props\.cloudServicesOff\) return 'aborted'[\s\S]*?if \(applied && status\.value\?\.running === false\) return 'settled'/, '请求在途时关掉弹框不得拿旧状态判定落定；只有本轮真的应用了状态且任务不在运行才落定')
  assert.doesNotMatch(poll, /lastRun !== lastRunBefore/, '不得只靠上次备份时间推进判定落定（未执行的运行不留运行态）')
  assert.match(poll, /if \(disposed \|\| props\.disabled \|\| props\.cloudServicesOff\) return 'aborted'/, '卸载 / 只读 / 云服务关闭都要停')
  assert.match(poll, /if \(Date\.now\(\) > deadline\) return 'timeout'/, '超时要停并给出仍在进行的提示')
  // 判别自检：触发后只读一次状态的旧写法必须判红。
  assert.doesNotMatch("await request.post('/settings/cloud-backup/run')\n    await fetchStatus()", /pollRunUntilSettled/)
  // 历史行的「内容」「大小」两列：云端清单行按节点接口的真实键取值（size / sections，
  // 与后端 LazySoftCloudBackup 的 json 标签逐字对应），不得再读接口里不存在的 size_bytes。
  const rows = member(cloud, 'const historyRows = computed')
  assert.match(rows, /sections: item\.sections \?\? \[\]/)
  assert.match(rows, /sizeBytes: item\.size,/)
  assert.doesNotMatch(cloud, /size_bytes/, '节点清单行的键是 size，不是 size_bytes')
  const goItem = repoCode('internal/services/lazysoft_cloudbackup.go')
  const goStruct = section(goItem, 'type LazySoftCloudBackup struct {', '\n}')
  for (const key of ['backup_id', 'node_id', 'node_name', 'size', 'sections', 'lb_version', 'created_at']) {
    assert.match(goStruct, new RegExp('json:"' + key + '"'), `后端清单行必须带 ${key}`)
  }
  // 保留份数上限随页签（DS-IM-11，2026-12-22 用户裁定）：云端与用户端都最多 90 份、超出
  // 按最旧优先滚动覆盖；本地仍是 30。上限经 keep-max 由页签传入，表单不得写死 30，
  // 两个页签的说明都带自己的上限。
  const keepMax = (src: string) => /<BackupPlanForm[^>]*:keep-max="90"/.test(src)
  const sharedPlanForm = code('src/components/settings/BackupPlanForm.vue')
  const cloudTab = code('src/components/settings/CloudBackupPanel.vue')
  assert.ok(keepMax(cloudTab), '云端页签必须把保留份数上限 90 传给共享表单')
  assert.ok(keepMax('<BackupPlanForm :keep-hint="t(\'x\')" :keep-max="90" />'), '判别自检：带 keep-max 的写法必须被判出')
  assert.ok(!keepMax('<BackupPlanForm :keep-hint="t(\'x\')" />'), '判别自检：不传上限的旧写法必须被判出')
  assert.match(sharedPlanForm, /:max="keepMax"/, '共享表单的保留份数上限必须取 props，不得写死')
  assert.doesNotMatch(sharedPlanForm, /:max="30"/, '共享表单不得写死上限 30')
  assert.match(sharedPlanForm, /keepMax\?: number/, 'keep-max 必须是可选 prop')
  assert.doesNotMatch(localPane, /keep-max/, '本地页签不覆写上限（沿用表单默认 30）')
  for (const file of ['src/locales/zh/settings.ts', 'src/locales/en/settings.ts'] as const) {
    const locale = code(file)
    // 两个域各有一条 keepHint：autoBackup（本地，1-30）在前、cloudBackup（云端，1-90）在后。
    // 按「cloudBackup 域起点到该域的 saved 行」切片，与语言无关。
    const cloudStart = locale.indexOf('"cloudBackup": {')
    assert.ok(cloudStart > 0, `${file} 缺 cloudBackup 词条域`)
    const cloudBlock = section(locale.slice(cloudStart), '"keepHint":', '"saved":')
    assert.match(cloudBlock, /"keepHint": "1-90 /, `${file} 云端保留份数说明必须写明 1-90`)
    assert.doesNotMatch(cloudBlock, /1-30/, `${file} 云端保留份数说明不得再写 1-30`)
    const autoStart = locale.indexOf('"autoBackup": {')
    assert.ok(autoStart > 0 && autoStart < cloudStart, `${file} autoBackup 域应先于 cloudBackup 域`)
    const autoBlock = section(locale.slice(autoStart, cloudStart), '"keepHint":', '\n')
    assert.match(autoBlock, /"keepHint": "1-30 /, `${file} 本地自动备份的保留份数说明仍是 1-30`)
  }
})

test('备份历史截断披露：backups_truncated 显式 true 才提示，打开弹框复位', () => {
  assert.match(page, /const autoBackupTruncated = ref\(false\)/)
  assert.match(page, /autoBackupTruncated\.value = d\.backups_truncated === true/, '截断位=显式 true 才提示（缺省/旧后端不臆测）')
  assert.match(page, /<el-alert v-if="autoBackupTruncated" type="warning"[^>]*:title="t\('app\.settings\.basic\.autoBackup\.historyTruncated'\)"/, '截断必须以警告横幅显性披露')
  const openDialog = section(page, 'const openAutoBackupDialog', '\n}')
  assert.match(openDialog, /autoBackupTruncated\.value = false/, '打开弹框必须复位截断态')
  assert.ok(code('src/locales/zh/settings.ts').includes('"historyTruncated": "还有更旧的备份未返回（列表仅显示最近一批）"'), '截断披露原文必须在 zh 母本')
  assert.ok(code('src/locales/en/settings.ts').includes('"historyTruncated"'), '截断披露必须成对在场（en）')
})

test('下次备份只消费调度器返回值并标明补跑', () => {
  const label = section(page, 'const autoBackupNextRunLabel', 'const autoBackupCanRunNow')
  assert.match(label, /autoBackupNextRunAt\.value/)
  assert.match(label, /autoBackupCatchUpDue\.value/)
  assert.match(label, /t\('app\.settings\.basic\.autoBackup\.catchUp'/)
  assert.ok(code('src/locales/zh/settings.ts').includes('"catchUp": "待补跑（{time}）"'), 'zh 母本须保留「待补跑」原文')
  assert.doesNotMatch(label, /autoBackupForm|Intl\.DateTimeFormat/)
  assert.match(page, /next_run_at: string \| null/)
  assert.match(page, /catch_up_due: boolean/)
})

test('立即备份按已保存范围门控，60 秒无结果有提示', () => {
  // 属性序不是契约：两次独立匹配（格式化工具有引入即批量红）。
  assert.match(page, /:disabled="!autoBackupCanRunNow"/)
  assert.match(page, /:title="t\('app\.settings\.basic\.autoBackup\.runNowTip'\)"/)
  assert.ok(code('src/locales/zh/settings.ts').includes('"runNowTip": "按已保存的自动备份设置执行一次备份'), 'zh 母本须保留 runNowTip 原文')
  const run = section(page, 'const runAutoBackupNow', 'const downloadAutoBackup')
  assert.match(run, /if \(!autoBackupCanRunNow\.value\)/)
  assert.doesNotMatch(run, /if \(!autoBackupSectionsValid\.value\)/)
  assert.match(run, /else if \(!completed && autoBackupVisible\.value\)/)
  assert.match(run, /t\('app\.settings\.basic\.autoBackup\.resultTimeout'\)/)
  assert.ok(code('src/locales/zh/settings.ts').includes('"resultTimeout": "60 秒内未检测到本次备份结果'), 'zh 母本须保留 60 秒无结果提示原文')
  const saved = section(page, 'const saveAutoBackupSettings', 'const runAutoBackupNow')
  // 已保存范围=提交时快照：响应后读到的当前值可能是保存期间的新编辑（旧写法把
  // 未提交的 S2 冒充「已保存」，界面显示值与服务端实际值分叉且不自愈）。
  assert.match(saved, /const sectionsSnapshot = \[\.\.\.autoBackupSections\.value\]/)
  assert.match(saved, /await request\.put\('\/settings\/auto-backup', \{ \.\.\.planSnapshot, sections: sectionsSnapshot \}\)/)
  assert.match(saved, /autoBackupSavedSections\.value = sectionsSnapshot/)
  assert.doesNotMatch(saved, /autoBackupSavedSections\.value = \[\.\.\.autoBackupSections\.value\]/)
})

test('DS-IM-11 计划表单保存中整体冻结，分类 chip 与全选/全不选不得绕过', () => {
  // 表单级 :disabled 覆盖 el-switch/radio/select/time-select/input-number；
  // 原生 button（chip）与 el-button 不随表单级 disabled 级联——逐个禁用并在
  // toggleSection 函数体复查在途门（不能只靠按钮 disabled）。
  const planForm = code('src/components/settings/BackupPlanForm.vue')
  assert.match(planForm, /<el-form label-position="left" label-width="auto" class="backup-plan-form" :disabled="planFrozen">/)
  assert.match(planForm, /const planFrozen = computed\(\(\) => props\.disabled \|\| props\.saving\)/)
  const chips = section(planForm, 'class="section-chips backup-plan-chips"', '</el-form-item>')
  assert.match(chips, /'is-disabled': planFrozen/)
  assert.match(chips, /:disabled="planFrozen"/)
  const toggle = section(planForm, 'const toggleSection', '</script>')
  assert.match(toggle, /if \(planFrozen\.value\) return/)
  const page = code('src/views/settings/BasicSettings.vue')
  assert.match(page, /<BackupPlanForm v-model:plan="autoBackupForm" v-model:sections="autoBackupSections" :saving="autoBackupSaving" \/>/)
})

// 点「立即备份」后切到其它设置页（组件卸载）：轮询只以弹框可见为门时，
// 卸载后仍每 2s 拉取最多 30 次并在其它页面弹结果 toast。
test('立即备份轮询在组件卸载后终止且不再弹结果', () => {
  const run = section(page, 'const runAutoBackupNow', 'const downloadAutoBackup')
  assert.match(run, /while \(!disposed && autoBackupVisible\.value && Date\.now\(\) < deadline\)/)
  assert.match(run, /if \(disposed\) break/)
  // 循环后的二次复查必须是**顺序**门：切片起点即断言标记属按构造恒真。
  const guardAt = run.lastIndexOf('if (disposed) return')
  const branchAt = run.indexOf("if (completed?.status === 'success')")
  assert.ok(guardAt >= 0, '循环后必须二次复查 disposed')
  assert.ok(branchAt > guardAt, '二次复查必须出现在结果提示分支之前（否则卸载后仍会弹 toast）')
})

// 取消到 0 个分类时，chip 必须保留以便重新勾选；摘要/冲突与确认按钮同门隐藏，
// 空选择提示替代校验错误，避免继续展示上一次分类集合的预览。
// 显示规则（2026-11-25 用户裁定本地文件模式同样处理）：预览无效且带有具体原因
// 就显示原因，与已选分类数、数据源无关——服务器备份的预览要等成功才知道可导入
// 分类，本地文件超过大小上限被拒时分类也是空的；此前这两种情形都被「未选择
// 导入分类」盖住。取消到 0 个分类时清掉**上一轮预览**留下的旧错误（没有预览
// 会话的失败态如超大文件不在此列，原因继续显示）。
test('0 分类选择保留 chip、隐藏陈旧预览并禁用确认', () => {
  assert.match(shared, /<template v-if="preview && !validating">/)
  assert.match(shared, /@click="\$emit\('toggle-section', sec\.key\)"/)
  assert.match(shared, /v-if="!preview\.valid && \(preview\.error_node \|\| preview\.error\)"/)
  assert.match(shared, /\{\{ validationErrorText\(preview\) \}\}/)
  const errorText = section(shared, 'const validationErrorText', 'const coverageText')
  assert.match(errorText, /renderMessageNode\(validation\.error_node as MessageNode/)
  assert.match(errorText, /return validation\.error \|\| t\('app\.restore\.validateRequestFail'\)/)
  assert.match(shared, /<template v-if="preview\.valid && sections\.length > 0">/)
  assert.match(shared, /v-else-if="sections\.length === 0" class="info-note-bar import-alert"/)
  assert.match(shared, /:disabled="!preview\?\.valid \|\| sections\.length === 0 \|\| validating \|\| disabled"/)
  const toggle = section(flow, 'const toggleSection', 'const showTransferInterruption')
  assert.match(toggle, /if \(!selectableSections\.value\.includes\(key\)\) return/)
  assert.match(toggle, /sections\.value\.length === 0 && previewSession/)
  assert.match(toggle, /error: undefined, error_node: undefined/)
})

test('分类重校验在途时最终确认不得用旧预览提交还原', async () => {
  const confirmation = Promise.withResolvers<void>()
  const globals = globalThis as unknown as { __confirm: () => Promise<void> }
  globals.__confirm = () => confirmation.promise

  const validPreview: RestorePreview = { valid: true, type: 'v2', disabled_conflicts: [] }
  const validated: string[][] = []
  const pendingValidation: Array<PromiseWithResolvers<RestorePreview>> = []
  const restored: string[][] = []
  const adapter: RestoreAdapter = {
    kind: 'restore',
    sourceType: 'server',
    sourceName: 'race.lbbak',
    fingerprint: 'restore-confirm-race',
    restrictSectionsToSummary: false,
    validate: (selected) => {
      validated.push([...selected])
      if (validated.length === 1) return Promise.resolve(validPreview)
      const pending = Promise.withResolvers<RestorePreview>()
      pendingValidation.push(pending)
      return pending.promise
    },
    restore: async (selected) => {
      restored.push([...selected])
      return {}
    },
  }

  // 动态装载是测试边界：registerModuleHooks 必须先于被测 composable 求值安装替身。
  const { useBackupRestoreFlow } = await import('../src/composables/useBackupRestoreFlow.ts')
  const flow = useBackupRestoreFlow({ disabled: () => false, onSuccess: () => {} })
  flow.begin(adapter, false)
  await flow.startValidation()
  const confirming = flow.confirm()
  flow.toggleSection('users')
  assert.equal(flow.validating.value, true, '新分类集合在途校验期间必须显性标为 validating')
  assert.equal(flow.preview.value?.valid, false, '旧分类集合的预览必须立即失效')

  confirmation.resolve()
  await Promise.resolve()
  await Promise.resolve()
  assert.equal(restored.length, 0, '确认框返回后仍须等待最新分类校验，不得直接用旧预览还原')
  assert.ok(pendingValidation.length > 0, '最新分类集合必须已有在途校验')
  pendingValidation[pendingValidation.length - 1].resolve(validPreview)
  await confirming

  const expected = ['rules', 'security', 'cluster']
  assert.deepEqual(validated[validated.length - 1], expected)
  assert.deepEqual(restored, [expected], '只能还原确认后重新校验通过的分类集合')
})

test('备份分类恰好四键且标签与后端口径一致', () => {
  assert.deepEqual(
    BACKUP_SECTIONS.map((s) => [s.key, s.label]),
    [['users', '系统数据'], ['rules', '负载规则'], ['security', '安全防护'], ['cluster', '节点拓扑']],
  )
  // 跨栈一致性：后端 configBackupSections 单源派生键/标签必须同集同序
  const go = repoCode('internal/handlers/config_backup.go')
  const goBlock = section(go, 'var configBackupSections = []struct', '\n}\n')
  const goPairs = [...goBlock.matchAll(/\{Key: "(\w+)", Label: "([^"]+)"/g)].map((m) => [m[1], m[2]])
  assert.deepEqual(BACKUP_SECTIONS.map((s) => [s.key, s.label]), goPairs, '前后端分类键/标签漂移会静默改变导出/还原覆盖面')
})

test('legacy 分类键归一行为（映射/去重/保序/未知键透传）', () => {
  assert.deepEqual(LEGACY_SECTION_ALIASES, { global_config: 'users', waf_files: 'security' })
  assert.deepEqual(normalizeBackupSectionKeys(['global_config', 'waf_files']), ['users', 'security'], 'legacy 键读出即归一')
  assert.deepEqual(normalizeBackupSectionKeys(['users', 'global_config']), ['users'], '归一后与显式键去重')
  assert.deepEqual(normalizeBackupSectionKeys(['waf_files', 'global_config']), ['security', 'users'], '保序')
  assert.deepEqual(normalizeBackupSectionKeys(['future_key']), ['future_key'], '未知键透传（向前兼容）')
  assert.deepEqual(normalizeBackupSectionKeys([]), [])
  // 别名表是普通对象：备份文件里的原型键必须原样透传（直接下标会返回函数）
  assert.deepEqual(normalizeBackupSectionKeys(['constructor', 'toString']), ['constructor', 'toString'],
    '原型键归一结果不得变成函数')
})

test('导出/自动备份默认全选四分类，恢复路径必经归一', () => {
  const allKeys = BACKUP_SECTIONS.map((s) => s.key)
  assert.deepEqual(normalizeBackupSectionKeys(allKeys), allKeys)
  const page = code('src/views/settings/BasicSettings.vue')
  // 默认全选两处（导出对话框 + 自动备份表单）
  assert.match(page, /const exportSections = ref<string\[\]>\(BACKUP_SECTIONS\.map\(\(s\) => s\.key\)\)/)
  assert.match(page, /const autoBackupSections = ref<string\[\]>\(BACKUP_SECTIONS\.map\(\(s\) => s\.key\)\)/)
  // 恢复路径两处消费归一：自动备份设置载入 + 历史备份行分类标签
  const loadBlock = section(page, 'const loadedSections', 'autoBackupSavedSections.value = [...loadedSections]')
  assert.match(loadBlock, /normalizeBackupSectionKeys\(d\.sections\)/)
  // 历史行分类标签：宿主的悬停明细与共用历史表的内容列都经 utils/backupSections 的同一映射。
  const labelBlock = section(page, 'const autoBackupScopeText', 'const autoBackupDetailTip')
  assert.match(labelBlock, /backupSectionLabels\(row\.sections \|\| \[\]\)/)
  assert.match(code('src/utils/backupSections.ts'), /export function backupSectionLabels\(sections: readonly string\[\]\): string\[\] \{\s*return normalizeBackupSectionKeys/)
  assert.match(code('src/components/settings/BackupHistoryTable.vue'), /const labels = backupSectionLabels\(row\.sections\)/)
})

// 纯 JSON（v3）的体内 sections 参与校验和：分类选择必须经 ?sections= query，
// 请求体保持原始字节，否则 UI 默认全选注入会被判「已篡改」，导入彻底不可达。
test('分类选择统一走 query，纯 JSON 请求体不被改写', () => {
  for (const adapter of ['const serverAdapter', 'const fileAdapter'] as const) {
    const body = section(local, adapter, adapter === 'const serverAdapter' ? 'const fileAdapter' : 'const releaseFile')
    assert.ok(body.includes('?sections='), `${adapter} 预览/提交必须携带 sections query`)
    assert.ok(!body.includes('parsed.sections') && !body.includes('JSON.parse'), `${adapter} 不得改写体内 sections`)
  }
  assert.match(local, /endpoint = v1 \? '\/config\/import\/v1' : `\/config\/import\?sections=/)
})

/** zh 词条树取词（点路径 + {x} 插值）；取不到即抛错（断言报缺失，不静默回落）。 */
const zhT = (key: string, params?: Record<string, unknown>): string => {
  let node: unknown = zhRestore
  for (const segment of key.split('.')) {
    if (node === null || typeof node !== 'object' || !(segment in (node as Record<string, unknown>))) throw new Error(`missing zh entry: ${key}`)
    node = (node as Record<string, unknown>)[segment]
  }
  if (typeof node !== 'string') throw new Error(`non-string zh entry: ${key}`)
  let text = node
  for (const [name, value] of Object.entries(params ?? {})) text = text.replaceAll(`{${name}}`, String(value))
  return text
}

type ConflictFormatter = (conflict: { name?: string; conflicts_with: Array<{ name?: string; reason?: string }> }, alreadyDisabled?: boolean) => string

const evalConflictFormatter = (): ConflictFormatter => {
  const helpers = section(shared, 'const conflictIdentifier', 'const validationErrorText')
  const js = ts.transpileModule(`${helpers}\nreturn { formatConflict }`, { compilerOptions: { target: ts.ScriptTarget.ES2022 } }).outputText
  const exports = new Function('t', 'locale', js)(zhT, { value: 'zh-CN' }) as { formatConflict: unknown }
  assert.equal(typeof exports.formatConflict, 'function')
  return exports.formatConflict as ConflictFormatter
}

test('自动备份还原与导入共用结果组件，冲突自动禁用明细使用完成时态', () => {
  assert.match(shared, /const resultConflicts = computed\(\(\) => props\.result\.data\.disabled_conflicts \?\? \[\]\)/)
  assert.match(shared, /const resultConflictLines = computed\(\(\) => resultConflicts\.value\.map\(\(conflict\) => formatConflict\(conflict, true\)\)\)/)
  assert.match(shared, /:conflicts-summary="resultConflictsSummary"/)
  assert.match(shared, /:conflicts="resultConflictLines"/)
  assert.match(flow, /kind: current\.kind === 'import' \? 'import' : 'restore'/)
  const conflict = { name: 'rule-a', conflicts_with: [{ name: 'rule-b', reason: '同域名互斥' }] }
  const formatConflict = evalConflictFormatter()
  assert.ok(formatConflict(conflict, true).includes('已禁用'))
  assert.ok(!formatConflict(conflict, true).includes('将自动禁用'))
  assert.ok(formatConflict(conflict).includes('将自动禁用'), '预览仍为将来时')
  assert.doesNotMatch(shared, /kind === 'restore'/, '结果冲突时态不得按导入/还原分叉')
})

test('结果弹框的按钮与分桶由结构化字段决定，不解析文案', () => {
  assert.match(shared, /:reauth="result\.data\.reauth_required === true"/)
  assert.match(shared, /:notices="result\.data\.notices \?\? \[\]"/)
  assert.match(shared, /:rule-warnings="result\.data\.rule_warnings \?\? \[\]"/)
  assert.match(shared, /:restored="result\.data\.restored \?\? \[\]"/)
  assert.doesNotMatch(shared, /sessionRevokeMark|warnings\.some\(\(w\) => w\.includes/)
  const dialog = code('src/components/settings/RestoreResultDialog.vue')
  assert.match(dialog, /props\.reauth \? t\('app\.settings\.basic\.restoreResult\.reloginBtn'\) : t\('app\.settings\.basic\.actions\.reloadPage'\)/)
  assert.doesNotMatch(dialog, /RULE_WARNING_RE|\^\('|规则\|Rule|\.split\(/)
  assert.doesNotMatch(dialog, /props\.message|props\.warnings/)
  const go = repoCode('internal/handlers/config_backup.go')
  assert.match(go, /"backup\.importSystemDataSessionsRevoked", "backup\.restoreSystemDataSessionsRevoked"/)
  assert.match(go, /"reauth_required":\s+reauthRequired/)
})

test('服务器备份复用共享导入流程：预览带 backup_id 空请求体，最终确认后走还原端点', () => {
  assert.match(local, /:can-pick-file="sourceType === 'file'"/)
  assert.match(shared, /<StatusTag v-if="sourceType === 'server'" tone="info">\{\{ t\('app\.restore\.serverBackup'\) \}\}<\/StatusTag>/)
  assert.match(shared, /'is-disabled': !selectableSections\.includes\(sec\.key\)/)
  const adapter = section(local, 'const serverAdapter', 'const fileAdapter')
  assert.match(adapter, /&backup_id=\$\{backup\.id\}/)
  assert.match(adapter, /request\.post<APIResponse<RestorePreview>>\(`\/config\/import\/validate\?\$\{query\}`, undefined/)
  assert.match(adapter, /`\/auto-backup\/\$\{backup\.id\}\/restore\?sections=\$\{encodeURIComponent\(sections\.join\(','\)\)\}`/)
  assert.match(adapter, /undefined,\s*\{ timeout: 0 \}/)
  assert.match(flow, /importConfirmMessage\(currentPreview\.type, sections\.value\)/)
  assert.match(page, /@click="triggerImport\(\)"/)
  assert.match(page, /importServerBackup\.value = serverBackup \? \{ id: serverBackup\.id, filename: serverBackup\.filename \} : null/)
  assert.match(local, /else \{\s*releaseFile\(\)\s*flow\.reset\(\)/)
})

test('服务器备份实际包含的分类由预览 summary 判定，分类→表与后端同源', () => {
  const go = repoCode('internal/handlers/config_backup.go')
  const goBlock = section(go, 'var configBackupSections = []struct', '\n}\n')
  const goTables = [...goBlock.matchAll(/\{Key: "(\w+)", Label: "[^"]+", Tables: \[\]string\{([^}]*)\}/g)]
    .map((m) => [m[1], [...m[2].matchAll(/"([a-z0-9_]+)"/g)].map((x) => x[1])])
  assert.deepEqual(BACKUP_SECTIONS.map((s) => [s.key, [...BACKUP_SECTION_TABLES[s.key]]]), goTables)
  const everyTable = Object.fromEntries(Object.values(BACKUP_SECTION_TABLES).flat().map((table) => [table, 0]))
  assert.deepEqual(backupSectionsInSummary(everyTable), ['users', 'rules', 'security', 'cluster'])
  assert.deepEqual(backupSectionsInSummary({ lb_rules: 2, upstreams: 0, path_rules: 0, cert_jobs: 0 }), ['rules'])
  assert.deepEqual(backupSectionsInSummary({ users: 1, nodes: 1 }), ['users', 'cluster'])
  assert.deepEqual(backupSectionsInSummary(undefined), ['users', 'rules', 'security', 'cluster'])
  assert.match(flow, /sourceSections\.value = backupSectionsInSummary\(data\.summary\)/)
})

test('导入最终确认文案按备份类型单源：V1 不宣称全量，V2 全量含节点拓扑', () => {
  const v1 = importConfirmMessage('v1', ['rules'])
  assert.match(v1, /全部负载均衡规则及其安全策略绑定/)
  assert.match(v1, /保持不变/)
  assert.doesNotMatch(v1, /节点拓扑|全部凭证/)
  const full = importConfirmMessage('v2', BACKUP_SECTIONS.map((s) => s.key))
  assert.match(full, /节点拓扑/)
  assert.match(full, /全部凭证/)
  const partial = importConfirmMessage('v2', ['rules', 'security'])
  assert.match(partial, /仅覆盖所选分类：负载规则、安全防护/)
  assert.match(partial, /未选分类保持现状/)
  assert.match(flow, /importConfirmMessage\(currentPreview\.type, sections\.value\)/)
  assert.doesNotMatch(flow, /isFullImport/)
})

// 日志端点失败时此前只写 console，模板继续渲染「暂无日志」——排障最需要日志
// 的时刻给出「没有日志」的错误结论。
test('应用运行日志失败显性化：错误提示 + 空态文案切换 + 成功/关闭复位', () => {
  const dialog = section(page, 'v-model="appLogVisible"', '</el-dialog>')
  assert.match(dialog, /<el-text v-if="appLogError"[^>]*>\{\{ t\('app\.settings\.basic\.appLog\.loadFail'\) \}\}/)
  assert.ok(code('src/locales/zh/settings.ts').includes('"loadFail": "日志加载失败，自动重试中'), 'zh 母本须保留 appLog.loadFail 原文')
  assert.match(dialog, /\{\{ appLogContent \|\| appLogEmptyText \}\}/)
  assert.doesNotMatch(dialog, /\{\{ appLogContent \|\| '暂无日志' \}\}/, '失败态不得继续显示「暂无日志」')
  assert.match(page, /const appLogEmptyText = computed\(\(\) => appLogError\.value \? t\('app\.settings\.basic\.appLog\.emptyFail'\) : t\('app\.settings\.basic\.appLog\.empty'\)\)/)
  assert.ok(code('src/locales/zh/settings.ts').includes('"emptyFail": "日志加载失败（自动重试中）"'), 'zh 母本须保留 appLog.emptyFail 原文')

  const tail = section(page, 'const appLogTail = useLogTailPolling', 'const appLogLoading')
  assert.match(tail, /appLogError\.value = false/, '任一成功响应必须清除错误态')
  assert.match(tail, /onError:[\s\S]*?appLogError\.value = true/, '失败必须置位错误态')

  const closed = section(page, 'const onAppLogClosed', 'watch(appLogAutoRefresh')
  assert.match(closed, /appLogError\.value = false/, '关闭弹框复位')
  const opened = section(page, 'const openAppLogDialog', 'const onAppLogOpened')
  assert.match(opened, /appLogError\.value = false/, '重开弹框复位')
})

// 自动备份列表：行内 sections 列损坏（带外改库/旧版本遗留）时后端给
// sections_error。此前前端既未声明该字段也不渲染，损坏行显示「-」——被读成
// 「不含任何分类的备份」而放弃一次内容完整的还原（还原按包内 sections 走）。
test('自动备份范围损坏显性化：sections_error 非空时不得显示为空范围', () => {
  const page = code('src/views/settings/BasicSettings.vue')
  assert.match(page, /sections_error\?: string/, 'AutoBackupRow 必须声明后端字段')
  const scope = section(page, 'const autoBackupScopeText', 'const autoBackupDetailTip')
  assert.match(scope, /row\.sections_error/, '范围渲染必须消费 sections_error')
  assert.match(scope, /t\('app\.settings\.basic\.autoBackup\.scopeBroken'\)/, '损坏必须显式提示，不得渲染成空范围')
  assert.ok(code('src/locales/zh/settings.ts').includes('"scopeBroken": "范围损坏（见日志）"'), 'zh 母本须保留「范围损坏」原文')
  // 损坏态的着色在共用历史表：内容列按 sectionsError 挂 warning 态。
  const table = code('src/components/settings/BackupHistoryTable.vue')
  const tableScope = section(table, 'const scopeText', 'const formatSize')
  assert.match(tableScope, /row\.sectionsError/, '共用历史表必须消费损坏位')
  assert.match(tableScope, /t\('app\.settings\.basic\.autoBackup\.scopeBroken'\)/, '共用历史表损坏必须显式提示')
  assert.match(table, /backup-history-scope-text" :class="\{ 'is-warning': asRow\(row\)\.sectionsError \}"/, '损坏态必须按 warning 着色')
  assert.match(page, /sectionsError: Boolean\(row\.sections_error\)/, '宿主必须把后端损坏位映射进视图行')
})
