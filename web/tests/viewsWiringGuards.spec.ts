// 视图/设置/安全页源码接线守卫：每条对应一个已修行为缺陷的回归断言，关键点用
// 限段（section，缺 marker 即抛错）或带边界的断言，避免跨全文空转。
//
// 运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, matchBrace, member, openTags, section, repoCode } from './_helpers.ts'
import { shouldToastQuietPollError } from '../src/utils/pollErrorToast.ts'
import {
  CERT_QUEUE_VISIBLE_JOBS,
  certQueueHasLive,
  certQueueIsBusy,
  certQueueMoreCount,
} from '../src/utils/certQueue.ts'
import { credentialFieldVisible, credentialOptionLabel, defaultCredentialsFor } from '../src/utils/dnsProviderFields.ts'

// 「占位先于确认」判据：先证占位赋值存在，再证顺序。
// 只比 indexOf 大小会空转——左操作数缺失时 -1 < 正值 恒真，恰恰放过「双击叠出
// 两个确认框」这条要防的回归；占位变量改名后旧 token 也会静默失效。
const assertPlaceholderBeforeConfirm = (block: string, placeholder: string, where: string): void => {
  const placeholderAt = block.indexOf(placeholder)
  assert.ok(placeholderAt >= 0, `${where}：确认前占位“${placeholder}”不存在（缺失时顺序断言会假绿）`)
  const confirmAt = block.indexOf('confirmAction(')
  assert.ok(confirmAt >= 0, `${where}：本段未调用 confirmAction`)
  assert.ok(placeholderAt < confirmAt, `${where}：占位必须先于 confirmAction`)
}

test('自定义规则编辑深拷贝条件行（取消/保存失败不得污染列表行）', () => {
  const body = section(code('src/views/security/SecurityRules.vue'), 'const openRuleDialog', 'const saveCustomRule')
  assert.match(body, /row\.conditions\.map\(\(c\) => \(\{ \.\.\.c \}\)\)/)
  assert.doesNotMatch(body, /\[\.\.\.row\.conditions\]/, '浅拷贝数组会让弹框 v-model 直接改写列表行对象')
})

test('自动备份 quiet 轮询失败不逐轮弹 toast', () => {
  // 原断言 /if \(!quiet\) \{[\s\S]*?ElMessage\.error/ 从 loading 门
  // 开始惰性匹配，命中的是 **quiet 分支自身**的节流 toast——删掉非 quiet 提示、或
  // 让 quiet 分支每轮无条件弹窗（本条要防的 30 条/60s 刷屏回归）仍然通过。
  // 改为对抽取出的判定做行为断言（单源 src/utils/pollErrorToast.ts）：
  assert.equal(shouldToastQuietPollError(true, 60_000, 0), false, 'quiet 且已加载成功：静默（保存仍可用）')
  assert.equal(shouldToastQuietPollError(false, 100_000, 0), true, 'quiet 且从未加载成功：提示一次')
  assert.equal(shouldToastQuietPollError(false, 100_000 + 29_999, 100_000), false, '窗口内不得重复提示（刷屏回归）')
  assert.equal(shouldToastQuietPollError(false, 100_000 + 30_001, 100_000), true, '窗口过后可再提示一次')
  // 生产接线：quiet 分支先过节流判定；非 quiet 失败由当前读取会话的 onError 披露。
  const body = section(code('src/views/settings/BasicSettings.vue'), 'const fetchAutoBackup', 'const onAutoBackupOpened')
  const catchAt = body.indexOf('} catch {')
  assert.ok(catchAt > 0, '缺 quiet catch 分支')
  const catchBody = body.slice(catchAt)
  const guardAt = catchBody.indexOf('shouldToastQuietPollError(autoBackupLoaded.value, now, lastAutoBackupErrorToastAt)')
  const quietToastAt = catchBody.indexOf('toast.error')
  assert.ok(guardAt > 0, 'quiet 分支必须经节流判定')
  assert.ok(quietToastAt > guardAt, 'quiet 分支的 toast 必须在节流判定之后')
  assert.match(body, /onError: \(\) => \{[\s\S]*?toast\.error\(t\('app\.settings\.basic\.autoBackup\.readFail'\)\)/, '非 quiet 失败必须提示')
})

test('健康轮询接入退避门，不可达 onError 已删除', () => {
  const body = section(code('src/views/Rules.vue'), 'const healthPolling = usePollingTask', 'const healthPollingErrorDescription')
  assert.match(body, /healthPollingError\.canRun\(\)/)
  assert.doesNotMatch(body, /onError/, 'fetchHealthStatus 内部捕获不抛出——onError 是不可达死代码')
})

test('证书队列拉取接入轮询 AbortSignal', () => {
  const text = code('src/views/settings/TaskMonitor.vue')
  assert.match(text, /const fetchCertQueue = async \(signal\?: AbortSignal\)/)
  assert.match(text, /fetchCertQueue\(signal\)/)
})

test('任务详情历史与日志加载失败显性化', () => {
  const text = code('src/views/settings/TaskMonitor.vue')
  // 消费点：失败态必须真的渲染出来（原断言只查符号出现——删掉模板分支仍绿）
  // 按开标签属性集逐属性判定（openTags），不把两个属性写进同一条正则的书写
  // 顺序：模板调整属性顺序是纯格式化，界面不变，不得假红。
  const historyAlerts = openTags(text, 'el-alert').filter((tag) => tag.includes('v-if="detailHistoryError"'))
  assert.equal(historyAlerts.length, 1, '运行历史失败分支必须渲染且仅渲染一处 el-alert')
  assert.match(historyAlerts[0]!, /type="error"/, '运行历史失败必须是 error 级告警')
  // i18n 后双钉:调用点钉键,zh 母本钉原文(任一漂移必红)
  assert.match(historyAlerts[0]!, /:title="t\('app\.settings\.taskMonitor\.detail\.historyLoadFail'\)"/, '运行历史失败必须带标题（只留图标不成告警）')
  assert.ok(code('src/locales/zh/settings.ts').includes('运行历史加载失败，请关闭后重新打开'), '历史失败标题原文必须在 zh 母本词条中')
  assert.match(text, /<span v-if="logsLoadError"[^>]*>\{\{ t\('app\.settings\.taskMonitor\.log\.loadFailRetry'\) \}\}<\/span>/)
  assert.ok(code('src/locales/zh/settings.ts').includes('日志加载失败，自动重试中'), '日志失败提示原文必须在 zh 母本词条中')
  // 置位路径：详情历史只在最新详情序号下置位，日志失败由轮询 onError 置位
  const detail = section(text, 'const openDetail', 'const logsVisible = ref')
  assert.match(detail, /if \(seq === detailSeq\) detailHistoryError\.value = true/)
  const tail = section(text, 'const logsLoadError = ref(false)', 'const openLogs')
  assert.match(tail, /onError: \(\) => \{ logsLoadError\.value = true \}/)
  assert.match(tail, /logsLoadError\.value = false/, '成功响应必须清除错误态')
  assert.doesNotMatch(detail, /\} catch \{\s*\}/, '详情历史失败不得空 catch')
})

test('规则向导关闭即清空私钥/证书明文', () => {
  const body = section(code('src/views/Rules.vue'), 'const resetWizard = () =>', 'const beforeWizardClose')
  assert.match(body, /wizardForm\.tls_cert = ''/)
  assert.match(body, /wizardForm\.tls_key = ''/)
})

test('库健康标签的加载态由视图接线（三态语义由 securityLibraries 行为用例承担）', () => {
  const page = code('src/views/security/SecurityRules.vue')
  assert.match(page, /loaded: crsInfoLoaded\.value/)
  assert.match(page, /loaded: ip2regionInfoLoaded\.value/)
})

test('死导出 ADAPTIVE_SAMPLE_TIERS 已移除', () => {
  assert.doesNotMatch(code('src/utils/threatFlowRules.ts'), /ADAPTIVE_SAMPLE_TIERS/)
})

test('更新者名称四处复用收敛为 utils/updaterName 单源', () => {
  for (const file of [
    'src/views/Rules.vue',
    'src/views/security/SecurityRules.vue',
    'src/views/security/SecurityBlockPages.vue',
    'src/views/security/SecurityPolicies.vue',
  ]) {
    const text = code(file)
    assert.ok(text.includes("from '@/utils/updaterName'"), `${file} 必须消费单源`)
    // 钉调用点（而非 import）：删掉调用只留 import 仍须失败
    assert.match(
      text,
      /const getUpdaterName = \(userId\?: number\) => updaterName\(users\.value, userId\)/,
      `${file} 更新者显示名必须经 utils/updaterName 求值`,
    )
    // 不得回退到内联「display_name || username」第二实现
    assert.doesNotMatch(text, /const getUpdaterName = [^\n]*display_name/, `${file} 不得内联更新者兜底逻辑`)
  }
})

test('日志尾轮询五处收敛为 useLogTailPolling', () => {
  for (const file of [
    'src/views/Rules.vue',
    'src/views/settings/CertJobs.vue',
    'src/views/settings/TaskMonitor.vue',
    'src/views/settings/BasicSettings.vue',
    'src/views/settings/CaddyGlobalSettings.vue',
  ]) {
    // 钉实际调用形态（`useLogTailPolling({`），仅在注释提及不算消费
    assert.match(code(file), /useLogTailPolling\(\{/, `${file} 必须调用共享 composable`)
  }
  // TaskMonitor 原缺 hidden 暂停——收敛后由 composable 统一保证
  assert.match(code('src/composables/useLogTailPolling.ts'), /document\.hidden/)
})

test('DNS 凭证测试按掩码回传分流（***→库中原值 :id/test）', () => {
  // 原断言匹配注释文本「非 UI 客户端」——注释保留而分流逻辑
  // 被删/改向也通过。改为钉分流语义：只有表单凭证含 *** 时打 :id/test（验证库中
  // 存量），用户实际改过凭证（无 ***）走无 id 的 /test。
  const page = code('src/views/settings/FreeCertificates.vue')
  const block = section(page, 'const hasMaskedCred', 'await request.post(url')
  assert.match(block, /v === '\*\*\*'/, '掩码判定必须是凭证值为 ***')
  assert.match(block, /targetId && hasMaskedCred/, '仅在“编辑既有 + 掩码回传”时走库中原值')
  assert.match(block, /`\/certificate-configs\/\$\{targetId\}\/test`/)
  assert.match(block, /:\s*'\/certificate-configs\/test'/)
})

test('管理 TLS 读取失败显性化，开关禁用至加载成功', () => {
  const text = code('src/views/settings/BasicSettings.vue')
  // 冻结门（只读 ∪ 保存中）必须与加载门并联——只读门不得让「保存中」漏出去
  assert.match(text, /:disabled="formFrozen \|\| !adminTlsLoaded"/)
  assert.match(text, /const formFrozen = computed\(\(\) => isReadOnly\.value \|\| saving\.value\)/)
})

test('Caddy 全局配置卡接入 configLoaded 双重门控', () => {
  const card = code('src/views/settings/CaddyGlobalSettings.vue')
  assert.match(card, /defineProps<\{\s*configLoaded: boolean/)
  assert.match(card, /:disabled="isReadOnly \|\| !props\.configLoaded"/)
  const save = section(card, 'const handleSave = async', 'if (isReadOnly.value || saving.value) return')
  assert.match(save, /!props\.configLoaded/, 'configLoaded 门必须早于常规写守卫')
  const page = code('src/views/Settings.vue')
  // 绑定必须落在 CaddyGlobalSettings 自己的开标签属性集内：无界 [\s\S]*? 会跨元素
  // 命中 FreeCertificates 的 :config-loaded（删掉本卡绑定仍绿）。
  const caddyTags = openTags(page, 'CaddyGlobalSettings')
  assert.equal(caddyTags.length, 1, 'Settings.vue 必须恰有一个 CaddyGlobalSettings 实例')
  assert.ok(caddyTags[0].includes(':config-loaded="configLoaded"'), 'CaddyGlobalSettings 开标签必须绑定 config-loaded')
})

test('任一 /config 成功读取恢复 configLoaded，失败可重试', () => {
  const text = code('src/views/Settings.vue')
  const block = section(text, 'const refreshConfigSection', 'const handleSaveBasic')
  assert.match(block, /configLoaded\.value = true/, '卡片保存后刷新成功必须恢复保存门')
  assert.match(text, /configLoadFailed/)
})

test('保存后配置回读失败复用可见横幅且不被旧请求污染', () => {
  const text = code('src/views/Settings.vue')
  const refresh = section(text, 'const refreshConfigSection', 'const handleSaveBasic')
  const catchAt = refresh.indexOf('} catch (error) {')
  assert.ok(catchAt > 0, '配置回读必须保留失败分支')
  assert.match(refresh.slice(catchAt), /if \(requestSeq === settingsSectionSeqs\[section\]\) configLoadFailed\.value = true/, '本卡最新回读失败必须置位既有横幅；过期失败不得污染新状态（各卡独立序号）')
  assert.match(text, /configBannerVisible = computed\(\(\) => configLoadFailed\.value && settingsTabConsumesConfig\(activeTab\.value\)\)/, '横幅仍只出现在消费配置的标签页')
  assert.match(refresh, /configLoadFailed\.value = false/, '后续成功回读必须恢复并收起横幅')
})

test('policy_id=0 展示“无策略归属”而非“策略已删除”', () => {
  const text = code('src/components/events/TriggerDetailDialog.vue')
  // i18n 后双钉:调用点钉键,zh 母本钉原文(任一漂移必红)
  assert.match(text, /t\('common\.app\.views\.trigDetail\.noAttribution'\)/)
  assert.ok(code('src/locales/zh/views.ts').includes('本次事件无策略归属'), '无归属文案原文必须在 zh 母本词条中')
  // 无策略归属态由 policy_id<=0 判定（后端 securityevents.go 返回 (0, "")）
  assert.match(text, /const noPolicyAttribution = computed\(\(\) => \(props\.row\?\.policy_id \?\? 0\) <= 0\)/)
  // 原实现用「首个 } else { + 下一处 policyMissing」推段——
  // 若 policyMissing 首次出现在段外则 indexOf 得 -1、切片为空，断言空转。
  // 改为语义断言：loadAll 内「策略已删除」的每处赋值都必须落在 policy_id>0 分支，
  // 无策略归属分支（} else { 之后）不得出现任何归因赋值。
  const body = section(text, 'const loadAll', '\nconst ')
  const attributionIf = body.indexOf('row.policy_id > 0')
  const attributionElse = body.indexOf('} else {', attributionIf)
  assert.ok(attributionIf > 0 && attributionElse > attributionIf, '缺 policy_id>0 / else 分支')
  const assignments = [...body.matchAll(/policyMissing\.value = true/g)]
  assert.ok(assignments.length >= 1, '策略拉取失败/缺失必须归因（否则“策略已删除”状态失效）')
  for (const assignment of assignments) {
    assert.ok((assignment.index ?? 0) < attributionElse, 'policy_id<=0 分支不得归因为策略已删除')
  }
})

test('威胁地图 canvas 注册/注销 pointerleave 清理悬停态', () => {
  const text = code('src/utils/threatScene.ts')
  assert.match(text, /addEventListener\('pointerleave', onPointerLeave\)/)
  assert.match(text, /removeEventListener\('pointerleave', onPointerLeave\)/)
  assert.match(section(text, 'function onPointerLeave', '\n  }'), /hoverName = null/, '离开画布必须复位悬停名')
})

// 悬停高亮的世界路径缓存不变量归 threatHotPathCaching.spec（变换/裁剪/等价性更强
// 口径）与 threatEngineParity.spec（构建一次）；此处不重复断言。

test('指标采集失败时规则表空态报“采集失败”', () => {
  assert.match(section(code('src/views/Dashboard.vue'), 'const rulesEmptyText', 'const hasRuleRequests'), /caddyMetricsUnavailable/)
})

test('区域树加载失败保留旧数据并显性提示+重试', () => {
  const text = code('src/views/security/SecurityPolicies.vue')
  const fetchRegions = section(text, 'const fetchRegions', 'onMounted')
  // catch 块体按花括号配对取全：section(fetchRegions, '} catch {', '}') 在
  // 块内首个嵌套 } 处提前收尾，其后新增的清空赋值逃出判据（假绿）。
  const catchAt = fetchRegions.indexOf('} catch {')
  assert.ok(catchAt > 0, '缺失败 catch 分支')
  const catchOpen = catchAt + '} catch {'.length - 1
  const catchClose = matchBrace(fetchRegions, catchOpen)
  assert.ok(catchClose > catchOpen, 'catch 块未闭合')
  assert.doesNotMatch(fetchRegions.slice(catchOpen + 1, catchClose), /regionTree\.value\s*=/, '失败不得清空区域树')
  // 2026-11-30：加载失败提示下沉到“区域选择”字段（FormNote error），重试入口随之
  const failed = section(text, '<FormNote v-if="regionsError"', '</FormNote>')
  assert.match(failed, /@click="fetchRegions"/, '失败提示必须保留重试入口')
})

test('事件页刷新按钮联动自动封禁状态', () => {
  const text = code('src/views/security/SecurityEvents.vue')
  // 函数级限段：固定字符窗口会被增长后的函数挤出（假红），
  // 也会被窗口内的无关同名文本命中（假绿）；源取剥注释视图。
  const body = member(text, 'const refreshPage')
  const eventsAt = body.indexOf('fetchEvents(')
  const statusAt = body.indexOf('fetchAutobanStatus(')
  assert.ok(eventsAt > 0, 'refreshPage 必须刷新事件列表')
  assert.ok(statusAt > 0, 'refreshPage 必须联动自动封禁状态')
  assert.ok(statusAt > eventsAt, '先刷新列表，再补拉自动封禁状态')
  assert.match(text, /@click="refreshPage"/)
})

test('信任关联写动作确认前即占位（双击不再叠确认框）', () => {
  const text = code('src/composables/useTrustAssociation.ts')
  // 原断言只数 `if (creating.value) return` 出现次数 ≥2——
  // 同一函数里写两次也通过，无法证明「两个写入口都有锁」。改为逐函数限段：
  // 每个写入口的入口守卫必须早于占位与确认框。
  const writers = [
    ['const ensureListAndJoin = async', 'const removeFromSideRef = async'],
    ['const removeFromSideRef = async', 'return { creating'],
  ] as const
  for (const [startMarker, endMarker] of writers) {
    const body = section(text, startMarker, endMarker)
    const guard = body.indexOf('if (creating.value) return')
    const occupy = body.indexOf('creating.value = true')
    const confirm = body.indexOf('ElMessageBox.confirm')
    assert.ok(guard > 0, `${startMarker} 缺重入锁`)
    assert.ok(occupy > guard, `${startMarker} 必须先判锁再占位`)
    assert.ok(confirm > guard, `${startMarker} 必须在弹确认框之前判锁（否则双击叠两个框）`)
    assert.ok(confirm > occupy, `${startMarker} 占位必须先于确认框`)
  }
})

test('restart 就绪响应落地后 reload 前复查 isDisposed', () => {
  // 原断言取 260 字符窗口——isDisposed 与 reload 可来自无关语句。
  // 改为函数级限段 + 顺序断言：状态请求成功后的 dispose 复查必须紧邻 reload。
  const body = section(code('src/utils/restart.ts'), 'const reloadAfterRestart = async', 'interface RestartServiceOptions')
  const statusAt = body.indexOf("await request.get('/caddy/status'")
  assert.ok(statusAt > 0, '缺就绪探测')
  const afterStatus = body.slice(statusAt)
  const reloadAt = afterStatus.indexOf('window.location.reload()')
  assert.ok(reloadAt > 0, '就绪后必须 reload')
  const gateAt = afterStatus.indexOf('if (isDisposed?.()) return false')
  assert.ok(gateAt > 0 && gateAt < reloadAt, 'reload 前必须复查卸载门（在途期间卸载不得刷新页面）')
  // 探测前同样要有卸载门：重启窗口内卸载即停止轮询
  const beforeStatus = body.slice(0, statusAt)
  assert.match(beforeStatus, /if \(isDisposed\?\.\(\)\) return false/)
})

test('死代码清理（灰 tone/死 CSS/死字段/解析器单源）', () => {
  assert.doesNotMatch(code('src/components/RuleFlowDialog.vue'), /tl-dot--gray|\| 'gray'/)
  assert.doesNotMatch(code('src/views/security/SecurityEvents.vue'), /autoban-confirm-list|autoban-confirm-text/)
  assert.doesNotMatch(code('src/views/security/SecurityEvents.vue'), /list_referenced: boolean/, '死字段声明应移除')
  assert.doesNotMatch(code('src/views/security/SecurityPolicies.vue'), /\.exclusion-empty \.el-button/)
  // 自定义规则 ID 解析单源化
  const policies = code('src/views/security/SecurityPolicies.vue')
  assert.match(policies, /parseUnknownIds/)
  assert.match(code('src/utils/securityStages.ts'), /export const parseUnknownIds|export function parseUnknownIds/)
})

test('build 门禁：覆盖率走改动文件定向口径、再跑 src 基线与 tests 类型检查', () => {
  const pkg = JSON.parse(code('package.json')) as { scripts: Record<string, string> }
  assert.ok(
    pkg.scripts.build.startsWith('npm run test:coverage && npm run typecheck:src && npm run typecheck:test &&'),
    `build 必须先执行覆盖率定向门禁、typecheck:src 与 typecheck:test，实际: ${pkg.scripts.build}`,
  )
  // 定向口径（契约见 DESIGN_SPEC §27.9 与 scripts/coverage-gate.mjs 头注）：
  // 全局分支阈值 91 贴实测区间上沿（V8 分支统计非确定，纯数据/词条改动假红），
  // 阻断项改为「本轮改动 src/**/*.ts 逐文件分支覆盖率 ≥ 55 + 改动文件必须有覆盖率行」；
  // 全量 80/91/88 只在脚本里作参考打印，不进 npm script 阻断位。
  const coverage = pkg.scripts['test:coverage']
  assert.equal(coverage, 'node scripts/coverage-gate.mjs', `test:coverage 必须走定向门禁脚本: ${coverage}`)
  // 断言对象全是剥注释后仍在的代码字符串（头注里的口径描述不算契约）。
  for (const frag of ['MIN_CHANGED_BRANCH_PERCENT', 'resolveChangedFiles', 'testRunExitCode', '无覆盖率行', 'below.length > 0', 'missing.length > 0']) {
    assert.match(code('scripts/coverage-gate.mjs'), new RegExp(frag.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')), `coverage-gate 缺少契约要素: ${frag}`)
  }
  const threshold = code('scripts/coverage-gate.mjs').match(/MIN_CHANGED_BRANCH_PERCENT = (\d+)/)?.[1]
  assert.ok(threshold && Number(threshold) >= 55 && Number(threshold) < 91, `定向阈值必须在 [55, 91)（91 是旧全局贴线教训）: ${threshold}`)
  // 反向：build 不得退回无覆盖率门限的裸 npm test（快速环仍保留 npm test）。
  assert.doesNotMatch(pkg.scripts.build, /(^|&& )npm test( |$)/, `build 不得退回裸 npm test: ${pkg.scripts.build}`)
  // src 基线门（lib ES2020）与 tests 门（lib ES2024）必须是两个 project：
  // tsconfig.test.json 抬高 lib 是为了 tests 的 Promise.withResolvers 等 API，
  // 若只跑它，src 也只在 ES2024 的 API 面下被检查——等于放宽浏览器兼容基线
  // （restart.ts 明确回避 Promise.withResolvers，旧 Safari 会首屏白屏）。
  assert.equal(pkg.scripts['typecheck:src'], 'vue-tsc -p tsconfig.json --noEmit')
  assert.match(code('tsconfig.json'), /"lib": \["ES2020", "DOM", "DOM\.Iterable"\]/, 'src 基线 lib 不得抬高')
  assert.match(code('tsconfig.test.json'), /"lib": \["ES2024", "DOM", "DOM\.Iterable"\]/, 'tests 需要 ES2024 API')
  assert.doesNotMatch(pkg.scripts.build, /(^|&& )vue-tsc --noEmit/, `build 不得跑无 project 的全量检查: ${pkg.scripts.build}`)
})

test('证书卡：ACME 证书卡接入 configLoaded 双重门控（与 Basic/Caddy 同契约）', () => {
  const card = code('src/views/settings/FreeCertificates.vue')
  assert.match(card, /defineProps<\{\s*configLoaded: boolean/)
  assert.match(card, /:disabled="isReadOnly \|\| !props\.configLoaded"/)
  const save = section(card, 'const handleSave = async', 'if (isReadOnly.value) return')
  assert.match(save, /!props\.configLoaded/, 'configLoaded 门必须早于常规写守卫')
  const page = code('src/views/Settings.vue')
  // 绑定必须落在 FreeCertificates 自己的开标签属性集内：无界 [\s\S]*? 会跨元素
  // 命中前序 Basic/Caddy 的 :config-loaded（删掉本卡绑定仍绿）——与 Caddy 同款。
  const certTags = openTags(page, 'FreeCertificates')
  assert.equal(certTags.length, 1, 'Settings.vue 必须恰有一个 FreeCertificates 实例')
  assert.ok(certTags[0].includes(':config-loaded="configLoaded"'), 'FreeCertificates 开标签必须绑定 config-loaded')
})

// ===== 设置/安全视图接线（证书队列、任务监控、集群、TLS、DNS 凭证、OIDC） =====

test('证书队列非空判据 = 排队 + 进行中 + 等 CA（任何一项 > 0 都非“空闲”）', () => {
  assert.equal(certQueueIsBusy({ queued: 0, running: 0, waiting: 0 }), false)
  assert.equal(certQueueIsBusy({ queued: 3, running: 0, waiting: 0 }), true, '全部排队时曾被误报空闲')
  assert.equal(certQueueIsBusy({ queued: 0, running: 0, waiting: 2 }), true, '等 CA 也是队列非空')
  assert.equal(certQueueIsBusy({ queued: 0, running: 1, waiting: 0 }), true)
  // 正文空态与「+N」不再依赖首页可见行
  assert.equal(certQueueHasLive({ total: 3 }), true)
  assert.equal(certQueueHasLive({ total: 0 }), false)
  assert.equal(CERT_QUEUE_VISIBLE_JOBS, 4)
  const base = { queued: 0, running: 5, waiting: 0 }
  assert.equal(certQueueMoreCount({ ...base, total: 10, jobs: [{ id: 1 }, { id: 2 }, { id: 3 }, { id: 4 }, { id: 5 }] }), 6)
  // 行数不足 4：原实现 total-4 会偏小/错位
  assert.equal(certQueueMoreCount({ ...base, total: 3, jobs: [{ id: 1 }] }), 2)
  assert.equal(certQueueMoreCount({ ...base, total: 0, jobs: [] }), 0)
})

test('证书队列横幅接线与 page_size=6', () => {
  const page = code('src/views/settings/TaskMonitor.vue')
  assert.match(page, /certQueueTone\(certQueueError, certQueueIsBusy\(certQueue\)\)/)
  assert.match(page, /v-else-if="certQueueHasLive\(certQueue\)"/)
  assert.match(page, /certQueue\.jobs\.slice\(0, CERT_QUEUE_VISIBLE_JOBS\)/)
  assert.match(page, /certQueueMoreCount\(certQueue\)/)
  assert.match(page, /const CERT_QUEUE_PAGE_SIZE = 6/)
  assert.match(page, /page_size: CERT_QUEUE_PAGE_SIZE/)
})

test('任务监控三份轮询请求缺 data 一律抛 TypeError（进入契约退避）', () => {
  const page = code('src/views/settings/TaskMonitor.vue')
  const tasks = section(page, 'const fetchTasks = async', 'const refreshNow =')
  assert.match(tasks, /if \(!res\.data\) throw new TypeError\(t\('app\.settings\.taskMonitor\.messages\.listRespMissingData'\)\)/)
  assert.match(tasks, /if \(!res\.data\) throw new TypeError\(t\('app\.settings\.taskMonitor\.messages\.statsRespMissingData'\)\)/)
  const queue = section(page, 'const fetchCertQueue = async', 'const taskFamilyCount = computed')
  assert.match(queue, /if \(!res\.data\) throw new TypeError\(t\('app\.settings\.taskMonitor\.messages\.queueRespMissingData'\)\)/)
  // 必须在自身 catch 中继续向上抛，否则轮询入口永远看不到契约违约
  assert.match(queue, /if \(error instanceof TypeError\) throw error/)
})

test('任务详情弹框适配窄屏：优先实时行，退役行保留打开时快照', () => {
  const page = code('src/views/settings/TaskMonitor.vue')
  // 2026-11-26 第四轮用户裁定：宽度按内容收缩（fit-content + max-width 900）、高 80vh，
  // 运行历史视口 10 行 ×44、行高 44。class 落在 .el-dialog 本体上，必须 :global 命中
  // （旧 `.tm-detail-dialog .el-dialog` 选择器从未匹配，实测 1185×287）。
  assert.match(page, /<el-dialog v-model="detailVisible" width="fit-content" class="dlg-form tm-detail-dialog"/)
  assert.match(page, /:global\(\.tm-detail-dialog\) \{[^}]*max-width: min\(94vw, 900px\)/, '详情弹框 max-width 900（:global 命中本体）')
  assert.match(page, /:global\(\.tm-detail-dialog\) \{[^}]*height: 80vh/, '详情弹框高 80vh')
  assert.match(page, /max-height="484"/, '历史表视口须容纳 10 行 ×44 + 表头（484）')
  assert.match(page, /\.tm-history-table \{[^}]*--row-h: 44px/, '历史行高 44')
  const block = section(page, 'const detailTask = computed<TaskInfo | null>', 'const history = ref')
  const live = block.indexOf('tasks.value.find(t => t.id === id)')
  const fallback = block.indexOf('?? detailSeed.value')
  assert.ok(live >= 0 && fallback > live, '列表命中优先实时行；行退役时回退打开时快照')
  assert.match(section(page, 'const openDetail = async', 'const logsVisible = ref'), /detailTaskId\.value = row\.id/)
})

test('节点审批/拒绝/删除在确认弹框之前取得占位', () => {
  const block = section(code('src/views/settings/ClusterSettings.vue'), 'const confirmAndRunNodeAction = async', 'const approveNode = (node: ClusterNode)')
  const takePlaceholder = block.indexOf('pendingNodeId.value = node.id')
  const confirm = block.indexOf('confirmAction(')
  assert.ok(takePlaceholder >= 0 && confirm > takePlaceholder, '占位必须先于 confirmAction')
  assert.match(block, /pendingNodeId\.value !== null/, '第二请求必须被显式拒绝而非静默丢弃')
  const page = code('src/views/settings/ClusterSettings.vue')
  // 箭头体是表达式形态（无块括号，brace 配对不可用）：body 取「自箭头起、
  // 至首个 confirmAndRunNodeAction( 调用止」的切片。此前 rest 全文件尾切片
  // 是盲区——本函数体内删掉调用时，indexOf 命中后续兄弟函数的调用仍绿。
  // 兄弟声明头（const … = (node: ClusterNode)）出现在 body 中即说明切片已
  // 跨入兄弟函数（命中了别人的调用），必须红。
  for (const name of ['approveNode', 'removeNode']) {
    const at = page.indexOf(`const ${name} = (node: ClusterNode): Promise<void> =>`)
    assert.ok(at > 0, `${name} 的委托形态被改（本钉需同步）`)
    const rest = page.slice(at)
    const arrowAt = rest.indexOf('=>')
    assert.ok(arrowAt > 0, `${name} 的箭头形态被改（本钉需同步）`)
    const callAt = rest.indexOf('confirmAndRunNodeAction(')
    assert.ok(callAt > 0, `${name} 必须走确认+执行单源`)
    const body = rest.slice(arrowAt + 2, callAt)
    assert.doesNotMatch(body, /const \w+ = \(node: ClusterNode\)/, `${name} 自身体内未走确认+执行单源（切片已跨入兄弟函数）`)
    assert.match(body, /^\s*$/, `${name} 的箭头体必须直接委托，不得在中间插入判断`)
  }
})

test('服务控制/同步/同步设置/清钉同样在确认前占位', () => {
  const page = code('src/views/settings/ClusterSettings.vue')
  const service = section(page, 'const executeServiceControl = async', 'const forgetNodePin = async')
  assertPlaceholderBeforeConfirm(service, 'serviceControlLoading.value = true', '服务控制')
  const forgetPin = section(page, 'const forgetNodePin = async', 'const registerToken = ref')
  assertPlaceholderBeforeConfirm(forgetPin, 'nodePinForgetting.value = true', '忘记节点 PIN')
  const sync = section(page, 'const syncNow = async', 'const forgetPins = async')
  assertPlaceholderBeforeConfirm(sync, 'syncing.value = true', '立即同步')
  // 占位变量名为 clusterSettingsSaving：此前这里钉的是已不存在的
  // settingsLoading，indexOf 恒 -1 使「同步设置」这一格从未真正被守住。
  const syncField = section(page, 'const updateSyncField = async', 'const updateSyncInterval = async')
  assertPlaceholderBeforeConfirm(syncField, 'clusterSettingsSaving.value = true', '同步设置')
  const pins = section(page, 'const forgetPins = async', 'const generateRegisterToken = async')
  assertPlaceholderBeforeConfirm(pins, 'forgettingPins.value = true', '清钉')
})

test('占位顺序判据自身不空转（元测试）', () => {
  const ok = 'const f = async () => {\n  syncing.value = true\n  const ok = await confirmAction()\n}'
  assertPlaceholderBeforeConfirm(ok, 'syncing.value = true', '样本')
  // 占位被删 → 旧写法（-1 < 正值）仍通过，新判据必须变红
  const missing = 'const f = async () => {\n  const ok = await confirmAction()\n}'
  assert.throws(() => assertPlaceholderBeforeConfirm(missing, 'syncing.value = true', '样本'), /不存在/)
  // 占位挪到确认之后（双击叠加确认框）必须变红
  const reversed = 'const f = async () => {\n  const ok = await confirmAction()\n  syncing.value = true\n}'
  assert.throws(() => assertPlaceholderBeforeConfirm(reversed, 'syncing.value = true', '样本'), /必须先于/)
  // 段内根本没有确认框（section 切错段）必须变红，而不是静默通过
  assert.throws(() => assertPlaceholderBeforeConfirm('syncing.value = true', 'syncing.value = true', '样本'), /未调用/)
})

test('TLS 文件选择器读完即复位（同路径重选可再次触发 change）', () => {
  const block = section(code('src/views/settings/BasicSettings.vue'), 'const onTlsFile = async', 'const notifyTlsRestarting')
  const reset = block.indexOf("input.value = ''")
  const firstUse = block.indexOf('adminTlsForm.value.certFile')
  assert.ok(reset >= 0 && reset < firstUse, 'file input 必须在读取后立即复位')
})

test('/admin-tls 读取失败显性化并提供重试', () => {
  const page = code('src/views/settings/BasicSettings.vue')
  assert.match(page, /const adminTlsLoadFailed = ref\(false\)/)
  const load = section(page, 'const loadAdminTls = async', 'const retryLoadAdminTls')
  assert.match(load, /catch \{[\s\S]*adminTlsLoadFailed\.value = true/, '读取失败必须置显性失败态')
  assert.match(page, /const retryLoadAdminTls = \(\): void => \{ void loadAdminTls\(\) \}/)
  const failedBlock = section(page, '<template v-else-if="adminTlsLoadFailed">', '</template>')
  // i18n 后双钉:调用点钉键,zh 母本钉原文(任一漂移必红)
  assert.match(failedBlock, /t\('app\.settings\.basic\.tls\.readFailUnavailable'\)/, '开关旁必须有错误文案')
  assert.ok(code('src/locales/zh/settings.ts').includes('TLS 配置读取失败，开关暂不可用'), '读取失败文案原文必须在 zh 母本词条中')
  assert.match(failedBlock, /@click="retryLoadAdminTls"/, '开关旁必须有重试入口')
})

test('兜底提醒不承诺不会发生的自动跳转', () => {
  const page = code('src/views/settings/BasicSettings.vue')
  // 结构负钉：兜底提醒必须走 restart.manualUrl 词条键（下面双钉），不得承诺
  // 自动跳转（裸中文「若未自动跳转」负钉 i18n 后空转）。
  assert.doesNotMatch(page, /autoRedirect|autoJump|若未自动跳转/, '不得残留自动跳转承诺')
  // i18n 后双钉:调用点钉键,zh 母本钉原文(任一漂移必红)
  assert.match(page, /toast\.warning\(t\('app\.settings\.basic\.restart\.manualUrl', \{ target \}\)\)/)
  assert.ok(code('src/locales/zh/settings.ts').includes('请手动访问新地址：{target}'), '手动访问提示原文必须在 zh 母本词条中')
})

test('各写函数入口自带只读/在途守卫（纵深防御）', () => {
  const basic = code('src/views/settings/BasicSettings.vue')
  const checks: Array<[string, string, RegExp]> = [
    ['const saveAutoBackupSettings = async', '\nconst ', /if \(backupDisabled\.value \|\| !autoBackupSectionsValid\.value/],
    ['const restoreAutoBackup = ', '\nconst ', /if \(backupDisabled\.value \|\| autoBackupActionBusy\.value\) return/],
    ['const deleteAutoBackup = async', '\nconst ', /if \(backupDisabled\.value \|\| autoBackupActionBusy\.value\) return/],
    ['const triggerImport = ', '\nconst ', /if \(backupDisabled\.value\) return/],
  ]
  for (const [start, end, pattern] of checks) {
    assert.match(section(basic, start, end), pattern, `${start} 缺函数级写守卫`)
  }
  // 共享恢复层的确认与「勾分类重校验」都要节点模式门（从节点上两条端点必然 403），
  // 入口按钮同口径，不得只判只读。
  const flow = code('src/composables/useBackupRestoreFlow.ts')
  assert.match(section(flow, 'const confirm = async', 'const closeResult ='), /options\.disabled\(\)/, '确认导入必须有函数级只读/节点门')
  assert.match(section(flow, 'const revalidate = async', 'const toggleSection'), /if \(options\.disabled\(\)\) \{/, '勾分类重校验必须早退（从节点必 403）')
  const restore = code('src/components/settings/RestoreFlowDialog.vue')
  assert.match(restore, /:disabled="!preview\?\.valid \|\| sections\.length === 0 \|\| validating \|\| disabled"/, '确认导入按钮必须含未校验与节点模式门')
  assert.ok(code('src/locales/zh/restore.ts').includes('confirmImportBtn'), '确认导入文案必须在共享 restore 词条中')
  const caddy = code('src/views/settings/CaddyGlobalSettings.vue')
  assert.match(section(caddy, 'const confirmSaveAsList = async', '\nconst '), /if \(isReadOnly\.value \|\| savingList\.value\) return/)
  const free = code('src/views/settings/FreeCertificates.vue')
  assert.match(section(free, 'const saveCAProvider = async', '\nconst '), /if \(isReadOnly\.value \|\| savingCA\.value\) return/)
  assert.match(section(free, 'const saveConfig = async', '\nconst '), /if \(isReadOnly\.value \|\| savingConfig\.value\) return/)
  assert.match(section(free, 'const deleteConfig = async', '\nconst '), /if \(isReadOnly\.value \|\| savingConfig\.value \|\| deletingId\.value !== null\) return/)
  // 两个「测试」端点会真实写 DNS TXT / 申请 EAB（后端非只读豁免）
  assert.match(section(free, 'const testCAProvider = async', '\nconst '), /if \(isReadOnly\.value \|\| isTesting\.value\) return/)
  assert.match(section(free, 'const testConfig = async', '\nconst '), /if \(isReadOnly\.value \|\| isTesting\.value \|\| !config\.id\) return/)
  assert.match(section(basic, 'const openAdminTlsDialog = () => {', '\nconst '), /if \(isReadOnly\.value\) return/)
  const oidc = code('src/views/settings/OIDCSettings.vue')
  assert.match(section(oidc, 'const save = async', '\nconst '), /if \(isReadOnly\.value \|\| saving\.value\) return/)
  assert.match(section(oidc, 'const toggleEnabled = async', '\nconst '), /if \(isReadOnly\.value \|\| saving\.value \|\| loadFailed\.value\) return/)
  assert.match(section(oidc, 'const remove = async', '\nconst '), /if \(isReadOnly\.value \|\| saving\.value \|\| loadFailed\.value\) return/)
  // TaskMonitor：四个写动作（触发/启停/取消/重启）共用 runTaskAction，唯一的下发
  // 通道必须自带权限门——按钮 :disabled 只是入口层，角色/只读态可在页面停留期间
  // 变化（另标签降权、整机切从节点），重渲染窗口内的点击会直发写请求。
  const tasks = code('src/views/settings/TaskMonitor.vue')
  const runAction = section(tasks, 'async function runTaskAction(', '\n}\n')
  assert.match(runAction, /if \(!canOperate\.value\) return/, 'runTaskAction 必须带函数级 canOperate 门')
  const pendingAt = runAction.indexOf('taskActionPendingId.value !== null')
  const guardAt = runAction.indexOf('if (!canOperate.value) return')
  assert.ok(guardAt > pendingAt, '权限门位于重入占位守卫之后（保持占位先于确认的既有顺序）')
  for (const handler of ['const onTrigger = ', 'const onToggle = ', 'const onCancel = ', 'const onRestart = ']) {
    const body = section(tasks, handler, '\nconst ')
    assert.match(body, /runTaskAction\(/, `${handler} 必须走统一执行器（不得绕过函数级门）`)
  }
})

test('CA 表单不再持有零读取的 credentials / id 副本', () => {
  const page = code('src/views/settings/FreeCertificates.vue')
  const block = section(page, 'const caForm = reactive', 'const caCreds = reactive')
  assert.doesNotMatch(block, /credentials: '\{\}'/, 'caForm 初始值不得再含零读取的 credentials')
  assert.doesNotMatch(block, /\bid: 0,/, 'caForm 初始值不得再含零读取的 id（保存走 editingCAProvider.id）')
  assert.match(page, /reactive<Omit<CAProvider, 'credentials' \| 'id'>>/)
})

test('DNS 凭证字段可见性按 visible_when 求值，无元数据时恒显示', () => {
  const fields = [
    { name: 'auth_mode', label: '认证方式', type: 'select', required: true, options: ['dnspod', 'tencent_cloud'], option_labels: { dnspod: 'DNSPod API', tencent_cloud: '腾讯云 API' } },
    { name: 'app_id', label: 'App ID', type: 'text', required: false, visible_when: { auth_mode: ['dnspod'] } },
    { name: 'secret_id', label: 'SecretId', type: 'text', required: false, visible_when: { auth_mode: ['tencent_cloud'] } },
    { name: 'future_field', label: '未来字段', type: 'text', required: false },
  ]
  assert.equal(credentialFieldVisible(fields[1], { auth_mode: 'dnspod' }), true)
  assert.equal(credentialFieldVisible(fields[1], { auth_mode: 'tencent_cloud' }), false)
  assert.equal(credentialFieldVisible(fields[2], { auth_mode: 'tencent_cloud' }), true)
  assert.equal(credentialFieldVisible(fields[3], {}), true, '新 provider 无元数据字段不得被隐藏')
  assert.equal(credentialOptionLabel(fields[0], 'dnspod'), 'DNSPod API')
  assert.equal(credentialOptionLabel(fields[0], 'unknown'), 'unknown')
  // option_labels 是普通对象：原型键必须回退原始值（直接下标会渲染出函数源码）
  for (const key of ['constructor', 'toString', '__proto__']) {
    assert.equal(credentialOptionLabel(fields[0], key), key)
  }
  assert.deepEqual(defaultCredentialsFor(fields), { auth_mode: 'dnspod' })
  assert.deepEqual(defaultCredentialsFor([]), {})
})

test('后端下发 visible_when/option_labels，前端不再硬编码 dnspod 字段名', () => {
  const go = repoCode('internal/services/dnsproviders/dnspod.go')
  const cf = section(go, 'func (d *DNSPod) CredentialFields()', '\nfunc (d *DNSPod) CredentialFieldOptions')
  assert.match(cf, /VisibleWhen: visibleOnly\("dnspod"\)/)
  assert.match(cf, /VisibleWhen: visibleOnly\("tencent_cloud"\)/)
  assert.match(cf, /OptionLabels: map\[string\]string\{"dnspod": "DNSPod API", "tencent_cloud": "腾讯云 API"\}/)
  const handler = repoCode('internal/handlers/certificates.go')
  const list = section(handler, 'func (h *Handlers) ListDNSProviders', 'func (h *Handlers) TestCertificateConfig')
  assert.match(list, /field\["visible_when"\] = f\.VisibleWhen/)
  assert.match(list, /field\["option_labels"\] = f\.OptionLabels/)
  const vue = code('src/views/settings/FreeCertificates.vue')
  assert.match(vue, /credentialFieldVisible\(field, form\.value\.dns_credentials\)/)
  assert.match(vue, /:label="credentialOptionLabel\(field, opt\)"/)
  assert.doesNotMatch(vue, /field\.name === 'auth_mode'\) return true/)
  // 结构负钉：选项标签必须经 utils/dnsProviderFields.credentialOptionLabel 单源
  // （上面已钉消费），不得本地第二份映射（裸中文负钉 i18n 后空转）。
  assert.doesNotMatch(vue, /const credentialOptionLabel|optionLabel = \(|DNSPod API' : '/, '选项标签不得本地第二份映射')
})

test('OIDC GET 失败清空为未配置态并禁止保存（不得回填上一轮状态）', () => {
  const page = code('src/views/settings/OIDCSettings.vue')
  const load = section(page, 'const load = async', 'let probeInFlight')
  const failureAt = load.indexOf('onError: () => {')
  assert.ok(failureAt > 0, 'load 缺最新会话 onError 分支')
  const failureBlock = load.slice(failureAt)
  for (const cleared of ['enabled.value = false', 'hasSecret.value = false', 'hasFetchedConfig.value = false', "form.issuer = ''", 'loadFailed.value = true']) {
    assert.ok(failureBlock.includes(cleared), `load onError 未复位 ${cleared}——父级会回填陈旧状态`)
  }
  assert.match(page, /v-if="loadFailed" type="error"/)
  assert.match(section(page, 'const save = async', '\nconst '), /if \(loadFailed\.value\)/)
})

// ── 本批视图接线守卫（数据就绪门 / 请求门 / 单源）──

test('集群模式卡：status 未就绪时写控件 fail-closed（默认值不得覆盖真实配置）', () => {
  const card = code('src/views/settings/cluster/ClusterModeCard.vue')
  assert.match(
    card,
    /const intervalDisabled = computed\(\(\) => props\.readOnly \|\| props\.intervalSaving \|\| isSlave\.value \|\| !props\.status\)/,
    '缺 status 门时 syncInterval(60) !== undefined 恒真，保存按钮可点',
  )
  assert.match(section(card, 'const saveSyncInterval', '\n}'), /if \(props\.readOnly \|\| !props\.status\) return/)
  assert.match(section(card, 'const handleModeChange', '\n}'), /if \(props\.readOnly \|\| props\.loading \|\| !props\.status\) return/)
  assert.match(card, /:disabled="loading \|\| readOnly \|\| !status"/)
})

test('集群同步间隔：清空输入不得提交（后端把缺失值当“未提供”并回 200）', () => {
  const card = code('src/views/settings/cluster/ClusterModeCard.vue')
  // el-input-number 清空后回写 null/undefined——值域必须显式包含空，否则
  // 空值被当成合法数字一路发到后端。
  assert.match(card, /const syncInterval = ref<number \| null \| undefined>\(60\)/, '清空后 v-model 为 null/undefined')
  assert.match(card, /const syncIntervalValid = computed\(/, '空值判据必须单源')
  const save = section(card, 'const saveSyncInterval', '\n}')
  assert.ok(save.indexOf('syncIntervalValid.value') > 0, '提交门必须拦截空值')
  assert.ok(save.indexOf('syncIntervalValid.value') < save.indexOf("emit('update-interval'"), '拦截必须先于 emit')
  assert.match(card, /:disabled="intervalDisabled \|\| !syncIntervalValid \|\| syncInterval === status\?\.sync_interval"/, '空值时保存按钮必须灰置')
  // 无效提示与常规说明同一条 FormNote（行内优先，§27.35）：无效分支必须被渲染出来，而非静默灰置。
  assert.match(card, /:text="syncIntervalValid \? [^"]* : t\('common\.app\.views\.cluster\.intervalInvalid'\)"/, '清空后须有可见提示，而非静默灰置')

  const page = code('src/views/settings/ClusterSettings.vue')
  const write = section(page, 'const updateSyncInterval = async', 'const runNodeAction = async')
  assert.match(write, /typeof value !== 'number' \|\| !Number\.isFinite\(value\)/, '写侧必须再判空（防未来调用方直传）')
  const guard = write.indexOf('Number.isFinite')
  const put = write.indexOf("request.put<ActionResponse>('/cluster/settings'")
  assert.ok(guard > 0 && put > guard, '空值拒绝必须先于 PUT——否则后端保持现值、前端提示“已更新”')
})

test('仪表盘：/caddy/status 失败置采集失败并阻断陈旧状态呈现', () => {
  const page = code('src/views/Dashboard.vue')
  assert.match(page, /const caddyStatusUnavailable = ref\(false\)/)
  const requestBlock = section(page, "request.get('/caddy/status'", ']).then(')
  assert.match(requestBlock, /caddyStatusUnavailable\.value = false/)
  assert.match(
    requestBlock,
    /\}\)\.catch\(\(\) => \{ if \(!disposed\) caddyStatusUnavailable\.value = true \}\)/,
    '缺 catch 时状态标签/一致性静默陈旧',
  )
  assert.match(page, /v-if="caddyStatusUnavailable" tone="info"[^>]*>\{\{ t\('common\.app\.dashboard\.statusLoadFailed'\) \}\}/)
  assert.match(page, /v-if="caddyApplyError && !caddyStatusUnavailable"/)
  assert.match(page, /v-if="caddyBackgroundApplyError && !caddyStatusUnavailable"/)
  assert.match(page, /configConsistent === 'true' && !caddyStatusUnavailable/)
})

test('设置页：分页初值即由页键派生，且仅消费方分页拉 /config', () => {
  const page = code('src/views/Settings.vue')
  assert.match(page, /const activeTab = ref<SettingsTabId>\(settingsTabOfPage\(authStore\.currentPage\) \?\? 'basic'\)/)
  // 判据单源：横幅与拉取门同用 settingsTabConsumesConfig（本地再写一份会让
  // 两者在调整「消费 /config」分页时静默分叉）。
  assert.doesNotMatch(page, /tab === 'basic' \|\| tab === 'certificates'/, '不得在视图内重复枚举消费 /config 的分页')
  assert.match(page, /if \(settingsTabConsumesConfig\(activeTab\.value\) && !configLoaded\.value\) void fetchSettings\(\)/, '切回 basic/certificates 须补拉')
  const onMounted = section(page, 'onMounted(', '</script>')
  assert.match(onMounted, /if \(settingsTabConsumesConfig\(activeTab\.value\)\) void fetchSettings\(\)/)
  assert.doesNotMatch(onMounted, /syncActiveTabFromPage\(\)\s*\n\s*fetchSettings\(\)/, '不得再无条件整取 /config')
})

test('usePollingErrorState 全部消费点同口径接线（退避门 + 立即重试重置）', () => {
  // 4 个消费页共 5 个状态 + 连接监控弹框（第 6 个状态）：任一页漏接 canRun 会在
  // 契约违约时继续按原间隔打后端；漏接 resetBackoff 会让「立即刷新/重试」按钮
  // 无效（退避仍在）。
  const sites: Array<[string, string]> = [
    ['src/views/Rules.vue', 'healthPollingError'],
    ['src/views/Rules.vue', 'certPollingError'],
    ['src/views/settings/CertJobs.vue', 'jobsPollingError'],
    ['src/views/settings/ClusterSettings.vue', 'clusterPollingError'],
    ['src/views/settings/TaskMonitor.vue', 'pollingError'],
    ['src/components/ConnectionsDialog.vue', 'loadError'],
  ]
  const cache = new Map<string, string>()
  for (const [path, state] of sites) {
    const text = cache.get(path) ?? code(path)
    cache.set(path, text)
    assert.match(text, new RegExp(`const ${state} = usePollingErrorState\\(\\)`), `${path} 缺 ${state} 实例`)
    assert.match(text, new RegExp(`if \\(!${state}\\.canRun\\(\\)\\) return`), `${path} 轮询闭包缺 canRun 退避门`)
    assert.match(text, new RegExp(`${state}\\.resetBackoff\\(\\)`), `${path} “立即重试”未重置退避`)
  }
})

test('规则集页三处列表拉取乱序守卫（名单/自定义规则/用户名册）', () => {
  const page = code('src/views/security/SecurityRules.vue')
  // 判别自检：旧形态（无 seq 早退，直接写回）必须被逐字段判据抓红
  const stale = 'const res = await request.get(…)\n  ipLists.value = res.data || []'
  assert.doesNotMatch(stale, /if \(requestSeq !== \w+\) return/, '自检：无守卫的写回必须不匹配')
  for (const [seq, dataRef] of [
    ['ipListsRequestSeq', 'ipLists.value'],
    ['customRulesRequestSeq', 'customRules.value'],
    ['usersRequestSeq', 'users.value'],
  ] as Array<[string, string]>) {
    assert.match(page, new RegExp(`const requestSeq = \\+\\+${seq}`), `缺请求序号自增：${seq}`)
    const guard = new RegExp(`if \\(requestSeq !== ${seq}\\) return\\n    ${dataRef.replace('.', '\\.')} = res\\.data`)
    assert.match(page, guard, `${dataRef} 写回前必须过乱序守卫（慢响应晚到不得覆盖新数据）`)
  }
})

test('证书 DNS 挑战域名门与后端签发门同口径（punycode 顶级域放行）', () => {
  const page = code('src/views/settings/FreeCertificates.vue')
  // 判别自检：旧正则把 punycode 顶级域（如 example.xn--fiqs8s）在未发 DNS 请求
  // 前就报格式错误，而后端签发门接受——修复前形态必须红。
  const OLD = /^([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}$/
  assert.equal(OLD.test('example.xn--fiqs8s'), false, '自检：旧正则必须拒绝 punycode 顶级域（这就是要修的形态）')
  assert.match(page, /const isValidIssuanceDomainShape = \(domain: string\): boolean =>/, '域名门必须走与后端同口径的形状判定')
  assert.doesNotMatch(page, /\^?\(\?\:\[a-zA-Z0-9-\]\+\\\.\)\+\[a-zA-Z\]\{2,\}\$?/, '旧的「末标签纯字母」正则必须移除')
  // 行为验证直接取源码里的标签正则运行（单源，不在 spec 里重抄判定）：
  const shapeSrc = member(page, 'const isValidIssuanceDomainShape')
  const labelReBody = shapeSrc.match(/\/(\^\[A-Za-z0-9\][^/]+)\/\.test\(/)?.[1]
  assert.ok(labelReBody, '标签判定正则缺失')
  const labelRe = new RegExp(labelReBody as string)
  assert.equal(labelRe.test('xn--fiqs8s'), true, 'punycode 顶级域标签必须放行')
  assert.equal(labelRe.test('com'), true)
  assert.equal(labelRe.test('-bad'), false, '连字符开头的标签必须拒绝')
  assert.equal(labelRe.test('bad-'), false, '连字符结尾的标签必须拒绝')
  assert.match(shapeSrc, /labels\.length < 2/, '单标签域名必须拒绝（与后端 ≥2 标签同口径）')
})

test('用户页：OIDC 状态请求与消费面同门（非管理员不发 403 请求）', () => {
  const page = code('src/views/Users.vue')
  // 角色以 store 为响应式通道（immediate）：fetchUser 瞬时失败时角色先为
  // undefined，一次性 onMounted 判定会永久错过补回窗口。
  const gate = section(page, 'watch(() => authStore.user?.role,', 'onMounted(')
  assert.match(gate, /if \(role === 'admin'\) void fetchOIDCStatus\(\)/)
  assert.match(gate, /immediate: true/)
  assert.doesNotMatch(section(page, 'onMounted(', '})'), /fetchOIDCStatus/, 'onMounted 不得无条件拉取（非管理员必 403）')
})

test('集群同步三分类标签单源（父级确认文案与子级开关行同表）', () => {
  const master = code('src/views/settings/cluster/ClusterMasterPanel.vue')
  const settings = code('src/views/settings/ClusterSettings.vue')
  assert.match(master, /import \{ CLUSTER_SYNC_SWITCHES \} from '@\/utils\/clusterSyncSwitches'/)
  assert.match(master, /const syncSwitchItems = CLUSTER_SYNC_SWITCHES/)
  assert.match(settings, /import \{ CLUSTER_SYNC_SWITCHES \} from '@\/utils\/clusterSyncSwitches'/)
  assert.match(settings, /CLUSTER_SYNC_SWITCHES\.map\(\(item\) => \[item\.key, item\.label\]\)/)
  for (const [name, text] of [['子级', master], ['父级', settings]] as const) {
    assert.doesNotMatch(text, /sync_users: '系统数据'|sync_rules: '负载均衡规则'|sync_security: '安全防护'/, `${name}仍有第二份字面量`)
  }
  // 只读态必须显式落到每个开关：`:disabled="item.locked === true"` 恒为 false，
  // 会压过外层 <el-form :disabled="readOnly">（Element Plus 取 disabled ?? form.disabled），
  // 从节点/非管理员看到的开关呈可点态，点了被 handleSwitchChange 静默丢弃后回弹。
  assert.match(master, /:disabled="readOnly \|\| item\.locked === true"/, '只读态必须显式禁用同步开关')
})

test('安全事件：tooltip 死条件删除，crawler 族展示词单源，旧 id 8 中和文案', () => {
  const page = code('src/views/security/SecurityEvents.vue')
  // 切片终点用下一声明 marker（缺失即抛错），不用空行 `'\n\n'`：函数体内补一
  // 个空行/换行排版调整就把切片截断，随后的负断言（死条件已删）静默恒真。
  const show = section(page, 'const showTriggeredMsg', 'const triggerDetailVisible')
  assert.match(show, /!!row\.rule_triggered && !!row\.rule_msg/)
  assert.doesNotMatch(show, /!== '2'|!== '3'|!== '4'|!== '5'|\^949/, '这些排除项永不命中（前两个 el-link 分支已截走）')
  // crawler 族展示词单源：阶段列与筛选/触发类型列同词条键（D9 反转——原渲染
  // 中文常量 CRAWLER_FAMILY_LABEL，同页三称谓并存且 en 下中文漏出）。
  assert.match(page, /case 'crawler': return t\('app\.security\.events\.crawlerBot'\)/)
  assert.match(page, /<el-option :label="t\('app\.security\.events\.crawlerBot'\)" value="爬虫Bot"/, '筛选项展示词同键（value 保持序列化键）')
  assert.doesNotMatch(page, /CRAWLER_FAMILY_LABEL/, '阶段列不得再消费中文常量（模块私有，仅序列化键）')
  assert.match(page, /if \(row\.rule_triggered === '8'\) return t\('app\.security\.events\.stageLegacyGeo'\)/)
  // 分类例外保持不变（triggerStageFamily 对 8 归 ipAcl;局部形参改名 trig 避让 i18n t）
  assert.match(page, /switch \(triggerStageFamily\(trig\)\)/)
})

test('OIDC 设置卡：访问白名单字段（email 域 / 用户组）读回显与整表保存', () => {
  const page = code('src/views/settings/OIDCSettings.vue')
  // 解析器已抽到 utils/oidcAllowList（域/组分隔口径不同，行为由 oidcAllowList.spec
  // 覆盖）：SFC 只做接线，不得再内联第二份正则。
  assert.match(page, /from '@\/utils\/oidcAllowList'/)
  assert.match(page, /parseDomainAllowList/)
  assert.match(page, /parseGroupAllowList/)
  assert.doesNotMatch(page, /raw\.split\(\/\[\\s,;，、\]\+\//, '不得回退到 SFC 内联分隔正则')
  const load = section(page, 'const load = async', 'let probeInFlight')
  assert.match(load, /form\.allowedEmailDomains = formatAllowList\(res\.data\.allowed_email_domains\)/)
  assert.match(load, /form\.allowedGroups = formatAllowList\(res\.data\.allowed_groups\)/)
  const save = section(page, 'const save = async', '\nconst ')
  // 白名单在保存前只解析一次（预算校验与载荷共用同一份解析结果，避免
  // 「校验的是旧文本、提交的是新文本」）。
  assert.match(save, /const allowedEmailDomains = parseDomainAllowList\(form\.allowedEmailDomains\)/)
  assert.match(save, /const allowedGroups = parseGroupAllowList\(form\.allowedGroups\)/)
  assert.match(save, /allowed_email_domains: allowedEmailDomains/)
  assert.match(save, /allowed_groups: allowedGroups/)
  // 预算校验必须在提交前拦住（后端同样 400，但保存门会先跑一次 discovery 探测）
  assert.match(save, /validateAllowList\(t\('app\.settings\.oidc\.allowEmailDomainsLabel'\), allowedEmailDomains\)/)
  assert.match(save, /validateAllowList\(t\('app\.settings\.oidc\.allowGroupsLabel'\), allowedGroups\)/)
  // 局部 PUT（启用/暂停/删除）不得携带键——契约：缺省=不动、[]=清除
  const toggle = section(page, 'const toggleEnabled', '\nconst ')
  assert.match(toggle, /request\.put\('\/settings\/oidc', \{ enabled: on \}\)/)
  assert.doesNotMatch(toggle, /allowed_/)
  // 表单区可见（步骤 4）
  assert.match(page, /v-model="form\.allowedEmailDomains"/)
  assert.match(page, /v-model="form\.allowedGroups"/)
})

test('CA 提供商测试成功后刷新列表（陈旧凭证表单不得覆盖刚申请的 EAB）', () => {
  // testCAProvider 会触发 ZeroSSL EAB 自动申请并写库；列表不刷新时后续
  // 「编辑 → 保存」提交的是测试前的空 EAB 快照，会把刚拿到的凭证覆盖为空。
  const page = code('src/views/settings/FreeCertificates.vue')
  const body = section(page, 'const testCAProvider', 'const openConfigDialog')
  const requestAt = body.indexOf('await request.post')
  assert.ok(requestAt > 0, '缺测试请求')
  const refetchAt = body.indexOf('await fetchCAProviders()')
  assert.ok(refetchAt > requestAt, '测试成功后必须重新拉取 CA 提供商列表')
})

test('集群主节点同步开关 en 说明可行内（说明在帮助图标右侧放得下才不判下置）', () => {
  // FormNote 以「前一个非说明兄弟」（帮助图标）为控件测行内余量：1920×1080 下
  // 主节点同步卡该行行内可用宽 ≈478px；旧句 "(certificate files follow this switch
  // too)" 自然宽 ≈492px → 判下置，而 check:layout NOTE 组的探针从开关右缘起量
  // （≈500px）→ 反过来报「可用宽度可容单行却下置」。缩到 ≈454px 后两侧一致，
  // 说明与「System data」行同为行内形态（§27.35.1 说明行内优先；I18N.md §2.4：
  // 放不下先精简文案）。改词条前先在 1920 实测行内形态，勿凭语感加长。
  const en = code('src/locales/en/views.ts')
  const shortTip = /'syncLbRulesTip': 'Rules, upstreams, path rules and certificate jobs \(cert files follow this switch too\)'/
  assert.match(en, shortTip)
  // 判别自检：回到旧长句（超 478px 行内预算）判据必须红。
  const longAgain = en.replace('(cert files follow this switch too)', '(certificate files follow this switch too)')
  assert.notEqual(longAgain, en, '自检样本未命中源码（词条已改，需同步判据）')
  assert.doesNotMatch(longAgain, shortTip)
})
