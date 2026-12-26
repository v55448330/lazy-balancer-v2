import { test } from 'node:test'
import assert from 'node:assert/strict'

import {
  certJobStatusLabel,
  certJobStatusTone,
  certJobManualNeeded,
  certJobRowStatusLabel,
  certJobStatusHover,
  certJobCooldownTierHours,
  certJobCooldownSpan,
  certJobCooldownCell,
  certManualBannerFingerprint,
  loadCertManualBannerDismissed,
  saveCertManualBannerDismissed,
  CERT_JOB_RENEWAL_ATTEMPTS_FALLBACK,
  type CertJobStatus,
} from '../src/utils/certJobStatus.ts'
import { code, goConstInt, installBrowserHost, member, repoCode, section } from './_helpers.ts'
import { tSafe } from '../src/i18n/tSafe.ts'

test('证书任务页与任务监控页冷却展示同源（冷却不再禁用，仅信息提示）', () => {
  const certJobs = code('src/views/settings/CertJobs.vue')
  const monitor = code('src/views/settings/TaskMonitor.vue')
  // 冷却分钟数两页都以分钟粒度展示（同源语义）；退役的就绪判定工具不得回潮
  assert.match(monitor, /Math\.ceil\(seconds \/ 60\)/, '监控冷却分钟数展示同源')
  assert.doesNotMatch(certJobs + monitor, /certJobRetryReady/, '退役工具不得回潮')
})

test('证书任务状态表查表防原型键：constructor 等不得把函数当标签/色调', () => {
  const warn = console.warn
  console.warn = () => {}
  try {
    for (const key of ['constructor', 'toString', 'valueOf', 'hasOwnProperty', '__proto__']) {
      const label = certJobStatusLabel(key as CertJobStatus)
      assert.equal(typeof label, 'string', `${key} 标签必须是字符串（原型链函数不得外泄）`)
      assert.equal(label, key, `${key} 未识别状态按原文回退`)
      const tone = certJobStatusTone(key as CertJobStatus)
      assert.equal(tone, 'info', `${key} 色调必须回落 info（不得落进 el-tag :type）`)
    }
  } finally {
    console.warn = warn
  }
})

// 证书任务状态 label/tone 全表覆盖后端 db.certJobStatuses（26 态，DB CHECK 单源）。
// 前端枚举漂移会静默落入 unknown 分支（标签显示原始 token、tone 退 info），且无任何
// 运行期用例会失败。穷尽性由生产侧两张表上的 `satisfies Record<CertJobStatus, …>`
// 在编译期锁定（新增状态不补文案即 tsc 报错）；本条在运行期逐态验证「有专属中文
// 标签、tone 合法」，并钉住这两条编译期约束不被悄悄删掉。
test('证书任务状态 label/tone 覆盖后端 db.certJobStatuses 全 26 态', () => {
  const go = repoCode('internal/db/db.go')
  const goBlock = section(go, 'var certJobStatuses = []string{', '\n}\n')
  const backend = [...goBlock.matchAll(/"([a-z_]+)"/g)].map((m) => m[1])
  // 状态联合唯一事实源已迁 types/index.ts（证书任务视图类型族同源处），
  // utils/certJobStatus 只 re-export——枚举漂移检查钉在唯一声明处。
  const sharedTypes = code('src/types/index.ts')
  const tsBlock = section(sharedTypes, 'export type CertJobStatus =', '\n\n')
  const frontend = [...tsBlock.matchAll(/'([a-z_]+)'/g)].map((m) => m[1])
  const ts = code('src/utils/certJobStatus.ts')
  assert.match(ts, /export type \{ CertJobStatus \}/, 'utils/certJobStatus 须保持 CertJobStatus 导入面（re-export）')
  assert.equal(backend.length, 26, '后端枚举应为 26 态（DB CHECK 单源）')
  assert.deepEqual([...frontend].sort(), [...backend].sort(), '证书状态前后端枚举漂移')

  // 编译期穷尽性约束必须存在：删掉 satisfies 后新增状态不再被 typecheck 拦截
  assert.match(ts, /satisfies Record<CertJobStatus, string>/, '标签表必须带 Record<CertJobStatus, string> 约束')
  assert.match(ts, /satisfies Record<CertJobStatus, CertJobStatusTone>/, '色调表必须带 Record<CertJobStatus, CertJobStatusTone> 约束')

  // 运行期逐态：每个状态都有专属中文标签（不落 unknown 分支）
  const tones = ['success', 'danger', 'warning', 'info']
  for (const status of backend) {
    const label = certJobStatusLabel(status as CertJobStatus)
    // 空值兜底分支已键化（certJob.unknown）：与 zh 母本同值对表——硬编码 '未知'
    // 在词条改文案后空转（负断言恒真），兜底漂移不再红。
    assert.notEqual(label, tSafe('common.app.certJob.unknown'), `${status} 未补专属文案（空值兜底分支）`)
    assert.notEqual(label, status, `${status} 落入 unknown 分支（显示原始 token）`)
    assert.ok(label.length > 0)
    assert.ok(tones.includes(certJobStatusTone(status as CertJobStatus)), `${status} tone 非法`)
  }
})

test('重签禁用面收敛：只读与退役仍禁用，冷却不再禁用', () => {
  const page = code('src/views/settings/CertJobs.vue')
  const fn = section(page, 'const retryDisabledReason', '\n}')
  assert.match(fn, /readOnlyMessage/, '只读仍禁用')
  assert.match(fn, /app\.settings\.certJobs\.disabledNoRenew/, '退役（disabled）仍禁用')
  // 结构负钉（原裸中文负钉在 i18n 化后空转——code() 视图里文案只剩词条键，
  // 中文原文永不命中）：冷却分支不得回潮（ca_available_after/冷却判据）。
  assert.doesNotMatch(fn, /ca_available_after|cooldown/i, '冷却禁用分支必须退役（冷却只约束自动通道，不禁用手动重签）')
  assert.doesNotMatch(fn, /return null/, 'null 契约形态随禁用逻辑一并退役')
})

test('重签松绑：冷却中可点且确认弹框含配额警示；就绪判定工具退役', () => {
  const page = code('src/views/settings/CertJobs.vue')
  assert.match(page, /app\.settings\.certJobs\.confirmCooldown/, '冷却中重签确认弹框必须明示 CA 配额消耗')
  assert.doesNotMatch(page + code('src/views/settings/TaskMonitor.vue'), /certJobRetryReady/, '退役工具不得回潮')
})

// ── 续签语境状态口径（2026-10-30 约定）：failed 按续签语境细分（失败/续签失败/
// 需人工），全部标签 ≤4 字；hover 为派生口径，CA 原文只在「日志」对话框。 ──

const CAP = goConstInt('internal/db/db.go', 'DefaultCertRenewalAttempts')

test('状态列标签全部 ≤4 字（26 态全表 + 细分标签）', () => {
  const go = repoCode('internal/db/db.go')
  const goBlock = section(go, 'var certJobStatuses = []string{', '\n}\n')
  for (const status of [...goBlock.matchAll(/"([a-z_]+)"/g)].map((m) => m[1])) {
    const label = certJobStatusLabel(status as CertJobStatus)
    assert.ok([...label].length <= 4, `${status} 标签「${label}」超 4 字`)
  }
  for (const label of ['需人工', '续签失败', '失败', '限流中', '已签发', '已禁用']) {
    assert.ok([...label].length <= 4, `细分标签「${label}」超 4 字`)
  }
})

test('需人工判据：failed 且无 CA 冷却且失败次数达上限（后端达上限必清 ca_available_after）', () => {
  assert.equal(certJobManualNeeded({ status: 'failed', renewal_attempts: 5 }, CAP), true, '达上限=需人工')
  assert.equal(certJobManualNeeded({ status: 'failed', renewal_attempts: 5, ca_available_after: '2026-10-30T01:13:00Z' }, CAP), false, '仍有冷却=还在自动重试节奏内')
  assert.equal(certJobManualNeeded({ status: 'failed', renewal_attempts: 4 }, CAP), false, '未达上限≠需人工')
  assert.equal(certJobManualNeeded({ status: 'failed' }, CAP), false, '缺 attempts 字段（omitempty）不算需人工')
  assert.equal(certJobManualNeeded({ status: 'waiting_ca', renewal_attempts: 5 }, CAP), false, '非终态失败不进需人工')
  assert.equal(CERT_JOB_RENEWAL_ATTEMPTS_FALLBACK, goConstInt('internal/db/db.go', 'DefaultCertRenewalAttempts'), '兜底上限=db.DefaultCertRenewalAttempts 同值（跨栈对表）')
})

test('状态列标签细分：failed → 需人工/续签失败/失败（旧证书在场判据=到期派生非空）', () => {
  assert.equal(certJobRowStatusLabel({ status: 'failed', renewal_attempts: 5 }, CAP), '需人工')
  assert.equal(certJobRowStatusLabel({ status: 'failed', renewal_attempts: 2, not_after: '2026-12-31T00:00:00Z' }, CAP), '续签失败')
  assert.equal(certJobRowStatusLabel({ status: 'failed', renewal_attempts: 2, expires_at: '2026-12-31T00:00:00Z' }, CAP), '续签失败', 'not_after 缺失时 expires_at 也是旧证书在场判据')
  assert.equal(certJobRowStatusLabel({ status: 'failed', renewal_attempts: 2 }, CAP), '失败', '首次签发失败（从未有证书）')
  assert.equal(certJobRowStatusLabel({ status: 'waiting_ca', renewal_attempts: 2 }, CAP), '限流中')
  assert.equal(certJobRowStatusLabel({ status: 'issued' }, CAP), '已签发', '非 failed 态沿用全表标签')
  assert.equal(certJobRowStatusLabel({ status: 'validating' }, CAP), '验证中')
})

test('状态 hover（派生口径）：续签失败/失败/需人工/限流中；CA 原文不进 hover', () => {
  // 测试注入的 HH:mm 时钟（实现侧由 CertJobs.vue 注入配置时区格式化）
  const clock = (iso: string): string => iso.slice(11, 16)
  const now = Date.parse('2026-10-30T00:26:00Z')
  assert.equal(
    certJobStatusHover({ status: 'failed', renewal_attempts: 2, days_remaining: 47, not_after: 'x', ca_available_after: '2026-10-30T01:13:00Z' }, CAP, now, clock),
    '旧证书剩 47 天 · 已失败 2 次（上限 5）· 下次自动重试 01:13（剩 47 分钟）',
  )
  assert.equal(
    certJobStatusHover({ status: 'failed', renewal_attempts: 1, ca_available_after: '2026-10-30T01:13:00Z' }, CAP, now, clock),
    '已失败 1 次（上限 5）· 下次自动重试 01:13（剩 47 分钟）',
    '失败=同续签失败去掉旧证书段',
  )
  assert.equal(
    certJobStatusHover({ status: 'failed', renewal_attempts: 5 }, CAP, now, clock),
    '自动重试已停止 · 查看日志 / 检查 DNS 或凭据 / 手动重签',
  )
  assert.equal(
    certJobStatusHover({ status: 'waiting_ca', renewal_attempts: 2, ca_available_after: '2026-10-30T01:13:00Z' }, CAP, now, clock),
    '已失败 2 次（上限 5）· 下次自动重试 01:13（剩 47 分钟）',
  )
  assert.equal(
    certJobStatusHover({ status: 'waiting_ca', renewal_attempts: 2 }, CAP, now, clock),
    '已失败 2 次（上限 5）',
    '无冷却时刻时省略下次重试段',
  )
  assert.equal(
    certJobStatusHover({ status: 'failed', renewal_attempts: 2, days_remaining: -3, not_after: 'x' }, CAP, now, clock),
    '旧证书已过期 3 天 · 已失败 2 次（上限 5）',
    '旧证书过期不得渲染裸负数（与有效期列同口径）',
  )
  assert.equal(certJobStatusHover({ status: 'validating' }, CAP, now, clock), '', '非四态返回空串（调用方回落在途说明）')
})

test('冷却时间列：终态失败显示档位·时刻（computeBackoff 同规则），429 实际间隔更短取实际', () => {
  assert.equal(certJobCooldownTierHours(1), 1)
  assert.equal(certJobCooldownTierHours(2), 2)
  assert.equal(certJobCooldownTierHours(3), 3)
  assert.equal(certJobCooldownTierHours(9), 3, '≥3 恒 3h（阶梯封顶）')
  assert.equal(certJobCooldownSpan(47 * 60_000), '47m')
  assert.equal(certJobCooldownSpan(90 * 60_000), '1h30m')
  assert.equal(certJobCooldownSpan(2 * 3_600_000), '2h')

  const clock = (iso: string): string => iso.slice(11, 16)
  // 档位 2h（attempts=2），429 实际间隔 43m 更短 → 显示实际间隔
  assert.equal(
    certJobCooldownCell({ status: 'failed', renewal_attempts: 2, updated_at: '2026-10-30T00:30:00Z', ca_available_after: '2026-10-30T01:13:00Z' }, clock),
    '43m · 01:13',
  )
  // 实际间隔 ≥ 档位 → 显示档位
  assert.equal(
    certJobCooldownCell({ status: 'failed', renewal_attempts: 1, updated_at: '2026-10-29T20:00:00Z', ca_available_after: '2026-10-30T01:13:00Z' }, clock),
    '1h · 01:13',
  )
  assert.equal(
    certJobCooldownCell({ status: 'failed', renewal_attempts: 2 }, clock),
    '',
    '无 ca_available_after 显示 -（空串）',
  )
  assert.equal(
    certJobCooldownCell({ status: 'waiting_ca', renewal_attempts: 2, ca_available_after: '2026-10-30T01:13:00Z' }, clock),
    '',
    'waiting_ca 仍由页面倒计时文案承载（不走档位形态）',
  )
})

test('需人工横幅指纹：行 id+updated_at；localStorage 记忆后新增/变化行重新出现', () => {
  const browser = installBrowserHost({ localStorage: new Map() })
  try {
    const fpA = certManualBannerFingerprint({ id: 3, updated_at: '2026-10-30T01:00:00Z' })
    assert.equal(fpA, '3:2026-10-30T01:00:00Z')
    // 同一行状态再变化（updated_at 变）→ 新指纹 → 横幅重现
    const fpA2 = certManualBannerFingerprint({ id: 3, updated_at: '2026-10-30T02:00:00Z' })
    assert.notEqual(fpA, fpA2)
    // updated_at 缺失（存量行瞬时形态）也要生成稳定指纹
    assert.equal(certManualBannerFingerprint({ id: 9, updated_at: null }), '9:')

    saveCertManualBannerDismissed([fpA])
    assert.ok(loadCertManualBannerDismissed().has(fpA), '已关闭指纹必须持久化')
    assert.equal(loadCertManualBannerDismissed().has(fpA2), false, '变化后的行不在关闭集（横幅重现）')
  } finally {
    browser.restore()
  }
})

test('双标签 dismiss 不互覆：save 前重读 localStorage 合并', () => {
  const browser = installBrowserHost({ localStorage: new Map() })
  try {
    saveCertManualBannerDismissed(['3:2026-10-30T01:00:00Z'])
    // 模拟另一标签页（内存副本不含上一条）关闭自己的行后保存——后保存方
    // 不得覆盖先保存方已落库的指纹（否则另一标签的横幅重现）。
    saveCertManualBannerDismissed(['9:2026-10-30T05:00:00Z'])
    const merged = loadCertManualBannerDismissed()
    assert.ok(merged.has('3:2026-10-30T01:00:00Z'), '先保存标签的 dismiss 不得被覆盖')
    assert.ok(merged.has('9:2026-10-30T05:00:00Z'), '后保存标签的 dismiss 照常落库')
  } finally {
    browser.restore()
  }
})

test('CertJobs.vue 消费面接线：派生 hover/failed-only 重试列/冷却列档位/横幅指纹', () => {
  const page = code('src/views/settings/CertJobs.vue')
  // 状态列：标签与 hover 都走派生单源（SFC 侧薄包装与 renewalAt/statusType 同约定）
  const statusCol = section(page, "t('app.settings.certJobs.colStatus')", '</el-table-column>')
  assert.match(statusCol, /rowStatusLabel\(row(?: as [A-Za-z]+)?\)/, '状态标签必须走细分单源包装')
  assert.match(page, /const rowStatusLabel[^\n]*certJobRowStatusLabel\(/, '包装必须委托细分单源')
  assert.match(statusCol, /:content="statusHover\(row(?: as [A-Za-z]+)?\)"/, '状态 hover 必须走派生单源')
  assert.doesNotMatch(statusCol, /row\.message/, '状态列模板不得直接消费 message（CA 原文）')
  // 重试次数列：仅终态失败显示 N
  const attemptsCol = section(page, "t('app.settings.certJobs.colRetries')", '</el-table-column>')
  assert.match(attemptsCol, /attemptsCell\(row(?: as [A-Za-z]+)?\)/)
  const attemptsFn = member(code('src/views/settings/CertJobs.vue'), 'const attemptsCell')
  assert.match(attemptsFn, /row\.status === 'failed'/, '重试次数仅终态失败显示')
  // 冷却列：failed 档位形态
  const coolingCol = section(page, "t('app.settings.certJobs.colCooling')", '</el-table-column>')
  assert.match(coolingCol, /coolingCell\(row(?: as [A-Za-z]+)?\)/)
  const coolingFn = member(code('src/views/settings/CertJobs.vue'), 'const coolingCell')
  assert.match(coolingFn, /certJobCooldownCell\(/, 'failed 行冷却值必须走档位单源')
  // 横幅：指纹记忆 + 查看 + 关闭
  assert.match(page, /certManualBannerFingerprint/, '横幅指纹必须用单源')
  assert.match(page, /saveCertManualBannerDismissed/, '关闭必须持久化指纹')
  assert.match(page, /manualFilterActive/, '查看必须接筛选')
  // 续签重试上限：走 auth store 的 /config 投影（与 cert_renewal_days 同通道），
  // 不再为这一个标量挂载整取 /config——兜底归一在 store 侧。
  assert.match(code('src/stores/auth.ts'), /cert_renewal_attempts/, '投影面必须携带上限字段')
  assert.match(code('src/stores/auth.ts'), /CERT_JOB_RENEWAL_ATTEMPTS_FALLBACK/, '投影读取异常时兜底上限')
  assert.match(page, /const renewalAttemptsCap = computed\(\(\) => authStore\.certRenewalAttempts\)/, '上限必须读投影（不得整取 /config）')
  assert.doesNotMatch(page, /request\.get<[^>]*>\('\/config'/, '证书页不得再挂载整取 /config')
})

test('需人工横幅关闭必须响应式（指纹集合是 ref，非普通 let）', () => {
  const page = code('src/views/settings/CertJobs.vue')
  // 普通 let 集合不参与响应式依赖：dismiss 后 computed 不重算，横幅关不掉。
  assert.match(page, /const dismissedManualFingerprints = ref\(loadCertManualBannerDismissed\(\)\)/, '关闭指纹必须存 ref')
  assert.match(page, /dismissedManualFingerprints\.value\.has\(/, '读取必须经 .value')
  assert.match(page, /dismissedManualFingerprints\.value = new Set\(/, '关闭时替换 ref 值触发重算')
  assert.match(page, /saveCertManualBannerDismissed\(dismissedManualFingerprints\.value\)/, '持久化取 .value')
})
