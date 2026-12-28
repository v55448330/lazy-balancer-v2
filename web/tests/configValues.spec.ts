// 配置值展示口径：合法正值原样展示；0/负数/缺省一律落内置默认
// （保留 90 天 / 行数 1,000,000）。后端写侧合法值域为保留天数 1-3650、
// 行数 1-100000000（0 为 legacy 自动哨兵，启动迁移收敛为显式默认），
// 展示归一不承担写侧兜底。
//
// 运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { DEFAULT_CERT_RENEWAL_DAYS, displaySecurityEventsRetentionDays, displaySecurityEventsRowCap, securityEventsWritePayload } from '../src/utils/configValues.ts'
import { code, section, repoCode } from './_helpers.ts'

test('行数上限：1..999 等合法小值原样展示，不被夹到 1000/1,000,000', () => {
  for (const value of [1, 2, 500, 999, 1000, 5000, 100000000]) {
    assert.equal(displaySecurityEventsRowCap(value), value)
  }
})

test('行数上限：0/负数/缺省按自动口径展示内置默认 1,000,000', () => {
  assert.equal(displaySecurityEventsRowCap(0), 1_000_000)
  assert.equal(displaySecurityEventsRowCap(-1), 1_000_000)
  assert.equal(displaySecurityEventsRowCap(undefined), 1_000_000)
  assert.equal(displaySecurityEventsRowCap(null), 1_000_000)
})

test('保存载荷：未编辑不携带保留/行数上限——0=自动 哨兵不得被展示归一值物化', () => {
  // 仅回显（库值 0=自动，表单显示 90 天 / 1,000,000 行）→ 载荷省略两键，
  // 后端 COALESCE 保持现值。此前无条件回传会把 90/1,000,000 写进库。
  assert.deepEqual(
    securityEventsWritePayload({ retentionDays: 90, retentionDirty: false, rowCap: 1_000_000, rowCapDirty: false }),
    {},
  )
  // 用户实际编辑 → 只携带编辑过的字段（原值，含 1..999 合法小值不夹紧）。
  assert.deepEqual(
    securityEventsWritePayload({ retentionDays: 30, retentionDirty: true, rowCap: 1_000_000, rowCapDirty: false }),
    { security_events_retention_days: 30 },
  )
  assert.deepEqual(
    securityEventsWritePayload({ retentionDays: 90, retentionDirty: false, rowCap: 999, rowCapDirty: true }),
    { security_events_row_cap: 999 },
  )
  assert.deepEqual(
    securityEventsWritePayload({ retentionDays: 180, retentionDirty: true, rowCap: 2_000_000, rowCapDirty: true }),
    { security_events_retention_days: 180, security_events_row_cap: 2_000_000 },
  )
})

test('编辑态 0 原样携带（不夹紧）——写侧拒绝由后端负责，UI 下限已挡住', () => {
  // 口径钉死：载荷侧不做 0 钳制（保留用户显式输入，避免静默改值）。
  // 后端写侧合法值域为保留天数 1-3650、行数 1-1e8，0 会 400——UI 的
  // el-input-number min=1 使编辑态 0 不可能产生；带外/脚本调用得到显式 400
  // 而非被前端悄悄改成默认值。
  assert.deepEqual(
    securityEventsWritePayload({ retentionDays: 0, retentionDirty: true, rowCap: 1_000_000, rowCapDirty: false }),
    { security_events_retention_days: 0 },
  )
  assert.deepEqual(
    securityEventsWritePayload({ retentionDays: 90, retentionDirty: false, rowCap: 0, rowCapDirty: true }),
    { security_events_row_cap: 0 },
  )
  const vue = code('src/views/settings/BasicSettings.vue')
  assert.match(vue, /v-model="seRetentionDays"[^>]*:min="1"/, '保留天数控件下限必须为 1（否则编辑态 0 会 400）')
  assert.match(vue, /v-model="seRowCap"[^>]*:min="1"/, '行数上限控件下限必须为 1')
})

// Caddy 全局配置保存键集与后端审计归因映射对表——受信代理五键与 Server Tokens
// 键的管理已并入安全场景：页面键集不再含这六键（否则设置页保存其它项时会把
// 共享模型里的值发出去，覆盖场景写入的受信代理配置）；后端审计归因映射保留
// 六键，供场景应用等其它写点归因。
// 期望键集独立冻结：两侧都从生产声明派生时，单个键被删在左右两侧同时消失、
// deepEqual 仍绿。
const FROZEN_CADDY_CONFIG_KEYS = [
  'access_log_format',
  'access_log_json',
  'caddy_log_level',
  'caddy_log_size_mb',
  'http_idle_timeout',
  'http_read_timeout',
  'http_write_timeout',
  'proxy_dial_timeout',
  'proxy_flush_interval',
  'proxy_read_timeout',
  'proxy_response_header_timeout',
  'proxy_stream_close_delay',
  'proxy_stream_timeout',
  'proxy_write_timeout',
  'request_body_max_size_mb',
  'upstream_keepalive_timeout',
] as const
const BACKEND_ONLY_CADDY_KEYS = [
  'server_tokens_hidden',
  'trusted_proxy_enabled',
  'trusted_proxy_headers',
  'trusted_proxy_range_refs',
  'trusted_proxy_ranges',
  'trusted_proxy_strict',
] as const

test('CADDY_CONFIG_KEYS：页面键集冻结且不含已并入场景的六键，后端归因映射保留六键', () => {
  const vue = code('src/views/settings/CaddyGlobalSettings.vue')
  const keysBlock = section(vue, 'const CADDY_CONFIG_KEYS = [', '] as const')
  const frontend = [...keysBlock.matchAll(/'([a-z0-9_]+)'/g)].map((m) => m[1])
  const go = repoCode('internal/services/auditlog.go')
  const mapBlock = section(go, 'var ConfigFieldSections = map[string]string{', '\n}\n')
  const backend = [...mapBlock.matchAll(/"([a-z0-9_]+)":\s*"Caddy配置"/g)].map((m) => m[1])
  assert.deepEqual([...frontend].sort(), [...FROZEN_CADDY_CONFIG_KEYS], '前端保存键集漂移（冻结清单为独立期望）')
  assert.deepEqual([...backend].sort(), [...FROZEN_CADDY_CONFIG_KEYS, ...BACKEND_ONLY_CADDY_KEYS].sort(), '后端审计归因键集漂移（冻结清单为独立期望）')
  for (const key of BACKEND_ONLY_CADDY_KEYS) {
    assert.ok(!frontend.includes(key), `已并入场景的 ${key} 不得再从设置页发出`)
  }
})

test('展示默认值与后端 db.go 常量同源（跨栈钉）', () => {
  // 前端展示归一的 90 天 / 1,000,000 行必须等于后端内置默认——任一侧调整
  // 另一侧不同步时，UI 会把「自动」显示成错误默认值并被用户当真。
  const go = repoCode('internal/db/db.go')
  assert.match(go, /\bDefaultSecurityEventsRetentionDays\s*=\s*90\b/, '保留天数默认漂移')
  // 常量块内新增更长标识符会触发 gofmt 对齐重排——固定空格数属脆性断言
  assert.match(go, /\bDefaultSecurityEventsRowCap\s*=\s*1000000\b/, '行数上限默认漂移')
  assert.equal(displaySecurityEventsRetentionDays(0), 90)
  assert.equal(displaySecurityEventsRetentionDays(3650), 3650)
  assert.equal(displaySecurityEventsRowCap(0), 1_000_000)
})

test('证书自动重签天数默认值与后端 db.go 同源（跨栈钉）', () => {
  // 前端兜底曾两处硬编码 30：后端默认调整后 CertJobs「自动重签时间」整列偏移，
  // 且无测试拦截。默认值单源在 configValues，auth store 只引用。
  const go = repoCode('internal/db/db.go')
  assert.match(go, /\bDefaultCertRenewalDays\s*=\s*30\b/, '后端证书重签天数默认值漂移')
  assert.equal(DEFAULT_CERT_RENEWAL_DAYS, 30, '前端默认值必须等于默认常量')
  const auth = code('src/stores/auth.ts')
  assert.match(auth, /certRenewalDays = ref\(DEFAULT_CERT_RENEWAL_DAYS\)/, 'store 初值必须取单源常量')
  assert.match(auth, /cert_renewal_days \?\? DEFAULT_CERT_RENEWAL_DAYS/, '/config 缺省必须取单源常量')
  assert.match(auth, /renewalDays > 0 \? renewalDays : DEFAULT_CERT_RENEWAL_DAYS/, '≤0 兜底必须取单源常量')
  assert.doesNotMatch(auth, /cert_renewal_days \?\? 30/, '不得回退到硬编码 30')
  // 宽口径全文件 `: 30` 会把未来合法常量（如超时 30）误判——只钉「续签天数
  // 表达式里的字面量回退」这一处契约。
  assert.doesNotMatch(auth, /renewalDays[^;\n]*:[^;\n]*\b30\b/, '不得回退到硬编码 30')
})

test('保留天数展示：0/缺省落 90，正值原样（不再 SFC 内联第二实现）', () => {
  for (const value of [1, 30, 90, 3650]) assert.equal(displaySecurityEventsRetentionDays(value), value)
  assert.equal(displaySecurityEventsRetentionDays(0), 90)
  assert.equal(displaySecurityEventsRetentionDays(-1), 90)
  assert.equal(displaySecurityEventsRetentionDays(null), 90)
  assert.equal(displaySecurityEventsRetentionDays(undefined), 90)
  const vue = code('src/views/settings/BasicSettings.vue')
  assert.match(
    vue,
    /get: \(\) => displaySecurityEventsRetentionDays\(settings\.value\.security_events_retention_days\)/,
    'BasicSettings 必须复用单源 helper',
  )
  assert.match(
    vue,
    /get: \(\) => displaySecurityEventsRowCap\(settings\.value\.security_events_row_cap\)/,
    'BasicSettings 必须复用单源 helper',
  )
  assert.doesNotMatch(vue, /d && d > 0 \? d : 90/, 'SFC 内联第二实现必须退役')
})
