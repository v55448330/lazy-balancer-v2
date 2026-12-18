// 试点规则标记与商业内容版本归属守卫（DESIGN_SPEC §27.45 DS-ST-9 + DS-P-10 同批，2026-12-15）：
//
// 1. DS-ST-9：包内 status==='canary' 的规则必须带「试点 · 仅记录」StatusTag（22 高语义标签
//    单源，DS-TG-9），并在包级 meta 行给试点计数——授权页云端内容卡已拆（DS-P-10），
//    试点语义只在策略编辑器可见。
// 2. 包 meta 行带更新日期（版本/条数/更新日期三项齐备）。
// 3. 云端情报库版本归属 IP 访问控制步骤：独立状态区展示全局生效与
//    「云端情报库 {version}：一级 {tier1} 条，二级 {tier2} 条」，数据源 GET /license 的 ip_feed。
//
// 红于旧代码的判据：旧代码 rulePackMeta 无 {date} 参数、canaryTag/rulePackCanaryCount/
// cloudFeedLine 词条不存在、排除规则下拉选项是纯 label 字符串（无 StatusTag 分支）、
// SecurityPolicies 不读 ip_feed——上述断言在旧代码上全部落空（词条裸键/匹配失败即红）。
//
// 运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, section } from './_helpers.ts'
import zhSecurity from '../src/locales/zh/security.ts'
import enSecurity from '../src/locales/en/security.ts'

const view = (): string => code('src/views/security/SecurityPolicies.vue')
const zhWaf = (zhSecurity.app.security.policies.waf as unknown as Record<string, string>)
const enWaf = (enSecurity.app.security.policies.waf as unknown as Record<string, string>)
const zhCommon = (zhSecurity.app.security.policies.common as unknown as Record<string, string>)
const enCommon = (enSecurity.app.security.policies.common as unknown as Record<string, string>)

test('DS-ST-9 试点标记：canary 规则在排除规则选项带 StatusTag，包级带计数', () => {
  const src = view()
  const option = section(src, '<el-option v-for="meta in pack.rules"', '</el-option>')
  assert.match(option, /meta\.status === 'canary'/, '按目录稳定字段判定试点（不看文案）')
  assert.match(option, /<StatusTag[^>]*tone="warning">/, '试点标记用 StatusTag（语义标签单源，DS-TG-9）')
  assert.match(option, /waf\.canaryTag/, '标记文案走词条')
  const packItem = section(src, '<el-form-item v-for="pack in rulePacks"', '</el-form-item>')
  assert.match(packItem, /rulePackCanaryCount\(pack\)/, '包级试点计数')
  // 计数判定同口径：只数 canary
  assert.match(src, /meta\.status === 'canary'\)\.length/, '计数 = canary 条数（retired/active 不计）')
})

test('DS-ST-9 词条：试点文案 zh/en 同键同批，zh 含「仅记录」语义', () => {
  for (const key of ['canaryTag', 'rulePackCanaryCount']) {
    assert.ok(zhWaf[key]?.trim(), `zh security 缺 ${key}`)
    assert.ok(enWaf[key]?.trim(), `en security 缺 ${key}`)
  }
  assert.equal(zhWaf.canaryTag, '试点 · 仅记录')
  assert.ok(zhWaf.rulePackCanaryCount.includes('仅记录'), '包级计数同样表达仅记录口径')
})

test('包 meta 行：版本 + 条数 + 更新日期三项齐备（date 参数化）', () => {
  const src = view()
  assert.match(src, /waf\.rulePackMeta', \{ version: pack\.version, count: pack\.rule_count, date: formatDate\(pack\.updated_at\) \}/, 'meta 行三项参数')
  assert.equal(zhWaf.rulePackMeta, '版本 {version} · {count} 条规则 · 更新于 {date}')
  assert.ok(enWaf.rulePackMeta.includes('updated {date}'), 'en meta 行带更新日期')
})

test('Lazy 地址库版本：IP 访问控制步骤改由可写控制组件展示，父级不重复版本行', () => {
  const src = view()
  assert.ok(src.includes("request.get<APIResponse<LicenseOverview>>('/license', { silent: true })"))
  assert.match(src, /rulePackIpFeed\.value = res\.data\?\.ip_feed/, 'ip_feed 随目录一次取回')
  assert.match(src, /rulePackCloudFeedLicensed\.value = licenseFeatureEnabled\(res\.data, 'commercial_ip'\)/, 'commercial_ip 统一授权目录门')
  const acl = section(src, 'currentStep === WIZARD_STEP.IP_ACL', 'currentStep === WIZARD_STEP.CC')
  assert.match(acl, /<LazyIPFeedControl/)
  assert.doesNotMatch(acl, /cloudFeedLine|cloudFeedGlobalLabel|cloudFeedScopeLine/, '旧只读版本区必须移除')
  const control = code('src/components/security/LazyIPFeedControl.vue')
  assert.match(control, /data-testid="managed-ip-feed-status"/)
  assert.match(control, /common\.cloudFeedLine/, '真实版本与两级条数只在子组件展示')
  assert.equal(zhCommon.cloudFeedLine, '云端情报库 {version}：一级 {tier1} 条，二级 {tier2} 条')
  assert.ok(enCommon.cloudFeedLine?.includes('Cloud intel feed {version}'), 'en 版本行在位')
})

test('类型契约：RuleMeta 带 status（active|canary|retired，缺省 active）', () => {
  const types = code('src/types/license.ts')
  const meta = section(types, 'export interface RuleMeta', '}')
  assert.match(meta, /status\?: string/, 'RuleMeta 携带稳定状态码')
  assert.match(meta, /phase: string/, '锚定在 RuleMeta 而非其它接口')
})
