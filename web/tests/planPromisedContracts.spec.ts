// 本轮获批计划书补漏契约守卫（覆盖：CSV 导入预览确认后原子提交、后台保护 MFA 子开关随总开关禁用、
// 自动封禁用法提示、防自锁按当前来源 IP 判断、CSRF 未含 POST 提示与前后端共享夹具对拍）。
// 运行：cd web && node --test tests/planPromisedContracts.spec.ts
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { stripTypeScriptTypes } from 'node:module'

const root = resolve(import.meta.dirname, '..')
const read = (rel: string) => readFileSync(resolve(root, rel), 'utf8')

test('A.1 CSV 导入先出预览确认弹框（统计+错误行+仅导入合法项勾选）再原子提交', () => {
  const ipEditor = read('src/views/security/scenarios/ScenarioIpListEditor.vue')
  const zh = read('src/locales/zh/security.ts')
  const en = read('src/locales/en/security.ts')
  assert.ok(ipEditor.includes('importPreviewVisible'))
  assert.ok(ipEditor.includes('importAllowValidOnly'))
  assert.ok(ipEditor.includes('importPreview'))
  assert.ok(ipEditor.includes('confirmImportBatch'))
  const onloadStart = ipEditor.indexOf('reader.onload =')
  const confirmStart = ipEditor.indexOf('const confirmImportBatch')
  assert.ok(onloadStart >= 0)
  assert.ok(confirmStart > onloadStart)
  const onloadBody = ipEditor.slice(onloadStart, confirmStart)
  assert.ok(!onloadBody.includes('/ips/batch'), 'reader.onload must not post before confirmation')
  assert.ok(ipEditor.slice(confirmStart).includes('/ips/batch'))
  for (const key of ['importPreviewTitle', 'importOnlyValid', 'importInvalidLines']) {
    assert.ok(zh.includes(key), `zh missing ${key}`)
    assert.ok(en.includes(key), `en missing ${key}`)
  }
})

test('A.2 后台保护 MFA 两个子开关在总开关关闭时禁用并显示随场景关闭说明', () => {
  const dialog = read('src/views/security/scenarios/ScenarioSettingsDialog.vue')
  const switchesDisabled = dialog.match(/<el-switch[^>]*:disabled="props\.sceneEnabled === false"/g) ?? []
  assert.ok(switchesDisabled.length >= 2, `want >=2 disabled child switches, got ${switchesDisabled.length}`)
  assert.ok(dialog.includes('app.settings.basic.tls.sceneControlledOff'))
})

test('A.3 autoban 设置弹框含排除范围与信任地址用法说明', () => {
  const dialog = read('src/views/security/scenarios/ScenarioSettingsDialog.vue')
  const zh = read('src/locales/zh/security.ts')
  const en = read('src/locales/en/security.ts')
  assert.ok(dialog.includes('autobanScopeUsage'))
  assert.ok(zh.includes('autobanScopeUsage'))
  assert.ok(en.includes('autobanScopeUsage'))
})

test('A.4 防自锁确认按当前会话来源 IP（client_ip）是否在允许地址内判断并点名当前 IP', () => {
  const dialog = read('src/views/security/scenarios/ScenarioSettingsDialog.vue')
  const zh = read('src/locales/zh/security.ts')
  const en = read('src/locales/en/security.ts')
  assert.ok(dialog.includes('client_ip'))
  assert.ok(dialog.includes('cidrContains'))
  assert.ok(dialog.includes('adminProtectLockoutIpWarning'))
  assert.ok(zh.includes('adminProtectLockoutIpWarning'))
  assert.ok(en.includes('adminProtectLockoutIpWarning'))
})

test('A.5 CSRF 未勾选 POST 时显示风险提示词条与条件', () => {
  const dialog = read('src/views/security/scenarios/ScenarioSettingsDialog.vue')
  const zh = read('src/locales/zh/security.ts')
  const en = read('src/locales/en/security.ts')
  assert.ok(dialog.includes('csrfMethodsNoPost'))
  assert.ok(dialog.includes("!draft.methods.includes('POST')"))
  assert.ok(zh.includes('csrfMethodsNoPost'))
  assert.ok(en.includes('csrfMethodsNoPost'))
})

test('A.7 前后端共享夹具 scenario_scope_cases.json 对拍一致', async () => {
  const fixture = JSON.parse(readFileSync(resolve(root, '../internal/services/testdata/scenario_scope_cases.json'), 'utf8')) as {
    scenario: string
    cases: Array<{ name: string; globalOn: boolean; siteEnabled: Record<string, boolean>; wantEnabled: Record<string, boolean> }>
  }
  assert.ok(Array.isArray(fixture.cases) && fixture.cases.length > 0)
  // 直接用 Node 内置 stripTypeScriptTypes 抽取并加载前端纯函数（与 scenarioNativeCarrier.spec.ts 同手法）
  const vocabSrc = stripTypeScriptTypes(read('src/views/security/scenarios/scenarioVocabulary.ts'))
  const match = /export function scenarioEffectiveEnabledForSite\([\s\S]*?\n\}/.exec(vocabSrc)
  assert.ok(match, 'scenarioEffectiveEnabledForSite export not found in scenarioVocabulary.ts')
  const factory = new Function(`${match[0].replace('export ', '')}; return scenarioEffectiveEnabledForSite;`)
  const evalSite = factory() as (globalOn: boolean, override: boolean | undefined) => boolean
  assert.equal(typeof evalSite, 'function')
  for (const tc of fixture.cases) {
    for (const [site, want] of Object.entries(tc.wantEnabled)) {
      assert.equal(evalSite(tc.globalOn, tc.siteEnabled[site]), want, `${tc.name} / ${site}`)
    }
  }
})
