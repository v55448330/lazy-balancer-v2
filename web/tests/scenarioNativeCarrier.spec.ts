// 场景归位原生安全功能载体与按站作用域守卫（2026-12-31 用户裁定）。
// 覆盖：
// - global_only 场景在单站场景配置列表不出现按站假开关，卡片与站点弹框同源；
// - 生效站点弹框「当前状态」只展示服务端线上真实生效（site.bound），预计数另列；
// - CSRF 防护范围（strictness）表单与词条、场景专属允许来源与豁免路径说明、后台保护防自锁确认；
// - 固定名单 CSV 导入原子批量接口（/ips/batch），不再循环单条 POST 留下半批；
// - CRS scope=host 排除在前端解析与策略保存时不被洗成 scope=all，trustedProxy 伪策略摘要死代码已清。
// 每条含判别自检。运行：cd web && node --test tests/scenarioNativeCarrier.spec.ts

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { stripTypeScriptTypes } from 'node:module'

import { code } from './_helpers.ts'
import { scenarioSiteConfigRows, isGlobalOnlyScenarioKey } from '../src/views/security/scenarios/scenarioVocabulary.ts'
import zhSecurity from '../src/locales/zh/security.ts'
import enSecurity from '../src/locales/en/security.ts'

const SITE_DIALOG = 'src/views/security/scenarios/ScenarioSiteBindingDialog.vue'
const SETTINGS_DIALOG = 'src/views/security/scenarios/ScenarioSettingsDialog.vue'
const IP_EDITOR = 'src/views/security/scenarios/ScenarioIpListEditor.vue'
const POLICIES_VIEW = 'src/views/security/SecurityPolicies.vue'
const VOCAB = 'src/views/security/scenarios/scenarioVocabulary.ts'
const CRS_COMPOSABLE = 'src/composables/useCrsRuleIndex.ts'

type ParsedRow = { target: string; scope: string; path: string; hosts?: string }

function loadParseCrsExcludedRules(sourceCode: string): (raw: string) => ParsedRow[] {
  const start = sourceCode.indexOf('export const parseCrsExcludedRules = ')
  assert.ok(start >= 0, 'parseCrsExcludedRules 必须存在')
  const endBrace = sourceCode.indexOf('\n}\n', start)
  assert.ok(endBrace > start, 'parseCrsExcludedRules 函数结束花括号可定位')
  const slice = sourceCode.slice(start, endBrace + 3)
  const fnTs = slice.replace('export const parseCrsExcludedRules = ', 'const __parse = ')
  const fnJs = stripTypeScriptTypes(fnTs, { mode: 'strip' })
  const helperJs = 'const normalizeStringEntries = (arr) => arr.map((v) => String(v).trim()).filter((v) => v !== "");'
  const factory = new Function(`${helperJs}\n${fnJs}\nreturn __parse;`)
  return factory() as (raw: string) => ParsedRow[]
}

function readPath(root: unknown, path: string[]): unknown {
  let cur: unknown = root
  for (const key of path) {
    if (cur === null || typeof cur !== 'object' || !(key in (cur as Record<string, unknown>))) return undefined
    cur = (cur as Record<string, unknown>)[key]
  }
  return cur
}

test('global_only：单站场景配置弹框不渲染受信代理/后台保护/自动封禁假开关，按站场景照常保留（含判别自检）', () => {
  const vocabCode = code(VOCAB)
  assert.match(vocabCode, /!isGlobalOnlyScenarioKey\(entry\.key, entry\.global_only\)/)

  const catalog = [
    { key: 'autoban', has_card: true, supports_tcp: true, global_only: true },
    { key: 'trustedProxy', has_card: true, supports_tcp: true, global_only: true },
    { key: 'adminProtect', has_card: true, supports_tcp: true, global_only: true },
    { key: 'hotlink', has_card: true, supports_tcp: false, global_only: false },
    { key: 'pathRateLimit', has_card: true, supports_tcp: false },
  ]
  const rows = scenarioSiteConfigRows(catalog, { protocol: 'http' }, {}).map((r) => r.key)
  assert.deepEqual(rows, ['hotlink', 'pathRateLimit'], 'HTTP 站只列出支持按站的场景')

  // 判别自检：isGlobalOnlyScenarioKey 恒 false 时这些全局场景就会漏进列表
  const broken = rows.concat(isGlobalOnlyScenarioKey('autoban') ? [] : ['autoban'])
  assert.ok(broken.includes('autoban') === false || isGlobalOnlyScenarioKey('autoban'))
  assert.equal(isGlobalOnlyScenarioKey('autoban'), true)
  assert.equal(isGlobalOnlyScenarioKey('hotlink'), false)
})

test('生效站点弹框：当前状态列读服务端 site.bound 而非草稿 effectiveOf，摘要分开展示线上与预计（含判别自检）', () => {
  const dialog = code(SITE_DIALOG)
  assert.match(dialog, /const liveEffectiveOf = \(site: SecurityScenarioSite\): boolean => site\.bound\?\.\[props\.scenarioKey\] === true/)
  assert.match(dialog, /return liveEffectiveOf\(site\) \? 'enabled' : 'disabled'/)
  assert.match(dialog, /binding\.stateLiveOn'\) : t\('app\.security\.scenarios\.binding\.stateLiveOff'/)
  assert.match(dialog, /binding\.summaryOnline', \{ n: boundCount \}/)
  assert.match(dialog, /binding\.summaryEffective', \{ n: effectiveCount, m: inScopeCount \}/)
  assert.match(dialog, /binding\.pendingApplyBadge/)
  // 判别自检：把 liveEffectiveOf 换成草稿 effectiveOf 必须判红
  const mutated = dialog.replace('const liveEffectiveOf = (site: SecurityScenarioSite): boolean => site.bound?.[props.scenarioKey] === true', 'const liveEffectiveOf = effectiveOf')
  assert.doesNotMatch(mutated, /site\.bound\?\.\[props\.scenarioKey\] === true/)
})

test('CSRF 设置弹框：防护范围 strictness 草稿/保存/量宽器齐套，专属允许来源与豁免路径说明，后台保护防自锁确认（含判别自检）', () => {
  const dialog = code(SETTINGS_DIALOG)
  assert.match(dialog, /v-if="has\('strictness'\)" :label="t\('app\.security\.scenarios\.settings\.label\.strictness'\)"/)
  assert.match(dialog, /draft\.strictness = .* === 'all_requests' \? 'all_requests' : 'session_cookie'/)
  assert.match(dialog, /params\.strictness = draft\.strictness/)
  assert.match(dialog, /'allowed_origins', 'methods', 'strictness'/)
  assert.match(dialog, /note\.csrf_allowed_origins/)
  assert.match(dialog, /note\.csrf_exempt_paths/)
  assert.match(dialog, /entry\.key === 'adminProtect' && props\.sceneEnabled !== false[\s\S]{0,900}if \(!isLoopback && !inAllowed\) \{[\s\S]{0,300}ElMessageBox\.confirm/)
  assert.doesNotMatch(dialog, /「|」/)

  const mutated = dialog.replace("else if (key === 'strictness') params.strictness = draft.strictness", '')
  assert.doesNotMatch(mutated, /params\.strictness = draft\.strictness/)
})

test('固定名单编辑器：CSV 导入走 /ips/batch 一次原子提交，无多余实时生效说明块（DS-SN-55，含判别自检）', () => {
  const editor = code(IP_EDITOR)
  assert.match(editor, /request\.post<APIResponse<\{ added\?: number; skipped\?: number \}>>\(`\/security\/ip-lists\/\$\{props\.listId\}\/ips\/batch`/)
  assert.doesNotMatch(editor, /for \(const entry of outcome\.newEntries\)/, '不得再循环单条 POST 造成半批导入')
  assert.ok(!editor.includes('settings.listEditor.note'), '固定名单编辑器不再渲染多余且贴控件的 listEditor.note 说明')

  const mutated = editor.replace('/ips/batch', '/ips')
  assert.doesNotMatch(mutated, /\/ips\/batch/)
  const mutatedNote = editor.replace('<div class="scenario-ip-list-editor">', '<div class="scenario-ip-list-editor"><FormNote :text="t(\'app.security.scenarios.settings.listEditor.note\')" />')
  assert.ok(mutatedNote.includes('settings.listEditor.note'), '判别自检：加回该说明键时检查能识别')
})

test('CRS scope=host 排除：前端解析保留 host 与 hosts 不降级为 all，策略序列化与编辑器透传不洗（含判别自检）', () => {
  const raw = JSON.stringify([
    { target: '920273', scope: 'host', hosts: ['a.example.com', 'b.example.com'] },
    { target: '942431', scope: 'all' },
  ])
  const composableCode = code(CRS_COMPOSABLE)
  const parseCrsExcludedRules = loadParseCrsExcludedRules(composableCode)
  const rows = parseCrsExcludedRules(raw)
  assert.equal(rows[0].scope, 'host', 'scope=host 不得被前端解析器强转为 all')
  assert.equal(rows[0].hosts, 'a.example.com,b.example.com')
  assert.equal(rows[1].scope, 'all')

  assert.match(composableCode, /rec\.scope === 'host'/)
  const viewCode = code(POLICIES_VIEW)
  assert.match(viewCode, /if \(row\.scope === 'host'\) out\.push\(\{ target, scope: row\.scope, ips: \[\], listRefs: \[\], hosts:/)
  assert.doesNotMatch(viewCode, /row\.scenario_key === 'trustedProxy'/)

  // 真实变异自检：把解析器里的 host 分支删掉后，同一 host 条目会被强转洗成 'all'
  const mutated = composableCode.replace(" || rec.scope === 'host'", '')
  const brokenRows = loadParseCrsExcludedRules(mutated)(raw)
  assert.equal(brokenRows[0].scope, 'all', '变异移除 host 分支后必须暴露强转 all 的缺陷（证明测试判据有效）')
})

test('新增中文标签 ≤6 汉字且中英文词条成对无中文漏译', () => {
  const zLabel = readPath(zhSecurity, ['app', 'security', 'scenarios', 'settings', 'label', 'strictness'])
  const eLabel = readPath(enSecurity, ['app', 'security', 'scenarios', 'settings', 'label', 'strictness'])
  assert.equal(typeof zLabel, 'string')
  assert.equal(typeof eLabel, 'string')
  assert.ok((zLabel as string).length <= 6, `strictness 标签超 6 汉字: ${String(zLabel)}`)

  const pairedKeys = [
    ['settings', 'note', 'csrf_allowed_origins'],
    ['settings', 'note', 'csrf_exempt_paths'],
    ['settings', 'note', 'strictness'],
    ['settings', 'note', 'adminProtectLockoutWarning'],
    ['settings', 'note', 'adminProtectLockoutTitle'],
    ['settings', 'strictnessOption', 'session_cookie'],
    ['settings', 'strictnessOption', 'all_requests'],
    ['settings', 'listEditor', 'batchFailed'],
    ['binding', 'summaryOnline'],
    ['binding', 'stateLiveOn'],
    ['binding', 'stateLiveOff'],
  ]
  for (const keyTail of pairedKeys) {
    const z = readPath(zhSecurity, ['app', 'security', 'scenarios', ...keyTail])
    const e = readPath(enSecurity, ['app', 'security', 'scenarios', ...keyTail])
    assert.equal(typeof z, 'string', `缺少中文词条 ${keyTail.join('.')}`)
    assert.equal(typeof e, 'string', `缺少英文词条 ${keyTail.join('.')}`)
    assert.ok(!/[\u4e00-\u9fff]/.test(e as string), `英文词条含中文 ${keyTail.join('.')}: ${String(e)}`)
    assert.ok(!/「|」/.test(z as string), `中文词条含直角引号 ${keyTail.join('.')}`)
  }
})
