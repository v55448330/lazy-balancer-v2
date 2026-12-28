// 应用流程守卫（DS-SN-6 + DS-SN-3 应用面 + API 客户端契约）。
//
// 条款 → 断言映射：
//   DS-SN-6 先 dry_run 取预览，再确认执行    → test 1（previewApply=true → 打开预览；
//                                              confirmApply=false；无变更直接提示不进预览）
//   DS-SN-6 清单两段：将执行 / 需要注意      → test 2（同一清单组件双模式 + 分区标题）
//   DS-SN-6 结果逐项成功/跳过/未生效 + 重载横幅 → test 3
//   API 客户端（契约）                       → test 4（URL/查询参数/请求体/恢复标准路径）
//
// 运行：cd web && node --test tests/securityScenariosApply.spec.ts

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, registerModuleHooks } from './_helpers.ts'
import { STUB_API } from './_stubs.ts'

const PAGE = 'src/views/security/SecurityScenarios.vue'
const DIALOG = 'src/views/security/scenarios/ScenarioApplyDialog.vue'

type Call = { url: string; body?: unknown; config?: unknown }
type Envelope = { code?: number; data?: unknown }

const g = globalThis as unknown as { __put?: (url: string, body?: unknown, config?: unknown) => Promise<Envelope>; __post?: (url: string, body?: unknown, config?: unknown) => Promise<Envelope> }
const puts: Call[] = []
const posts: Call[] = []
g.__put = async (url, body, config) => { puts.push({ url, body, config }); return { code: 0, data: {} } }
g.__post = async (url, body, config) => { posts.push({ url, body, config }); return { code: 0, data: {} } }

registerModuleHooks({ '@/utils/api': STUB_API })

// api.ts（axios/CSS/DOM 依赖）在 node 下不可静态装载：与 appUpgradeApi.spec 同一
// 形态——先注册替身钩子，再动态 import 被测客户端。
const { applySecurityScenarios, resetSecurityScenario } = await import('../src/api/securityScenarios.ts')

test('DS-SN-6 先预览后确认：dry_run=true 取清单，确认后 dry_run=false', () => {
  const page = code(PAGE)
  const previewBody = page.slice(page.indexOf('const previewApply'), page.indexOf('const confirmApply'))
  assert.match(previewBody, /if \(changeCount\.value === 0\) \{/, '无变更先短路')
  assert.match(previewBody, /toast\.info\(t\('app\.security\.scenarios\.apply\.noChanges'\)\)/, '无变更直接提示，不进入预览')
  assert.match(previewBody, /await applySecurityScenarios\(intent\.value, true\)/, '预览请求 dry_run=true')
  assert.match(previewBody, /applyMode\.value = 'preview'/)
  assert.doesNotMatch(previewBody, /applySecurityScenarios\(intent\.value, false\)/, '预览不得直接执行')
  const confirmBody = page.slice(page.indexOf('const confirmApply'), page.indexOf('// 放弃'))
  assert.match(confirmBody, /await applySecurityScenarios\(intent\.value, false\)/, '确认执行 dry_run=false')
  assert.match(confirmBody, /applyMode\.value = 'result'/, '结果用同一清单组件呈现')
  // 判别自检：跳过预览直接执行的合成实现必须被同一判据判红
  const dryRunFalseOnly = previewBody.replace('applySecurityScenarios(intent.value, true)', 'applySecurityScenarios(intent.value, false)')
  assert.doesNotMatch(dryRunFalseOnly, /applySecurityScenarios\(intent\.value, true\)/)
  // 结果弹框关闭后重读
  const watchBody = page.slice(page.indexOf('watch(applyVisible'), page.indexOf('const fetchData'))
  assert.match(watchBody, /void fetchData\(\)/)
})

test('DS-SN-6 清单两段：将执行（动作+对象+站点）/ 需要注意（原因码）', () => {
  const dialog = code(DIALOG)
  const page = code(PAGE)
  // 同一组件双模式：页面传 :mode="applyMode"，组件内按 mode 切换两段与页脚
  assert.match(page, /:mode="applyMode"/, '预览与结果共用同一清单组件')
  assert.match(dialog, /v-if="mode === 'result' && !result\.reloaded"/)
  assert.match(dialog, /:title="mode === 'preview' \? t\('app\.security\.scenarios\.apply\.previewTitle'\) : t\('app\.security\.scenarios\.apply\.resultTitle'\)"/)
  assert.match(dialog, /<DialogSectionHeader :title="t\('app\.security\.scenarios\.apply\.willExecute', \{ n: result\.actions\.length \}\)" \/>/)
  assert.match(dialog, /<DialogSectionHeader :title="t\('app\.security\.scenarios\.apply\.needsAttention', \{ n: groupedNotices\.length \}\)" tone="warning" \/>/)
  // 动作行：动作码词条 + 场景名 + 对象名 + 站点名
  assert.match(dialog, /\{\{ scenarioActionLabel\(action\.op\) \}\}/)
  assert.match(dialog, /\{\{ scenarioNameLabel\(action\.scenario\) \}\}/)
  assert.match(dialog, /\{\{ siteName\(action\.site_id\) \}\}/)
  // 原因行：原因码词条（未知码回落码本身）；unsupported_site 按站点聚合（2026-12-28 用户裁定：
  // 一个 TCP 站点 × N 个 HTTP 场景收成一行「N 个场景不适用」+ 场景清单，不再 N 行）。
  assert.match(dialog, /scenarioNoticeLabel\(notice\.code\)/)
  assert.match(dialog, /const groupedNotices = computed\(\(\) => scenarioGroupNotices\(props\.result\.notices\)\)/, 'notice 行必须经聚合')
  assert.match(dialog, /v-for="\(notice, index\) in groupedNotices"/)
  assert.match(dialog, /unsupportedCount/, '聚合行显示场景数')
  // 判别自检：直出原因码（不走词条）的合成实现必须被同一判据判红。
  assert.doesNotMatch(dialog.replace(/scenarioNoticeLabel\(notice\.code\)/, '{{ notice.code }}'), /scenarioNoticeLabel\(notice\.code\)/)
  // 判别自检：直出动作码（不走词条）的合成实现必须被同一判据判红
  const rawOp = dialog.replace(/\{\{ scenarioActionLabel\(action\.op\) \}\}/, '{{ action.op }}')
  assert.doesNotMatch(rawOp, /\{\{ scenarioActionLabel\(action\.op\) \}\}/)
})

test('DS-SN-6 结果逐项标注与重载失败横幅', () => {
  const dialog = code(DIALOG)
  assert.match(dialog, /<el-alert v-if="mode === 'result' && !result\.reloaded" type="warning" :closable="false" show-icon/)
  assert.match(dialog, /t\('app\.security\.scenarios\.apply\.reloadBanner'\)/)
  assert.match(dialog, /<StatusTag tone="success" disable-transitions>\{\{ t\('app\.security\.scenarios\.result\.success'\) \}\}<\/StatusTag>/)
  assert.match(dialog, /<StatusTag v-if="!result\.reloaded" tone="warning" disable-transitions>\{\{ t\('app\.security\.scenarios\.result\.ineffective'\) \}\}<\/StatusTag>/)
  assert.match(dialog, /<StatusTag tone="info" disable-transitions>\{\{ t\('app\.security\.scenarios\.result\.skipped'\) \}\}<\/StatusTag>/)
  // 页脚：预览 = 取消 + 确认应用（主操作在后）；结果 = 仅关闭
  const previewFooter = dialog.slice(dialog.indexOf(`mode === 'preview'`), dialog.indexOf('<el-button v-else'))
  assert.match(previewFooter, /type="primary" @click="emit\('confirm'\)"/)
  const resultFooter = dialog.slice(dialog.indexOf('<el-button v-else'), dialog.indexOf('</template>\n  </el-dialog>') > 0 ? dialog.indexOf('</el-dialog>') : dialog.length)
  assert.match(resultFooter, /t\('app\.security\.scenarios\.common\.close'\)/)
  assert.doesNotMatch(resultFooter, /type="primary"/)
})

test('API 客户端契约：URL、查询参数、请求体与恢复标准路径', async () => {
  const intent = { strength: 'standard', strength_overrides: {}, mode: 'blocking', scope: { all: true, excluded: [] }, enabled: { webAttack: true }, customize_allowed: {}, params: {}, sites: {} }
  await applySecurityScenarios(intent as never, true)
  await applySecurityScenarios(intent as never, false)
  await resetSecurityScenario('webAttack')
  assert.equal(puts.length, 2)
  assert.equal(puts[0]?.url, '/security/scenarios/apply?dry_run=true')
  assert.equal(puts[1]?.url, '/security/scenarios/apply?dry_run=false')
  assert.deepEqual(puts[0]?.body, { intent })
  assert.equal(posts.length, 1)
  assert.equal(posts[0]?.url, '/security/scenarios/webAttack/reset')
})

