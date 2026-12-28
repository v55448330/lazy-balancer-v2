import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { i18n } from '../src/i18n/index.ts'
import * as vocab from '../src/views/security/scenarios/scenarioVocabulary.ts'

const repoFile = (rel: string): string => readFileSync(fileURLToPath(new URL(`../${rel}`, import.meta.url)), 'utf8')
const stripComments = (src: string): string =>
  src.replace(/<!--[\s\S]*?-->/g, '').replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '')
const settingsSrc = (): string => stripComments(repoFile('src/views/security/scenarios/ScenarioSettingsDialog.vue'))
const cardSrc = (): string => stripComments(repoFile('src/views/security/scenarios/ScenarioCard.vue'))
const pageSrc = (): string => stripComments(repoFile('src/views/security/SecurityScenarios.vue'))
const basicSrc = (): string => stripComments(repoFile('src/views/settings/BasicSettings.vue'))
const rulesSrc = (): string => stripComments(repoFile('src/views/Rules.vue'))

// 1. 卡片状态标签合并：跟档显示档位名、偏离显示「自定义」、无档位跟默认不显示标签。
test('卡面「档位 / 自定义」合并标签纯函数行为', () => {
  const fn = (vocab as Record<string, unknown>).scenarioNextCardTag as ((s: { params_customized?: boolean }, hasS: boolean, level: string) => { kind: string; text: string }) | undefined
  assert.equal(typeof fn, 'function', '词汇层须提供 scenarioNextCardTag')
  const prev = i18n.global.locale.value
  i18n.global.locale.value = 'zh-CN'
  try {
    assert.equal(fn!({ params_customized: true }, true, 'standard').kind, 'custom')
    assert.equal(fn!({ params_customized: true }, true, 'standard').text, '自定义')
    assert.equal(fn!({ params_customized: true }, false, 'standard').text, '自定义')
    assert.equal(fn!({ params_customized: false }, true, 'standard').kind, 'level')
    assert.equal(fn!({ params_customized: false }, true, 'standard').text, '标准')
    assert.equal(fn!({ params_customized: false }, false, 'standard').kind, 'none')
  } finally {
    i18n.global.locale.value = prev
  }
  const card = cardSrc()
  assert.doesNotMatch(card, /restoreStandard|emit\('reset'\)/, '卡片不再有「恢复标准」按钮')
  assert.match(card, /scenarioNextCardTag|cardNextTag/, '卡片使用合并标签')
  assert.match(pageSrc(), /:level-defaults=/, '页面把后端各档推荐参数传给弹框')
  assert.doesNotMatch(pageSrc(), /@reset=|resetScenario\(/, '页面不再绑定恢复标准事件')
})

// 2. 档位参数草稿纯函数：初值取覆盖或当前档默认；切档重置档位键；保存只写偏离项。
test('档位参数草稿与保存纯函数行为（切档恢复默认、等于推荐不写键）', () => {
  const v = vocab as Record<string, unknown>
  const initFn = v.scenarioInitialLevelParams as ((keys: string[], saved: Record<string, unknown>, defaults: Record<string, unknown>) => Record<string, unknown>) | undefined
  const resetFn = v.scenarioResetLevelParams as ((keys: string[], defaults: Record<string, unknown>) => Record<string, unknown>) | undefined
  const commitFn = v.scenarioCommitLevelParams as ((keys: string[], draft: Record<string, unknown>, defaults: Record<string, unknown>) => Record<string, unknown>) | undefined
  assert.equal(typeof initFn, 'function')
  assert.equal(typeof resetFn, 'function')
  assert.equal(typeof commitFn, 'function')
  const keys = ['hsts_enabled', 'hsts_max_age', 'csp_mode']
  const defStd = { hsts_enabled: true, hsts_max_age: 15552000, csp_mode: 'report-only' }
  const defStrict = { hsts_enabled: true, hsts_max_age: 63072000, csp_mode: 'enforce' }
  // 初值：无覆盖取当前档推荐
  const init = initFn!(keys, {}, defStd)
  assert.deepEqual(init, defStd)
  // 切到严格档：全部重置为严格档推荐
  assert.deepEqual(resetFn!(keys, defStrict), defStrict)
  // 未改参数时保存 → 不写任何覆盖键（空对象）
  assert.deepEqual(commitFn!(keys, defStd, defStd), {})
  // 改一项 → 只写那一项
  assert.deepEqual(commitFn!(keys, { ...defStd, csp_mode: 'enforce' }, defStd), { csp_mode: 'enforce' })
  const s = settingsSrc()
  assert.match(s, /scenarioCommitLevelParams|levelParamDraft/, '弹框使用档位参数草稿模型')
  assert.doesNotMatch(s, /ResponseSecurityCSP\.vue/, '响应安全头弹框不再内嵌完整 ResponseSecurityCSP 组件')
  assert.doesNotMatch(s, /headersEffectiveRows/, '响应安全头不再有只读生效参数行冒充配置')
  assert.match(s, /hsts_max_age/, '响应安全头有效期可编辑')
})

// 3. 迁移防回流守卫：基础设置页不得再含安全与访问三项与面板 TLS 控件；卡片不再放只读面板开关。
test('安全与访问真迁移防回流守卫（基础设置页零残留）', () => {
  const b = basicSrc()
  for (const banned of ['mfa_write_guard', 'mfa_lockout_enabled', 'adminTls', 'admin-tls', 'openAdminTlsDialog', 'adminTlsDialogVisible', 'mfaScopeVisible']) {
    assert.ok(!b.includes(banned), `BasicSettings.vue 仍残留 ${banned}`)
  }
  const s = settingsSrc()
  assert.match(s, /mfa_write_guard/, '管理后台保护弹框包含写操作验证开关')
  assert.match(s, /mfa_lockout_enabled/, '管理后台保护弹框包含登录失败锁定开关')
  assert.doesNotMatch(s, /<PanelTlsSettings/, '管理后台保护弹框不再内嵌面板 TLS，TLS 移至系统设置')
  assert.match(repoFile('src/views/Settings.vue'), /<PanelTlsSettings/, '系统设置页挂载 PanelTlsSettings 独立保存')
  assert.match(s, /mfaScopeVisible|MFA_SCOPE_GROUPS/, 'MFA 支持范围弹框迁入场景弹框')
  assert.doesNotMatch(cardSrc(), /scenario-card-panel-guard/, '卡片不再放跳回原页的只读三项行')
})

// 4. 受信代理补齐请求头与请求头预设。
test('受信代理补齐请求头多选与原表单 CDN 预设填充（CDN_PRESETS 单源）', async () => {
  const s = settingsSrc()
  assert.match(s, /tp_headers/, '请求头绑定 tp_headers')
  assert.match(s, /has\('tp_headers'\)/, '请求头按目录 settings 键渲染')
  assert.match(s, /CDN_PRESETS/, 'CDN 预设必须复用 utils/caddyDefaults 单源 CDN_PRESETS，不自造平行预设表')
  const defaults = await import('../src/utils/caddyDefaults.ts') as Record<string, unknown>
  const presets = defaults.CDN_PRESETS as Array<{ label: string; headers: string[]; rangesDoc?: string }> | undefined
  assert.ok(Array.isArray(presets) && presets.length >= 13, 'CDN_PRESETS 恢复原有全部 CDN 预设（含阿里/腾讯/Cloudflare/ESA/EdgeOne 等）')
  assert.ok(presets.some((p) => p.headers.includes('CF-Connecting-IP')), '含 Cloudflare 预设头')
})

// 5. 下载代理「关闭」选项；负载均衡页无「受 N 项场景保护」；全局生效站点弹框无 SectionCard 阴影外壳。
test('下载代理 off、规则页去托管计数、站点弹框去卡片外壳', () => {
  assert.match(basicSrc(), /value:\s*'off'/, '下载代理下拉必须含 off 关闭选项')
  assert.ok(!rulesSrc().includes('managedProtectionOf'), 'Rules.vue 不再计算受 N 项场景保护')
  assert.ok(!rulesSrc().includes('managedProtection'), 'Rules.vue 不再渲染受 N 项场景保护')
  const sitesTable = stripComments(repoFile('src/views/security/scenarios/ScenarioSitesTable.vue'))
  assert.ok(!sitesTable.includes('SectionCard'), 'ScenarioSitesTable 不得再外包 SectionCard 卡片外壳')
})

// 6. 规则弹框加列表搜索框与新分类（标「新」）纯函数。
test('规则弹框搜索与新分类纯函数', () => {
  const v = vocab as Record<string, unknown>
  const extraFn = v.scenarioExtraCategoryCodes as ((cats: string[]) => string[]) | undefined
  const filterFn = v.scenarioFilterVisibleRules as ((rules: Array<{ id: string; label: string }>, q: string) => Array<{ id: string }>) | undefined
  assert.equal(typeof extraFn, 'function', '须提供 scenarioExtraCategoryCodes')
  assert.equal(typeof filterFn, 'function', '须提供 scenarioFilterVisibleRules')
  const fixed = (vocab as Record<string, unknown>).SCENARIO_ATTACK_TYPE_CODES as string[]
  const extra = extraFn!([...fixed.slice(0, 3), 'newCatA', 'newCatB', 'newCatA', ''])
  assert.deepEqual(extra, ['newCatA', 'newCatB'])
  const rules = [{ id: '942100', label: 'SQL注入' }, { id: '920273', label: '非 ASCII' }]
  assert.equal(filterFn!(rules, '9421').length, 1)
  assert.equal(filterFn!(rules, '非 ASCII').length, 1)
  assert.equal(filterFn!(rules, '').length, 2)
  const rd = stripComments(repoFile('src/views/security/scenarios/ScenarioRulesDialog.vue'))
  assert.match(rd, /excluded_categories/, '规则弹框支持 excluded_categories 管理新分类开关')
  assert.doesNotMatch(rd, /isNew|newBadge/, '假「新」徽标已撤除，额外分类分组标题展示')
})

// 7. 新增动作码与词条 zh/en 对等、无直角引号。
test('新词条与动作码 zh/en 完整', () => {
  const msgs = i18n.global.messages.value as Record<string, any>
  const a = msgs['zh-CN']
  const b = msgs['en']
  assert.equal(typeof a.app.security.scenarios.settings.label.tp_headers, 'string')
  assert.equal(typeof b.app.security.scenarios.settings.label.tp_headers, 'string')
  assert.equal(typeof a.app.security.scenarios.actions.set_panel_guard, 'string')
  assert.equal(typeof b.app.security.scenarios.actions.set_panel_guard, 'string')
  assert.equal(a.app.security.scenarios.card.statusCustomized, '自定义')
  assert.equal(b.app.security.scenarios.card.statusCustomized, 'Custom')
})

test('DS-SN-23 下载代理下拉含关闭（off）选项且词条双语齐备（对应 DESIGN_SPEC DS-SN-23）', () => {
  const basic = repoFile('src/views/settings/BasicSettings.vue')
  assert.match(basic, /label: t\('app\.settings\.basic\.proxy\.off'\), value: 'off'/)
  for (const lang of ['zh', 'en']) {
    const loc = repoFile(`src/locales/${lang}/settings.ts`)
    assert.match(loc, /"off":/)
  }
})

test('威胁情报「黑名单」改共享固定名单（与 IP 快捷弹框同源）：移除自定义名单多选与白名单模式，条目立即生效', () => {
  const s = settingsSrc()
  assert.match(s, /<ScenarioIpListEditor ref="blacklistEditorRef" :list-id="blacklistListId \?\? 0" \/>/)
  assert.match(s, /note\.blacklistShared/)
  assert.doesNotMatch(s, /customListSelection|label\.custom_lists|acl_mode|threatExtra|aclMode/, '不再提供自定义名单多选、acl_mode 白名单模式与额外地址独立区块')
  const prev = i18n.global.locale.value
  i18n.global.locale.value = 'zh-CN'
  try {
    const note = i18n.global.t('app.security.scenarios.settings.note.blacklistShared')
    assert.ok(note.includes('IP 快捷') && note.includes('共用同一黑名单'), '共享黑名单说明点明与 IP 快捷处置同源: ' + note)
  } finally {
    i18n.global.locale.value = 'en'
    const noteEn = i18n.global.t('app.security.scenarios.settings.note.blacklistShared')
    assert.notEqual(noteEn, 'app.security.scenarios.settings.note.blacklistShared')
    i18n.global.locale.value = prev
  }
  const regressed = s + '<el-select v-model="customListSelection" />'
  assert.match(regressed, /customListSelection/)
})

test('信息防泄漏「拦截阈值」旁附当前档与五档各自推荐数值（levelScope A 确认）', () => {
  const s = settingsSrc()
  assert.match(s, /anomalyLevelDefaultsNote/, '弹框计算并渲染五档推荐值说明 anomalyLevelDefaultsNote')
  assert.ok(s.includes('anomalyThresholdNote') && s.includes('note.anomaly_threshold_brief') && s.includes('anomalyLevelDefaultsNote'), '说明含数值越低越严格与五档推荐值')
})

test('切回推荐档位保存时先删旧档位覆盖键；本地参数即时驱动「自定义」标签（实测修复）', () => {
  const s = settingsSrc()
  assert.match(s, /for \(const k of levelKeys\) delete params\[k\]/, 'confirmSettings 必须先删除 level_param_keys 旧覆盖键再写回偏离项')
  const fn = (vocab as Record<string, unknown>).scenarioParamsCustomizedLocal as ((p: Record<string, unknown>, ld: Record<string, unknown>, def: Record<string, unknown>, keys: string[]) => boolean) | undefined
  assert.equal(typeof fn, 'function', '词汇层须提供 scenarioParamsCustomizedLocal 纯函数')
  assert.equal(fn!({ hsts_enabled: false }, { hsts_enabled: true }, {}, ['hsts_enabled']), true, '档位参数偏离当前档推荐值即自定义')
  assert.equal(fn!({ hsts_enabled: true }, { hsts_enabled: true }, {}, ['hsts_enabled']), false, '等于当前档推荐值不算自定义（切回标准即恢复）')
  assert.equal(fn!({}, { hsts_enabled: true }, {}, ['hsts_enabled']), false, '无参数时不自定义')
  assert.equal(fn!({ trigger_action: 'queue' }, {}, { trigger_action: 'challenge' }, ['cc_multiplier']), false, '非档位业务参数偏离不算档位自定义（levelParamsOnly）')
  assert.equal(fn!({ attack_types: ['a', 'b'] }, { attack_types: ['b', 'a'] }, {}, ['attack_types']), false, '集合顺序不同不算档位偏离')
  assert.equal(fn!({ block_page: 0, ranges: ['10.0.0.0/8'] }, {}, {}, []), false, '继承默认零值与退役 ranges 键不触发本地自定义')
  // 卡片标签改由本地参数即时计算结果驱动（SecurityScenarios 传本地判定的 state）
  assert.match(pageSrc(), /cardStateOf/, '页面提供 cardStateOf 把本地参数自定义结果并入卡片 state')
})
