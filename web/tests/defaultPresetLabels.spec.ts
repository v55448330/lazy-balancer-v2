// 默认策略弹框（「默认策略」预览）预置名称的多语言口径（2026-11-25 裁定：
// 英文界面不得出现中文，产品预置内容与内置拦截页同口径键化）。
//
// 钉两件事：
//  1) 渲染路径：弹框里的名称/描述/策略内容/系统名单引用一律经
//     utils/defaultPresets 的键化函数渲染，`{{ row.name }}` 这类直出后端中文
//     的写法必须消失（键=后端下发的 name_key，词条在
//     src/locales/{zh,en}/security.ts 的 app.security.policies.defaults.presets）。
//  2) 未知码 fail-visible：码格式不对或缺词条时原样显示码并 console.warn，
//     不静默回落中文（回落会让「后端加了预置、前端没加词条」在英文界面无声漏译）。
//
// 运行：cd web && npm test
import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, member, section } from './_helpers.ts'
import {
  defaultPresetLabel,
  defaultPresetRowLabel,
  defaultPresetSystemListLabel,
} from '../src/utils/defaultPresets.ts'

const POLICIES = code('src/views/security/SecurityPolicies.vue')
const EXCLUSION_EDITOR = code('src/components/security/RuleExclusionEditor.vue')

const captureWarnings = (run: () => void): string[] => {
  const warnings: string[] = []
  const original = console.warn
  console.warn = (message?: unknown) => { warnings.push(String(message)) }
  try { run() } finally { console.warn = original }
  return warnings
}

// 假 t：只认预设词条路径，其余原样返回键（vue-i18n 缺词条时的行为）。
const fakeT = (key: string): string => {
  const table: Record<string, string> = {
    'app.security.policies.defaults.presets.trust.name': 'Trusted list',
    'app.security.policies.defaults.presets.trust.desc': 'Default rule: trusted IPs',
    'app.security.policies.defaults.presets.trust.content': 'IPs skip all stages',
  }
  return table[key] ?? key
}

test('预置文案：按 name_key 查词条；无键行显示后端原文', () => {
  assert.equal(
    defaultPresetLabel('default_preset.trust', 'name', fakeT, '信任名单'),
    'Trusted list',
  )
  assert.equal(
    defaultPresetLabel('default_preset.trust', 'desc', fakeT, '[默认规则] …'),
    'Default rule: trusted IPs',
  )
  // 无 name_key（用户自建/旧后端未下发）= 原文直出，这是数据不是预置文案
  assert.equal(defaultPresetLabel(undefined, 'name', fakeT, '用户自建名单'), '用户自建名单')
  assert.equal(defaultPresetLabel('', 'name', fakeT, '用户自建名单'), '用户自建名单')
})

test('预置文案：行对象按字段取键，三个字段共用同一 name_key', () => {
  const row = { name: '信任名单', name_key: 'default_preset.trust', desc: '[默认规则] …', content: '原内容' }
  assert.equal(defaultPresetRowLabel(row, 'name', fakeT), 'Trusted list')
  assert.equal(defaultPresetRowLabel(row, 'desc', fakeT), 'Default rule: trusted IPs')
  assert.equal(defaultPresetRowLabel(row, 'content', fakeT), 'IPs skip all stages')
})

test('未知码 fail-visible：格式不合规或缺词条 → 原样显示码并告警，不回落中文', () => {
  let badFormat = ''
  const warnedFormat = captureWarnings(() => {
    badFormat = defaultPresetLabel('trust_without_prefix', 'name', fakeT, '信任名单')
  })
  assert.equal(badFormat, 'trust_without_prefix')
  assert.equal(warnedFormat.length, 1)
  assert.match(warnedFormat[0], /name_key 不是稳定码/)

  let missing = ''
  const warnedMissing = captureWarnings(() => {
    missing = defaultPresetLabel('default_preset.notRegistered', 'name', fakeT, '信任名单')
  })
  assert.equal(missing, 'default_preset.notRegistered', '缺词条时显示码本身（界面暴露缺键，便于定位）')
  assert.equal(warnedMissing.length, 1)
  assert.match(warnedMissing[0], /预置稳定码缺少词条/)
})

test('系统名单引用：目录 system_lists 的 name→name_key 映射；查不到回落后端原文', () => {
  const systemLists = [{ name: '自动封禁名单', name_key: 'default_preset.autobanLink' }]
  const t = (key: string): string =>
    key === 'app.security.policies.defaults.presets.autobanLink.name' ? 'Auto-ban enforcement' : key
  assert.equal(defaultPresetSystemListLabel('自动封禁名单', systemLists, t), 'Auto-ban enforcement')
  assert.equal(defaultPresetSystemListLabel('用户自建名单', systemLists, t), '用户自建名单')
  assert.equal(defaultPresetSystemListLabel('自动封禁名单', undefined, t), '自动封禁名单')
})

test('弹框渲染路径：名称/描述/内容/系统引用一律走键化函数，不直出后端中文字段', () => {
  const dialog = section(POLICIES, 'v-model="defaultsVisible"', '</el-dialog>')
  // 直出后端中文的四种写法必须消失（row.desc 的工具提示也算展示面）
  assert.doesNotMatch(dialog, /\{\{\s*row\.name\s*\}\}/, '名称必须经 defaultPresetRowLabel 键化渲染')
  assert.doesNotMatch(dialog, /\{\{\s*row\.desc\s*\}\}/, '用途必须经 defaultPresetRowLabel 键化渲染')
  assert.doesNotMatch(dialog, /\{\{\s*row\.content\s*\}\}/, '策略内容必须经 defaultPresetRowLabel 键化渲染')
  assert.doesNotMatch(dialog, /:title="row\.desc"/, '用途工具提示同样不得直出中文')
  assert.doesNotMatch(dialog, /\{\{\s*r\s*\}\}/, '系统名单引用必须经 defaultPresetSystemListLabel 渲染')
  // 键化路径在位
  assert.match(dialog, /\{\{ defaultPresetRowLabel\(row, 'name', t\) \}\}/)
  assert.match(dialog, /:title="defaultPresetRowLabel\(row, 'desc', t\)"/)
  assert.match(dialog, /\{\{ defaultPresetRowLabel\(row, 'content', t\) \}\}/)
  assert.match(dialog, /\{\{ defaultPresetSystemListLabel\(r, defaultsCatalog\?\.system_lists, t\) \}\}/)
  // 失败项点名同样按语言渲染
  assert.match(dialog, /\{\{ defaultPresetRowLabel\(n, 'name', t\) \}\}/)
})

test('目录行视图模型带回 name_key（单源=models.DefaultCatalogPresetIdentities）', () => {
  const sections = member(POLICIES, 'const defaultsSections = computed')
  assert.match(sections, /name_key: l\.name_key/, '地址列表行必须带回 name_key')
  assert.match(sections, /name_key: pol\.name_key/, '策略行必须带回 name_key')
  const refName = member(POLICIES, 'const refName = ')
  assert.match(refName, /defaultPresetRowLabel\(/, '用户列表引用同样按 name_key 渲染')
})

test('后端目录与结果项类型声明 name_key（只下发字段，缺失时按原文渲染）', () => {
  assert.match(POLICIES, /interface DefaultCatalogList \{[^}]*name_key\?: string/)
  assert.match(POLICIES, /interface DefaultCatalogPolicy \{[^}]*name_key\?: string/)
  assert.match(POLICIES, /interface DefaultCatalog \{ lists: DefaultCatalogList\[\]; policies: DefaultCatalogPolicy\[\]; system_lists\?: DefaultCatalogSystemList\[\] \}/)
  assert.match(POLICIES, /interface DefaultApplyItem \{[^}]*name_key\?: string/)
})

test('英文预置词条不含旧叫法（address list / ACL / spike / forwarding rule）', () => {
  // zh 侧的名称/用途是库存母本（含库名「地址列表」与策略内容「突刺」），
  // 由 securityObservability 的叫法统一门剔除该子树；英文侧是翻译文案，
  // 旧叫法仍须拦住——这里单独扫 presets 子树。
  const enPresets = section(code('src/locales/en/security.ts'), '"presets": {', '\n    "stageName"')
  assert.doesNotMatch(enPresets, /(?<!crawler )address lists?\b/i, 'en 不得出现 address list')
  assert.doesNotMatch(enPresets, /\bACL\b/, 'en 不得出现 ACL')
  assert.doesNotMatch(enPresets, /\bspikes?\b/i, 'en 不得出现 spike')
  assert.doesNotMatch(enPresets, /forwarding rules?/i, 'en 不得出现 forwarding rule')
})

// ── 第二轮覆盖面（2026-11-26 裁定）：apply 之后的列表/详情/绑定/选择器面 ──
//
// 预置内容的 name_key 现在随策略列表/详情、IP 名单列表/详情、绑定链、策略引用
// 面一起下发；这些渲染点必须按键渲染，不得直出库内中文名。用户自建行无键 →
// 原文（这是数据，不是漏译）。

const RULES_PAGE = code('src/views/security/SecurityRules.vue')
const RULES_VIEW = code('src/views/Rules.vue')
const BINDING_EDITOR = code('src/components/SecurityBindingEditor.vue')
const STAGES = code('src/utils/securityStages.ts')

test('策略列表/详情：表格名、开关 aria、查看标题、迁移预演都按 name_key 渲染', () => {
  assert.match(POLICIES, /openDialog\(row as PolicySummary\)">\{\{ presetName\(row as PolicySummary\) \}\}/, '表格策略名必须键化')
  assert.match(POLICIES, /toggleAria', \{ name: presetName\(row as PolicySummary\) \}/, '启用开关 aria-label 同样键化')
  const title = member(POLICIES, 'const viewPolicyTitle = computed')
  assert.match(title, /presetName\(viewPolicyDetail\.value\)/)
  assert.match(title, /presetName\(viewPolicyRow\.value\)/)
  assert.match(POLICIES, /:title="viewPolicyTitle"/, '查看弹框标题消费 computed（不再直出 detail.name）')
  assert.match(POLICIES, /migrate\.subtitle', \{ name: migratePolicy \? presetName\(migratePolicy\) : '' \}/)
  assert.match(POLICIES, /childWithType', \{ name: presetName\(migratePolicy\)/)
})

test('策略页选择器/冲突提示/绑定链：名单名与对端策略名都按键渲染', () => {
  // IP 名单选择器：自定义三组直连；内置一组经 builtinListOptionLabel（非 Lazy 行走
  // presetName，Lazy 两级走专用显示键），四处都不得直出名单名。
  assert.equal((`${POLICIES}\n${EXCLUSION_EDITOR}`.match(/name: (?:presetName|listLabel)\(l(?:ist)?\), count: l(?:ist)?\.entry_count/g) ?? []).length, 3)
  assert.doesNotMatch(POLICIES, /name: l\.name, count: l\.entry_count/, '选择器不得直出名单名')
  assert.match(POLICIES, /:label="builtinListOptionLabel\(l\)"/)
  const builtinLabel = section(POLICIES, 'const builtinListOptionLabel = (row: IPListRefOption): string =>', 'const fetchLazyAddressAvailability')
  assert.match(builtinLabel, /name: presetName\(row\), count: row\.entry_count/)
  assert.match(builtinLabel, /t\(LAZY_ADDRESS_OPTION_KEYS\[row\.name_key as keyof typeof LAZY_ADDRESS_OPTION_KEYS\]\)/)
  assert.doesNotMatch(builtinLabel, /name: row\.name\b/, '内置分组不得直出名单名')
  // 冲突提示里的引用名单
  assert.match(POLICIES, /name: list \? presetName\(list\) : `#\$\{id\}`/)
  // 绑定链与对端策略在构造处本地化（name 是纯展示字段，身份走 policyId）
  assert.match(POLICIES, /byId\.set\(b\.policy_id, \{ policyId: b\.policy_id, name: presetName\(b\), name_key: b\.name_key/)
  assert.match(POLICIES, /return \{ id: p\.id, name: presetName\(p\), mode: p\.mode/)
  assert.doesNotMatch(POLICIES, /name: b\.name, enabled: b\.enabled/, '绑定链不得直出策略名')
  // 绑定规则弹框（策略侧）副标题
  assert.match(POLICIES, /:policy-name="bindRulesPolicy \? presetName\(bindRulesPolicy\) : ''"/)
  // 搜索：英文名也能命中
  assert.match(POLICIES, /presetName\(p\)\.toLowerCase\(\)\.includes\(query\)/)
})

test('IP 名单页：表格名/引用策略/删除确认按键渲染，编辑框保留库内原文（改名=数据变更）', () => {
  const ipTab = section(RULES_PAGE, 'v-show="activeTab === \'ip-lists\'"', 'ipListPage = 1" />')
  assert.match(ipTab, /openIpListDialog\(row as IPListRow\)">\{\{ presetName\(row as IPListRow\) \}\}/, '名单表格名必须键化')
  assert.doesNotMatch(ipTab, /\{\{ row\.name \}\}/, 'IP 名单页不得直出名单名')
  assert.equal((ipTab.match(/\{\{ presetName\(p\) \}\}/g) ?? []).length, 1, 'IP 名单页的引用策略 tooltip 键化')
  assert.equal((RULES_PAGE.match(/\{\{ presetName\(p\) \}\}/g) ?? []).length, 2, '两处引用策略 tooltip（自定义规则表 + IP 名单表）都键化')
  assert.match(RULES_PAGE, /ipListDeleteConfirm', \{ name: presetName\(row\) \}/, '删除确认里的名单名键化')
  // 编辑弹框的表单值仍是库内名字：预置名单无身份锁，改英文名会真的改名（apply 按名复用）
  assert.match(RULES_PAGE, /ipListForm\.value = \{ name: row\.name, description: row\.description/)
})

test('规则页绑定链阶段组名：按 name_key 渲染（tooltip 同源）', () => {
  assert.match(RULES_VIEW, /:title="defaultPresetRowLabel\(group, 'name', t\)">\{\{ defaultPresetRowLabel\(group, 'name', t\) \}\}/)
  assert.match(RULES_VIEW, /import \{ defaultPresetRowLabel \} from '@\/utils\/defaultPresets'/)
})

test('绑定编辑器：策略下拉/混合标签/绑定链徽标/空名单确认都按键渲染', () => {
  assert.match(BINDING_EDITOR, /:label="defaultPresetRowLabel\(policy, 'name', t\)"/)
  assert.match(BINDING_EDITOR, /<span>\{\{ defaultPresetRowLabel\(policy, 'name', t\) \}\}<\/span>/)
  assert.match(BINDING_EDITOR, /\{\{ defaultPresetRowLabel\(policy, 'name', t\) \}\}(?=<\/StatusTag>)/)
  assert.match(BINDING_EDITOR, /\{\{ defaultPresetRowLabel\(binding, 'name', t\) \}\}<\/StatusTag>/)
  assert.match(BINDING_EDITOR, /emptyAllowSelected\.value\.map\(\(policy\) => defaultPresetRowLabel\(policy, 'name', t\)\)/)
})

test('阶段投影携带 name_key（绑定链名字随绑定行下发，阶段明细名单来源同样键化）', () => {
  assert.match(STAGES, /name_key: binding\.name_key/, 'buildStageModel 必须把绑定行的 name_key 带进阶段组')
  assert.match(STAGES, /defaultPresetRowLabel\(\{ name: list\.name \?\? '', name_key: list\.name_key \}, 'name', t\)/, '阶段明细的名单来源标注按键渲染')
})

test('策略删除/启用确认框里的策略名同样键化（纯展示面）', () => {
  assert.match(POLICIES, /deleteConfirm', \{ name: presetName\(row\) \}/)
  assert.match(POLICIES, /toggleConfirm', \{ action, name: presetName\(row\) \}/)
})
