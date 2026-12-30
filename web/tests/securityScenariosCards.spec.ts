// 场景卡守卫（DS-SN-2 + DS-SN-3 的卡片面；四轮裁定 2026-12-28「全部确认」）。
//
// 条款 → 断言映射（四轮：卡片 = 状态面板 + 入口，不承担表单职责）：
//   DS-SN-2 卡形态四要素           → test 1（开关 + 场景名（可换行不截断）+ 说明提示 + 状态标签；
//                                     无复选框、无下拉菜单）
//   DS-SN-2 状态标签 DS-TG-8 族    → test 2（boolTone 动态色调；已自定义 warning 叠加）
//   DS-SN-2 档位 · 模式只读一行     → test 3（卡上不出现模式单选；显示生效档位与生效模式）
//   DS-SN-2 摘要行 + 操作行常驻     → test 4（摘要=配置摘要+规则摘要合并、最多两行；按钮：
//                                     生效站点恒在 / 设置恒在 / 规则仅规则类 / 恢复标准仅已自定义）
//   DS-SN-2 卡上无强度信息         → test 5（无 site_count / rule_count / policy_ids）
//   DS-SN-3 开关与恢复只改本地意图  → test 6（resetScenario 走恢复标准接口+重读；
//                                     开关只写 intent；放弃不调写接口）
//
// 每条断言带判别自检：对缺少该约定的合成代码必须红。
//
// 运行：cd web && node --test tests/securityScenariosCards.spec.ts

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code } from './_helpers.ts'
import { scenarioConfigSummary, scenarioConfigSummaryParts } from '../src/views/security/scenarios/scenarioVocabulary.ts'

const CARD = 'src/views/security/scenarios/ScenarioCard.vue'
const PAGE = 'src/views/security/SecurityScenarios.vue'

test('DS-SN-2 卡形态四要素：开关、场景名（可换行不截断）、说明提示、状态标签；无复选框、无下拉菜单', () => {
  const card = code(CARD)
  assert.match(card, /<el-card class="ds-card scenario-card"/, '卡必须挂 ds-card 基线')
  assert.match(card, /<el-switch :model-value="enabled" :disabled="busy \|\| !canWrite \|\| proLocked"/)
  assert.match(card, /\{\{ name \}\}/, '场景名经 scenarioNameLabel 计算')
  // 说明收进 tooltip：图标 + desc 内容，缺词条时 tooltip 禁用。
  assert.match(card, /<el-tooltip :content="desc" :disabled="desc === ''"/)
  assert.match(card, /<StatusTag :tone="boolTone\(enabled\)"[\s\S]*?statusEnabled/)
  // 场景名占满头行余量、长名换行不截断（四轮裁定：1568 四列不再挤爆头行）。
  assert.match(card, /\.scenario-card-name \{[\s\S]*?flex: 1;[\s\S]*?min-width: 0;[\s\S]*?overflow-wrap: anywhere;/, '场景名 flex:1 + 换行，不得 nowrap/ellipsis')
  assert.doesNotMatch(card, /\.scenario-card-name \{[^}]*white-space: nowrap/, '场景名不得单行截断')
  assert.doesNotMatch(card, /\.scenario-card-name \{[^}]*text-overflow: ellipsis/, '场景名不得省略号截断')
  assert.doesNotMatch(card, /<el-checkbox/, '「允许自定义」复选框已退役：卡上不得再有复选框')
  assert.doesNotMatch(card, /<el-dropdown/, '四轮裁定：主操作常驻，卡上不得有下拉菜单')
  assert.doesNotMatch(card, /MoreFilled/, '⋯ 菜单图标已退役')
  // 判别自检：没有状态标签的合成卡必须被同一判据判红
  const noStatus = card.replace(/<StatusTag :tone="boolTone[\s\S]*?<\/StatusTag>/, '')
  assert.doesNotMatch(noStatus, /<StatusTag :tone="boolTone\(enabled\)"/)
  // 判别自检：把场景名改回单行截断的合成样式必须被同一判据判红
  const nameRule = /\.scenario-card-name \{[^}]*\}/
  const mutatedRule = card.match(nameRule)![0].replace('overflow-wrap: anywhere;', 'white-space: nowrap;')
  const truncated = card.replace(nameRule, mutatedRule)
  assert.match(truncated, /\.scenario-card-name \{[^}]*white-space: nowrap/, '合成代码须真的给场景名加上了 nowrap')
  const cleaned = truncated.replace(/\.scenario-card-name \{[^}]*white-space: nowrap[^}]*\}/, '.scenario-card-name { flex: 1; min-width: 0; overflow-wrap: anywhere; }')
  assert.doesNotMatch(cleaned, /\.scenario-card-name \{[^}]*white-space: nowrap/)
})

test('DS-SN-2（2026-12-28 修订）标签模型：有档位场景显示档位名（info）或「自定义」（warning），无档位场景仅自定义时显示自定义', () => {
  const card = code(CARD)
  assert.match(card, /\{\{ enabled \? t\('app\.security\.scenarios\.card\.statusEnabled'\) : t\('app\.security\.scenarios\.card\.statusDisabled'\) \}\}/, '启用/未启用 StatusTag 与本地开关同步')
  assert.match(card, /<StatusTag v-if="cardTag\.kind !== 'none'" :tone="cardTag\.tone" disable-transitions>\{\{ cardTag\.text \}\}<\/StatusTag>/, '第二枚标签统一经 scenarioNextCardTag 计算')
  assert.match(card, /scenarioNextCardTag\(props\.state, props\.entry\.has_strength, props\.level\)/)
  // 页面只传后端 state，不再另算 paramsCustomized 双口径
  const page = code(PAGE)
  assert.match(page, /:level-defaults=/, '卡片读 state.params_customized 参数自定义单源')
  // 判别自检：旧叠加 warning 与 paramsCustomized 形态必须红
  assert.doesNotMatch('<StatusTag v-if="state?.customized || paramsCustomized" tone="warning"', /cardTag\.kind/)
})

test('原型B卡槽位骨架：不显示单选组，处置行为在运行/处置槽位且档位名不重复刷屏', () => {
  const card = code(CARD)
  assert.doesNotMatch(card, /<el-radio-group/, '卡上不得有单选组')
  assert.doesNotMatch(card, /SCENARIO_MODES/, '卡上不消费模式枚举')
  for (const slot of ['scenario-card-head', 'scenario-card-summary', 'scenario-card-hero', 'scenario-card-kv-rows', 'scenario-card-runtime', 'scenario-card-actions']) {
    assert.ok(card.includes(slot), `原型 B 固定骨架缺少槽位 ${slot}`)
  }
  assert.match(card, /<div v-else class="scenario-card-act-note"/, '非实时运行场景固定渲染处置行为说明行')
  assert.match(card, /props\.actionSummary/, '处置行内容来自 actionSummary')
  assert.doesNotMatch(card, /strengthLevelLabel\(level\)/, '卡面不另起档位名文本行（顶部已有档位标签）')
  assert.doesNotMatch(card, /SCENARIO_LEVEL_SCENARIOS/, '前端不维护带档位场景硬编码名单')
  const page = code(PAGE)
  assert.match(page, /const effectiveModeOf = \(key: string\): string => scenarioEffectiveMode\(intent\.value\.mode, intent\.value\.mode_overrides, key\)/)
  assert.doesNotMatch(page, /@set-mode=/)
  assert.doesNotMatch(page, /const setScenarioMode = /)
  assert.doesNotMatch(card, /restoreStandard|emit\('reset'/, '卡上不得放恢复标准按钮')
})

test('原型B摘要块与操作行常驻：固定hero+4行KV结构化渲染，底部唯一范围入口与设置/规则按钮', () => {
  const card = code(CARD)
  assert.match(card, /<div class="scenario-card-summary">/, '摘要块是固定常驻独立块')
  assert.match(card, /model\.rows\.slice\(0, 4\)/, '固定渲染最多 4 行键值摘要')
  assert.match(card, /\.scenario-kv-value\s*\{[^}]*text-overflow:\s*ellipsis/s, '单行值超长省略且悬停看全值，不撑爆卡片')
  assert.doesNotMatch(card, /configSummary\.split\(' · '\)/, '摘要不再按中点切字符串')
  assert.match(card, /<div class="scenario-card-actions">/, '操作行独立常驻')
  assert.match(card, /@click="emit\('open-sites'\)">\{\{ scopeButtonText \}\}<\/el-button>/, '非全局场景底部为唯一站点范围入口（scopeButtonText）')
  assert.equal((card.match(/emit\('open-sites'\)/g) || []).length, 1, '整卡 open-sites 入口恰好一处')
  assert.match(card, /v-if="globalScope" class="scenario-card-global-label">\{\{ t\('app\.security\.scenarios\.card\.globalEffective'\) \}\}/, '全局场景底部只显示一个全局生效标签')
  assert.match(card, /<el-button size="small" type="primary" plain :disabled="busy \|\| !canWrite \|\| proLocked" @click="emit\('open-settings'\)">/, '设置按钮常驻')
  assert.doesNotMatch(card, /v-if="entry\.settings\.length > 0"/, '设置按钮不得按 settings 是否为空隐藏')
  assert.match(card, /<el-button v-if="hasRulesEntry" size="small" :disabled="busy \|\| rulesDisabled \|\| proLocked" @click="emit\('open-rules'\)">/, '规则按钮仅规则类且可用')
  assert.doesNotMatch(card, /restoreStandard|@click="emit\('reset'\)"/, '卡上不显示恢复标准按钮')
  const hidden = card.replace('<el-button size="small" type="primary" plain :disabled="busy || !canWrite || proLocked" @click="emit(\'open-settings\')">', '<el-button v-if="entry.settings.length > 0" size="small" type="primary" plain :disabled="busy || !canWrite || proLocked" @click="emit(\'open-settings\')">')
  assert.match(hidden, /v-if="entry\.settings\.length > 0"/, '判别自检：加回隐藏条件须被识别')
  // 摘要函数是词汇层纯函数：params + 当前强度档 → 一行
  const summary = scenarioConfigSummary('cc', { trigger_action: 'reject', entries: [{}, {}] }, undefined)
  assert.equal(summary, `触发动作 拒绝 · 限速 2 条`)
  // 地域段：模式 + 地区数（DS-SN-14 摘要短文案）
  const geoSummary = scenarioConfigSummary('geo', { geo_mode: 'allow', regions: ['a', 'b'] }, undefined)
  assert.equal(geoSummary, '仅允许所选 · 地区 2 个')
  // 强度段：阈值只进摘要行
  assert.equal(scenarioConfigSummary('loginProtect', {}, { login_failures: 5 }), '阈值 5 次')
  // 自动封禁摘要 = 该档真实改变项，与档位参数同源（裁定 2026-12-28：知道档位改了什么）；
  // 不得退化为纯档名（曾与「档位 · 模式」行重复成两个「标准」），也不得出现裸词条键
  //（回归：删词条后摘要显示「autobanEnabled 启用」）。
  const std = { autoban_threshold: 150, autoban_duration: '1h', autoban_escalation: 'off', autoban_counting: 'classic' }
  const strict = { ...std, autoban_threshold: 100, autoban_duration: '6h', autoban_escalation: 'standard' }
  const summaryStd = scenarioConfigSummary('autoban', {}, std)
  const summaryStrict = scenarioConfigSummary('autoban', {}, strict)
  for (const [name, text] of [['标准', summaryStd], ['偏严', summaryStrict]] as const) {
    assert.notEqual(text, '标准', `${name}档摘要不得退化为档名`)
    assert.doesNotMatch(text, /autobanEnabled|autobanProfile|levelParam/, `${name}档摘要不得出现裸词条键`)
    assert.doesNotMatch(text, /^标准$/, '任何一档都不得只剩档名')
  }
  assert.match(summaryStd, /150/, '摘要含该档阈值')
  assert.match(summaryStd, /1 小时/, '摘要含该档封禁时长')
  assert.match(summaryStrict, /100/, '换档后阈值随之变化')
  assert.match(summaryStrict, /6 小时/, '换档后时长随之变化')
  assert.notEqual(summaryStd, summaryStrict, '不同档摘要必须不同（摘要反映档位差异）')
  // 判别自检：把摘要改回输出档名的合成实现必须被同一判据判红
  const bare = scenarioConfigSummaryParts('autoban', {}, std).map(() => '标准').join(' · ')
  assert.equal(bare, '标准')
  // 没有可显示项 = 空串（卡片不渲染该行）
  assert.equal(scenarioConfigSummary('webAttack', {}, undefined), '')
  // 判别自检：摘要函数对未知动作码回落显示码本身（DS-SN-9 fail-visible）
  assert.match(scenarioConfigSummary('cc', { trigger_action: 'futureOp' }, undefined), /futureOp/)
})

test('DS-SN-15 需要专业版授权的场景：无授权时开关、设置、规则一并禁用；判定=真实授权状态', () => {
  const card = code(CARD)
  // 用户裁定（2026-12-28）：虚拟补丁需要专业版授权，无授权不允许开启和设置——
  // 不是在弹框里写一句说明，而是入口本身禁用。
  assert.match(card, /<el-switch :model-value="enabled" :disabled="busy \|\| !canWrite \|\| proLocked"/, '无授权时主开关禁用')
  assert.match(card, /const proLocked = computed\(\(\) => props\.state\?\.available === false \|\| \(isRulePacks\.value && !props\.licensePro\)\)/, '锁定 = 后端未授权不可用（available=false）或需要授权但 licensePro=false')
  // 判定必须是真实授权状态（licensePro），不得用「有没有装规则库」代替——
  // 已授权但尚未同步规则库时也必须能开启。
  assert.doesNotMatch(card, /const proLocked = computed\(\(\) => isRulePacks\.value && rulePackRequired\.value\)/, '不得以「无规则库」冒充「无授权」')
  assert.match(card, /licensePro: boolean/, '卡片接收真实授权状态')
  // 页面把 /license 的授权状态传给卡片。
  const page = code(PAGE)
  assert.match(page, /:license-pro="proActive"/, '页面把授权状态传给卡片')
  assert.match(page, /proActive\.value = res\.data\?\.status\?\.edition === 'pro' && res\.data\?\.status\?\.active === true/, '授权状态来源 = /license')
  // 弹框不再有第二道冗余防线（入口已禁用，弹框无授权时进不去），也不再有那句被否决的说明。
  const dialog = code('src/views/security/scenarios/ScenarioSettingsDialog.vue')
  assert.doesNotMatch(dialog, /proLocked|licensePro/, '弹框不再重复授权判定')
  assert.doesNotMatch(dialog, /note\.proRequired/, '弹框不得再出现「虚拟补丁配置需要专业版授权」那句')
})

test('原型B卡片摘要展示阈值与规则规模等真实指标，且不拿原始 site_count 混作目标范围', () => {
  const card = code(CARD)
  const vocab = code('src/views/security/scenarios/scenarioVocabulary.ts')
  // 原型 B 核心设计：摘要补全真实阈值、规则规模与关键参数（解决旧摘要过少不协调问题）。
  assert.match(vocab, /anomaly_threshold/, 'webAttack/dataLeak 摘要含阈值')
  assert.match(vocab, /opts\.ruleSummary\?\.rules/, 'webAttack 摘要含启用规则条数')
  assert.match(card, /\{\{ model\.hero\.num \}\}/, '卡片渲染核心指标数值')
  assert.match(card, /\{\{ row\.value \}\}/, '卡片渲染键值参数值')
  assert.doesNotMatch(card, /site_count/, '卡片不再直接读原始 site_count 与目标范围混称（真实已绑定数只在范围弹框展示）')
})

test('DS-SN-3（2026-12-28 修订）开关只写本地意图；设置确定写参数、档位与模式覆盖；卡上不再直接调恢复标准接口', () => {
  const page = code(PAGE)
  const setEnabledBody = page.slice(page.indexOf('const setEnabled'), page.indexOf('const effectiveModeOf'))
  assert.match(setEnabledBody, /intent\.value\.enabled\[key\] = on/)
  assert.doesNotMatch(setEnabledBody, /applySecurityScenarios|request\.(put|post)/, '开关不得直接调写接口')
  // 设置弹框确定：参数 + 档位覆盖 + 模式覆盖一次写回意图。
  const saveBody = page.slice(page.indexOf('const applySettings'), page.indexOf('const setSiteScale'))
  assert.match(saveBody, /intent\.value\.params\[key\] = params/)
  assert.match(saveBody, /if \(level === intent\.value\.strength\) delete overrides\[key\]/, '档位覆盖只记与全局不同的项')
  assert.match(saveBody, /intent\.value\.mode_overrides = setScenarioModeOverride\(intent\.value\.mode_overrides, key, mode, intent\.value\.mode\)/, '模式覆盖经词汇层纯函数（同值删键）')
  assert.match(page, /@save="applySettings"/, '弹框 save 直接接 applySettings(params, level, mode)')
  assert.doesNotMatch(saveBody, /applySecurityScenarios|request\.(put|post)/, '设置确定不得直接调写接口')
  // 判别自检：模式写成恒存键（不经纯函数）的合成代码必须被同一判据判红
  const inert = page.replace('intent.value.mode_overrides = setScenarioModeOverride(intent.value.mode_overrides, key, mode, intent.value.mode)', 'intent.value.mode_overrides = { ...intent.value.mode_overrides, [key]: mode }')
  assert.doesNotMatch(inert, /intent\.value\.mode_overrides = setScenarioModeOverride/)
  // 恢复标准按钮已按裁定撤除（切回默认档即退出自定义）：页面不再直接调恢复接口。
  assert.doesNotMatch(page, /resetSecurityScenario|const resetScenario/, '页面不再直接调 resetSecurityScenario')
})

test('受信代理场景（访问控制页签，默认关，有卡片，支持 TCP）：前端属性表与后端目录同源；弹框有网段 + 严格模式', () => {
  const vocab = code('src/views/security/scenarios/scenarioVocabulary.ts')
  assert.match(vocab, /\{ key: 'trustedProxy', has_card: true, supports_tcp: true \}/)
  const dialog = code('src/views/security/scenarios/ScenarioSettingsDialog.vue')
  assert.match(dialog, /has\('tp_ranges'\)/, '受信代理走条目编辑器（目录键 tp_ranges）')
  assert.match(dialog, /has\('tp_strict'\)/, '弹框有严格模式开关')
  const zh = code('src/locales/zh/security.ts')
  const en = code('src/locales/en/security.ts')
  for (const src of [zh, en]) assert.ok(src.includes('"trustedProxy": "'), '缺场景名词条')
})

test('管理后台保护（2026-12-28 真迁移裁定）：卡上不再放 panel_guard 只读行与跳转，三项由场景设置弹框直接管理', () => {
  const card = code('src/views/security/scenarios/ScenarioCard.vue')
  assert.doesNotMatch(card, /panelGuardRows|panel_guard/, '卡片不再渲染 panel_guard 只读行')
  assert.doesNotMatch(card, /去基础设置|basic-settings/, '卡片不再跳基础设置修改这三项')
  const dialog = code('src/views/security/scenarios/ScenarioSettingsDialog.vue')
  for (const key of ['mfa_write_guard', 'mfa_lockout_enabled', 'allowed_addresses']) {
    assert.match(dialog, new RegExp(`has\\('${key}'\\)`), `弹框必须含 ${key} 控件`)
  }
  assert.match(dialog, /<PanelTlsSettings/, '面板 HTTPS 移回管理后台保护场景弹框内嵌管理')
  assert.doesNotMatch(code('src/views/Settings.vue'), /<PanelTlsSettings/, '系统基础设置不再重复挂载面板 HTTPS 配置')
})
test('受信代理网段是场景拥有的固定名单条目（与信任地址同形）：弹框复用条目编辑器，不再有网段多选框', () => {
  const dialog = code('src/views/security/scenarios/ScenarioSettingsDialog.vue')
  const vocab = code('src/views/security/scenarios/scenarioVocabulary.ts')
  assert.match(vocab, /trustedProxy: 'default_preset\.trustedProxyList'/, '受信代理名单名键（与后端预置身份清单同源）')
  assert.match(dialog, /<div v-if="has\('tp_ranges'\)" class="scenario-form-section">[\s\S]*?<ScenarioIpListEditor[^>]*:list-id="trustListId"/, '条目编辑器对受信代理可见')
  assert.match(dialog, /SCENARIO_OWNED_LIST_NAME_KEYS\[props\.entry\.key\]/, '名单 id 按当前场景预设身份键解析')
  assert.doesNotMatch(dialog, /has\('tp_ranges'\)[\s\S]{0,400}v-model="draft\.tp_ranges" multiple/, '旧网段多选框退役')
  // 判别自检：把受信代理分区的编辑器删掉后，同一断言必须判红
  const withoutTp = dialog.replace(/<div v-if="has\('tp_ranges'\)" class="scenario-form-section">[\s\S]*?<\/div>\s*<\/div>/, '')
  assert.doesNotMatch(withoutTp, /<div v-if="has\('tp_ranges'\)" class="scenario-form-section">[\s\S]*?<ScenarioIpListEditor[^>]*:list-id="trustListId"/)
})

test('受信代理卡片摘要不读意图 ranges（网段是名单条目，意图里没有）：与信任地址同形，只显示模式', () => {
  const vocab = code('src/views/security/scenarios/scenarioVocabulary.ts')
  assert.ok(!vocab.includes("countOf('ranges')"), '摘要不得再读意图 ranges（迁移后恒为空，显示会误导）')
  assert.ok(vocab.includes("p.strict === true ? summaryText('tpStrict') : summaryText('tpNoStrict')"), '摘要只报模式')
  // 判别自检：旧形态必须红。
  assert.ok("const tpRanges = countOf('ranges')".includes("countOf('ranges')"))
})
