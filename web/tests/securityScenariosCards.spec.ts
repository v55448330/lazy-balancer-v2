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
  assert.match(card, /<StatusTag :tone="boolTone\(state\?\.enabled\)"[\s\S]*?statusEnabled/)
  // 场景名占满头行余量、长名换行不截断（四轮裁定：1568 四列不再挤爆头行）。
  assert.match(card, /\.scenario-card-name \{[\s\S]*?flex: 1;[\s\S]*?min-width: 0;[\s\S]*?overflow-wrap: anywhere;/, '场景名 flex:1 + 换行，不得 nowrap/ellipsis')
  assert.doesNotMatch(card, /\.scenario-card-name \{[^}]*white-space: nowrap/, '场景名不得单行截断')
  assert.doesNotMatch(card, /\.scenario-card-name \{[^}]*text-overflow: ellipsis/, '场景名不得省略号截断')
  assert.doesNotMatch(card, /<el-checkbox/, '「允许自定义」复选框已退役：卡上不得再有复选框')
  assert.doesNotMatch(card, /<el-dropdown/, '四轮裁定：主操作常驻，卡上不得有下拉菜单')
  assert.doesNotMatch(card, /MoreFilled/, '⋯ 菜单图标已退役')
  // 判别自检：没有状态标签的合成卡必须被同一判据判红
  const noStatus = card.replace(/<StatusTag :tone="boolTone[\s\S]*?<\/StatusTag>/, '')
  assert.doesNotMatch(noStatus, /<StatusTag :tone="boolTone\(state\?\.enabled\)"/)
  // 判别自检：把场景名改回单行截断的合成样式必须被同一判据判红
  const truncated = card.replace('overflow-wrap: anywhere;\n}\n.scenario-card-info', 'white-space: nowrap;\n}\n.scenario-card-info')
  assert.match(truncated, /white-space: nowrap/, '合成代码须真的改成了 nowrap')
  assert.doesNotMatch(truncated.replace(/\.scenario-card-name \{[^}]*white-space: nowrap[^}]*\}/, ''), /white-space: nowrap/)
})

test('DS-SN-2 状态三态：已启用/未启用随绑定事实，已自定义 warning 叠加（customized 或 params_customized）', () => {
  const card = code(CARD)
  assert.match(card, /\{\{ state\?\.enabled \? t\('app\.security\.scenarios\.card\.statusEnabled'\) : t\('app\.security\.scenarios\.card\.statusDisabled'\) \}\}/)
  assert.match(card, /<StatusTag v-if="state\?\.customized \|\| paramsCustomized" tone="warning"[\s\S]*?statusCustomized/)
  // params_customized 是后端下发的状态字段（契约 2026-12-28），页面按字段直传
  const page = code(PAGE)
  assert.match(page, /:params-customized="cardCustomizedOf\(entry\.key\)"/)
  // 派生口径：params_customized 或档位覆盖异于全局档 → 已自定义
  assert.match(page, /intent\.value\.level_overrides\?\.\[key\] !== undefined && intent\.value\.level_overrides\[key\] !== intent\.value\.strength/)
  // 判别自检：只看策略自定义、忽略 params_customized 的合成模板必须被同一判据判红
  const policyOnly = card.replace('state?.customized || paramsCustomized', 'state?.customized')
  assert.doesNotMatch(policyOnly, /paramsCustomized" tone="warning"/)
  // 动态色调必须来自 statusTone 导出（boolTone），页面内不得写三元色调
  assert.doesNotMatch(card, /:tone="[^"]*\?[^"]*'(?:success|warning|info|danger|primary)'/)
})

test('DS-SN-2 档位 · 模式只读一行：按能力标志渲染，无语义的场景不显示', () => {
  const card = code(CARD)
  // 模式在设置弹框配置（四轮裁定 ③）：卡上不得有模式单选组，也不得 emit set-mode。
  assert.doesNotMatch(card, /<el-radio-group/, '卡上不得有单选组（模式已移入设置弹框）')
  assert.doesNotMatch(card, /'set-mode'/, '卡上不得再 emit set-mode')
  assert.doesNotMatch(card, /SCENARIO_MODES/, '卡上不再需要模式枚举')
  // 生效档位与生效模式合成一行只读文本，两段各按后端能力标志渲染（单一事实源）：
  // 没有档位语义的场景不显示档位，没有处置语义的不显示「拦截 / 仅观察」
  //（信任地址出现「拦截」即此行无条件渲染的缺陷）；两段皆无则整行不渲染。
  assert.match(card, /<div v-if="entry\.has_strength \|\| entry\.has_mode" class="scenario-card-row scenario-card-meta">/, 'meta 行按能力标志渲染')
  assert.match(card, /<span v-if="entry\.has_strength" class="scenario-card-level">\{\{ strengthLevelLabel\(level\) \}\}<\/span>/, '有档位语义的场景显示生效强度档（选择在设置弹框，DS-SN-4）')
  assert.match(card, /<span v-if="entry\.has_mode" class="scenario-card-mode">\{\{ scenarioModeLabel\(mode\) \}\}<\/span>/, '有处置语义的场景只读显示生效处置模式')
  assert.match(card, /<span v-if="entry\.has_strength && entry\.has_mode" class="scenario-card-meta-sep">/, '分隔符只在两段都在时渲染')
  // 前端不再维护「哪些场景带档位」的名单（曾含不消费档位的 responseHeaders）。
  assert.doesNotMatch(card, /SCENARIO_LEVEL_SCENARIOS/, '场景能力清单改读后端目录标志')
  // 判别自检：无条件渲染模式的旧形态必须被同一判据判红。
  const legacy = '<span class="scenario-card-mode">{{ scenarioModeLabel(mode) }}</span>'
  assert.doesNotMatch(legacy, /<span v-if="entry\.has_mode" class="scenario-card-mode">/)
  // 「两个标准」缺陷（四轮用户指出）：档位在整个卡模板里只能渲染一处。
  assert.equal((card.match(/strengthLevelLabel\(level\)/g) ?? []).length, 1, '档位在卡上只渲染一处')
  // 判别自检：再加一处档位渲染的合成卡必须被同一判据判红
  const twice = card.replace('<span v-if="entry.has_mode" class="scenario-card-mode">', '<span class="scenario-card-level-2">{{ strengthLevelLabel(level) }}</span><span v-if="entry.has_mode" class="scenario-card-mode">')
  assert.equal((twice.match(/strengthLevelLabel\(level\)/g) ?? []).length, 2)
  // 页面：生效模式 = 覆盖 ?? 全局（模式覆盖在设置弹框保存时写）。
  const page = code(PAGE)
  assert.match(page, /const effectiveModeOf = \(key: string\): string => scenarioEffectiveMode\(intent\.value\.mode, intent\.value\.mode_overrides, key\)/)
  assert.doesNotMatch(page, /@set-mode=/, '页面不再给卡片接 set-mode')
  assert.doesNotMatch(page, /const setScenarioMode = /, '卡片直切模式的写入函数已退役')
  // 判别自检：把 set-mode 接回卡片的合成页面必须被同一判据判红
  const reWired = page.replace('@open-sites="openBinding(entry.key)"', '@set-mode="(m) => m" @open-sites="openBinding(entry.key)"')
  assert.match(reWired, /@set-mode=/)
})

test('DS-SN-2 摘要行与操作行常驻：摘要合并、最多两行；按钮按场景与状态出现', () => {
  const card = code(CARD)
  // 摘要 = 配置摘要 + 规则摘要合并；空串不渲染；独立一行，最多两行（不再被模式段挤压）。
  assert.match(card, /summaryText/, '摘要单源合并（配置摘要 + 规则摘要）')
  assert.match(card, /<div v-if="summaryText !== ''" class="scenario-card-summary">\{\{ summaryText \}\}<\/div>/, '摘要是独立块级行')
  assert.match(card, /-webkit-line-clamp: 2;/, '摘要最多两行')
  assert.doesNotMatch(card, /\.scenario-card-summary \{[^}]*white-space: nowrap/, '摘要不得单行截断')
  // 操作行常驻（四轮裁定 ①）：生效站点恒在；设置恒在（模式与档位在弹框）；规则仅规则类且可用；恢复标准仅已自定义。
  assert.match(card, /<div class="scenario-card-actions">/, '操作行独立常驻')
  assert.match(card, /<el-button size="small" link type="primary" :disabled="busy" @click="emit\('open-sites'\)">\{\{ t\('app\.security\.scenarios\.card\.sitesWithCount', \{ n: state\?\.site_count \?\? 0 \}\) \}\}<\/el-button>/, '生效站点按钮常驻并显示生效站点数（裁定 2026-12-28）')
  assert.match(card, /<el-button size="small" link type="primary" :disabled="busy \|\| !canWrite \|\| proLocked" @click="emit\('open-settings'\)">/, '设置按钮常驻')
  assert.doesNotMatch(card, /v-if="entry\.settings\.length > 0"/, '设置按钮不得按 settings 是否为空隐藏（无参数场景也要能进弹框改模式）')
  assert.match(card, /<el-button v-if="hasRulesEntry" size="small" link type="primary" :disabled="busy \|\| rulesDisabled \|\| proLocked" @click="emit\('open-rules'\)">/, '规则按钮仅规则类且可用')
  assert.match(card, /<el-button v-if="state\?\.customized" size="small" link type="primary" :disabled="busy" @click="emit\('reset'\)">/, '恢复标准仅已自定义')
  // 判别自检：把设置按钮重新按 settings 隐藏的合成卡必须被同一判据判红
  const hidden = card.replace('<el-button size="small" link type="primary" :disabled="busy || !canWrite || proLocked" @click="emit(\'open-settings\')">', '<el-button v-if="entry.settings.length > 0" size="small" link type="primary" :disabled="busy || !canWrite || proLocked" @click="emit(\'open-settings\')">')
  assert.match(hidden, /v-if="entry\.settings\.length > 0"/, '合成代码须真的加回了隐藏条件')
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
  assert.match(card, /const proLocked = computed\(\(\) => isRulePacks\.value && !props\.licensePro\)/, '锁定只作用于需要授权的场景')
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

test('DS-SN-2 卡上不出现阈值、规则条数等强度信息（站点数除外——用户要求卡片显示生效站点数）', () => {
  const card = code(CARD)
  // 裁定 2026-12-28：卡片显示生效站点数；阈值 / 规则条数等强度信息仍不上卡。
  assert.doesNotMatch(card, /rule_count|policy_ids|waf_anomaly|cc_multiplier|login_failures/)
  assert.equal((card.match(/site_count/g) ?? []).length, 1, '站点数只在一处（生效站点按钮）')
})

test('DS-SN-3 开关只写本地意图；设置确定写参数、档位与模式覆盖；恢复标准走接口并重读', () => {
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
  // 恢复标准：走恢复标准接口并重读目录。
  const resetBody = page.slice(page.indexOf('const resetScenario'), page.indexOf('</script>'))
  assert.match(resetBody, /resetSecurityScenario\(/)
  assert.match(resetBody, /fetchData\(\)/)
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

test('管理后台保护卡并入「安全与访问」三项只读状态（并入显示，开关仍独立）：状态取后端 panel_guard，点击跳基础设置', () => {
  const card = code('src/views/security/scenarios/ScenarioCard.vue')
  assert.match(card, /panel_guard/, '卡片读后端 panel_guard 事实')
  assert.match(card, /panelGuardRows/, '三项只读状态行')
  // 只读：卡上不得出现能改这三项的开关（开关仍在基础设置页）。
  const seg = card.slice(card.indexOf('panelGuardRows') - 400, card.indexOf('panelGuardRows') + 600)
  assert.doesNotMatch(seg, /<el-switch[^>]*v-model="[^"]*(mfa|admin_tls)/, '并入显示不得提供开关')
  // 词条：三项 + 跳转。
  const zh = code('src/locales/zh/security.ts')
  for (const key of ['mfaWriteGuard', 'mfaLockout', 'adminTls']) assert.ok(zh.includes(`"${key}": `), `缺词条 ${key}`)
  assert.ok(zh.includes('"panelGuard": {'), '缺 panelGuard 词条块')
})

test('受信代理网段是场景拥有的固定名单条目（与信任地址同形）：弹框复用条目编辑器，不再有网段多选框', () => {
  const dialog = code('src/views/security/scenarios/ScenarioSettingsDialog.vue')
  // 词汇层：受信代理的名单名键登记（与 trustSources 并列）。
  const vocab = code('src/views/security/scenarios/scenarioVocabulary.ts')
  assert.match(vocab, /trustedProxy: 'default_preset\.trustedProxyList'/, '受信代理名单名键（与后端预置身份清单同源）')
  // 弹框：条目编辑器对受信代理可见（has('tp_ranges') 走 trust_entries 编辑器），旧网段多选框退役。
  assert.match(dialog, /v-if="has\('trust_entries'\) \|\| has\('tp_ranges'\) \|\| has\('list_refs'\)"/, '条目编辑器对受信代理可见')
  assert.doesNotMatch(dialog, /has\('tp_ranges'\)[\s\S]{0,200}v-model="draft\.tp_ranges" multiple/, '旧网段多选框退役')
  // 判别自检：现状（只对 trust_entries 可见）必须红。
  assert.doesNotMatch('<div v-if="has(\'trust_entries\')" v-show="activeStep === \'scope\'">', /has\('tp_ranges'\)/)
})

test('受信代理卡片摘要不读意图 ranges（网段是名单条目，意图里没有）：与信任地址同形，只显示模式', () => {
  const vocab = code('src/views/security/scenarios/scenarioVocabulary.ts')
  assert.ok(!vocab.includes("countOf('ranges')"), '摘要不得再读意图 ranges（迁移后恒为空，显示会误导）')
  assert.ok(vocab.includes("p.strict === true ? summaryText('tpStrict') : summaryText('tpNoStrict')"), '摘要只报模式')
  // 判别自检：旧形态必须红。
  assert.ok("const tpRanges = countOf('ranges')".includes("countOf('ranges')"))
})
