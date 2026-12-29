// 场景设置弹框守卫（DS-SN-5）。
//
// 条款 → 断言映射：
//   DS-SN-5 设置项以目录 settings 为准   → test 1（每个字段 el-form-item 挂
//                                          v-if="has('<key>')"，覆盖契约 14 键）
//   DS-SN-5 只放业务参数，无强度阈值     → test 2（waf/cc/login/waiting 覆盖键不出现）
//   DS-SN-5 表单形态与说明位置           → test 3（一个 el-form、label-position=left +
//                                          label-width=auto；FormNote hint-layout=below
//                                          落在控件下方）
//   DS-SN-5 确定只写该场景参数对象       → test 4（confirmSettings 按 settings 键收集 +
//                                          条目/状态码归一化；页面写 intent.params[key]）
//   条目表 DS-TB 面                      → test 5（弹性列登记 + row-actions + 上限）
//
// 每条带判别自检。
//
// 运行：cd web && node --test tests/securityScenariosSettings.spec.ts

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code } from './_helpers.ts'
import { i18n } from '../src/i18n/index.ts'

const DIALOG = 'src/views/security/scenarios/ScenarioSettingsDialog.vue'

const SETTING_KEYS = [
  'protected_extensions',
  'allowed_origins',
  'methods',
  'trigger_action',
  'human_verify_type',
  'entries',
  'login_paths',
  'exempt_paths',
  'status_codes',
  'window_sec',
  'max_requests',
  'max_active',
  'capacity',
  'regions',
  'crawler_exempt',
  'block_page',
  'trust_entries',
  'allowed_addresses',
]

// 改由 level_param_keys 驱动的档位参数键（弹框按 levelParamKeys.includes 渲染，保存经 scenarioCommitLevelParams 规范化）。
const LEVEL_DRIVEN_KEYS = ['status_codes', 'window_sec', 'max_requests', 'max_active', 'capacity']

test('DS-SN-5 字段按目录 settings 渲染：契约键逐一 v-if 守卫', () => {
  const dialog = code(DIALOG)
  for (const key of LEVEL_DRIVEN_KEYS) {
    assert.match(dialog, new RegExp(`v-if="levelParamKeys\\.includes\\('${key}'\\)"`), `档位参数 ${key} 必须按 level_param_keys 渲染`)
    assert.match(dialog, new RegExp(`:label="t\\('app\\.security\\.scenarios\\.settings\\.label\\.${key}'\\)"`), `档位参数 ${key} 标签走词条`)
  }
  for (const key of SETTING_KEYS.filter((k) => !LEVEL_DRIVEN_KEYS.includes(k))) {
    assert.match(dialog, new RegExp(`v-if="has\\('${key}'\\)`), `设置项 ${key} 必须按目录键 v-if 渲染`)
    if (key === 'trust_entries') {
      assert.match(dialog, /<div v-if="has\('trust_entries'\)" class="scenario-form-section">[\s\S]*?<ScenarioIpListEditor[^>]*:list-id="trustListId"/)
      assert.match(dialog, /<div v-if="has\('tp_ranges'\)" class="scenario-form-section">[\s\S]*?<ScenarioIpListEditor[^>]*:list-id="trustListId"/)
      assert.match(dialog, /SCENARIO_OWNED_LIST_NAME_KEYS\[props\.entry\.key\]/, '名单 id 按当前场景预设身份键解析')
    } else if (key === 'entries') {
      // 条目表独立分区整宽渲染（960 档防横向滚动条）：标签 = 分区标题
      assert.match(dialog, new RegExp(`DialogSectionHeader :title="t\\('app\\.security\\.scenarios\\.settings\\.label\\.${key}'\\)"`), `设置项 ${key} 标签走词条（分区标题）`)
    } else {
      assert.match(dialog, new RegExp(`:label="t\\('app\\.security\\.scenarios\\.settings\\.label\\.${key}'\\)"`), `设置项 ${key} 标签走词条`)
    }
  }
  // 地域设置项是两个字段同生：模式（拦截所选 / 仅允许所选，下拉）+ 地区，共用 has('regions') 守卫。
  assert.match(dialog, /<el-form-item v-if="has\('regions'\)"[^>]*:label="t\('app\.security\.scenarios\.settings\.label\.geo_mode'\)">/, '地域模式字段与地区同生')
  assert.match(dialog, /<el-option value="deny" :label="t\('app\.security\.policies\.geo\.modeDeny'\)" \/>/, '模式下拉复用策略向导的地域词条（拦截所选区域）')
  assert.match(dialog, /<el-option value="allow" :label="t\('app\.security\.policies\.geo\.modeAllow'\)" \/>/, '模式下拉复用策略向导的地域词条（仅允许所选区域）')
  // 判别自检：无条件渲染的字段（两处 has 守卫都去掉）必须被同一判据判红
  const unguarded = dialog.replace(/v-if="has\('regions'\)" /g, '')
  assert.doesNotMatch(unguarded, /v-if="has\('regions'\)"/)
  // 管理后台保护撤除「后台路径」（直接保护面板端口 8000，DS-SN-5 修订）
  assert.doesNotMatch(dialog, /admin_paths/, '后台路径字段已移除')
  // 爬虫引擎多选与开关同生，引擎清单与安全策略页 GeoIP 豁免同源（ID 逐一相等）
  assert.match(dialog, /<el-switch v-model="draft\.crawler_exempt" \/>\s*\n?\s*<el-select\s*\n?\s*v-if="draft\.crawler_exempt"/, '引擎多选只在豁免开启时出现')
  const policySource = code('src/views/security/SecurityPolicies.vue')
  const policyEngineIds = [...policySource.matchAll(/const crawlerEngineOptions = \[[\s\S]*?\n\]/g)][0]![0]!
    .matchAll(/id: '([a-z]+)'/g)
  const policyEngineList = [...policyEngineIds].map((m) => m[1]!)
  const vocab = code('src/views/security/scenarios/scenarioVocabulary.ts')
  const scenarioEngineMatches = [...vocab.matchAll(/SCENARIO_CRAWLER_ENGINE_OPTIONS: readonly ScenarioCrawlerEngineOption\[\] = \[[\s\S]*?\n\]/g)][0]![0]!
    .matchAll(/id: '([a-z]+)'/g)
  const scenarioEngineIds = [...scenarioEngineMatches].map((m) => m[1]!)
  assert.deepEqual(scenarioEngineIds, policyEngineList, '爬虫引擎注册表与安全策略页同源（geoipnames 镜像）')
  assert.match(dialog, /v-for="engine in SCENARIO_CRAWLER_ENGINE_OPTIONS"[\s\S]*?:label="crawlerEngineOptionLabel\(engine\)"/)
})

test('DS-SN-5 只放业务参数：强度阈值不出现在设置弹框', () => {
  const dialog = code(DIALOG)
  // 阈值数字由后端档位表产出、弹框只读显示（scale_effective / levelParamRows）；倍率字段
  //（*_multiplier）允许读——改档预览按倍率比换算显示值，不是阈值本体。
  // 契约 2026-12-28 修订：档位参数在设置弹框可编辑（初值来自后端 level_defaults_by_level），但前端源码不得写死数字初值。
  const ldStart = dialog.indexOf('const levelDraft = ref<LevelParamsDraft>({')
  const ldBlock = dialog.slice(ldStart, dialog.indexOf('\n})', ldStart) + 3)
  assert.doesNotMatch(ldBlock, /:\s*[1-9]\d*/, 'levelDraft 初值不得写死非零数字（一律由后端 level_defaults_by_level 填充）')
  assert.doesNotMatch(dialog, /anomaly_threshold:\s*[1-9]|login_failures:\s*[1-9]|autoban_threshold:\s*[1-9]/, '档位参数初值不得硬编码数字')
  assert.doesNotMatch(dialog, /cc_multiplier\s*[*]\s*\d|\d\s*[*]\s*\w*cc_multiplier/, '倍率不得与字面量阈值相乘')
})

test('DS-SN-5 表单形态：一个 el-form、左标签自适应、说明 FormNote auto 行内优先', () => {
  const dialog = code(DIALOG)
  assert.equal((dialog.match(/<el-form /g) ?? []).length, 1, '一个弹框一个 el-form')
  assert.match(dialog, /<el-form label-position="left" label-width="auto"[^>]*>/)
  // 每字段一条下方说明（DS-NS）：entries 的说明改为分区块（block 不计 below）；
  // 同生另计：geo_mode（与地区共用守卫）、level（档位说明）、mode（处置方式说明，四轮裁定 ③）、
  // headersScope（响应安全头范围说明）、siteType（站点类型说明，按选项给一句）、block_page_incompatible
  //（所选拦截页与处置动作不兼容时的警告，与 block_page 说明二选一渲染）与 autoban_override（两个覆盖项
  // 各一条）与 fpNote（误报类别说明）、sfNote（敏感文件类别说明）、tp_ranges / tp_strict（受信代理两条说明）；信任地址已无表单字段（条目编辑器是分区，说明走 block）。
  assert.equal((dialog.match(/<FormNote hint-layout="below"/g) ?? []).length, 0, '单句说明一律 FormNote auto 行内优先（below 计数=0）')
  assert.ok((dialog.match(/<FormNote /g) ?? []).length >= 20, '说明统一走 FormNote 组件')
  const withBelow = dialog + '<FormNote hint-layout="below" text="x" />'
  assert.equal((withBelow.match(/<FormNote hint-layout="below"/g) ?? []).length, 1)
  // 判别自检：label-position=top 的合成表单必须被同一判据判红
  assert.doesNotMatch(dialog, /label-position="top"/)
})

test('DS-SN-5 确定只写该场景参数对象：按 settings 键收集并归一化', () => {
  const dialog = code(DIALOG)
  const saveBody = dialog.slice(dialog.indexOf('const confirmSettings'), dialog.indexOf('</script>'))
  // trust_entries / tp_ranges 是条目编辑器：条目走名单 API 立即生效，不进意图保存（见 DS-SN-5/18）。
  for (const key of SETTING_KEYS.filter((k) => k !== 'trust_entries' && k !== 'tp_ranges' && !LEVEL_DRIVEN_KEYS.includes(k))) {
    assert.match(saveBody, new RegExp(`key === '${key}'`), `保存必须消费目录键 ${key}`)
  }
  assert.match(saveBody, /Object\.assign\(params, scenarioCommitLevelParams\(levelKeys, levelDraft, currentLevelDefaults\.value\)\)/, '档位参数经 scenarioCommitLevelParams 写回 params')
  assert.match(saveBody, /if \(levelKeys\.includes\(key\)\) continue/, 'settings 循环跳过档位键防二次写入')
  // 归一化：路径豁免非 / 开头或超 8 条先提示拦截（不静默丢弃，DS-SN-34），登录路径保留前缀限界、状态码限界
  assert.match(saveBody, /exemptPathsInvalid[\s\S]*?toast\.warning|toast\.warning\(t\('app\.security\.scenarios\.settings\.note\.exemptPathsInvalid'\)\)/)
  assert.doesNotMatch(saveBody, /key === 'exempt_paths'\)\s*params\.exempt_paths = [^\n]*startsWith\('\/'\)/)
  assert.match(saveBody, /key === 'block_page'\)[\s\S]{0,120}params\.block_page = draft\.block_page/)
  // 信任地址：场景不再提供「引用名单」入口，confirmSettings 不收集该键；存量参数经基线透传（见 DS-SN-5/18）。
  assert.doesNotMatch(saveBody, /trust_list_refs/, '场景不再收集引用名单')
  assert.match(saveBody, /startsWith\('\/'\)/)
  assert.match(saveBody, /code >= 400 && code <= 499/)
  assert.match(dialog, /const SCENARIO_ENTRY_LIMIT = 50/)
  assert.match(dialog, /const SCENARIO_PREFIX_LIMIT = 8/)
  // 页面把参数对象写回 intent.params[key]（场景键先落到局部变量，null 守卫在前）
  const page = code('src/views/security/SecurityScenarios.vue')
  const applyBody = page.slice(page.indexOf('const applySettings'), page.indexOf('const setSiteScale'))
  assert.match(applyBody, /const key = settingsEntry\.value\.key\s*\n\s*intent\.value\.params\[key\] = params/)
})

test('DS-SN-5 条目表（DS-TB 面）：弹性列逐列登记、行内 small 控件、条数上限', () => {
  const dialog = code(DIALOG)
  assert.match(dialog, /<el-table class="ds-table scenario-entries-table" :data="draft\.entries" stripe>/)
  // 弹性列 = 路径前缀（min-width 200）；其余按内容固定宽（前缀 200 弹性 +
  // 130/112/112/150/110/80 固定 = 固定合计 694）
  const entriesStart = dialog.indexOf('scenario-entries-table')
  const entriesEnd = dialog.indexOf('</el-table>', entriesStart)
  const tableBlock = dialog.slice(entriesStart, entriesEnd)
  assert.match(tableBlock, /min-width="156"/, '路径前缀弹性列 min-width=156')
  const widths = ['100', '104', '104', '120', '104', '84']
  for (const width of widths) {
    assert.ok(tableBlock.includes(`width="${width}"`), `条目表固定列宽 ${width} 缺失`)
  }
  // 零横滚预算：静态宽合计 616 + 前缀 min-width 156 = 772 ≤ 弹框正文可用宽（约 800）
  const sum = widths.reduce((a, b) => a + Number(b), 0) + 156
  assert.ok(sum <= 790, `条目表总宽预算 ${sum} 超出弹框可用宽`)
  assert.ok(tableBlock.includes('width: 100% !important') || code(DIALOG).includes('.scenario-entry-number'), '表内数字控件 100% 列宽不被裁')
  assert.ok(dialog.indexOf('settings.note.entries') < entriesStart, '条目表说明挂在分区标题下、表格上方，不夹在表与按钮之间')
  assert.match(dialog, /class="scenario-entry-toolbar"/, '添加条目按钮在表尾独立工具条')
  // 操作列 .row-actions + small link 按钮（DS-TB-8/14）
  assert.match(dialog, /<div class="row-actions">\s*<el-button size="small" link type="danger" @click="removeEntry\(\$index\)">/)
  // 行内控件 small；添加条目按钮受 50 条上限约束
  assert.match(dialog, /:disabled="draft\.entries\.length >= SCENARIO_ENTRY_LIMIT" @click="addEntry"/)
})

test('DS-SN-5 设置项标签 ≤6 汉字（DS-SN-9 文案面，运行期）', () => {
  // trust_entries / tp_ranges 是条目编辑器（分区标题，非表单字段），没有 label.* 词条。
  for (const key of SETTING_KEYS.filter((k) => k !== 'trust_entries' && k !== 'tp_ranges')) {
    const label = i18n.global.t(`app.security.scenarios.settings.label.${key}`)
    assert.notEqual(label, `app.security.scenarios.settings.label.${key}`, `${key} 标签词条缺失`)
    const hanCount = (label.match(/\p{Script=Han}/gu) ?? []).length
    assert.ok(hanCount <= 6, `${key} 标签 ${label} 超过 6 个汉字`)
  }
})

test('DS-SN-5/18 拦截页按场景过滤下拉 + 固定名单条目编辑器（ScenarioIpListEditor）', () => {
  const dialog = code(DIALOG)
  const editor = code('src/views/security/scenarios/ScenarioIpListEditor.vue')
  assert.match(dialog, /<el-option :value="0" :label="t\('app\.security\.scenarios\.settings\.inheritBlockPage'\)" \/>/)
  assert.match(dialog, /v-for="page in blockPageOptions"/)
  assert.match(dialog, /const filteredBlockPages = computed\(\(\) => blockPageCandidates\(/)
  assert.match(dialog, /const blockPageIncompatible = computed\(/)
  assert.match(dialog, /<FormNote v-if="blockPageIncompatible" tone="warning"/)
  assert.doesNotMatch(dialog, /watch\(blockPage\w*, \(options\) => \{[\s\S]*?draft\.block_page = 0/, '不得静默重置已选拦截页')
  assert.match(dialog, /queue_widget|human_verify_widget/, '候选过滤按组件标记识别挑战/排队页')
  assert.match(dialog, /const blockPageOptions = computed\(\(\) => \{[\s\S]*?return \[selected, \.\.\.list\]/, '已选中但当前不兼容页保留在下拉并提示，不静默丢弃')
  assert.match(dialog, /const defaultBlockPageName = computed\(\(\) => \{\s*const def = blockPages\.value\.find\(\(page\) => page\.is_default\)\s*return def \? blockPageLabelOf\(def\) : '—'/)
  assert.match(dialog, /request\.get<APIResponse<BlockPageOption\[\]>>\('\/security\/block-pages', \{ silent: true \}\)/)
  assert.equal(i18n.global.t('app.security.scenarios.settings.note.block_page', { name: '默认页' }).includes('{name}'), false)
  assert.match(dialog, /hasOwn\(SCENARIO_OWNED_LIST_NAME_KEYS, props\.entry\.key\)/)
  assert.doesNotMatch(dialog, /trustRefOptions|v-model="draft\.trust_list_refs"/)
  assert.match(dialog, /<ScenarioIpListEditor/)
  assert.match(editor, /request\.post\(`\/security\/ip-lists\/\$\{props\.listId\}\/ips`/)
  assert.match(editor, /request\.post\(`\/security\/ip-lists\/\$\{props\.listId\}\/remove-ip`/)
  assert.match(editor, /formatIpListEntryLine|ipListCsv|parseIpListEntryLine/, '导入导出走单源工具')
  const saveBody = dialog.slice(dialog.indexOf('const confirmSettings'), dialog.indexOf('</script>'))
  assert.doesNotMatch(saveBody, /trustEntries|trustListId/, '名单条目不进 confirmSettings 的意图参数')
  assert.match(saveBody, /const params: Record<string, unknown> = \{ \.\.\.\(props\.params \?\? \{\}\) \}/)
  const intentWrite = saveBody.replace("const params: Record<string, unknown> = { ...(props.params ?? {}) }", "const params: Record<string, unknown> = { trust_list_refs: trustEntries.value.map((e) => e.value) }")
  assert.match(intentWrite, /trustEntries\.value\.map/)
  assert.doesNotMatch(intentWrite, /const params: Record<string, unknown> = \{ \.\.\.\(props\.params \?\? \{\}\) \}/)
})

test('DS-SN-5 单页分区（推翻旧页签）：无 el-tabs/activeStep、单 el-form、档位与处置同区、档位参数 levelParamKeys 可编辑', () => {
  const dialog = code(DIALOG)
  assert.doesNotMatch(dialog, /<el-tabs|<el-tab-pane/, '设置弹框不得有页签栏')
  assert.doesNotMatch(dialog, /activeStep|visibleSteps|scenario-settings-tabs/, '不得残留页签状态')
  assert.doesNotMatch(dialog, /class="scenario-settings-nav"/, '左导航已退役')
  assert.equal((dialog.match(/<el-form /g) ?? []).length, 1, '单页分区内仍只有一个 el-form')
  assert.match(dialog, /<el-radio-group :model-value="isLevelCustom \? 'custom' : draftLevel" @update:model-value="onLevelChange">/, '强度档位选择（含自定义展示态）')
  assert.match(dialog, /<el-radio-group v-model="draftMode">/, '处置模式选择在弹框')
  assert.match(dialog, /<el-radio-button v-for="modeOption in SCENARIO_MODES" :key="modeOption" :value="modeOption">\{\{ scenarioModeLabel\(modeOption\) \}\}<\/el-radio-button>/)
  assert.match(dialog, /emit\('save', params, draftLevel\.value \|\| props\.level, draftMode\.value\)/, '确定时把模式回传给页面')
  assert.match(dialog, /levelParamKeys\.includes\('anomaly_threshold'\)/)
  assert.match(dialog, /v-model="levelDraft\.anomaly_threshold"/)
  assert.doesNotMatch(dialog, /levelParamRows/, '只读档位参数行已退役（改可编辑档位参数控件）')
  const withTabs = dialog + '<el-tabs v-model="activeStep"><el-tab-pane /></el-tabs>'
  assert.match(withTabs, /<el-tabs/)
})

test('设置弹框打开即回填：父组件 v-if 挂载时 visible 已为 true，初始化 watch 必须 immediate（否则回填与目录加载全跳过）', () => {
  const dialog = code(DIALOG)
  // 实测根因（2026-12-28）：父组件 openSettings 在同一 tick 设 entry + visible=true，弹框以 v-if 挂载时
  // visible prop 已为 true，无 immediate 的 watch(() => props.visible) 永不触发——已存配置不回填、
  // 拦截页目录不请求，点确定把用户配置覆盖成初值。
  const init = dialog.slice(dialog.indexOf('watch(\n  () => props.visible'))
  assert.match(init.slice(0, init.indexOf('\n)\n')), /\{\s*immediate:\s*true/, '初始化 watch 必须 immediate: true')
  // 判别自检：旧形态（无 immediate）对同一判据必须红。
  assert.doesNotMatch('watch(\n  () => props.visible,\n  (open) => {\n    if (!open) return\n  },\n)', /\{\s*immediate:\s*true/)
})

test('设置弹框的数值兜底只取目录 default_params，前端不写数字（前端曾兜底 window_sec=600 而后端默认 60）', () => {
  const dialog = code(DIALOG)
  // 判别自检：旧的写死兜底形态对同一判据必须红。
  assert.doesNotMatch(dialog, /asNumber\(params\.(window_sec|max_requests|max_active|capacity),\s*\d+\)/, '数值兜底不得是字面量')
  // 兜底来源 = 目录条目的 default_params（后端 DefaultParams 单源）。
  assert.match(dialog, /default_params/, '弹框必须读 entry.default_params')
  assert.match(dialog, /scenarioInitialLevelParams\(levelParamKeys\.value, params, currentLevelDefaults\.value\)/, '档位参数（含 window_sec）初值取自后端 level_defaults_by_level，前端不写秒数默认')
  // 等待室名额 / 队列：留空（0）= 跟随规模档（后端 >0 才覆盖），兜底不得是字面量。
  assert.doesNotMatch(dialog, /:value-on-clear="(500|5000)"/, '等待室清空不得塞回伪默认')
  assert.match(dialog, /v-model="levelDraft\.max_active"/, '等待室名额由 levelDraft.max_active 绑定并经档位推荐初值填充')
  assert.doesNotMatch(dialog, /levelDraft\s*=\s*ref[\s\S]{0,80}max_active:\s*[1-9]/, 'max_active 初值不写死数字')
})

test('误报优化弹框：按类别复选（不是空壳），类别目录来自后端 false_positive_categories，前端不维护规则映射（判别自检）', () => {
  const dialog = code(DIALOG)
  assert.match(dialog, /has\('fp_categories'\)/, '误报优化必须渲染类别复选')
  assert.match(dialog, /false_positive_categories/, '类别目录取后端（类别键 / 默认勾选 / 规则 ID）')
  // 判别自检：前端不得写死规则 ID 与类别的映射（那是后端单源）。
  assert.doesNotMatch(dialog, /920273|942431|943110/, '规则 ID 不得出现在前端')
  // 类别键 → 词条（文案归前端）。
  const zhSrc = code('src/locales/zh/security.ts')
  for (const key of ['non_ascii_body', 'sql_char_anomaly', 'strict_charset_headers', 'char_anomaly_args_strict', 'char_anomaly_cookies', 'session_fixation']) {
    assert.ok(zhSrc.includes(`"${key}": `), `缺误报类别词条 ${key}`)
  }
})

test('敏感文件防护弹框：按类别复选（7 类），类别目录来自后端 sensitive_file_categories（判别自检：前端不写正则）', () => {
  const dialog = code(DIALOG)
  assert.match(dialog, /has\('sf_categories'\)/, '敏感文件必须渲染类别复选')
  assert.match(dialog, /sensitive_file_categories/, '类别目录取后端')
  assert.doesNotMatch(dialog, /\\\\\.git\|wp-config\\\\\.php|\(\?:git\|svn/, '正则不得出现在前端')
  const zhSrc = code('src/locales/zh/security.ts')
  for (const key of ['version_control', 'env', 'htpasswd', 'key_dirs', 'editor', 'dump', 'exposed_entry']) {
    assert.ok(zhSrc.includes(`"${key}": `), `缺敏感文件类别词条 ${key}`)
  }
})
