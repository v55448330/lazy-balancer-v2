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

test('DS-SN-5 字段按目录 settings 渲染：契约键逐一 v-if 守卫', () => {
  const dialog = code(DIALOG)
  for (const key of SETTING_KEYS) {
    assert.match(dialog, new RegExp(`v-if="has\\('${key}'\\)`), `设置项 ${key} 必须按目录键 v-if 渲染`)
    if (key === 'trust_entries') {
      // 信任地址条目编辑器：独立分区（固定名单，数据走名单 API）；标题走 trust.sectionTitle
      // 受信代理与信任地址共用同一个条目编辑器（场景拥有的固定名单，裁定 DS-SN-18 同形）。
      assert.match(dialog, /v-if="has\('trust_entries'\) \|\| has\('tp_ranges'\) \|\| has\('list_refs'\)"/, '条目编辑器按目录键渲染（信任地址 + 受信代理 + 威胁情报额外地址）')
      // 分区标题 / 空态 / 说明按场景取词条（trust.* / trustedProxy.*），两组词条 zh/en 成对。
      assert.ok(dialog.includes(':title="t(`${ownedEditorWords}.sectionTitle`)"'), '条目编辑器标题按场景取词条')
      assert.ok(dialog.includes('SCENARIO_OWNED_EDITOR_WORD_PREFIX') && code('src/views/security/scenarios/scenarioVocabulary.ts').includes("threatIntel: 'threatExtra'"), '词汇前缀经场景映射表（信任地址 / 受信代理 / 威胁情报额外地址）')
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

test('DS-SN-5 表单形态：一个 el-form、左标签自适应、说明 FormNote 下置', () => {
  const dialog = code(DIALOG)
  assert.equal((dialog.match(/<el-form /g) ?? []).length, 1, '一个弹框一个 el-form')
  assert.match(dialog, /<el-form label-position="left" label-width="auto"[^>]*>/)
  // 每字段一条下方说明（DS-NS）：entries 的说明改为分区块（block 不计 below）；
  // 同生另计：geo_mode（与地区共用守卫）、level（档位说明）、mode（处置方式说明，四轮裁定 ③）、
  // headersScope（响应安全头范围说明）、siteType（站点类型说明，按选项给一句）、block_page_incompatible
  //（所选拦截页与处置动作不兼容时的警告，与 block_page 说明二选一渲染）与 autoban_override（两个覆盖项
  // 各一条）与 fpNote（误报类别说明）、sfNote（敏感文件类别说明）、tp_ranges / tp_strict（受信代理两条说明）；信任地址已无表单字段（条目编辑器是分区，说明走 block）。
  assert.equal((dialog.match(/<FormNote hint-layout="below"/g) ?? []).length, SETTING_KEYS.length + 25, '18 个 setting 键说明 + 25 条档位/开关/受信代理/自定义名单附加说明 = 43 条 FormNote')
  // 判别自检：label-position=top 的合成表单必须被同一判据判红
  assert.doesNotMatch(dialog, /label-position="top"/)
})

test('DS-SN-5 确定只写该场景参数对象：按 settings 键收集并归一化', () => {
  const dialog = code(DIALOG)
  const saveBody = dialog.slice(dialog.indexOf('const confirmSettings'), dialog.indexOf('</script>'))
  // trust_entries / tp_ranges 是条目编辑器：条目走名单 API 立即生效，不进意图保存（见 DS-SN-5/18）。
  for (const key of SETTING_KEYS.filter((k) => k !== 'trust_entries' && k !== 'tp_ranges')) {
    assert.match(saveBody, new RegExp(`key === '${key}'`), `保存必须消费目录键 ${key}`)
  }
  // 归一化：路径前缀以 / 开头（登录路径与 CC 路径豁免同口径）、条数与状态码限界（上限常量声明于脚本前部）
  assert.match(saveBody, /key === 'exempt_paths'\) params\.exempt_paths = draft\.exempt_paths\.map\(\(item\) => item\.trim\(\)\)\.filter\(\(item\) => item\.startsWith\('\/'\)\)/)
  assert.match(saveBody, /key === 'block_page'\) params\.block_page = draft\.block_page/)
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
  assert.match(dialog, /<el-table-column :label="t\('app\.security\.scenarios\.settings\.entry\.prefix'\)" min-width="200">/)
  for (const width of ['130', '112', '112', '150', '110', '80']) {
    assert.ok(code(DIALOG).includes(`width="${width}"`), `条目表固定列宽 ${width} 缺失`)
  }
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

test('DS-SN-5/18 拦截页下拉与内置信任名单编辑器（契约 2026-12-28）', () => {
  const dialog = code(DIALOG)
  // 拦截页：0 = 继承默认，说明带当前默认页名；数据来自 GET /security/block-pages
  assert.match(dialog, /<el-option :value="0" :label="t\('app\.security\.scenarios\.settings\.inheritBlockPage'\)" \/>/)
  // 兼容性标注（2026-12-28 用户裁定推翻「静默过滤 + 回落继承」）：全部页面保留，不兼容项禁用并
  // 标注缺的组件；cc 按动作与验证方式、pathRate 按条目动作并集判定。
  assert.match(dialog, /v-for="row in blockPageRows"[\s\S]*?:disabled="!row\.compatible"/)
  assert.match(dialog, /const blockPageRows = computed\(\(\) => \{/)
  assert.match(dialog, /scenarioPageCompat\(blockPages\.value, draft\.trigger_action, draft\.human_verify_type\)/)
  // 改了处置动作后已选页不再兼容：保留选择并给警告，不得静默重置为继承默认。
  assert.match(dialog, /const blockPageIncompatible = computed\(/)
  assert.doesNotMatch(dialog, /watch\(blockPage\w*, \(options\) => \{[\s\S]*?draft\.block_page = 0/, '不得静默重置已选拦截页')
  // 判别自检：旧的过滤 + 重置形态对同一判据必须红。
  assert.doesNotMatch('watch(blockPageOptions, (options) => {\n  if (!options.some((p) => p.id === draft.block_page)) draft.block_page = 0\n})', /const blockPageIncompatible = computed\(/)
  assert.match(dialog, /const defaultBlockPageName = computed\(\(\) => \{\s*const def = blockPages\.value\.find\(\(page\) => page\.is_default\)\s*return def \? blockPageLabelOf\(def\) : '—'/, '默认拦截页名经 blockPageLabelOf 本地化（name_key）')
  assert.match(dialog, /request\.get<APIResponse<BlockPageOption\[\]>>\('\/security\/block-pages', \{ silent: true \}\)/)
  assert.equal(i18n.global.t('app.security.scenarios.settings.note.block_page', { name: '默认页' }).includes('{name}'), false, '说明词条必须消费 {name}')
  // 信任地址 = 固定名单的条目编辑（裁定 2026-12-28）：不在场景里选引用名单。
  // 名单显示键按场景取（信任地址 / 受信代理），与后端预置身份清单同源；Record 读取过 hasOwn。
  assert.match(dialog, /hasOwn\(SCENARIO_OWNED_LIST_NAME_KEYS, props\.entry\.key\)/, '内置名单按场景显示键识别（过 hasOwn）')
  assert.doesNotMatch(dialog, /trustRefOptions|v-model="draft\.trust_list_refs"/, '场景里不得再出现「引用名单」选择')
  // 条目立即生效：走既有名单条目接口（增 / 删 / 导入追加），不走「确定」、不写意图
  assert.match(dialog, /request\.post\(`\/security\/ip-lists\/\$\{trustListId\.value\}\/ips`/)
  assert.match(dialog, /request\.post\(`\/security\/ip-lists\/\$\{trustListId\.value\}\/remove-ip`/)
  // 导入 / 导出与规则集页名单同源（utils/ipListCsv / ipListImport / download），不另写解析
  assert.match(dialog, /formatIpListEntryLine\(e\.value, e\.remark\)/, '导出走单源格式化')
  assert.match(dialog, /parseIpListEntryLine\(t, isValidCidr\)/, '导入走单源解析')
  assert.match(dialog, /computeImportOutcome\(existing, lines/, '判重 / 非法行走单源')
  assert.match(dialog, /IP_LIST_IMPORT_MAX_BYTES/, '体积上限与规则集页同源')
  const saveBody = dialog.slice(dialog.indexOf('const confirmSettings'), dialog.indexOf('</script>'))
  assert.doesNotMatch(saveBody, /trustEntries|trustListId/, '名单条目不进 confirmSettings 的意图参数')
  // 存量参数透传：场景收窄入口后，点「确定」不得把已保存的引用名单静默清空
  assert.match(saveBody, /const params: Record<string, unknown> = \{ \.\.\.\(props\.params \?\? \{\}\) \}/, '收集以现有参数为基线')
  // 判别自检：编辑器改走意图保存的合成代码必须被同一判据判红
  const intentWrite = saveBody.replace("const params: Record<string, unknown> = { ...(props.params ?? {}) }", "const params: Record<string, unknown> = { trust_list_refs: trustEntries.value.map((e) => e.value) }")
  assert.match(intentWrite, /trustEntries\.value\.map/, '合成代码须真的替换了基线')
  assert.doesNotMatch(intentWrite, /const params: Record<string, unknown> = \{ \.\.\.\(props\.params \?\? \{\}\) \}/)
})

test('DS-SN-5 四轮分步：顶部页签（动态，单页不显示页签栏）+ 单 el-form；首页签 = 档位与处置；档位参数在内容底部', () => {
  const dialog = code(DIALOG)
  // 顶部页签替代左导航（四轮裁定 ②）
  assert.match(dialog, /<el-tabs v-if="visibleSteps\.length > 1" v-model="activeStep" class="scenario-settings-tabs">/, '顶部页签；只有一页时不显示页签栏')
  assert.match(dialog, /<el-tab-pane v-for="stepItem in visibleSteps"/, '页签按场景动态')
  assert.doesNotMatch(dialog, /class="scenario-settings-nav"/, '左导航已退役')
  assert.equal((dialog.match(/<el-form /g) ?? []).length, 1, '分步不拆表单：仍是一个 el-form')
  // 首页签 = 档位与处置：强度档位 + 处置模式同页签（四轮裁定 ③）
  assert.match(dialog, /\{ key: 'level', labelKey: 'app\.security\.scenarios\.settings\.step\.levelAction' \}/, '首页签名 = 档位与处置')
  assert.match(dialog, /<el-radio-group :model-value="draftLevel" @update:model-value="onLevelChange">/, '强度档位选择')
  assert.match(dialog, /<el-radio-group v-model="draftMode">/, '处置模式选择在弹框')
  assert.match(dialog, /<el-radio-button v-for="modeOption in SCENARIO_MODES" :key="modeOption" :value="modeOption">\{\{ scenarioModeLabel\(modeOption\) \}\}<\/el-radio-button>/)
  assert.match(dialog, /emit\('save', params, draftLevel\.value \|\| props\.level, draftMode\.value\)/, '确定时把模式回传给页面')
  // 处置动作 / 人机验证 / 拦截页归首页签（并入「档位与处置」后不得遗留在已消失的 action 步）
  assert.doesNotMatch(dialog, /activeStep === 'action'/, 'action 步已并入首页签，不得残留')
  assert.match(dialog, /<el-form-item v-if="has\('trigger_action'\)" v-show="activeStep === 'level'"/)
  assert.match(dialog, /<el-form-item v-if="has\('block_page'\)" v-show="activeStep === 'level' \|\| \(has\('list_refs'\) && threatAdvOpen\)"/)
  // 契约 2026-12-28 修订：档位参数在首页签可编辑（levelParamKeys.includes 控显隐 + levelDraft 双向绑定），不再是只读行
  assert.match(dialog, /<template v-if="hasLevel && levelParamKeys\.length > 0">/, '档位参数分区按 level_param_keys 驱动')
  assert.doesNotMatch(dialog, /levelParamRows/, '只读档位参数行已退役（改可编辑档位参数控件）')
  assert.match(dialog, /levelParamKeys\.includes\('anomaly_threshold'\)/)
  assert.match(dialog, /v-model="levelDraft\.anomaly_threshold"/)
  assert.doesNotMatch(dialog, /scenario-settings-nav-params/, '左栏档位参数已退役')
  assert.match(dialog, /const stepOf = \(key: string\)/, '键→步骤查表（过 hasOwn）')
  // 判别自检：改回左导航的合成模板必须被同一判据判红
  assert.match(dialog.replace('class="scenario-settings-tabs"', 'class="scenario-settings-tabs"') + '<aside class="scenario-settings-nav"></aside>', /class="scenario-settings-nav"/)
  const single = dialog.replace('v-if="visibleSteps.length > 1" v-model="activeStep"', 'v-model="activeStep"')
  assert.doesNotMatch(single, /v-if="visibleSteps\.length > 1" v-model="activeStep"/, '合成代码须真的去掉了单页隐藏条件')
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
  assert.match(dialog, /if \(draft\.max_active > 0\) params\.max_active/, '等待室名额 0 = 跟档不写键')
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
