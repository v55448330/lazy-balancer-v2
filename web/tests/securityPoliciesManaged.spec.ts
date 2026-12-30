// DS-SN-8 托管策略在策略页的标记与锁定 / DS-SN-9 标识到词条的单向映射（策略页面）/
// DS-RH-12 响应安全头归入场景防护（默认策略入口下线）。
//
// 条款 → 断言映射：
//   托管策略（scenario_key 非空）名称旁「场景」chip，悬停显示场景名            → test 1/2
//   chip 用 StatusTag（DS-TG-2/3：静态 tone，不新增自绘 chip 类）              → test 1
//   锁定时编辑/绑定按钮不渲染（不是禁用）；启用/停用开关不渲染，只读状态标签     → test 3/4
//   删除/拆分迁移对托管策略一律不渲染（治理门两态都拒绝）                        → test 4
//   「复制」只对托管策略出现；成功后顶部动态提示并打开新策略；拒绝走既有通道      → test 5
//   customize_allowed 取自 GET /security/scenarios，页面加载取一次，取不到按锁定  → test 6
//   场景名按稳定键映射词条、未知键回落键本身（DS-SN-9）                          → test 7
//   事件页两处引导指向场景防护页，不再提「默认策略」                              → test 8
//   默认策略目录/应用入口与弹框彻底消失（DS-RH-12）                              → test 9
//
// 运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, member, section } from './_helpers.ts'

const PAGE = 'src/views/security/SecurityPolicies.vue'

test('DS-SN-8：名称列渲染「场景」chip（StatusTag，悬停显示场景名）', () => {
  const page = code(PAGE)
  const nameCol = section(page, `prop="name" :label="t('app.security.policies.table.name')"`, '</el-table-column>')
  assert.match(nameCol, /v-if="row\.scenario_key"/, 'chip 以后端 scenario_key 为条件（非空=托管）')
  const chip = section(nameCol, 'v-if="row.scenario_key"', '</el-tooltip>')
  assert.match(chip, /<StatusTag[^>]*tone="primary"/, '必须是 StatusTag 且静态 primary（DS-TG-2/3）')
  assert.doesNotMatch(chip, /type=|size=/, 'StatusTag 不接 type/size（DS-TG-2）')
  assert.match(chip, /app\.security\.policies\.managed\.tag/, 'chip 文案走词条 managed.tag')
  assert.match(chip, /:content="policyScenarioTooltip\(row\)"/, '悬停内容=场景名单源函数（含全部承载场景）')
  // chip 在名称链接之后，不包住链接（同 DS-TG-14 失效标记的次序口径）
  const linkEnd = nameCol.indexOf('</AccessibleLink>')
  const chipStart = nameCol.indexOf('<el-tooltip v-if="row.scenario_key"')
  assert.ok(linkEnd >= 0 && chipStart > linkEnd, 'chip 必须排在名称链接之后')
  assert.doesNotMatch(chip, /<AccessibleLink|<a\b/, 'chip 不得包住或做成链接')
  // 判别自检：旧写法（名称列只有链接+失效标记，无托管 chip）必须被拒绝。
  assert.doesNotMatch(
    `<AccessibleLink type="primary">{{ presetName(row) }}</AccessibleLink><el-tooltip v-if="row.crs_stale_selections"><StatusTag tone="warning">x</StatusTag></el-tooltip>`,
    /scenario_key/,
    '判别自检：缺托管 chip 的旧名称列必须不含 scenario_key 断言面',
  )
})

test('DS-SN-8：前端类型接住 scenario_key（列表与详情），不自算托管身份', () => {
  const page = code(PAGE)
  assert.match(page, /interface PolicySummary [\s\S]*?scenario_key\?: string/, 'PolicySummary 必须声明 scenario_key')
  assert.match(page, /interface PolicyDetail [\s\S]*?scenario_key\?: string/, 'PolicyDetail 必须声明 scenario_key')
  assert.match(page, /const isManagedPolicy = \(row: PolicySummary\): boolean => \(row\.scenario_key \?\? ''\) !== ''/, '托管判定单源')
})

test('DS-SN-8：锁定时编辑与「绑定规则」（解绑面）不渲染', () => {
  const page = code(PAGE)
  const actionsCol = section(page, `<el-table-column v-if="!isReadOnly" :label="t('app.security.policies.table.actions')"`, '</el-table-column>')
  const editBtn = section(actionsCol, `v-if="!policyLocked(row as PolicySummary)" size="small" link type="primary" @click="openDialog`, '</el-button>')
  assert.ok(editBtn.length > 0, '编辑按钮必须以 !policyLocked 为渲染条件')
  const bindBtn = section(actionsCol, `v-if="policyTypeOf(row as PolicySummary) !== 'mixed'"`, '</el-button>')
  assert.match(bindBtn, /app\.security\.policies\.action\.bindRules/, '绑定规则按钮对场景托管策略也显示（只读弹框查看）')
  assert.ok(!bindBtn.includes('!policyLocked'), '绑定规则按钮不再对锁定场景策略隐藏')
  // 不是禁用：编辑按钮不得以 disabled=锁定 形态存在（渲染条件即上）。绑定按钮
  // 自有的加载态 :disabled（绑定快照在途）与此无关，不在此断言面内。
  assert.doesNotMatch(editBtn, /:disabled/, '编辑按钮必须不渲染（不是禁用）')
  // 判别自检：无条件渲染的编辑按钮（旧行为）必须被拒绝。
  assert.doesNotMatch(
    `<el-button size="small" link type="primary" @click="openDialog(row as PolicySummary)">编辑</el-button>`,
    /policyLocked/,
    '判别自检：旧的无条件编辑按钮必须不含 policyLocked',
  )
})

test('DS-SN-8：锁定时启用/停用开关不渲染（只读状态标签）；删除/迁移对托管策略恒不渲染；「复制」只对托管出现', () => {
  const page = code(PAGE)
  const statusCol = section(page, `:label="t('app.security.policies.table.status')"`, '</el-table-column>')
  assert.match(statusCol, /v-if="policyLocked\(row as PolicySummary\)"/, '锁定分支必须存在')
  const swAt = statusCol.indexOf('<el-switch')
  const lockedBranch = statusCol.slice(swAt, statusCol.indexOf('/>', swAt) + 2)
  assert.match(lockedBranch, /disabled/, '锁定行开关为禁用状态不可修改')
  assert.match(lockedBranch, /:model-value="row\.enabled"/, '锁定行开关绑定当前启用态')
  assert.match(statusCol, /v-else/, '未锁定行才渲染可切换开关（v-else 承载既有 el-tooltip+el-switch）')
  // 判别自检：无条件开关（旧行为）必须被拒绝。
  assert.doesNotMatch(
    `<template #default="{ row }"><el-tooltip><el-switch v-model="row.enabled" /></el-tooltip></template>`,
    /policyLocked/,
    '判别自检：旧的无条件开关必须不含锁定分支',
  )

  const actionsCol = section(page, `<el-table-column v-if="!isReadOnly" :label="t('app.security.policies.table.actions')"`, '</el-table-column>')
  assert.match(actionsCol, /v-if="!isManagedPolicy\(row as PolicySummary\) && policyTypeOf\(row as PolicySummary\) === 'mixed'"/, '迁移（拆分）按钮对托管策略不渲染（治理门恒拒绝）')
  const delIdx = actionsCol.indexOf(`v-if="!isManagedPolicy(row as PolicySummary)" size="small" link type="danger"`)
  assert.ok(delIdx >= 0, '删除按钮对托管策略不渲染（删除始终不允许）')
  const dupBtn = section(actionsCol, 'v-if="isManagedPolicy(row as PolicySummary)"', '</el-button>')
  assert.match(dupBtn, /app\.security\.policies\.managed\.duplicate/, '「复制」按钮走词条')
  assert.match(dupBtn, /:loading="duplicatingPolicyId === row\.id"/, '复制在途态锁行')
})

test('DS-SN-8：详情面（混合策略查看弹框）披露所属场景', () => {
  const page = code(PAGE)
  const rows = section(page, `rows: [
        { label: t('app.security.policies.editor.nameLabel'), value: d.name },`, ' : []),')
  assert.match(rows, /policyScenarioKeys\(d\)\.length \? \[\{ label: t\('app\.security\.policies\.managed\.scenarioLabel'\), value: policyScenarioKeys\(d\)\.map\(scenarioLabel\)/, '托管策略详情必须带「所属场景」行（与列表 chip 同一词条单源）')
  // 判别自检：无条件渲染的场景行（自建策略也显示）必须被拒绝。
  assert.doesNotMatch(
    `rows: [{ label: t('app.security.policies.managed.scenarioLabel'), value: scenarioLabel(d.scenario_key ?? '') }]`,
    /policyScenarioKeys\(d\)\.length \? \[/,
    '判别自检：无条件场景行必须不含条件展开',
  )
})

test('DS-SN-8：「复制」调用复制接口，成功后顶部动态提示并打开新策略', () => {
  const page = code(PAGE)
  const dup = member(page, 'const duplicatePolicy = async')
  assert.match(dup, /request\.post<APIResponse<\{ id: number \}>>\(`\/security\/policies\/\$\{row\.id\}\/duplicate`\)/, '端点=POST /security/policies/:id/duplicate')
  assert.match(dup, /showSaveResult\(res, t\('app\.security\.policies\.managed\.duplicated'\)\)/, '成功提示走顶部动态提示单源（showSaveResult）')
  assert.match(dup, /await fetchData\(\)/, '复制后回读列表')
  assert.match(dup, /policies\.value\.find\(\(p\) => p\.id === res\.data\?\.id\)/, '按返回 id 定位新策略')
  assert.match(dup, /await openDialog\(created\)/, '打开新策略')
  assert.match(dup, /if \(duplicatingPolicyId\.value !== null\) return/, '重入守卫（防双击双请求）')
  // 拒绝面：不另写文案——catch 不出现托管相关的新提示词
  assert.doesNotMatch(dup, /scenarioPolicyLocked|managed\.locked|toast\./, '拒绝/失败由全局拦截器既有通道提示，不另写文案')
})

test('DS-SN-8：customize_allowed 取自 GET /security/scenarios，页面加载取一次；取不到按锁定处理', () => {
  const page = code(PAGE)
  const load = member(page, 'const loadScenarioCustomize = async')
  assert.match(load, /request\.get<APIResponse<\{ intent\?: SecurityScenarioIntentView \}>>\('\/security\/scenarios'/, '数据源=场景目录接口')
  assert.match(load, /intent\?\.customize_allowed \?\? \{\}/, '只消费 intent.customize_allowed')
  assert.match(load, /catch \{ scenarioCustomizeAllowed\.value = \{\} \}/, '取不到时清空=按锁定处理')
  const mounted = section(page, 'onMounted(async () => {', '\n})')
  assert.match(mounted, /void loadScenarioCustomize\(\)/, '页面加载时取一次（不等待、不阻塞列表）')
  assert.equal((page.match(/void loadScenarioCustomize\(\)/g) ?? []).length, 1, '全页仅 mounted 一处调用（页面加载取一次）')
  const locked = section(page, 'const policyLocked = (row: PolicySummary)', '\n\n')
  assert.match(locked, /!== true/, '键缺失/未开启一律视为锁定（严格判断）')
})

test('DS-SN-9：场景名按稳定键映射词条，未知键回落键本身；zh/en 成对', () => {
  const page = code(PAGE)
  // 场景名单源在共用模块（策略页与站点规则的绑定弹框同一词典）；策略页从这里导入。
  const label = member(code('src/utils/scenarioBinding.ts'), 'export const scenarioLabel = (key: string)')
  assert.match(label, /app\.security\.policies\.managed\.scenario\.\$\{key\}/, '按后端稳定键查词条')
  assert.match(label, /return label === path \? key : label/, '未知键回落显示键本身（不报错不空白）')
  assert.match(page, /import \{[^}]*\bscenarioLabel\b[^}]*\} from '@\/utils\/scenarioBinding\.ts'/, '策略页使用共用实现，不各写一份')
  // 判别自检：无回落实现（直接返回词条）必须被拒绝。
  assert.doesNotMatch(
    'const scenarioLabel = (key: string): string => t(`app.security.policies.managed.scenario.${key}`)',
    /=== path \? key : label/,
    '判别自检：缺回落键的场景名函数必须不满足回落断言',
  )
  const keys = ['webAttack', 'dataLeak', 'sensitiveFiles', 'hotlink', 'csrf', 'falsePositive', 'cc', 'pathRateLimit', 'loginProtect', 'waitingRoom', 'autoban', 'threatIntel', 'geo', 'adminProtect', 'listLinkage']
  const zhBlock = section(code('src/locales/zh/security.ts'), '"managed": {', '\n    "stageName"')
  const enBlock = section(code('src/locales/en/security.ts'), '"managed": {', '\n    "stageName"')
  for (const key of keys) {
    assert.match(zhBlock, new RegExp(`"${key}": "`), `zh 缺场景词条：${key}`)
    assert.match(enBlock, new RegExp(`"${key}": "`), `en 缺场景词条：${key}`)
  }
  assert.match(zhBlock, /"tag": "场景"/)
  assert.match(enBlock, /"tag": "Scenario"/)
  assert.match(zhBlock, /"duplicate": "复制"/)
  assert.match(enBlock, /"duplicate": "Duplicate"/)
})

test('DS-SN-9：安全事件页两处「自动封禁名单」引导指向场景防护页，不再提默认策略', () => {
  const zh = code('src/locales/zh/security.ts')
  const en = code('src/locales/en/security.ts')
  const zh1 = zh.match(/"ineffectiveNotice": "([^"]*)"/)?.[1] ?? ''
  const zh2 = zh.match(/\n     "ineffective": "([^"]*)"/)?.[1] ?? ''
  assert.match(zh1, /场景防护页/, '列表头引导指向场景防护页')
  assert.match(zh2, /场景防护页/, '自动封禁配置引导指向场景防护页')
  assert.doesNotMatch(zh1 + zh2, /默认策略/, '两处引导不得再提「默认策略」')
  // en 词条含 \" 转义引号：值匹配必须容忍转义序列，否则在首个 \" 处截断
  const en1 = en.match(/"ineffectiveNotice": "((?:[^"\\]|\\.)*)"/)?.[1] ?? ''
  const en2 = en.match(/\n     "ineffective": "((?:[^"\\]|\\.)*)"/)?.[1] ?? ''
  assert.match(en1, /scenario protection page/, 'en 引导指向场景防护页')
  assert.match(en2, /scenario protection page/, 'en 引导指向场景防护页')
  assert.doesNotMatch(en1 + en2, /Default Policies/, 'en 引导不得再提 Default Policies')
})

test('DS-RH-12：默认策略目录/应用入口与弹框彻底消失', () => {
  const page = code(PAGE)
  for (const marker of ['default-catalog', 'apply-defaults', 'defaultsVisible', 'openDefaultsDialog', 'runApplyDefaults', 'loadDefaultsCatalog', 'defaultsSections', 'savedButCaddyReloadFailed']) {
    assert.doesNotMatch(page, new RegExp(marker.replace(/[-/\\^$*+?.()|[\]{}]/g, '\\$&')), `策略页不得再出现 ${marker}（默认策略入口已由场景页取代）`)
  }
  assert.doesNotMatch(page, /app\.security\.policies\.defaults\.(?!presets)/, '词条路径只允许保留 defaults.presets（预置名母本）')
})
