import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, elementSlice, matchBrace, member, openTags, repoCode, section } from './_helpers.ts'

test('IP 快捷添加统一走共享写入链，只有完成时才收起目标面板', () => {
  const page = code('src/views/security/IPLocationAction.vue')
  const execute = member(page, 'const executeAdd = async')
  assert.match(execute, /joinSpecificList\(/, '名单分支必须复用 useIpListAdd 的共享包装')
  assert.doesNotMatch(execute, /ensureListAndJoin|target\.policyId/, '已裁定不再自动建单并关联策略，只允许加入已存在名单')
  assert.doesNotMatch(execute, /request\.post<[^>]+>\(`\/security\/ip-lists\/\$\{target\.listId\}\/ips`/, '弹框不得保留第二份名单 POST')
  // done 分支按花括号配对取块：无界 `[\s\S]*` 能从 if 头匹配到块外的收起语句
  // （取消/失败路径照样收起面板也恒绿）。收起必须发生在 done 块内。
  const doneAt = execute.indexOf('if (done) {')
  assert.ok(doneAt > 0, '缺完成判定分支')
  const doneOpen = execute.indexOf('{', doneAt)
  const doneBlock = execute.slice(doneOpen + 1, matchBrace(execute, doneOpen))
  assert.match(doneBlock, /activeAddSide\.value = null/, '只有完成时才收起目标面板（取消/失败不得收起）')

  const association = code('src/composables/useTrustAssociation.ts')
  assert.match(association, /ensureListAndJoin = async \([^)]*\): Promise<boolean>/, '调用方需要可区分的完成/取消/失败结果')
})

test('IP 弹框首开先完成名单快照，再读取自动封禁，避免重复 GET', () => {
  const page = code('src/views/security/IPLocationAction.vue')
  const show = member(page, 'const onPopoverShow =')
  assert.match(show, /await loadAll\(\)/, '自动封禁读取前必须等待名单快照')
  assert.ok(show.indexOf('await loadAll()') < show.indexOf('loadAutoban()'), 'loadAutoban 不得与首次 loadAll 并发')
  assert.doesNotMatch(show, /void loadAll\(\)\s*void loadAutoban\(\)/, '首开并发会重复请求 /security/ip-lists')
})

test('策略向导关闭前核对完整编辑快照，脏状态需确认放弃', () => {
  const page = code('src/views/security/SecurityPolicies.vue')
  const snapshot = member(page, 'const wizardStateSnapshot =')
  // 13 字段与 wizardStateSnapshot 逐键对表（漏钉字段被移除=可编辑态静默丢弃修改）
  for (const field of ['form', 'ipACLList', 'ipWhitelist', 'ipWhitelistEnabled', 'ipBlacklistSelf', 'ipACLListRefs', 'ipWhitelistRefs', 'geoipCountries', 'crsRuleGroups', 'crsExcludedRows', 'selectedCustomRules', 'boundRules', 'bindingOrderEdits']) {
    assert.match(snapshot, new RegExp(`\\b${field}\\b`), `未保存判定遗漏 ${field}`)
  }
  const close = member(page, 'const beforeWizardClose =')
  assert.match(close, /if \(saving\.value\) return/, '保存中仍禁止关闭')
  assert.match(close, /if \(!wizardDirty\.value\)/, '无修改时直接关闭')
  assert.match(close, /ElMessageBox\.confirm\(/, '有未保存修改时必须确认')
  // i18n 后双钉:调用点钉键,zh 母本钉原文(任一漂移必红)
  assert.match(close, /t\('app\.security\.policies\.msg\.discard'\)/, '确认动作必须明示后果')
  assert.ok(code('src/locales/zh/security.ts').includes('放弃修改'), '放弃修改原文必须在 zh 母本词条中')
})

test('导入条目随保存合并：上限门按合并后生效条数拦截（早于任何 entries.push）', () => {
  // 2026-11-02 交互重设计：点导入即判定重复（弹框点名、不写表），新条目暂存；
  // 保存时合并暂存条目并走同一额度校验（重复条目在导入时已被排除）。
  const page = code('src/views/security/SecurityRules.vue')
  const importFlow = section(page, 'reader.onload = () => {', '\n  }')
  assert.match(importFlow, /computeImportOutcome\(existingValues, importLines/, '导入时必须走判定单源（弹重复框、暂存新条目）')
  assert.match(importFlow, /ipListForm\.value\.entries\.push\(\.\.\.outcome\.newEntries\)/, '新条目导入即渲染进条目表')
  const save = member(page, 'const saveIpList =')
  const cap = save.indexOf('activeEntryCount > IP_LIST_MAX_ENTRIES')
  assert.ok(cap >= 0, '上限门按含导入条目的全量表校验')
  assert.match(save, /autobanEntryExpired/, '现有到期条目不得占用导入额度')
})

test('威胁大屏配置到达前和读取失败时均不默认全量采样', () => {
  const page = code('src/views/security/ThreatScreen.vue')
  assert.match(page, /const activeSampleN = ref\(0\)/, '首帧必须以关闭采样起步')
  const load = member(page, 'async function loadServerCentroid')
  assert.match(load, /activeSampleN\.value = flowSampleN\.value === 0 \? 0 : 1/, '配置到达后再按配置启用采样')
  const catchAt = load.indexOf('} catch {')
  assert.ok(catchAt > 0, '缺配置读取失败分支（marker 漂移时切片空转=假绿）')
  const failure = load.slice(catchAt)
  assert.doesNotMatch(failure, /activeSampleN\.value = 1/, '配置失败不得回退全量')
})

test('拦截页刷新失败横幅区分旧快照与空列表', () => {
  const page = code('src/views/security/SecurityBlockPages.vue')
  // i18n 后双钉:调用点钉键,zh 母本钉两句横幅原文(任一漂移必红)
  assert.match(page, /pages\.length > 0 \? t\('app\.security\.blockPages\.alert\.loadFailedStale'\) : t\('app\.security\.blockPages\.alert\.loadFailedEmpty'\)/)
  assert.ok(code('src/locales/zh/security.ts').includes('拦截页面加载失败：当前显示的是上次成功结果'), '旧快照横幅原文必须在 zh 母本词条中')
  assert.ok(code('src/locales/zh/security.ts').includes('拦截页面加载失败：列表为空不代表没有页面'), '空列表横幅原文必须在 zh 母本词条中')
})

test('安全总览今日计数 tooltip 仅拦截列保留（同一计算文案单源）', () => {
  const page = code('src/views/security/SecurityOverview.vue')
  assert.match(page, /const todayCountTip = computed\(/)
  assert.equal((page.match(/<el-tooltip[^>]*:content="todayCountTip"/g) ?? []).length, 1, '重设计后仅拦截列保留口径 tooltip')
  // i18n 后双钉:调用点钉键(全页仅一处),zh 母本钉原文(任一漂移必红)
  assert.equal((page.match(/t\('app\.security\.overview\.status\.tipReserved'\)/g) ?? []).length, 1, '完整口径文案只能保留一份')
  assert.ok(code('src/locales/zh/security.ts').includes('总量含私网/保留地址事件'), '完整口径原文必须在 zh 母本词条中')
})

test('拦截页恒为双档：无响应模式单选，JSON 页签常驻且可高亮编辑', () => {
  const page = code('src/views/security/SecurityBlockPages.vue')
  assert.doesNotMatch(page, /bodyMode|singleContentType|modeSingle|dualModeTip/, '旧单档/响应模式选择必须移除')
  assert.match(page, /<el-tab-pane :label="t\('app.security.blockPages.dialog.labelJson'\)" name="json">/, 'JSON 页签不得再受单/双档条件控制')
  assert.match(page, /<CodeEditor[^>]*v-model="form\.json_content"[^>]*language="json"/, 'JSON 输入必须使用 json 高亮编辑器')
  assert.match(page, /previewFromContent\(row\.content \|\| '', row\.json_content \|\| '', row\.content_type\)/, '预览回退必须从页面 HTML 派生，不得写死文案——列表行预览把页面 HTML 交给 previewFromContent（JSON 回退由同一份 HTML 派生，行为见 securityPagesRefsAndPreview.spec）')
})

test('关联规则链条目：统一序号+阶段色类，不再出现阶段 0 特判文案', () => {
  const page = code('src/views/security/SecurityPolicies.vue')
  assert.doesNotMatch(page, /stage0Precedence|isStage0ChainEntry/, '阶段 0 特殊措辞/判定必须移除')
  assert.match(page, /return `\$\{index \+ 1\}\.\$\{name\}`/, '链条目必须统一按序号展示')
  assert.match(page, /\['stage-' \+ chainEntryStageKey\(entry\)/, '每条目必须带阶段色类')
  for (const cls of ['stage-0', 'stage-1', 'stage-2', 'stage-3']) {
    assert.ok(page.includes(`.binding-order-chip.${cls} {`), `${cls} 必须定义独立颜色`)
  }
  assert.match(page, /\.binding-order-chip\.is-self \{ font-weight: 700;/, '本策略必须加粗')
})

test('安全策略可选拦截响应方式（auto/html/json）', () => {
  const page = code('src/views/security/SecurityPolicies.vue')
  assert.match(page, /v-model="form\.block_response_mode"/)
  // 无界通配会从他控件（human 验证的 value="auto"）起匹配，删掉本组选项仍绿。
  // 收敛到 v-model 所在的 el-radio-group 切片内逐值断言三个选项。
  const groupAt = page.indexOf('v-model="form.block_response_mode"')
  assert.ok(groupAt > 0, '缺拦截响应方式单选组')
  const groupOpen = page.lastIndexOf('<el-radio-group', groupAt)
  const group = elementSlice(page, groupOpen, 'el-radio-group')
  const values = openTags(group, 'el-radio-button').map((tag) => /value="([^"]+)"/.exec(tag)?.[1])
  assert.deepEqual(values, ['auto', 'html', 'json'], '响应方式组内必须恰好三选项 auto/html/json（删任一选项必红）')
  const payload = code('src/utils/policyPayload.ts')
  assert.match(payload, /block_response_mode: input\.blockResponseMode/)
})

test('内置人机验证页（9005 滑块 / 9006 JS）名称/描述支持中英切换', () => {
  // 身份/显示码单源在后端（models.BuiltinBlockPageIdentities），前端按码查词条。
  const go = repoCode('internal/models/security.go')
  assert.match(go, /"block_page\.humanVerifySlider", "滑块人机验证页面"/, '9005 必须下发 block_page.humanVerifySlider 显示码')
  assert.match(go, /"block_page\.humanVerifyJs", "JS 人机验证页面"/, '9006 必须下发 block_page.humanVerifyJs 显示码')
  const util = code('src/utils/builtinBlockPages.ts')
  assert.match(util, /name_key/, '前端必须按 name_key 渲染（不得回退按 id 硬编码映射）')
  const zh = code('src/locales/zh/security.ts')
  const en = code('src/locales/en/security.ts')
  assert.match(zh, /"humanVerifySlider": \{ "name": "滑块人机验证页面"/)
  assert.match(zh, /"humanVerifyJs": \{ "name": "JS 人机验证页面"/)
  assert.match(en, /"humanVerifySlider": \{ "name": "Slider Human Verification Page"/)
  assert.match(en, /"humanVerifyJs": \{ "name": "JS Human Verification Page"/)
})
