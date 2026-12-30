// 写表单「保存中冻结」与破坏性操作「占位先于确认」的接线钉。
//
// ① 保存中冻结：payload 跨多个 await 组装、成功后由父级回填/关窗——在途时的编辑
//    会让「是否生效」取决于编辑落在哪个 await 之后，且成功提示不披露被丢弃的字段。
//    统一口径 formFrozen = isReadOnly || saving（策略向导先例），且内层控件不得用
//    `:disabled="isReadOnly"` 把表单级 disabled 遮掉（EP 取 props.disabled ?? form.disabled）。
// ② 占位先于确认：确认框悬挂期同样没有门，双击/连点会叠出第二个确认框与重复写。
//
// 运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, member, openTags, section } from './_helpers.ts'

const at = (text: string, needle: string, what: string): number => {
  const index = text.indexOf(needle)
  assert.ok(index >= 0, `missing ${what}: ${needle}`)
  return index
}

test('基础设置卡：整卡 formFrozen，卡内不残留只读门', () => {
  const page = code('src/views/settings/BasicSettings.vue')
  assert.match(page, /const formFrozen = computed\(\(\) => isReadOnly\.value \|\| saving\.value\)/)
  assert.match(page, /<el-form [^>]*:model="settings" [^>]*class="[^"]*settings-form page-form[^"]*" [^>]*:disabled="formFrozen"/)
  const card = section(page, '<el-form label-position="left" label-width="auto" :model="settings"', '</el-form>')
  assert.doesNotMatch(card, /:disabled="isReadOnly"/, '内层只读门会遮掉表单级冻结（EP: props.disabled ?? form.disabled）')
})

test('Caddy 全局配置卡：整卡 formFrozen（Caddy 应用可达数秒）', () => {
  const page = code('src/views/settings/CaddyGlobalSettings.vue')
  assert.match(page, /const formFrozen = computed\(\(\) => isReadOnly\.value \|\| saving\.value\)/)
  assert.match(page, /<el-form [^>]*:model="settings" [^>]*class="[^"]*caddy-form page-form[^"]*" [^>]*:disabled="formFrozen"/)
  assert.match(page, /<ProxyTimeoutFields[^>]*:disabled="formFrozen"/)
  const card = section(page, '<el-form label-position="left" label-width="auto" :model="settings"', '</el-form>')
  assert.doesNotMatch(card, /:disabled="isReadOnly"/)
})

test('免费证书：ACME 卡与 DNS 配置弹框在保存中冻结', () => {
  const page = code('src/views/settings/FreeCertificates.vue')
  assert.match(page, /<el-form [^>]*:model="global" [^>]*:disabled="isReadOnly \|\| savingGlobal"/)
  // 140px：最长官方标签「AccessKey Secret」单行不折行（弹框宽 640px 配套）
  assert.match(page, /<el-form [^>]*:model="form" [^>]*class="[^"]*lb-form[^"]*" [^>]*:disabled="savingConfig"/)
})

test('OIDC 弹框：整表单 formFrozen + 保存中不可 ESC/X 关闭', () => {
  const page = code('src/views/settings/OIDCSettings.vue')
  assert.match(page, /const formFrozen = computed\(\(\) => isReadOnly\.value \|\| saving\.value\)/)
  // 启用开关关闭时整表单同样禁用（开关本身在表单之外，不受此影响）。
  assert.match(page, /<el-form :disabled="formFrozen \|\| !form\.enabled">/)
  assert.ok(openTags(page, 'el-dialog').some((tag) => tag.includes(':close-on-press-escape="!saving"') && tag.includes(':show-close="!saving"')))
})

test('拦截页编辑器：保存中冻结（含 CodeEditor readonly）', () => {
  const page = code('src/views/security/SecurityBlockPages.vue')
  assert.match(page, /<el-form [^>]*:model="form" [^>]*class="block-page-form[^"]*"[^>]*:disabled="saving"/)
  assert.match(page, /<CodeEditor[^>]*:readonly="saving"/)
  assert.match(page, /show-word-limit :readonly="isReadOnly \|\| currentPage\?\.is_default \|\| currentPage\?\.is_builtin \|\| saving"/)
})

test('安全规则页：自定义规则与地址列表表单保存中冻结', () => {
  const page = code('src/views/security/SecurityRules.vue')
  assert.match(page, /<el-form label-position="left" label-width="auto" :model="ruleForm" :disabled="isReadOnly \|\| savingRule(?: \|\| editingRuleScenarioManaged)?">/)
  assert.ok(page.includes('editingRuleScenarioManaged'), '场景托管规则查看态只读标记必须存在')
  assert.ok(openTags(page, 'el-form').some((tag) => tag.includes('v-loading="loadingIpListDetail"') && tag.includes(':disabled="savingIpList"')))
  // 2026-11-26：内置名单（system=1）的名称/描述/分类改为预置码只读展示，可编辑行
  // 仍是表单输入；两者都必须冻结在保存中（同一个 disabled 表达式，缺一即红）。
  const fieldInputs = openTags(page, 'el-input').filter((tag) =>
    tag.includes('v-model="ipListForm.name"') || tag.includes('v-model="ipListForm.description"'))
  assert.equal(fieldInputs.length, 2, '可编辑行的名称/描述输入必须存在')
  for (const tag of fieldInputs) {
    assert.ok(tag.includes(':disabled="ipListDialogReadOnly || savingIpList"'), '名称/描述字段必须统一冻结表达式')
  }
  assert.ok(openTags(page, 'el-select').some((tag) =>
    tag.includes('v-model="ipListForm.category"') && tag.includes(':disabled="ipListDialogReadOnly || savingIpList"')), '分类字段必须同口径冻结')
})

test('自动封禁名单：最终复核 GET 前进入保存态并在 finally 释放', () => {
  const page = code('src/views/security/SecurityRules.vue')
  const save = section(page, 'const saveIpList = async', 'const deletingIpListId')
  const savingAt = at(save, 'savingIpList.value = true', '名单保存占位')
  const verifyAt = at(save, 'mergeFreshAutobanEntries(editingIpListId.value, entries)', '最终复核 GET')
  assert.ok(savingAt < verifyAt, '复核在途时表单必须已经冻结')
  assert.match(save, /finally \{ savingIpList\.value = false \}/)
})

test('共享定时更新编辑器：保存中冻结星期、时间与保存入口', () => {
  const editor = code('src/components/RuleLibScheduleEditor.vue')
  assert.match(editor, /const controlsDisabled = computed\(\(\) => props\.disabled \|\| props\.saving \|\| Boolean\(props\.unavailableHint\)\)/)
  assert.match(section(editor, 'const emitSave = ', '</script>'), /if \(props\.saving\) return/)
})

test('绑定编辑器：保存中冻结策略/规则选择与分页（含函数级守卫）', () => {
  const page = code('src/components/SecurityBindingEditor.vue')
  assert.ok(openTags(page, 'el-select').some((tag) => tag.includes(':multiple="!section.single"') && tag.includes(':disabled="saving || section.tcpLocked === true"')))
  assert.ok(openTags(page, 'el-input').some((tag) => tag.includes('class="picker-search"') && tag.includes(':disabled="saving"')))
  assert.match(page, /:disabled="pickerSelectableRules\.length === 0 \|\| saving"/)
  assert.match(page, /:disabled="saving \|\| pickerWouldExceed\(rule\)"/)
  assert.match(page, /small\s*:disabled="saving"/)
  const toggleRule = section(page, 'const toggleRule = ', 'const toggleSelectAll = ')
  assert.match(toggleRule, /if \(saving\.value\) return/)
  assert.match(section(page, 'const toggleSelectAll = ', 'const policyTypeById'), /if \(saving\.value\) return/)
})

test('自动封禁配置弹框：保存中禁 ESC/X/取消并冻结表单', () => {
  const page = code('src/views/security/SecurityEvents.vue')
  assert.ok(openTags(page, 'el-dialog').some((tag) => tag.includes(':close-on-press-escape="!autobanSaving"') && tag.includes(':show-close="!autobanSaving"')))
  assert.ok(openTags(page, 'el-form').some((tag) => tag.includes(':model="autobanForm"') && tag.includes(':disabled="autobanSaving"')))
  assert.match(page, /<el-button[^>]*:disabled="autobanSaving"[^>]*@click="autobanDialogVisible = false"[^>]*>\{\{ t\('app\.security\.events\.cancel'\) \}\}<\/el-button>/)
})

test('自动封禁禁用：占位先于确认并在 finally 释放', () => {
  const page = code('src/views/security/SecurityEvents.vue')
  const toggle = section(page, 'const toggleAutobanEnabled = ', 'const ctxWafFamily')
  const pendingAt = at(toggle, 'autobanToggling.value = true', '禁用占位')
  const confirmAt = at(toggle, 'await ElMessageBox.confirm', '禁用确认')
  assert.ok(pendingAt < confirmAt, '确认阶段必须已经单飞')
  assert.match(toggle, /finally \{ autobanToggling\.value = false \}/)
})

test('规则向导：保存中各步表单冻结、步骤条与前进/后退锁定', () => {
  const page = code('src/views/Rules.vue')
  const wizard = section(page, '<el-dialog v-model="wizardVisible"', '<template #footer>')
  // 名册式判定：向导内每个绑定 wizardForm 的表单都必须冻结。计数门
  // （forms.length === 4）在合并/拆分表单或新增步骤时假红又不表达语义；
  // 这里只保留「扫描面下限」自检，防止开标签解析失效后恒绿。
  const forms = openTags(wizard, 'el-form').filter((tag) => tag.includes(':model="wizardForm"'))
  assert.ok(forms.length >= 4, `向导内绑定 wizardForm 的表单异常偏少（${forms.length}）`)
  for (const form of forms) assert.match(form, /:disabled="saving"/, `表单未冻结：${form}`)
  assert.match(page, /const stepsClickable = computed\(\(\) => editingRule\.value !== null && !saving\.value\)/)
  assert.match(section(page, 'const moveToAdjacentWizardStep = ', 'const findDuplicateUpstream'), /if \(saving\.value\) return/)
  assert.match(page, /<el-button[^>]*v-if="hasPreviousStep"[^>]*:disabled="saving"[^>]*@click="prevStep"/)
  assert.match(page, /<el-button[^>]*v-if="hasNextStep"[^>]*type="primary"[^>]*:disabled="saving"[^>]*@click="nextStep"/)
  // 策略卡片选择同样在保存中冻结
  assert.match(section(page, 'const selectStrategy = ', 'const applyNtlmTakeover'), /if \(ntlmOn\.value \|\| saving\.value\) return/)
})

test('仪表盘 Caddy 控制：占位先于确认（连点不叠第二次重启/停止）', () => {
  const page = code('src/views/Dashboard.vue')
  const control = member(page, 'const controlCaddy = ')
  const pendingAt = at(control, 'caddyLoading.value = true', 'caddyLoading 置位')
  const confirmAt = at(control, 'await ElMessageBox.confirm(actionDesc', 'Caddy 确认框')
  assert.ok(pendingAt < confirmAt, '占位必须早于确认框')
  assert.match(control, /if \(caddyLoading\.value\) return/)
  assert.match(control, /if \(!disposed\) caddyLoading\.value = false/)
})

test('API 密钥启用/禁用：占位先于确认，finally 释放', () => {
  const page = code('src/views/Keys.vue')
  const toggle = member(page, 'const toggleKey = ')
  const pendingAt = at(toggle, 'togglePendingId.value = key.id', '密钥占位')
  const confirmAt = at(toggle, 'common.app.views.keys.disableConfirmMsg', '密钥禁用确认')
  assert.ok(pendingAt < confirmAt, '占位必须早于确认框')
  assert.ok(code('src/locales/zh/views.ts').includes('确定要禁用 API 密钥'), '禁用确认原文必须在 zh 母本词条中')
  assert.match(toggle, /finally \{\s*togglePendingId\.value = null\s*\}/)
})

test('用户启用/禁用：占位先于确认，取消回滚乐观开关后仍释放占位', () => {
  const page = code('src/views/Users.vue')
  const toggle = member(page, 'const handleToggleStatus = ')
  const pendingAt = at(toggle, 'switchingIds.value.add(id)', '用户占位')
  const confirmAt = at(toggle, 'if (!isEnabled)', '用户禁用确认分支')
  assert.ok(confirmAt > pendingAt && toggle.indexOf('ElMessageBox.confirm', confirmAt) > confirmAt, '禁用分支必须先弹确认')
  assert.match(toggle, /finally \{\s*switchingIds\.value\.delete\(id\)\s*\}/)
})
