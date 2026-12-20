// 「检查更新」入口与弹框的接线钉（DS-UP-3，2026-12-21 用户裁定）：
// 检查统一由「版本与升级」卡头的按钮触发；结果弹框（UpgradeOptionsDialog）按正式版/
// 测试版分页签展示后端给出的可选版本与各自的升级结论。进页面不做任何自动检查。
import assert from 'node:assert/strict'
import test from 'node:test'
import { code, section } from './_helpers.ts'

const panelPath = 'src/components/settings/AppUpgradePanel.vue'
const dialogPath = 'src/components/settings/UpgradeOptionsDialog.vue'
const hostPath = 'src/views/settings/BasicSettings.vue'

test('接线钉：弹框 = DialogHeader + el-tabs，页签随后端可选版本生成，说明插值渲染', () => {
  const dialog = code(dialogPath)
  const start = dialog.indexOf(':model-value="modelValue"')
  assert.ok(start > 0, '结果弹框存在')
  const body = dialog.slice(start, dialog.indexOf('</el-dialog>', start))
  assert.ok(body.includes('<DialogHeader'), '弹框头使用统一 DialogHeader')
  assert.ok(body.includes("title=\"t('app.settings.basic.update.title')\""))
  assert.ok(body.includes('<el-tabs v-model="activeTab">'))
  // 没有可选版本的通道不出页签：页签由 v-for 按 options 生成，不再各写一个固定页签。
  assert.ok(body.includes('v-for="option in orderedOptions"'), '页签随后端可选版本生成')
  assert.doesNotMatch(body, /<el-tab-pane v-if="(stableUpdate|betaUpdate)"/, '固定的稳定版/测试版页签已由数据驱动取代')
  assert.ok(body.includes('{{ option.version }}'))
  assert.ok(body.includes('<li v-for="note in option.notes" :key="note">{{ note }}</li>'), '发布说明逐条插值渲染（textContent）')
  assert.ok(!body.includes('v-html'), '弹框禁 v-html（防注入，数据源可信仍按规范）')
  assert.ok(body.includes('href="https://www.lazybalancer.org/docs.html#changelog"'), '页脚官网更新日志链接')
  assert.ok(body.includes('target="_blank"') && body.includes('rel="noopener"'))
  assert.ok(body.includes("emit('update:modelValue', false)"), '页脚关闭')
})

test('接线钉：可升级的页签才出现「升级到此版本」；不可升级的页签说明原因', () => {
  const dialog = code(dialogPath)
  const verdict = section(dialog, '<div class="dialog-panel release-panel">', '</el-tab-pane>')
  assert.ok(verdict.includes('<div v-if="option.preflight.ready" class="release-upgrade">'))
  assert.ok(verdict.includes('<el-alert type="warning" :closable="false" show-icon :title="t(\'app.settings.appUpgrade.downtimeNotice\')" />'), '可升级时给出停机提示')
  assert.ok(verdict.includes(':disabled="disabled || active" @click="emit(\'start\', option)"'), '升级按钮受宿主的只读/在途状态约束，点击交回所选选项')
  assert.ok(verdict.includes('<FormNote v-else block>'), '不可升级时是说明块而不是按钮')
  assert.ok(verdict.includes('{{ unavailableReason(option) }}'))
  // 判别自检：把 ready 条件去掉，上面的「可升级才出现」必须判红。
  const unconditional = dialog.replace('<div v-if="option.preflight.ready" class="release-upgrade">', '<div class="release-upgrade">')
  assert.ok(!section(unconditional, '<div class="dialog-panel release-panel">', '</el-tab-pane>').includes('<div v-if="option.preflight.ready" class="release-upgrade">'))
})

test('接线钉：弹框自己不发请求——检查、启动与状态都在宿主', () => {
  const dialog = code(dialogPath)
  assert.doesNotMatch(dialog, /import \{[^}]*\} from '@\/api\/appUpgrade'|request\.(get|post|put)/, '弹框只展示与转发事件（类型导入不算：它不产生调用）')
  const panel = code(panelPath)
  assert.ok(panel.includes("<UpgradeOptionsDialog"), '升级面板挂载结果弹框')
  assert.ok(panel.includes('@start="start"'), '启动动作由面板执行')
  // 只读与在途状态原样传给弹框。
  for (const prop of [':disabled="disabled"', ':active="active"', ':starting="starting"']) assert.ok(panel.includes(prop), `面板必须把 ${prop} 传给弹框`)
})

test('接线钉：进页面不做任何自动检查，也没有徽标入口', () => {
  const host = code(hostPath)
  const mountedStart = host.indexOf('onMounted(async () => {')
  assert.ok(mountedStart > 0, 'onMounted 存在')
  const mounted = host.slice(mountedStart, host.indexOf('\n})', mountedStart))
  assert.ok(!/check|upgrade/i.test(mounted), 'onMounted 里不得出现任何升级检查调用')
  assert.ok(!host.includes('setInterval'), '全文件零轮询')
  assert.ok(!host.includes('<el-dialog v-model="updateDialogVisible"'), '宿主不再内联更新弹框')
  const summary = section(code(panelPath), '<div class="upgrade-summary"', '<FormNote v-if="')
  assert.ok(summary.includes('<StatusTag tone="info">{{ currentVersion || status.current_version ||'), '版本行使用合并后的唯一当前版本')
  assert.doesNotMatch(summary, /AccessibleLink|badgeHint|updateBadgeVersion/, '版本行不再挂徽标')
  assert.ok(!code('src/locales/zh/settings.ts').includes('"badgeHint"'), '徽标词条随徽标一起删除')
})
