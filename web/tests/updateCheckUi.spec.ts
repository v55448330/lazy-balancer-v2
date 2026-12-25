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
  assert.ok(verdict.includes(':disabled="disabled || active" @click="confirmStart(option)"'), '升级按钮受宿主的只读/在途状态约束；点击先确认（2026-12-26 用户裁定），不直接交给宿主')
  assert.doesNotMatch(verdict, /@click="emit\('start'/, '升级会停机替换容器，是不可逆动作：不得点击即启动')
  // 确认框：警告类型，标题点名目标版本，正文沿用停机提示；确认之后才把所选选项交给宿主。
  const confirmBlock = section(dialog, 'const confirmStart = async', '\n}\n')
  assert.match(confirmBlock, /ElMessageBox\.confirm\(/)
  assert.match(confirmBlock, /t\('app\.settings\.appUpgrade\.downtimeNotice'\)/, '确认框正文沿用停机提示')
  assert.match(confirmBlock, /startConfirmTitle', \{ version: option\.version \}\)/, '确认框标题点名目标版本')
  assert.match(confirmBlock, /type: 'warning'/)
  assert.ok(confirmBlock.indexOf('ElMessageBox.confirm(') < confirmBlock.indexOf("emit('start', option)"), '确认在前，启动在后')
  // 不可升级：与可升级分区落在同一位置，同样有分隔线（<template v-else> 分支，符合弹框节奏守卫的分支约定）。
  assert.match(verdict, /<template v-else>\s*<div class="release-unavailable">\s*<FormNote block>/, '不可升级时是带分隔的说明块而不是按钮')
  assert.ok(verdict.includes('{{ unavailableReason(option) }}'))
  // 判别自检：把 ready 条件去掉，上面的「可升级才出现」必须判红。
  const unconditional = dialog.replace('<div v-if="option.preflight.ready" class="release-upgrade">', '<div class="release-upgrade">')
  assert.ok(!section(unconditional, '<div class="dialog-panel release-panel">', '</el-tab-pane>').includes('<div v-if="option.preflight.ready" class="release-upgrade">'))
})

test('措辞钉：页签叫正式版 / 测试版，按钮点名升级到此版本，形态说明指向卡片而不是「下方」', () => {
  const zh = code('src/locales/zh/settings.ts')
  const en = code('src/locales/en/settings.ts')
  const value = (text: string, key: string): string => {
    const matches = [...text.matchAll(new RegExp(`"${key}": "([^"\\n]*)"`, 'g'))]
    assert.equal(matches.length, 1, `词条 ${key} 应恰有一处`)
    return matches[0][1]
  }
  // 发布渠道只有「正式版」与「测试版」两个叫法（2026-11-11 用户裁定的命名口径）。
  assert.equal(value(zh, 'stable'), '正式版')
  assert.equal(value(zh, 'beta'), '测试版')
  assert.equal(value(en, 'stable'), 'Stable')
  // 两个版本并列时按钮必须点名装的是哪一个。
  assert.equal(value(zh, 'startBtn'), '升级到此版本')
  assert.equal(value(en, 'startBtn'), 'Upgrade to this version')
  // 形态说明同时出现在卡片与弹框里：单容器部署的手动路径是按官网说明重建容器——卡片上并不显示
  // 什么命令（宿主机更新器命令只在需要时才出现），所以不得指向「下方」或「卡片中的命令」。
  const cards: Array<[string, RegExp]> = [[zh, /按官网说明拉取新镜像后重建容器/], [en, /following the website guide/]]
  for (const [text, card] of cards) {
    const shape = section(text, '"shape": {', '},')
    assert.doesNotMatch(shape, /下方|below|卡片中的命令/)
    for (const key of ['non-compose', 'unknown']) assert.match(section(shape, `"${key}": "`, '"'), card)
  }
})

test('接线钉：弹框宽 960（签名摘要单行），预检全部通过时不逐条列出（2026-12-26 用户裁定）', () => {
  const dialog = code(dialogPath)
  assert.match(dialog, /width="min\(960px, 94vw\)"/, '规范档位；640 档签名摘要会折成两行')
  // 未通过时仍要用 checks 找出失败项并说明原因（unavailableReason），所以只禁「逐条列出的清单」本身。
  assert.doesNotMatch(dialog, /upgrade-checks|v-for="check in option\.preflight\.checks"/, '全部通过的预检项不再逐条列出')
  assert.match(dialog, /const failed = option\.preflight\.checks\.find\(\(check\) => check\.status !== 'passed'\)/, '未通过时仍定位失败项说明原因')
  const verdict = section(dialog, '<div class="dialog-panel release-panel">', '</el-tab-pane>')
  assert.ok(verdict.includes('<code class="upgrade-digest">{{ option.preflight.image_digest }}</code>'), '签名摘要保留')
  // 判别自检：旧实现（640 宽 + 逐条列出通过项）会被同一组判据判红。
  const legacy = '<el-dialog width="min(640px, 94vw)"><div class="upgrade-checks"><FormNote v-for="check in option.preflight.checks" :key="check.key" block>'
  assert.match(legacy, /upgrade-checks|preflight\.checks/)
  assert.doesNotMatch(legacy, /min\(960px, 94vw\)/)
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
