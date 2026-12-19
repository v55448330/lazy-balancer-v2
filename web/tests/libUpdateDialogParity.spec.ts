// 规则库更新详情弹框同形（DS-LG-12 / DS-LIB-5）：五个库的更新详情全部经同一个共享组件
// RuleLibUpdateDialog 渲染，分区序列在组件内只有一份——来源表（有来源的库）→ 定时更新排程
// → 更新日志 → 页脚。「定时更新排程」与「更新日志」之间不得再插入其他分区（任务状态 / 版本 /
// 最近更新归规则库表格的列）：多出的一块会把日志区挤出可视高度，工具行与日志面板都看不到。
import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code } from './_helpers.ts'

const communityPage = code('src/views/security/SecurityRules.vue')
const lazyPage = code('src/views/SecurityRuleSets.vue')
const sharedDialog = code('src/components/RuleLibUpdateDialog.vue')
const composable = code('src/composables/useLibUpdateDialog.ts')

const logHeader = `DialogSectionHeader :title="t('common.app.views.secRules.updateDialogs.updateLog')" />`
// el-table 后接否定前瞻：`el-table\b` 会在连字符前成词界，把每个 el-table-column 也数成一张表。
const sectionOrder = (src: string): string[] => [...src.matchAll(/<(DialogSectionHeader|el-table|RuleLibScheduleEditor|LogToolbarActions|LogStorageBar)(?![-\w])/g)].map((match) => match[1])

/** 每个排程编辑器到其后的「更新日志」标题之间，不得出现分区标题或字段行。 */
const scheduleToLogClean = (src: string): boolean => {
  let from = 0
  for (;;) {
    const scheduleAt = src.indexOf('<RuleLibScheduleEditor', from)
    if (scheduleAt < 0) return true
    const logAt = src.indexOf(logHeader, scheduleAt)
    if (logAt < 0) return false
    const between = src.slice(scheduleAt, logAt)
    if (between.includes('<DialogSectionHeader') || between.includes('<FormRow')) return false
    from = logAt + logHeader.length
  }
}

test('五个更新详情弹框的排程编辑器与更新日志之间没有其他分区', () => {
  // 排程编辑器与日志分区只存在于共享组件里：页面不再各自写一份弹框模板，
  // 五个弹框的分区序列因此不可能再各漂各的。
  for (const page of [communityPage, lazyPage]) {
    assert.equal(page.includes('<RuleLibScheduleEditor'), false, '页面不得再自带排程编辑器（须走共享弹框）')
    assert.equal(page.includes(logHeader), false, '页面不得再自带更新日志分区（须走共享弹框）')
  }
  assert.equal(scheduleToLogClean(sharedDialog), true)
  assert.deepEqual(sectionOrder(sharedDialog), ['DialogSectionHeader', 'el-table', 'RuleLibScheduleEditor', 'DialogSectionHeader', 'LogToolbarActions', 'LogStorageBar'])
  // 五个库都接到共享组件：社区页四个 + Lazy 一个，日志键各归各的任务日志。
  assert.equal([...communityPage.matchAll(/<RuleLibUpdateDialog\b/g)].length, 4)
  assert.equal([...lazyPage.matchAll(/<RuleLibUpdateDialog\b/g)].length, 1)
  for (const key of ['crs_update', 'ip2region_update', 'threat_update', 'crawlerbot_update']) assert.ok(communityPage.includes(`log-key="${key}"`), `${key} 未接到共享弹框`)
  assert.ok(lazyPage.includes('log-key="task:rule-pack-update"'))
  // 判别自检：在共享弹框的排程编辑器后插入一个分区标题，同一判据必须转红。
  const mutated = sharedDialog.replace(/(<RuleLibScheduleEditor[^]*?\/>)\n/, '$1\n    <DialogSectionHeader :title="x" />\n')
  assert.notEqual(mutated, sharedDialog)
  assert.equal(scheduleToLogClean(mutated), false)
  // 判别自检：没有日志标题的残缺模板同样转红。
  assert.equal(scheduleToLogClean(sharedDialog.replace(logHeader, '')), false)
})

test('Lazy 威胁库更新详情与其余规则库共用同一会话范式（不自带日志轮询）', () => {
  assert.equal(lazyPage.includes('useLibUpdateDialog<'), true)
  assert.equal(lazyPage.includes('useLogTailPolling('), false)
  assert.equal(composable.includes('readonly endpoints?:'), true)
  // 判别自检：去掉共享范式、换回自带轮询，判据转红。
  const mutated = lazyPage.replace('useLibUpdateDialog<', 'useOwnDialog<').replace('</script>', 'const x = useLogTailPolling({})\n</script>')
  assert.notEqual(mutated, lazyPage)
  assert.equal(mutated.includes('useLibUpdateDialog<'), false)
  assert.equal(mutated.includes('useLogTailPolling('), true)
})
