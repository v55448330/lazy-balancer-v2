// 规则库更新详情弹框同形（DS-LG-12）：五个弹框共用 useLibUpdateDialog 会话范式，
// 且分区序列一致——来源表（有来源的库）→ 定时更新排程 → 更新日志 → 页脚。
// 「定时更新排程」与「更新日志」之间不得再插入其他分区（任务状态 / 版本 / 最近更新
// 归规则库表格的列，不在弹框里重复）：多出的一块会把日志区挤出可视高度，工具行与
// 日志面板都看不到，静态工具行守卫却仍是绿的。
import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code } from './_helpers.ts'

const communityPage = code('src/views/security/SecurityRules.vue')
const lazyPage = code('src/views/SecurityRuleSets.vue')
const composable = code('src/composables/useLibUpdateDialog.ts')

const logHeader = `DialogSectionHeader :title="t('common.app.views.secRules.updateDialogs.updateLog')" />`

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
  assert.equal(scheduleToLogClean(communityPage), true)
  assert.equal(scheduleToLogClean(lazyPage), true)
  // 判别自检：在 Lazy 弹框的排程编辑器后插入一个分区标题，同一判据必须转红。
  const mutated = lazyPage.replace(/(<RuleLibScheduleEditor[^]*?\/>)\n/, '$1\n    <DialogSectionHeader :title="x" />\n')
  assert.notEqual(mutated, lazyPage)
  assert.equal(scheduleToLogClean(mutated), false)
  // 判别自检：没有日志标题的残缺模板同样转红。
  assert.equal(scheduleToLogClean(lazyPage.replace(logHeader, '')), false)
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
