/**
 * DS-TB-28 任务监控按场景分组 = 分类页签导航（DESIGN_SPEC §27.41）。
 *
 * 2026-12-23 修订。分组行曾是表格 data 的成员、经 span-method 跨列渲染：被跨列的行其余列照样渲染，
 * 单元格宽度为 0，但里面的开关 / 标签 /「日志」「详情」按钮会溢出到表格右缘——页面被撑出横向滚动条；
 * 点中那些按钮就是对一条没有 id / name 的「行」执行打开详情 / 日志（黑遮罩 + TypeError reading 'match'）。
 * 现在分类是任务表上方的页签（带计数），表格 data 只含任务行。
 *
 * 本规格钉四件事：
 *   1. 页签集合（纯函数）：`全部` 在首位 + 各分类按 categoryOrder 排序（未登记分类排最后），计数取自筛选后的行；
 *   2. 结构：任务表 data 只有任务行，页面不再有分组行 / span-method；分类页签直接绑定分类筛选；
 *   3. 页签文案：分类名走既有 categories 词条，数量经 .tm-count 显示，zh/en 成对；
 *   4. 强制安全任务（DS-TB-29）：调度列显示「必须运行」标签，不渲染开关。
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, repoCode, section } from './_helpers.ts'
import { categoryOrder, listTaskCategories } from '../src/utils/taskGrouping.ts'

const page = code('src/views/settings/TaskMonitor.vue')

test('DS-TB-28 页签集合：全部在首位，分类按 categoryOrder 排序，计数取自筛选后的行', () => {
  const row = (id: string, category: string) => ({ id, category })
  // 乱序输入：通知先于安全防护、同分类不连续、含未登记分类。
  const all = [row('n1', '通知'), row('s1', '安全防护'), row('n2', '通知'), row('c1', '系统'), row('b1', '备份'), row('k1', '集群'), row('ce1', '证书'), row('x1', '未登记分类')]
  // 当前筛选（类型 / 关键词）后只剩两行：计数随之变化；被筛空的分类页签仍在（计数 0），
  // 否则选中的页签会在筛选时凭空消失。
  const visible = [row('s1', '安全防护'), row('n1', '通知')]
  const tabs = listTaskCategories(all, visible)
  // 页签集合取自全部任务行里出现过的分类（这里是 7 个，没有云服务行），顺序 = categoryOrder；未登记分类排最后。
  assert.deepEqual(tabs.map((t) => t.key), ['all', '安全防护', '证书', '备份', '集群', '系统', '通知', '未登记分类'])
  assert.deepEqual(tabs.map((t) => t.count), [2, 1, 0, 0, 0, 0, 1, 0])
  // 只有出现过的分类才有页签：空列表只剩「全部」（计数 0）。
  assert.deepEqual(listTaskCategories([], []), [{ key: 'all', count: 0 }])
  // categoryOrder 是页签顺序的单源，登记的七个分类齐全；云服务排在备份之后、集群之前。
  for (const key of ['安全防护', '证书', '备份', '云服务', '集群', '系统', '通知']) {
    assert.ok(key in categoryOrder, `categoryOrder 缺 ${key}`)
  }
  assert.ok(categoryOrder['备份']! < categoryOrder['云服务']! && categoryOrder['云服务']! < categoryOrder['集群']!, '云服务分类应紧随备份')
})

test('DS-TB-28 结构：任务表 data 只有任务行，分类页签绑定分类筛选，不再有分组行 / span-method', () => {
  // 页签直接绑定分类筛选（v-model），页签集合是派生值（纯函数单源 listTaskCategories）。
  assert.match(page, /<el-tabs v-model="categoryFilter" class="tm-category-tabs">/, '分类页签必须直接绑定分类筛选')
  assert.match(page, /v-for="tab in categoryTabs"/)
  assert.match(page, /const categoryTabs = computed\(\(\) => listTaskCategories\(tasks\.value, categoryCountBase\.value\)\)/)
  assert.match(page, /\.filter\(t => categoryFilter\.value === 'all' \|\| !categoryFilter\.value \|\| t\.category === categoryFilter\.value\)/, '分类筛选仍是 filteredTasks 的最后一道')
  // 分类下拉由页签取代。
  assert.doesNotMatch(page, /tm-category-filter|categoryOptions/, '分类下拉由页签取代')
  // 任务表绑定分页后的任务行；页面里不再有分组行与 span-method。
  const table = section(page, '<el-table :data="pagedTasks"', '</el-table>')
  assert.match(table, /:data="pagedTasks"/, '任务表 data 必须直接绑定任务行')
  assert.doesNotMatch(table, /span-method/, '任务表不得再用 span-method 渲染分组行')
  assert.doesNotMatch(page, /pagedTasksWithGroups|groupSpanMethod|GroupRow|tm-group-row|groupTasksByCategory/, '分组行不得再出现在页面里')
  // 数据行零改动：分页仍只数数据行。
  assert.match(page, /useClampedPagination\(filteredTasks, page, pageSize\)/)
  // 判别自检：旧写法（分组行塞进 data）必须被上面的断言判出。
  const oldTable = '<el-table :data="pagedTasksWithGroups" :span-method="groupSpanMethod">'
  assert.match(oldTable, /span-method/, '判别自检：旧写法必须含 span-method')
  assert.doesNotMatch(oldTable, /:data="pagedTasks"/, '判别自检：旧写法不得匹配直接绑定任务行')
})

test('DS-TB-28 页签文案：分类名走 categories 词条，数量经 .tm-count 显示，zh/en 成对', () => {
  const tabs = section(page, '<el-tabs v-model="categoryFilter"', '</el-tabs>')
  assert.match(tabs, /categoryLabel\(tab\.key\)/, '分类名沿用 categoryLabel（同一份 categories 词条）')
  assert.match(tabs, /class="tm-count tm-tab-count">\{\{ tab\.count \}\}/, '数量经 .tm-count 显示')
  // 页签只做导航（内容在页签下方的任务表）：不渲染空的内容区。
  const css = section(page, '<style', '</style>')
  assert.match(css, /\.tm-category-tabs :deep\(\.el-tabs__content\) \{ display: none; \}/, '空内容区不得占高度')
  // 云服务分类（专业版云端任务族）可翻译。
  assert.match(page, /'云服务': 'cloud'/, 'categoryLabel 必须登记云服务分类')
  assert.ok(code('src/locales/zh/settings.ts').includes('"cloud": "云服务"'))
  assert.ok(code('src/locales/en/settings.ts').includes('"cloud": "Cloud services"'))
})

test('DS-TB-29 强制安全任务：调度列渲染禁用的开关，不新增状态标签', () => {
  // 后端对强制任务的关闭请求恒 409。用户裁定（2026-12-24）：任务状态标准没有「必须运行」这个状态，
  // 允许系统禁用调度按钮——所以调度列渲染保持开启态的禁用开关 + 说明，不渲染任何状态标签。
  assert.match(page, /mandatory_safety\?: boolean/)
  const cell = section(page, 'v-if="row.mandatory_safety"', '</el-tooltip>')
  assert.match(cell, /<el-switch[^>]*:model-value="true"[^>]*disabled/, '强制任务渲染保持开启态的禁用开关')
  assert.doesNotMatch(cell, /StatusTag/, '强制任务不渲染状态标签（不新增状态词）')
  assert.match(cell, /mandatoryTip/, '禁用开关带说明')
  // 「必须运行」词条必须删除——留着就会被再次渲染成标签。
  const zh = code('src/locales/zh/settings.ts')
  const en = code('src/locales/en/settings.ts')
  assert.doesNotMatch(zh, /mandatoryTag/, 'zh 不得保留 mandatoryTag 词条')
  assert.doesNotMatch(en, /mandatoryTag/, 'en 不得保留 mandatoryTag 词条')
  // 说明文案只说明调度不可关闭，不点名具体业务（业务会随任务聚合变化）。
  assert.match(zh, /"mandatoryTip": "该任务的调度不可关闭"/)
  assert.match(en, /"mandatoryTip": "Scheduling for this task cannot be turned off"/)
  // 判别自检：旧写法（标签形态）必须被这条断言拒绝。
  assert.doesNotMatch('<el-tooltip v-if="row.mandatory_safety"><StatusTag tone="info">{{ t(\'app.settings.taskMonitor.schedule.mandatoryTag\') }}</StatusTag></el-tooltip>', /<el-switch[^>]*disabled/, '判别自检：旧写法（标签）必须没有禁用开关')
})

test('DS-TB-29 强制安全任务：操作列「重启」同样不可操作（后端 control stop/restart 恒 409）', () => {
  // 2026-12-25 隔离实例实录：调度开关守住了（toggle 409），但「重启」走 control restart——
  // 内部先 StopLoop 再起、还会落停止偏好，对强制任务一发就停。后端三条路已同一把锁
  // （task_entitlement_admission_test TestControlSystemTask_mandatorySafetyTaskCannotBeStopped）；
  // 前端不得留一个点了必然 409 的按钮——与调度列同款：禁用 + 同一条说明，不新增词条。
  // 强制任务：说明包裹的禁用按钮（禁用的按钮不触发 tooltip 事件，说明必须包在外层——与调度列同一结构）。
  const mandatory = section(page, 'v-if="row.controllable && row.mandatory_safety === true"', '</el-tooltip>')
  assert.match(mandatory, /schedule\.mandatoryTip/, '复用调度列的同一条说明（不新增词条）')
  assert.match(mandatory, /<el-button[^>]*disabled[^>]*>\{\{ t\('app\.settings\.taskMonitor\.actions\.restart'\) \}\}<\/el-button>/, '强制任务的「重启」是无处理器的禁用按钮')
  assert.doesNotMatch(mandatory, /@click/, '强制任务的重启不得绑定点击处理器')
  // 普通任务：可点的「重启」只对非强制任务渲染（两个分支互斥，不会出现两个按钮）。
  const plain = section(page, 'v-if="row.controllable && !row.mandatory_safety"', '</el-button>')
  assert.match(plain, /@click="onRestart\(row as TaskInfo\)"/)
  assert.match(plain, /:disabled="!canOperate \|\| taskActionPendingId !== null"/)
})

test('任务聚合后的注册任务数契约（跨栈钉测）：到期检查任务取消后为 18', () => {
  const guard = repoCode('internal/services/taskengine_scope_guards_test.go')
  assert.match(guard, /const wantTotal = 18 /, '到期检查任务取消（证书两项并入证书签发、授权到期与 API 密钥预警并入运行态巡检）后注册任务数应为 18')
})

test('DS-TB-30 标签列宽按语言取值：英文标签加宽到不溢进相邻列', () => {
  // 英文标签在按中文设计的 92px 列里放不下（1920 实测 Cloud services 102px、Scheduled 78px、Always on 75px），
  // 会贴到相邻列的标签上；中文最长「安全防护」66px 不受影响。与操作日志表同一口径：zh 设计宽 / en 加宽。
  const col = (name: string) => section(page, `:label="t('app.settings.taskMonitor.col.${name}')"`, '</el-table-column>')
  for (const [name, enWidth] of [['category', 128], ['kind', 104], ['schedule', 104]] as const) {
    assert.match(col(name), new RegExp(`^:label="[^"]+" :width="isEn \\? ${enWidth} : \\d+"`), `${name} 列宽必须按语言取值（en ${enWidth}）`)
  }
  assert.match(page, /const isEn = computed\(\(\) => locale\.value === 'en'\)/, 'isEn 与操作日志表同一口径')
  // 成功/失败列是自定义表头：en「Success/Failure ⓘ」在 140px 里被截成「Success/Failur…」。
  const headerColumnWidth = /<el-table-column :width="isEn \? 156 : 140">\s*<template #header>/
  assert.match(page, headerColumnWidth, '成功/失败列宽必须按语言取值（en 156）')
  // 判别自检：旧写法（定宽 140）必须被这条断言拒绝。
  assert.doesNotMatch('<el-table-column width="140">\n          <template #header>', headerColumnWidth)
  // 判别自检：旧写法（定宽 92）必须被这条断言拒绝。
  assert.doesNotMatch(`:label="t('app.settings.taskMonitor.col.category')" width="92">`, /^:label="[^"]+" :width="isEn \? 128 : \d+"/)
})
