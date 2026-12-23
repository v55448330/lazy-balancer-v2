/**
 * DS-TB-28 任务监控按场景分组的分组行（DESIGN_SPEC §27.41）。
 *
 * 分组是「展示归拢」，不是数据变换：任务表仍然只有一份数据行（分页 / 筛选 / 排序 / row-key
 * 全部沿用），分组行由 span-method 在每个分类的第一条数据行之前跨列渲染。
 *
 * 本规格钉三件事：
 *   1. 分组逻辑（纯函数）：按 categoryOrder 排序、同分类相邻、每条数据行恰好属于一个分组；
 *   2. 结构：任务表挂 span-method，分组行跨全部列，不新增第二张表，不把分组行塞进数据行；
 *   3. 分组行文案：分类名 + 该组任务数，中英成对。
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, repoCode, section } from './_helpers.ts'
import { categoryOrder, groupTasksByCategory } from '../src/utils/taskGrouping.ts'

const page = code('src/views/settings/TaskMonitor.vue')

test('DS-TB-28 分组逻辑：同分类相邻、按 categoryOrder 排序、每行恰好属于一个分组', () => {
  const row = (id: string, category: string) => ({ id, category })
  // 乱序输入：通知先于安全防护、同分类不连续、含未登记分类。
  const rows = [
    row('n1', '通知'), row('s1', '安全防护'), row('sys1', '系统'), row('s2', '安全防护'),
    row('zzz', '未登记分类'), row('c1', '证书'), row('n2', '通知'),
  ]
  const groups = groupTasksByCategory(rows)
  // 分组顺序 = categoryOrder；未登记分类排最后。
  assert.deepEqual(groups.map((g) => g.category), ['安全防护', '证书', '系统', '通知', '未登记分类'])
  // 同分类归拢，组内保持原相对顺序（稳定）。
  assert.deepEqual(groups.find((g) => g.category === '安全防护')!.rows.map((r) => r.id), ['s1', 's2'])
  assert.deepEqual(groups.find((g) => g.category === '通知')!.rows.map((r) => r.id), ['n1', 'n2'])
  // 每条数据行恰好出现一次（分组不丢行、不重复行）。
  const seen = groups.flatMap((g) => g.rows.map((r) => r.id))
  assert.deepEqual([...seen].sort(), rows.map((r) => r.id).sort())
  // 空输入 → 空分组（不出空分组行）。
  assert.deepEqual(groupTasksByCategory([]), [])
  // categoryOrder 是分组顺序的单源（与页面排序共用），登记的六个分类齐全。
  for (const key of ['安全防护', '证书', '备份', '集群', '系统', '通知']) {
    assert.ok(key in categoryOrder, `categoryOrder 缺 ${key}`)
  }
})

test('DS-TB-28 结构：分组行经 span-method 跨全部列渲染，不新增第二张表，数据行零改动', () => {
  // 表格绑定的是「数据行 + 分组行」的派生集合，span-method 挂在表上。
  const table = section(page, '<el-table :data="pagedTasksWithGroups"', '</el-table>')
  assert.match(table, /:span-method="groupSpanMethod"/, '任务表必须经 span-method 渲染分组行')
  // 分组行来自 computed 派生（分组逻辑走单源 groupTasksByCategory），不手写第二份归拢逻辑。
  assert.match(page, /const groupedTasks = computed\(\(\) => groupTasksByCategory\(filteredTasks\.value\)\)/)
  assert.match(page, /const pagedTasksWithGroups = computed<TaskTableRow\[\]>/, '分组行集合必须是派生值，不得写回数据行')
  // 分组行带稳定的 group:<分类> 行键，与数据行的 id 不冲突（row-key 走 taskRowKey 单源）。
  assert.match(page, /:row-key="taskRowKey"/)
  assert.match(page, /isGroupRow\(row\) \? `group:\$\{row\.group\}` : String\(\(row as TaskInfo\)\.id\)/)
  // 分组行跨全部列（9 列），数据行不跨。
  assert.match(page, /isGroupRow\(row\) \? \{ rowspan: 1, colspan: 9 \} : undefined/)
  // 数据行零改动：分页仍只数数据行（分组行不占名额）。
  assert.match(page, /useClampedPagination\(filteredTasks, page, pageSize\)/)
  // 不新增第二张表：页面里绑定任务行的表仍只有一张。
  assert.equal((page.match(/<el-table :data="pagedTasks(WithGroups)?"/g) ?? []).length, 1, '任务表只能有一张')
  // 判别自检：没有 span-method 的旧写法必须被判出。
  assert.doesNotMatch('<el-table :data="pagedTasks" row-key="id">', /:span-method="groupSpanMethod"/, '判别自检：旧写法必须无 span-method')
})

test('DS-TB-28 分组行文案：分类名 + 该组任务数，中英成对，分类名走既有 categories 词条', () => {
  assert.match(page, /groupRowLabel\(/, '分组行文案必须经 groupRowLabel 单源生成')
  const fn = section(page, 'const groupRowLabel = ', '\n}\n')
  // 数量来自分组本身的行数，不另数一遍。
  assert.match(fn, /rows\.length/)
  // 分类名沿用 categoryLabel（同一份 categories 词条），不另写一份映射。
  assert.match(fn, /categoryLabel\(/)
  // 中英各一条模板词条（带 {category} {count} 两个参数）。
  for (const [file, needle] of [
    ['src/locales/zh/settings.ts', /\{category\} · \{count\}/],
    ['src/locales/en/settings.ts', /\{category\} · \{count\}/],
  ] as const) {
    const locale = code(file)
    assert.match(locale, needle, `${file} 分组行文案模板缺失`)
  }
  const zh = code('src/locales/zh/settings.ts')
  assert.match(zh, /"groupRow": "\{category\} · \{count\}"/, 'zh groupRow 必须是独立词条')
  const en = code('src/locales/en/settings.ts')
  assert.match(en, /"groupRow": "\{category\} · \{count\}"/, 'en groupRow 必须与 zh 同键同参数')
  // 判别自检：写死中文数量的旧写法必须被判出。
  assert.doesNotMatch('const groupRowLabel = (c) => `${c} 共 6 个`', /categoryLabel\(/, '判别自检：写死文案必须没有 categoryLabel')
})

test('DS-TB-28 分组行样式：只走令牌，不画底色 / 图标 / 折叠', () => {
  const css = section(page, '<style', '</style>')
  const rule = css.split('\n').find((l) => l.includes('.tm-group-row'))
  assert.ok(rule, '缺少 .tm-group-row 样式类')
  const block = (() => {
    const at = css.indexOf('.tm-group-row')
    const end = css.indexOf('}', at)
    return css.slice(at, end)
  })()
  assert.match(block, /font-weight: 500/, '字重沿用本表任务名字重（500）')
  assert.match(block, /color: var\(--el-text-color-regular\)/, '颜色必须走令牌')
  assert.match(block, /padding: var\(--cell-pad-y\) 0/, '上下内边距必须走表格单元格内边距令牌')
  assert.doesNotMatch(block, /background/, '分组行不画底色')
  // 不做可折叠：没有分组行的点击展开 / 收起。
  assert.doesNotMatch(page, /toggleGroup|collapsedGroups|groupExpanded/, '分组行不做折叠')
  // 后端任务总数与分组口径无关（分组是纯前端展示），这里顺带钉住合并后的任务数契约。
  const guard = repoCode('internal/services/taskengine_scope_guards_test.go')
  assert.match(guard, /const wantTotal = 28 /, '任务聚合（四库合一 + 两清扫合一 + 看门狗并入热刷新 + CA 补扫并入签发泵）后注册任务数应为 28')
})
