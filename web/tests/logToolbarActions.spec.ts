// 日志查看器工具条动作（LogToolbarActions.vue）结构守卫。
//
// 契约来源：DESIGN_SPEC §27.5 DS-BT-1（每个 el-button 显式 size）、§27.14 DS-LG-2
// （工具条类名 `.log-toolbar` 单源 main.css，组件只承载动作组）、§27.19 DS-LV-2/3
// （轮询一律经组合式单源；「暂停」只停轮询、保留内容与滚动位置，「继续」恢复节奏）
// 以及组件头注释登记的 2026-11-26 用户批准文案（复制 / 已复制 / 暂停 / 继续）。
//
// 判据（结构性判定，非同义反复）：
//   ① DS-BT-1：每个 el-button 显式 size，且本组件（行内工具条动作）恒为 small（24 档）。
//   ② 多语言：剥注释视图不残留 CJK——展示文案一律 t() 键；键集合恒等（新增/删除
//      展示文案必须同步词条域），每个键必须同时存在于运行期挂载的 zh-CN 与 en
//      词条树（src/locales/{zh,en} 深合并后的树）；zh 值 = 用户批准文案。
//   ③ 动作形态：复制走 utils/copy 的 copyText 单源（禁直连 navigator.clipboard /
//      execCommand），无内容或禁用态不可复制；「已复制」反馈 1600ms 定时复位且
//      onUnmounted 清理定时器；暂停/继续只 emit update:paused（页面自持轮询，
//      组件禁自带 setInterval）；动作组间距 = gap 8 单源 + EP 按钮默认 margin 归零。
//   ④ R-1 判别自检：合成违规样本必须让各判据红（缺 size / 模板写死中文 /
//      缺词条键 / 直连剪贴板 / 组件自带轮询）。
//
// 运行：cd web && npm test；单跑：node --test tests/logToolbarActions.spec.ts

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, member, openTags } from './_helpers.ts'
import { i18n } from '../src/i18n/index.ts'

const COMP = 'src/components/common/LogToolbarActions.vue'

type Tree = Record<string, unknown>

/** 逐段下钻词条树；键路径不存在或叶子非非空字符串 = undefined（缺键判红依据）。 */
const resolveKey = (tree: Tree, key: string): string | undefined => {
  let node: unknown = tree
  for (const seg of key.split('.')) {
    if (node === null || typeof node !== 'object') return undefined
    node = (node as Tree)[seg]
  }
  return typeof node === 'string' && node !== '' ? node : undefined
}

const CJK = /[\u4e00-\u9fff]+/g

/** DS-BT-1 判据：返回缺显式 size 的 el-button 开标签。 */
const buttonsWithoutSize = (src: string): string[] =>
  openTags(src, 'el-button').filter((tag) => !/\bsize="/.test(tag))

/** 多语言判据：剥注释后残留的 CJK（模板插值/字符串字面量里的写死文案）。 */
const hardcodedCjk = (src: string): string[] => [...src.matchAll(CJK)].map((m) => m[0])

/** 复制路径判据：直连浏览器剪贴板 API 而不走 copyText 单源 = 违例。 */
const clipboardViolations = (src: string): string[] =>
  /navigator\.clipboard|execCommand/.test(member(src, 'const onCopy'))
    ? ['复制直接调用浏览器剪贴板 API（必须走 utils/copy 单源 copyText）']
    : []

/** 轮询判据：组件内自带 setInterval = 违例（轮询归页面，经组合式单源）。 */
const pollingViolations = (src: string): string[] =>
  /\bsetInterval\s*\(/.test(src)
    ? ['组件内自带 setInterval 轮询（暂停/继续只允许 emit update:paused）']
    : []

test('读取形状（fail-visible）：组件源可读且非空壳', () => {
  const s = code(COMP)
  assert.ok(s.includes('log-toolbar-actions'), '组件类名缺失——源码读取失效会让后续断言全绿')
  assert.ok(s.length > 400, '剥注释源码过短——切片/读取失效会假绿')
})

test('① DS-BT-1：每个 el-button 显式 size，工具条动作恒为 small', () => {
  const s = code(COMP)
  assert.deepEqual(buttonsWithoutSize(s), [], '每个 el-button 必须显式 size（DS-BT-1）')
  for (const tag of openTags(s, 'el-button')) {
    assert.match(tag, /size="small"/, `行内工具条动作为 24 档（small）：${tag}`)
  }
  // R-1 判别自检：缺 size 的合成样本必须判红。
  assert.deepEqual(
    buttonsWithoutSize('<el-button :icon="X" @click="x">a</el-button>'),
    ['<el-button :icon="X" @click="x">'],
    '判别自检失效：缺 size 未判红',
  )
})

test('② 不写死中文：展示文案一律 t() 键，键在 zh-CN 与 en 挂载词条树中必须存在', () => {
  const s = code(COMP)
  assert.deepEqual(hardcodedCjk(s), [], '剥注释后不得残留 CJK——展示文案写死中文')
  const messages = i18n.global.messages.value as Record<string, Tree>
  const zh = messages['zh-CN']
  const en = messages['en']
  assert.ok(zh && en, 'i18n 实例必须已挂载 zh-CN 与 en 词条树')
  // 组件内的 t() 键集合（去重后）；与 logViewer 词条域做恒等对表。
  const keys = [...new Set([...s.matchAll(/\bt\('([^']+)'\)/g)].map((m) => m[1]))]
  assert.ok(keys.length > 0, '组件必须经 t() 取展示文案')
  for (const key of keys) {
    assert.match(key, /^common\.app\.views\.logViewer\./, `键 ${key} 必须挂在 logViewer 词条域`)
    assert.ok(resolveKey(zh, key), `zh-CN 词条树缺 ${key}`)
    assert.ok(resolveKey(en, key), `en 词条树缺 ${key}`)
  }
  // 键集合恒等：新增/删除展示文案必须先落词条域（防「组件加了键、词条没落」漂移）。
  // 字典序：copied < copy（index 3 处 'i' < 'y'）。
  assert.deepEqual(
    keys.sort(),
    ['common.app.views.logViewer.copied', 'common.app.views.logViewer.copy', 'common.app.views.logViewer.pause', 'common.app.views.logViewer.resume'],
  )
  // R-1 判别自检：缺键与写死中文都必须判红。
  assert.equal(resolveKey(zh, 'common.app.views.logViewer.nope'), undefined, '判别自检失效：缺键未判红')
  assert.deepEqual(hardcodedCjk('<el-button>复制</el-button>'), ['复制'], '判别自检失效：模板写死中文未判红')
})

test('②b zh 文案 = 2026-11-26 用户批准文案（复制/已复制/暂停/继续）', () => {
  const messages = i18n.global.messages.value as Record<string, Tree>
  const zh = messages['zh-CN']
  assert.ok(zh, 'i18n 实例必须已挂载 zh-CN 词条树')
  const approved: Record<string, string> = {
    'common.app.views.logViewer.copy': '复制',
    'common.app.views.logViewer.copied': '已复制',
    'common.app.views.logViewer.pause': '暂停',
    'common.app.views.logViewer.resume': '继续',
  }
  for (const [key, value] of Object.entries(approved)) {
    assert.equal(resolveKey(zh, key), value, `批准文案漂移：${key}`)
  }
})

test('③ 复制走 copyText 单源，无内容/禁用不可点，反馈定时复位且卸载清理', () => {
  const s = code(COMP)
  assert.match(s, /import \{ copyText \} from '@\/utils\/copy'/, '复制必须走 utils/copy 单源')
  assert.match(s, /:disabled="disabled \|\| !text"/, '复制按钮：无内容或禁用态不可点')
  assert.deepEqual(clipboardViolations(s), [], '禁直连浏览器剪贴板 API')
  const onCopy = member(s, 'const onCopy')
  assert.match(onCopy, /if \(!props\.text \|\| props\.disabled\) return/, '无内容或禁用态必须先短路')
  assert.match(onCopy, /copied\.value = true/, '复制成功才给「已复制」反馈')
  assert.match(onCopy, /copiedTimer = setTimeout\(/, '反馈必须定时复位（不能常驻）')
  assert.match(onCopy, /}, 1600\)/, '反馈复位窗口 = 批准的 1600ms')
  assert.match(s, /onUnmounted\(\(\) => \{[\s\S]{0,80}?clearTimeout\(copiedTimer\)/, '卸载必须清理反馈定时器')
  // R-1 判别自检：直连剪贴板的合成样本必须判红。
  const bad = 'const onCopy = async (): Promise<void> => {\n  await navigator.clipboard.writeText(x)\n}\n'
  assert.equal(clipboardViolations(bad).length, 1, '判别自检失效：直连剪贴板未判红')
})

test('③b 暂停/继续只 emit update:paused，组件不自带轮询', () => {
  const s = code(COMP)
  assert.match(s, /defineEmits<\{ \(e: 'update:paused', value: boolean\): void \}>\(\)/, '暂停/继续只经 update:paused 单事件（页面自持轮询，DS-LV-3）')
  assert.match(s, /emit\('update:paused', !paused\)/, '点击切换 = 对当前暂停态取反')
  assert.match(s, /:icon="paused \? VideoPlay : VideoPause"/, '图标随暂停态切换')
  assert.match(s, /:disabled="disabled"/, '禁用态同时压制暂停/继续')
  assert.deepEqual(pollingViolations(s), [], '组件禁自带 setInterval 轮询（DS-LV-2：轮询经组合式单源）')
  // R-1 判别自检：组件自带轮询的合成样本必须判红。
  assert.equal(pollingViolations('const x = setInterval(tick, 5000)').length, 1, '判别自检失效：自带轮询未判红')
})

test('③c 工具条类名单源（DS-LG-2）+ 动作组间距单源', () => {
  const s = code(COMP)
  assert.doesNotMatch(s, /\.log-toolbar(?!-actions)/, '工具条类名 `.log-toolbar` 单源 main.css，组件只承载动作组')
  assert.match(s, /\.log-toolbar-actions \{ display: inline-flex; align-items: center; gap: 8px; \}/, '动作组间距 = gap 8 单源')
  assert.match(s, /\.log-toolbar-actions :deep\(\.el-button \+ \.el-button\) \{ margin-left: 0; \}/, 'EP 按钮默认 margin 必须归零（间距只由 gap 提供）')
})
