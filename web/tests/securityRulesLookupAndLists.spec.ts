// 规则集页工具栏「按规则 ID / 标题查规则原文」+ 失效引用对账补「地址列表引用」组：
//   · 纯函数从 SecurityRules.vue 源码抽取实跑（过滤排序/截断、失效总处数口径）；
//   · 模板与请求容错走剥注释源码钉；词条走运行期 i18n 消息树（缺键即红，防裸键）。
// 运行：cd web && node --test tests/securityRulesLookupAndLists.spec.ts

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { i18n } from '../src/i18n/index.ts'
import { code } from './_helpers.ts'

type LocaleTree = { [key: string]: unknown }
const messages = i18n.global.messages.value as Record<string, LocaleTree>
const leaf = (locale: 'zh-CN' | 'en', path: string): string => {
  const value = path.split('.').reduce<unknown>((node, key) => (node as LocaleTree | undefined)?.[key], messages[locale])
  assert.equal(typeof value, 'string', `${locale} 词条 ${path} 必须是字符串叶子`)
  return value as string
}

/** 从 SFC script 抽取 `const name = (...) => { ... }` 并剥除本文件声明用到的 TS 注解后执行。 */
const loadPure = <T>(src: string, name: string): T => {
  const start = src.indexOf(`const ${name} = (`)
  assert.ok(start >= 0, `SecurityRules.vue 必须定义纯函数 ${name}`)
  const open = src.indexOf('{', start)
  assert.ok(open > start, `${name} 必须是函数体`)
  let depth = 0
  let end = -1
  for (let i = open; i < src.length; i++) {
    if (src[i] === '{') depth++
    else if (src[i] === '}') {
      depth--
      if (depth === 0) { end = i + 1; break }
    }
  }
  assert.ok(end > open, `${name} 函数体未闭合`)
  const js = src
    .slice(start, end)
    .replaceAll(': readonly RuleLookupOption[]', '')
    .replaceAll(': RuleLookupOption[]', '')
    .replaceAll(': StaleData', '')
    .replaceAll(': string', '')
    .replaceAll(': number', '')
  return new Function(`${js}; return ${name};`)() as T
}

const page = code('src/views/security/SecurityRules.vue')

test('工具栏规则查询：精确 ID 优先，ID / 中英文标题子串命中，最多 20 条', () => {
  const filter = loadPure<(opts: unknown[], query: string, limit?: number) => Array<{ id: string }>>(
    page,
    'filterRuleLookupOptions',
  )
  const opts = [
    { id: '9421000', label: 'SQL 注入检测 A', fullLabel: 'SQL 注入检测 A', file: 'a.conf' },
    { id: '942100', label: 'SQL 注入精确规则', fullLabel: 'SQL 注入精确规则', file: 'b.conf' },
    { id: '942110', label: '跨站脚本防护', fullLabel: 'Cross-site scripting attack protection beyond 48 chars tail', file: 'c.conf' },
  ]
  assert.deepEqual(filter(opts, '942100').map((o) => o.id), ['942100', '9421000'], '精确 ID 命中排在子串命中之前')
  assert.deepEqual(filter(opts, '注入').map((o) => o.id), ['9421000', '942100'], '中文标题关键词可命中')
  assert.deepEqual(filter(opts, 'cross-site').map((o) => o.id), ['942110'], '英文标题关键词（大小写不敏感）可命中')
  assert.deepEqual(filter(opts, 'tail').map((o) => o.id), ['942110'], '超出 label 截断长度的关键词经 fullLabel 可命中')
  assert.deepEqual(filter(opts, '   '), [], '空白输入返回空结果')
  const many = Array.from({ length: 35 }, (_, i) => ({ id: `9${i}`, label: '注入', fullLabel: '注入', file: 'f' }))
  assert.equal(filter(many, '注入').length, 20, '默认最多返回前 20 条匹配')
})

test('工具栏规则查询：接入索引 ensureForDialog 与 options，结果面板与原文弹框合规', () => {
  assert.match(page, /ensureCrsIndex\(/, '查询前必须调用索引加载 ensureForDialog')
  assert.match(page, /filterRuleLookupOptions\(crsIndexOptions\.value/, '过滤必须作用于索引 options')
  assert.match(page, /v-model="toolbarRuleQuery"[^>]*size="small"[^>]*secRules\.ruleLookup\.ph[^>]*:aria-label="/, '工具栏查询输入框 size=small、placeholder 与 aria-label 取词条')
  assert.match(page, /secRules\.ruleLookup\.btn/, '查询按钮取词条')
  assert.match(page, /secRules\.ruleLookup\.resultTitle/, '结果面板标题取词条')
  assert.match(page, /secRules\.ruleLookup\.empty/, '无结果空态取词条')
  const dialogAt = page.indexOf('data-testid="rule-lookup-dialog"')
  assert.ok(dialogAt > 0, '必须有独立的规则原文 el-dialog')
  const dialogSlice = page.slice(page.lastIndexOf('<el-dialog', dialogAt), page.indexOf('</el-dialog>', dialogAt))
  assert.match(dialogSlice, /<DialogHeader/, '原文弹框带 DialogHeader')
  assert.doesNotMatch(dialogSlice, /<el-drawer/, '不得用抽屉')
  assert.match(dialogSlice, /<SyntaxHighlight[^>]*:content="/, '原文用 SyntaxHighlight 展示')
  // 原有文件预览弹框的 ruleIdQuery 功能不受影响
  assert.match(page, /v-model="ruleIdQuery"/, '保留原文件预览弹框的 ruleIdQuery')
})

test('失效对账：lists 缺键容错、失败三项清零、总数口径与分组展示', () => {
  const total = loadPure<(s: { crs: Array<{ stale: string[] }>; geo: Array<{ entry: string; policies: string[] }>; lists: Array<{ stale: string[] }> }) => number>(
    page,
    'staleReferenceCount',
  )
  assert.equal(total({
    crs: [{ stale: ['941100', '941101'] }, { stale: ['942000'] }],
    geo: [{ entry: 'CN', policies: ['p1', 'p2'] }, { entry: 'US', policies: ['p3'] }],
    lists: [{ stale: ['12'] }, { stale: ['13', '14'] }],
  }), 8, 'n = crs 各项 stale.length 之和(3) + geo 行数(2) + lists 各项 stale.length 之和(3)')
  assert.equal(total({ crs: [], geo: [], lists: [] }), 0, '无失效时总数为 0')

  assert.match(page, /lists: res\.data\?\.lists \?\? \[\]/, 'lists 键缺失（旧后端）时回退空数组')
  assert.match(page, /crs: res\.data\?\.crs \?\? \[\], geo: res\.data\?\.geo \?\? \[\], lists:/, 'crs/geo/lists 统一读取')
  assert.match(page, /catch \{\s*stale\.value = \{ crs: \[\], geo: \[\], lists: \[\] \}/, '请求失败三项重置空数组')
  assert.match(page, /key: 'list'[^]*?secRules\.stale|key: 'list', title: t\(`\$\{s\}listGroup`\)/, 'staleGroups 追加地址列表分组')
  assert.match(page, /source === 'scenario' \? scenarioNameLabel\(r\.name\) : r\.name/, '名单引用场景来源名经 scenarioNameLabel 映射')
  assert.match(page, /listEntry/, '名单条目用 listEntry 包装 ID')
  assert.match(page, /secRules\.stale\.countTotal|countTotal/, '横幅计数用 countTotal 总处数文案')
  assert.match(page, /v-if="staleTotal > 0"/, '总数为 0 时横幅不显示')
})

test('词条：zh/en 新增键成对存在，无直角引号与双花括号残留', () => {
  const zhBase = 'common.app.views.secRules'
  const expected: Array<[string, string, string]> = [
    ['ruleLookup.ph', '按规则 ID 或标题查询', 'Rule ID or title'],
    ['ruleLookup.btn', '查询规则', 'Find rule'],
    ['ruleLookup.empty', '没有匹配的规则', 'No matching rules'],
    ['ruleLookup.resultTitle', '匹配的规则', 'Matching rules'],
    ['stale.countTotal', '共 {n} 处引用需要处理', 'Attention needed for {n} reference(s)'],
    ['stale.listGroup', '地址列表引用失效', 'Missing address lists'],
    ['stale.listEffect', '策略或场景引用的地址列表已不存在，对应名单拦截将落空；请到对应策略或场景移除失效引用。', 'A referenced address list no longer exists; remove the stale reference in the policy or scenario.'],
    ['stale.listEntry', '名单 ID {id}', 'List ID {id}'],
  ]
  for (const [rel, zhText, enText] of expected) {
    const zhVal = leaf('zh-CN', `${zhBase}.${rel}`)
    const enVal = leaf('en', `${zhBase}.${rel}`)
    assert.equal(zhVal, zhText)
    assert.equal(enVal, enText)
    for (const v of [zhVal, enVal]) {
      assert.ok(!v.includes('「') && !v.includes('」'), '词条禁直角引号')
      assert.ok(!v.includes('{{'), '词条禁裸双花括号')
    }
  }
  // 旧计数词条保留不删
  for (const k of ['stale.count', 'stale.countCrs', 'stale.countGeo']) {
    assert.ok(leaf('zh-CN', `${zhBase}.${k}`).length > 0)
    assert.ok(leaf('en', `${zhBase}.${k}`).length > 0)
  }
})
