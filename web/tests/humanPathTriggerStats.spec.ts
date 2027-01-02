// CC 触发原因分布动态键（path:<规则 id>）展示契约：
// cc_triggers 是开放映射（内置四键 + path:<规则 id>，后端 human_stats.go 原样透传），
// 总览 CC 卡在四个内置图例之外还须逐项渲染全部 path:* 键，排序稳定、数值经 fmtStatNum 格式化。
// 运行：cd web && node --test tests/humanPathTriggerStats.spec.ts

import { test } from 'node:test'
import assert from 'node:assert/strict'
import ts from 'typescript'
import { code, member, section } from './_helpers.ts'

const page = code('src/views/security/SecurityOverview.vue')

interface PathTriggerItem {
  key: string
  id: string
  value: number
}

/** 从 SFC script 提取纯函数真实执行（剥类型注解后求值，不复制实现）。 */
const runItemsFn = (triggers?: Record<string, number>): PathTriggerItem[] => {
  const src = member(page, 'const pathTriggerItemsFrom = ')
  const expr = src.replace(/^const \w+\s*=\s*/, '')
  const js = ts.transpileModule(`(${expr})`, {
    compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.None },
  }).outputText
  const fn = new Function(`return ${js}`)() as (input?: Record<string, number>) => PathTriggerItem[]
  return fn(triggers)
}

const localeValue = (src: string, key: string): string => {
  const m = src.match(new RegExp(`"${key}"\\s*:\\s*"([^"]*)"`))
  assert.ok(m, `缺词条 ${key}`)
  return m[1]
}

test('path 触发项计算：只取 path: 前缀、排序稳定、数值透传，内置键与其它键不混入', () => {
  const items = runItemsFn({
    rps_spike: 11,
    '4xx_ratio': 2,
    '4xx_count': 4,
    session_anomaly: 1,
    'path:login-x': 5,
    'path:12': 37,
    unrelated: 99,
  })
  assert.deepEqual(items, [
    { key: 'path:12', id: '12', value: 37 },
    { key: 'path:login-x', id: 'login-x', value: 5 },
  ])
  assert.deepEqual(runItemsFn({ rps_spike: 3 }), [], '无 path 键时返回空数组')
  assert.deepEqual(runItemsFn(undefined), [], '缺省 cc_triggers 不抛错')
})

test('CC 触发分布模板保留 4 个内置键并循环渲染 path 触发项', () => {
  const block = section(page, '<div class="cc-triggers">', '</SectionCard>')
  // 四个内置键逐项在位（含 4xx_count）
  assert.match(block, /t\('app\.security\.overview\.cc\.triggerRps'\) \}\} \{\{ fmtStatNum\(humanStats\.cc_triggers\.rps_spike\) \}\}/)
  assert.match(block, /t\('app\.security\.overview\.cc\.trigger4xx'\) \}\} \{\{ fmtStatNum\(humanStats\.cc_triggers\['4xx_ratio'\]\) \}\}/)
  assert.match(block, /t\('app\.security\.overview\.cc\.trigger4xxCount'\) \}\} \{\{ fmtStatNum\(humanStats\.cc_triggers\['4xx_count'\]\) \}\}/)
  assert.match(block, /t\('app\.security\.overview\.cc\.triggerSession'\) \}\} \{\{ fmtStatNum\(humanStats\.cc_triggers\.session_anomaly\) \}\}/)
  // 动态 path 项循环 + key 唯一 + 词条 id 参数 + fmtStatNum 格式化
  assert.match(block, /v-for="item in ccPathTriggerItems"\s+:key="item\.key"/)
  assert.match(block, /class="cc-legend-item"/)
  assert.match(block, /t\('app\.security\.overview\.cc\.triggerPathRule', \{ id: item\.id \}\) \}\} \{\{ fmtStatNum\(item\.value\) \}\}/)
  // computed 消费同一纯函数
  const comp = section(page, 'const ccPathTriggerItems = computed', 'const fetchHumanStats = async')
  assert.ok(comp.includes('pathTriggerItemsFrom('), 'ccPathTriggerItems 必须消费 pathTriggerItemsFrom')
})

test('triggerPathRule 词条 zh/en 成对、{id} 参数一致、英文零中文无直角引号', () => {
  const zhSrc = code('src/locales/zh/security.ts')
  const enSrc = code('src/locales/en/security.ts')
  const zh = localeValue(zhSrc, 'triggerPathRule')
  const en = localeValue(enSrc, 'triggerPathRule')
  assert.ok(zh.includes('{id}') && en.includes('{id}'), 'zh/en 均须携带 {id} 参数')
  assert.equal(zh.replace('路径规则', '').trim(), '{id}', 'zh 词条为「路径规则 {id}」形态')
  assert.doesNotMatch(en, /[\u4e00-\u9fff]/, 'en 词条不得含中文')
  assert.doesNotMatch(zh + en, /[「」]/, '词条不得使用直角引号')
  assert.equal(zh.replace('{id}', '12'), '路径规则 12')
  assert.equal(en.replace('{id}', '12'), 'Path rule 12')
})
