// 变更概要单源一致性：凡 scenarioChangeCount 计入未应用变更的差异，
// scenarioChangeLines 都必须给出非空概要行，不得出现 count>0 而概要整块为空。
import { test } from 'node:test'
import assert from 'node:assert/strict'

import type { SecurityScenarioIntent as Intent } from '../src/api/securityScenarios.ts'
import {
  emptyScenarioIntent,
  cloneIntent,
  scenarioChangeCount,
  scenarioChangeLines,
} from '../src/views/security/scenarios/scenarioVocabulary.ts'

const buildDiff = (mutate: (base: Intent, next: Intent) => void): { base: Intent; next: Intent } => {
  const base = emptyScenarioIntent()
  const next = cloneIntent(base)
  mutate(base, next)
  return { base, next }
}

test('正常对照：无差异零行，开关新增、参数删键、新增模式覆盖均有概要行', () => {
  const base = emptyScenarioIntent()
  assert.equal(scenarioChangeCount(base, base), 0)
  assert.deepEqual(scenarioChangeLines(base, base), [])

  const enabledCase = buildDiff((_b, next) => { next.enabled.cc = true })
  assert.equal(scenarioChangeCount(enabledCase.next, enabledCase.base), 1)
  assert.equal(scenarioChangeLines(enabledCase.next, enabledCase.base).length, 1)

  const paramsRemoved = buildDiff((b, next) => {
    b.params.cc = { threshold: 10 }
    next.params = {}
  })
  assert.equal(scenarioChangeCount(paramsRemoved.next, paramsRemoved.base), 1)
  assert.ok(scenarioChangeLines(paramsRemoved.next, paramsRemoved.base).length > 0, 'params 删键应产出行')

  const modeAdded = buildDiff((_b, next) => { next.mode_overrides.cc = 'detection' })
  assert.equal(scenarioChangeCount(modeAdded.next, modeAdded.base), 1)
  assert.equal(scenarioChangeLines(modeAdded.next, modeAdded.base).length, 1)
})

test('目标：计入变更项数的全部字段与删键覆盖均产出非空变更概要行', async (t) => {
  const cases: Array<{ name: string; run: () => { base: Intent; next: Intent } }> = [
    { name: '站点范围排除调整 (scope)', run: () => buildDiff((_b, next) => { next.scope = { all: true, excluded: ['example.com'] } }) },
    { name: '按站档位/开关覆盖 (sites)', run: () => buildDiff((_b, next) => { next.sites = { 'example.com': { scale: 'heavy' } } }) },
    { name: '按场景模式覆盖改回跟随全局（删键）', run: () => buildDiff((b) => { b.mode_overrides.cc = 'detection' }) },
    { name: '按场景强度覆盖恢复基线（删键）', run: () => buildDiff((b) => { b.level_overrides.cc = 'strict' }) },
    { name: 'customize_allowed 键删除', run: () => buildDiff((b, next) => { b.customize_allowed.cc = true; next.customize_allowed = {} }) },
    { name: 'strength_overrides 变更', run: () => buildDiff((_b, next) => { next.strength_overrides.cc = 3 }) },
    { name: '全局处置模式 mode 变更', run: () => buildDiff((_b, next) => { next.mode = 'detection' }) },
    { name: '全局强度 strength 变更', run: () => buildDiff((_b, next) => { next.strength = 'strict' }) },
  ]
  for (const item of cases) {
    await t.test(item.name, () => {
      const { base, next } = item.run()
      const count = scenarioChangeCount(next, base)
      const lines = scenarioChangeLines(next, base)
      assert.ok(count > 0, `${item.name}: 预期 scenarioChangeCount > 0，实得 ${count}`)
      assert.ok(lines.length > 0, `${item.name}: changeCount=${count} 但 scenarioChangeLines 为空（tooltip 被禁用、预览概要段隐藏）`)
      assert.ok(lines.every((line) => line.trim().length > 0), `${item.name}: 概要行不得为空白字符串`)
    })
  }
})
