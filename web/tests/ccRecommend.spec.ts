// CC 推荐配置的均摊规则：个数 / 速率类按节点数向上取整并保留下限，比例类不变。
// 运行：cd web && npm test

import test from 'node:test'
import assert from 'node:assert/strict'

import { ccMatchProfile, ccRecommendValues, type CCRecommendValues } from '../src/utils/ccRecommend.ts'

test('推荐值按节点数均摊：速率 / 个数向上取整并保留下限，比例与窗口不变', () => {
  const single = ccRecommendValues('heavy', 1)
  assert.deepEqual(single, { window: 10, minRequests: 50, rpsLimit: 120, ratio4xx: 80, count4xx: 0, uaThreshold: 10, sessionAnomaly: true })

  const three = ccRecommendValues('heavy', 3)
  assert.equal(three.rpsLimit, 40, '120 次/秒 分到 3 个节点')
  assert.equal(three.minRequests, Math.ceil(50 / 3), '样本下限向上取整')
  assert.equal(three.uaThreshold, Math.ceil(10 / 3), '多 UA 阈值向上取整')
  assert.equal(three.ratio4xx, 80, '比例不均摊')
  assert.equal(three.window, 10, '窗口不均摊')
  assert.equal(three.count4xx, 0, '关闭的条件保持关闭')
})

test('节点数很大时均摊值不跌破下限', () => {
  const many = ccRecommendValues('business', 50)
  assert.equal(many.minRequests, 5, '样本下限不低于 5')
  assert.equal(many.uaThreshold, 2, '多 UA 阈值不低于 2')
  assert.equal(many.rpsLimit, 1, '速率至少 1')
  assert.equal(ccRecommendValues('api', 100).count4xx, 5, '4xx 次数开启时不低于 5')
})

test('节点数不是正整数时按单节点计', () => {
  for (const nodes of [0, -2, Number.NaN, 0.4]) {
    assert.deepEqual(ccRecommendValues('business', nodes), ccRecommendValues('business', 1), `nodes=${nodes}`)
  }
  assert.deepEqual(ccRecommendValues('business', 2.9), ccRecommendValues('business', 2), '小数节点数向下取整')
})

test('取值与某档推荐值完全一致才识别为该档，否则是自定义', () => {
  const values: CCRecommendValues = { ...ccRecommendValues('personal', 4) }
  assert.equal(ccMatchProfile(values, 4), 'personal')
  assert.equal(ccMatchProfile(values, 1), 'custom', '节点数变了，同一组取值不再等于任何一档')
  assert.equal(ccMatchProfile({ ...values, rpsLimit: values.rpsLimit + 1 }, 4), 'custom', '手动改过任意一项即自定义')
  assert.equal(ccMatchProfile({ ...values, sessionAnomaly: false }, 4), 'custom', '关掉多 UA 也是改动')
  for (const profile of ['personal', 'business', 'heavy', 'api'] as const) {
    assert.equal(ccMatchProfile(ccRecommendValues(profile, 6), 6), profile, `档位 ${profile} 应能被识别回自身`)
  }
})
