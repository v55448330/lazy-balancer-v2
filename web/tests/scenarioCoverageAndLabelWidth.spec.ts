// 条件显隐标签列宽稳定与 8 项安全策略覆盖缺口场景化守卫。
import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code } from './_helpers.ts'

const DIALOG = 'src/views/security/scenarios/ScenarioSettingsDialog.vue'

test('CC 等条件显隐表单的标签列宽一次算定：measurableLabels 不依赖运行草稿 draft.*', () => {
  const src = code(DIALOG)
  // 隐藏量宽器挂载于表单内部
  assert.match(src, /ref="labelMeasureRef"[^>]*class="scenario-label-measure"/)
  // measurableLabels computed 段不得引用 draft.
  const arrStart = src.indexOf('const LEVEL_PARAM_LABEL_KEYS =')
  const start = src.indexOf('const measurableLabels = computed(')
  assert.ok(arrStart > 0 && start > arrStart, '候选标签数组与 measurableLabels computed 存在')
  const end = src.indexOf('const stableLabelFormStyle', start)
  assert.ok(end > start, 'measurableLabels 结束边界存在')
  const candidates = src.slice(arrStart, start)
  const block = src.slice(start, end)
  assert.ok(!candidates.includes('draft.'), '候选标签数组定义不得依赖运行草稿 draft.*')
  assert.ok(!block.includes('draft.'), `measurableLabels 不得依赖运行草稿 draft.*`)
  assert.ok(candidates.includes('human_verify_type'), '候选标签数组含人机验证方式')
  assert.match(block, /MEASURABLE_OTHER_KEYS/)
  assert.match(src, /width:\s*var\(--scenario-stable-label-w,\s*auto\)\s*!important/)
  const bad = block + '\nif (draft.trigger_action === "queue") {}'
  assert.ok(bad.includes('draft.'), '判别自检：引入 draft 依赖即被识别')
})

test('8 项安全策略覆盖缺口在场景弹框有对应控件与校验（自定义规则按裁定不进场景）', () => {
  const src = code(DIALOG)
  const requiredItems = [
    "levelParamKeys.includes('hsts_include_subdomains')",
    "levelParamKeys.includes('referrer_policy')",
    "has('block_status_code')",
    "has('trust_detection')",
    "has('waf_check_response')",
    "has('detection_only')",
    'draft.cc_min_requests',
    'draft.cc_4xx_count',
    'draft.cc_queue_wait_sec',
  ]
  for (const needle of requiredItems) {
    assert.ok(src.includes(needle), `弹框缺少覆盖表单项: ${needle}`)
  }
  // 保存分支确实写入这些键（CC/异常卡归属键经 applySplitCardOverrides 统一写入）
  assert.match(src, /writeIfChanged\(params,\s*'block_status_code'/)
  assert.match(src, /writeIfChanged\(params,\s*'trust_detection'/)
  assert.match(src, /writeIfChanged\(params,\s*'waf_check_response'/)
  assert.match(src, /writeIfChanged\(params,\s*'detection_only'/)
  assert.match(src, /applySplitCardOverrides\(params, props\.entry\.key, draft\)/)
})

test('新增场景表单项标签不超过 6 个汉字且词条无直角引号（zh/en 成对）', async () => {
  const zhMod = await import('../src/locales/zh/security.ts')
  const enMod = await import('../src/locales/en/security.ts')
  const zhRoot = (zhMod.default ?? zhMod) as Record<string, any>
  const enRoot = (enMod.default ?? enMod) as Record<string, any>
  const zh = zhRoot.app.security.scenarios.settings.label as Record<string, string>
  const en = enRoot.app.security.scenarios.settings.label as Record<string, string>
  const keys = ['hsts_include_subdomains', 'referrer_policy', 'block_status_code', 'trust_detection', 'waf_check_response', 'detection_only', 'cc_min_requests', 'cc_4xx_count', 'cc_queue_wait_sec']
  for (const k of keys) {
    assert.ok(zh[k] && en[k], `词条缺失 ${k}`)
    assert.ok(zh[k].length <= 6, `标签 ${k}=${zh[k]} 超过 6 汉字`)
    assert.ok(!/「|」/.test(zh[k]), `标签含直角引号 ${k}`)
  }
})
