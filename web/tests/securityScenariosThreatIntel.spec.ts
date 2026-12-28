// 威胁情报场景「引用哪些名单 + 名单之外 + 额外地址 + 拦截方式」守卫。
// 依据：已批准原型 03/04-after-threatIntel.png + 用户裁定（名单引用写数字 id、额外 IP 用固定名单）。
// 运行：cd web && node --test tests/securityScenariosThreatIntel.spec.ts

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code } from './_helpers.ts'
import { i18n } from '../src/i18n/index.ts'
import {
  SCENARIO_OWNED_LIST_NAME_KEYS,
  scenarioThreatDefaultRefs,
  scenarioThreatListCards,
  scenarioThreatSelectionIsDefault,
  scenarioThreatSelectionParam,
} from '../src/views/security/scenarios/scenarioVocabulary.ts'

const leafText = (locale: 'zh' | 'en', key: string): string => i18n.global.t(key, { locale })

const dialog = () => code('src/views/security/scenarios/ScenarioSettingsDialog.vue')
const vocab = () => code('src/views/security/scenarios/scenarioVocabulary.ts')

const sampleOptions = [
  { source: 'ustc', name_key: 'default_preset.systemUstc', list_id: 1, entry_count: 120, lazy: false, selectable: true, reason: '' },
  { source: 'firehol_l1', name_key: 'default_preset.systemFirehol', list_id: 2, entry_count: 200, lazy: false, selectable: true, reason: '' },
  { source: 'lazysoft_tier1', name_key: 'default_preset.lazyAddressTier1', list_id: 0, entry_count: 0, lazy: true, selectable: false, reason: 'unlicensed' },
]

test('威胁名单卡片模型：Lazy 未授权禁选并给原因词条键；社区名单可选', () => {
  const cards = scenarioThreatListCards(sampleOptions)
  assert.equal(cards.length, 3)
  assert.deepEqual(cards[0], {
    listId: 1, nameKey: 'default_preset.systemUstc', count: 120, lazy: false, disabled: false, reasonKey: '',
  })
  assert.equal(cards[2].disabled, true)
  assert.equal(cards[2].reasonKey, 'app.security.policies.lazyAddressRefs.optionUnlicensed')
  assert.equal(cards[2].lazy, true)
  // 原因码映射过 hasOwn：原型键不穿透
  const protoCard = scenarioThreatListCards([{ ...sampleOptions[2], reason: 'constructor' }])[0]
  assert.notEqual(protoCard.reasonKey, 'app.security.policies.lazyAddressRefs.constructor')
  // 原因词条在 zh/en 都存在且非键本身
  for (const loc of ['zh', 'en']) {
    for (const key of [
      'app.security.policies.lazyAddressRefs.optionUnlicensed',
      'app.security.policies.lazyAddressRefs.optionCloudServicesOff',
      'app.security.policies.lazyAddressRefs.optionRamDiskMissing',
      'app.security.policies.lazyAddressRefs.optionNotInstalled',
    ]) {
      const text = leafText(loc as 'zh' | 'en', key)
      assert.ok(text !== '' && text !== key, `${loc} 缺词条 ${key}`)
      assert.equal(text.includes('「'), false)
    }
  }
})

test('威胁名单默认勾选与回退=删键：缺省=全部社区名单；等于默认返回 null（删键），否则返回所选数字 id', () => {
  assert.deepEqual(scenarioThreatDefaultRefs(sampleOptions), [1, 2])
  // 参数缺省 → 选中全部社区名单；显式 [] → 空选（不回落默认）
  assert.deepEqual(scenarioThreatDefaultRefs(sampleOptions, undefined), [1, 2])
  assert.deepEqual(scenarioThreatDefaultRefs(sampleOptions, [2, 2, 'x']), [2])
  assert.equal(scenarioThreatSelectionIsDefault([2, 1], sampleOptions), true)
  assert.equal(scenarioThreatSelectionIsDefault([1, 2], sampleOptions), true)
  assert.equal(scenarioThreatSelectionIsDefault([1], sampleOptions), false)
  assert.equal(scenarioThreatSelectionParam([2, 1], sampleOptions), null)
  assert.deepEqual(scenarioThreatSelectionParam([1], sampleOptions), [1])
  assert.deepEqual(scenarioThreatSelectionParam([], sampleOptions), [])
})

test('威胁情报的额外地址名单登记在固定名单键表（禁删与编辑器定位单源）', () => {
  assert.equal(SCENARIO_OWNED_LIST_NAME_KEYS.threatIntel, 'default_preset.threatExtraList')
  for (const loc of ['zh', 'en']) {
    for (const field of ['name', 'desc']) {
      const key = `app.security.policies.defaults.presets.threatExtraList.${field}`
      assert.notEqual(leafText(loc as 'zh' | 'en', key), key, `${loc} 缺 ${key}`)
    }
  }
})

test('弹框模板契约：威胁情报引用名单多选卡 + 共享黑名单条目编辑器 + 统一拦截响应与拦截页（无 acl_mode / 高级折叠）', () => {
  const d = dialog()
  assert.match(d, /v-if="has\('list_refs'\)"/, '引用名单块按 list_refs 守卫')
  assert.match(d, /DialogSectionHeader :title="t\('app\.security\.scenarios\.settings\.label\.list_refs'\)"/)
  assert.match(d, /t\('app\.security\.policies\.bp\.responseLabel'\)/, '拦截响应标签走统一词条')
  assert.match(d, /v-model="draft\.block_response_mode"/)
  assert.match(d, /t\('app\.security\.scenarios\.settings\.label\.block_page'\)/)
  assert.doesNotMatch(d, /acl_mode|customListSelection|threatAdvOpen|activeStep|threatExtra/)
  assert.match(d, /<ScenarioIpListEditor ref="blacklistEditorRef" :list-id="blacklistListId \?\? 0" \/>/)
  const saveBody = d.slice(d.indexOf('const confirmSettings'), d.indexOf('</script>'))
  assert.ok(saveBody.includes("key === 'list_refs'"), '保存消费 list_refs')
  assert.ok(saveBody.includes('delete params.list_refs'), 'list_refs 回退=删键')
  assert.ok(saveBody.includes('draft.block_response_mode'), '保存消费 block_response_mode')
  assert.ok(!saveBody.includes("key === 'acl_mode'"), '保存不消费 acl_mode')
  assert.ok(vocab().includes('hasOwn('), '词表查询过 hasOwn')
  assert.ok(d.includes('font-size: var(--fs-body)'), '名单网格字体基线正常')
  assert.ok(d.includes('.scenario-ti-list-row :deep(.el-checkbox__label)') && d.includes('flex-shrink: 0'), '长名单名换行收缩、标签不挤压')
  const regressed = d + '<el-select v-model="draft.acl_mode" />'
  assert.match(regressed, /acl_mode/)
})

test('词条：威胁情报 list_refs/共享黑名单与自动封禁新参数 label/note zh/en 成对、标签 ≤6 汉字、无直角引号', () => {
  for (const key of ['list_refs']) {
    for (const loc of ['zh', 'en']) {
      const label = leafText(loc as 'zh' | 'en', `app.security.scenarios.settings.label.${key}`)
      const note = leafText(loc as 'zh' | 'en', `app.security.scenarios.settings.note.${key}`)
      assert.ok(label !== '' && label !== `app.security.scenarios.settings.label.${key}`)
      assert.ok(note !== '' && note !== `app.security.scenarios.settings.note.${key}`)
      assert.equal(note.includes('「'), false)
      if (loc === 'zh') assert.ok(((label.match(/\p{Script=Han}/gu) ?? []).length) <= 6, `${key} 标签超 6 汉字`)
    }
  }
  for (const key of ['autoban_duration_minutes', 'autoban_window_minutes', 'autoban_escalation', 'cc_window_sec', 'cc_4xx_ratio', 'cc_ua_threshold']) {
    for (const loc of ['zh', 'en']) {
      const label = leafText(loc as 'zh' | 'en', `app.security.scenarios.settings.label.${key}`)
      assert.ok(label !== '' && label !== `app.security.scenarios.settings.label.${key}`, `${loc} 缺 ${key} 标签`)
      assert.equal(label.includes('「'), false)
      assert.equal(label.includes('（'), false)
      if (loc === 'zh') assert.ok(((label.match(/\p{Script=Han}/gu) ?? []).length) <= 6, `${key} 标签 ${label} 超 6 汉字`)
    }
  }
  for (const loc of ['zh', 'en']) {
    assert.notEqual(leafText(loc as 'zh' | 'en', 'app.security.scenarios.settings.note.blacklistShared'), 'app.security.scenarios.settings.note.blacklistShared')
    assert.notEqual(leafText(loc as 'zh' | 'en', 'app.security.policies.bp.responseLabel'), 'app.security.policies.bp.responseLabel')
  }
})
