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

test('弹框模板契约：威胁情报引用名单多选卡 + 高级层（名单之外/拦截方式/拦截页）+ 额外名单编辑器 + 保存消费', () => {
  const d = dialog()
  assert.match(d, /v-if="has\('list_refs'\)"/, '引用名单块按 list_refs 守卫')
  assert.match(d, /:label="t\('app\.security\.scenarios\.settings\.label\.list_refs'\)"/)
  assert.match(d, /:label="t\('app\.security\.scenarios\.settings\.label\.acl_mode'\)"/)
  assert.match(d, /:label="t\('app\.security\.scenarios\.settings\.label\.block_response_mode'\)"/)
  // 拦截页在威胁情报高级层可见（不依赖 level 页签）
  assert.ok(d.includes("activeStep === 'level'") && d.includes('threatAdvOpen'), 'block_page 在威胁情报高级层可见')
  const saveBody = d.slice(d.indexOf('const confirmSettings'), d.indexOf('</script>'))
  for (const key of ['list_refs', 'acl_mode', 'block_response_mode']) {
    assert.ok(saveBody.includes(`key === '${key}'`), `保存消费 ${key}`)
  }
  assert.ok(saveBody.includes('delete params.list_refs'), 'list_refs 回退=删键')
  assert.ok(vocab().includes('hasOwn('), '词表查询过 hasOwn')
  // 无页签场景（如威胁情报）activeStep 必须为 ''，不能回退到隐藏的 'level'（否则高级收起也漏出 block_page）。
  assert.ok(d.includes("activeStep.value = visibleSteps.value[0]?.key ?? ''"), '无可见步时 activeStep 置空串（不漏 level 页签字段）')
  assert.ok(d.includes('font-size: var(--fs-body)'), '名单网格覆盖 el-checkbox-group 的 font-size:0（否则原因/标签 0px 不可见）')
  assert.ok(d.includes('.scenario-ti-list-row :deep(.el-checkbox__label)') && d.includes('flex-shrink: 0'), '英文长名单名换行收缩、条数/专业版标签不被挤压重叠')
  // 无档位页签时若 settings 非空（如只有 block_page 的 virtualPatch），不得出现空弹框
  assert.ok(d.includes("if (steps.length === 0 && props.entry.settings.length > 0 && !props.entry.settings.includes('list_refs'))"), '仅有配置项的场景兜底可见步（修空弹框）')
})

test('词条：threatExtra 编辑器与 list_refs/acl_mode/block_response_mode label/note zh/en 成对、标签 ≤6 汉字、无直角引号', () => {
  for (const key of ['list_refs', 'acl_mode', 'block_response_mode']) {
    for (const loc of ['zh', 'en']) {
      const label = leafText(loc as 'zh' | 'en', `app.security.scenarios.settings.label.${key}`)
      const note = leafText(loc as 'zh' | 'en', `app.security.scenarios.settings.note.${key}`)
      assert.ok(label !== '' && label !== `app.security.scenarios.settings.label.${key}`)
      assert.ok(note !== '' && note !== `app.security.scenarios.settings.note.${key}`)
      assert.equal(note.includes('「'), false)
      if (loc === 'zh') assert.ok(((label.match(/\p{Script=Han}/gu) ?? []).length) <= 6, `${key} 标签超 6 汉字`)
    }
  }
  for (const field of ['sectionTitle', 'colAddress', 'empty', 'entryPh', 'note']) {
    for (const loc of ['zh', 'en']) {
      const k = `app.security.scenarios.settings.threatExtra.${field}`
      assert.notEqual(leafText(loc as 'zh' | 'en', k), k, `${loc} 缺 ${k}`)
    }
  }
})
