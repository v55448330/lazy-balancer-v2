// 场景防护标识映射守卫（DS-SN-9）。
//
// 条款 → 断言映射：
//   DS-SN-9 单向映射：稳定键 → 词条      → test 1（场景名/页签/强度档/规模档/
//                                          设置项/动作码/原因码运行期取值）
//   DS-SN-9 未知标识回落显示标识本身     → test 2（回落 + console.warn，不报错不空白）
//   DS-SN-9 场景名单源（策略页词条）     → test 3（vocabulary 读 managed.scenario.*，
//                                          树中键数 = 事实表条数 + 无卡片场景）
//   DS-SN-9 zh/en 成对同位               → test 4（scenarios 子树叶键集相等）
//   界面文本不用直角引号                  → test 5（命名空间值无「」）
//   组件模板零硬编码中文                  → test 6（模板全部 t() 驱动）
//
// 运行：cd web && node --test tests/securityScenariosI18n.spec.ts

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, webFiles } from './_helpers.ts'
import { i18n } from '../src/i18n/index.ts'
import {
  SCENARIO_CATALOG_PROPS,
  scenarioActionLabel,
  scenarioNameLabel,
  scenarioNoticeLabel,
  scenarioScaleLabel,
  scenarioSettingLabel,
  scenarioSettingNote,
  scenarioTabLabel,
  strengthLevelLabel,
} from '../src/views/security/scenarios/scenarioVocabulary.ts'

const t = (key: string): string => i18n.global.t(key)

type LocaleTree = { [key: string]: unknown }

/** 收集子树的全部叶键路径（多语句递归）。 */
const leafPaths = (node: unknown, prefix: string): string[] => {
  const out: string[] = []
  for (const [key, value] of Object.entries(node as LocaleTree)) {
    const path = prefix ? `${prefix}.${key}` : key
    if (value !== null && typeof value === 'object') out.push(...leafPaths(value, path))
    else out.push(path)
  }
  return out
}

const subtree = (locale: string, key: string): LocaleTree => {
  const tree = i18n.global.getLocaleMessage(locale) as Record<string, unknown>
  const node = key.split('.').reduce<unknown>((acc, part) => (acc as LocaleTree | undefined)?.[part], tree)
  assert.ok(node !== undefined && typeof node === 'object', `${locale} 缺 ${key} 子树`)
  return node as LocaleTree
}

test('DS-SN-9 稳定键 → 词条：全族映射运行期取值', () => {
  // 场景名（单源）与页签
  assert.equal(scenarioNameLabel('webAttack'), 'Web 攻击防护')
  assert.equal(scenarioNameLabel('listLinkage'), '名单联动')
  assert.equal(scenarioTabLabel('protect'), '网站防护')
  assert.equal(scenarioTabLabel('traffic'), '流量与封禁')
  assert.equal(scenarioTabLabel('access'), '访问控制')
  // 强度档与规模档
  assert.equal(strengthLevelLabel('relaxed'), '宽松')
  assert.equal(strengthLevelLabel('tightest'), '严格')
  assert.equal(scenarioScaleLabel('business'), '企业')
  assert.equal(scenarioScaleLabel('api'), 'API')
  // 设置项标签与说明
  assert.equal(scenarioSettingLabel('login_paths'), '登录路径')
  assert.notEqual(scenarioSettingNote('allowed_addresses'), 'app.security.scenarios.settings.note.allowed_addresses')
  // 动作码与原因码（契约稳定码）
  assert.equal(scenarioActionLabel('create_policy'), '创建策略')
  assert.equal(scenarioActionLabel('save_intent'), '保存配置')
  assert.equal(scenarioNoticeLabel('slot_occupied_by_custom'), '单选位已被自建策略占用')
  assert.equal(scenarioNoticeLabel('reload_failed'), '配置重载失败')
  // 未登录守卫词条（leave.*）在树上
  assert.equal(t('app.security.scenarios.leave.discard'), '放弃并离开')
})

test('卡说明覆盖全部有卡片的场景（zh=en）；新提示码有词条', () => {
  const descZh = subtree('zh-CN', 'app.security.scenarios.desc')
  const descEn = subtree('en', 'app.security.scenarios.desc')
  const keys = Object.keys(descZh).sort()
  // 计数随前端目录事实表：有卡片的场景每张一句说明（事实表是单源，不在这里写死数字）。
  const cardKeys = SCENARIO_CATALOG_PROPS.filter((e) => e.has_card).map((e) => e.key).sort()
  assert.deepEqual(keys, cardKeys, '有卡片的场景每张都要一句说明')
  assert.deepEqual(Object.keys(descEn).sort(), keys, 'desc 键集 zh=en')
  assert.ok(keys.includes('falsePositive') && keys.includes('autoban'), 'falsePositive/autoban 已是卡片')
  assert.notEqual(scenarioNoticeLabel('observe_mode_not_enforced'), 'observe_mode_not_enforced', '新提示码缺词条')
  // 判别自检：说明键只减不增的口径——多出的键会被键集相等断言抓住
  assert.deepEqual(keys.filter((key) => key === 'listLinkage'), [], '名单联动无卡片，不应有说明')
})

test('DS-SN-9 未知标识回落显示标识本身（fail-visible），不报错不空白', () => {
  const warnings: string[] = []
  const originalWarn = console.warn
  console.warn = (message?: unknown): void => {
    warnings.push(String(message))
  }
  try {
    assert.equal(scenarioNameLabel('futureScenario'), 'futureScenario')
    assert.equal(scenarioNoticeLabel('future_code'), 'future_code')
    assert.equal(scenarioActionLabel('future_op'), 'future_op')
    assert.equal(scenarioTabLabel('future'), 'future')
    assert.equal(scenarioSettingLabel('future_setting'), 'future_setting')
  } finally {
    console.warn = originalWarn
  }
  assert.ok(warnings.length >= 5, '未知标识必须 console.warn 定位缺失词条')
  // 判别自检：已登记键不得命中回落路径
  const cleanWarnings: string[] = []
  console.warn = (message?: unknown): void => {
    cleanWarnings.push(String(message))
  }
  try {
    scenarioNameLabel('webAttack')
  } finally {
    console.warn = originalWarn
  }
  assert.equal(cleanWarnings.length, 0)
})

test('DS-SN-9 场景名单源：vocabulary 读 managed.scenario.*，树中键数 = 目录键数', () => {
  const vocab = code('src/views/security/scenarios/scenarioVocabulary.ts')
  assert.match(vocab, /app\.security\.policies\.managed\.scenario\.\$\{key\}/)
  const keys = Object.keys(subtree('zh-CN', 'app.security.policies.managed.scenario')).sort()
  // 名单源覆盖目录全部键：事实表的条目 + 没有卡片、不进站点级弹框的名单联动。
  const catalogKeys = [...SCENARIO_CATALOG_PROPS.map((e) => e.key), 'listLinkage'].sort()
  assert.deepEqual(keys, catalogKeys, '场景名词典的键集 = 目录键集')
  for (const key of keys) assert.notEqual(scenarioNameLabel(key), key, `场景 ${key} 词条缺失`)
})

test('DS-SN-9 zh/en 成对同位：scenarios 子树叶键集相等', () => {
  const zh = new Set(leafPaths(subtree('zh-CN', 'app.security.scenarios'), ''))
  const en = new Set(leafPaths(subtree('en', 'app.security.scenarios'), ''))
  const zhOnly = [...zh].filter((key) => !en.has(key))
  const enOnly = [...en].filter((key) => !zh.has(key))
  assert.deepEqual(zhOnly, [], 'zh 独有键（en 缺译）')
  assert.deepEqual(enOnly, [], 'en 独有键')
  assert.ok(zh.size > 80, `scenarios 词条键数异常：${zh.size}`)
})

test('界面文本不用直角引号（scenarios 命名空间 zh/en）', () => {
  for (const locale of ['zh-CN', 'en']) {
    for (const path of leafPaths(subtree(locale, 'app.security.scenarios'), '')) {
      const value = t(`app.security.scenarios.${path}`)
      assert.ok(!/[「」]/.test(value), `${locale} ${path} 含直角引号`)
    }
  }
  // 判别自检：含「」的合成词条必须被同一判据判红
  assert.ok(/[「」]/.test('合成词条「含角引号」'))
})

test('组件模板零硬编码中文：scenarios 组件全部 t() 驱动', () => {
  for (const file of webFiles('src/views/security/scenarios', ['.vue'])) {
    const sourceText = code(file)
    const template = sourceText.slice(sourceText.indexOf('<template>'), sourceText.indexOf('</template>'))
    assert.ok(!/\p{Script=Han}/u.test(template), `${file} 模板出现中文字面量（文案必须走词条）`)
  }
  // 判别自检：页面自身的模板同样扫描（含主页面）
  const pageTemplate = code('src/views/security/SecurityScenarios.vue').slice(
    code('src/views/security/SecurityScenarios.vue').indexOf('<template>'),
    code('src/views/security/SecurityScenarios.vue').indexOf('</template>'),
  )
  assert.ok(!/\p{Script=Han}/u.test(pageTemplate))
})
