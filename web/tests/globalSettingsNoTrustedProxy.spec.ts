// 全局设置页退役「受信代理」与「Server Tokens」两个分区（功能并入安全场景弹框，
// 页面只删 UI 与逻辑）。两条硬契约：
// ① 页面源码不再含六键（server_tokens_hidden + trusted_proxy_*）的任何消费；
// ② 保存载荷键集不含六键——settings 与 BasicSettings 共享同一对象，键集若保留
//    六键，设置页保存其它项时会以共享模型里的值（回填或默认）覆盖安全场景
//    写入的受信代理配置（refs 被冲成空 = 场景失效）。
// 运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, section } from './_helpers.ts'

const PAGE = 'src/views/settings/CaddyGlobalSettings.vue'
// 判别自检：退役前的真实形态必须被下面的断言抓红。
const RETIRED_KEYS = [
  'server_tokens_hidden',
  'trusted_proxy_enabled',
  'trusted_proxy_ranges',
  'trusted_proxy_range_refs',
  'trusted_proxy_headers',
  'trusted_proxy_strict',
] as const

test('分区源码退役：页面不再含六键的任何消费（v-model/类型/逻辑）', () => {
  const page = code(PAGE)
  assert.ok(page.includes('v-model="settings.caddy_log_level"'), '哨兵：窗口必须截到真实页面')
  assert.ok(!page.includes('trusted_proxy_'), '受信代理五键全部退役')
  assert.ok(!page.includes('server_tokens_hidden'), 'Server Tokens 键退役')
})

test('保存载荷键集：六键从 CADDY_CONFIG_KEYS 移除', () => {
  const keysBlock = section(code(PAGE), 'const CADDY_CONFIG_KEYS = [', '] as const')
  assert.ok(keysBlock.includes("'access_log_json'"), '哨兵：键集窗口必须真实截到清单')
  for (const key of RETIRED_KEYS) {
    assert.ok(!keysBlock.includes(`'${key}'`), `${key} 不得再进保存载荷（会以共享模型值覆盖场景写入）`)
  }
})

test('存为名单弹框退役：弹框模板与其脚本均不在该页', () => {
  const page = code(PAGE)
  for (const sym of ['saveListDialogVisible', 'savingList', 'confirmSaveAsList', 'openSaveListDialog', 'saveListForm', 'ipListCategoryLocalized']) {
    assert.ok(!page.includes(sym), `${sym} 随分区退役`)
  }
})

test('父级 Settings.vue 不再持有六键的默认值与回填，共享模型类型排除六键', () => {
  const parent = code('src/views/Settings.vue')
  assert.ok(!/(?:server_tokens_hidden|trusted_proxy_\w+):/.test(parent), '对象字面量默认值已删（裸键冒号形态）')
  assert.ok(!/settings\.value\.(?:server_tokens_hidden|trusted_proxy_\w+)\s*=/.test(parent), '回填已删')
  assert.match(parent, /Omit<GlobalConfigData,[^>]*'server_tokens_hidden'[^>]*'trusted_proxy_strict'>/, '共享模型类型排除六键')
})

test('退役词条随之删除：zh/en 母本不再定义两分区的键', () => {
  for (const locale of ['zh', 'en'] as const) {
    const settings = code(`src/locales/${locale}/settings.ts`)
    for (const retired of ['"hideServerHint"', '"presetFillLabel"', '"saveAsListDefaultName"', '"refListLoadFailHint"', '"listOptionLabel"']) {
      assert.ok(!settings.includes(retired), `${locale}: 退役词条 ${retired} 必须删除`)
    }
  }
})
