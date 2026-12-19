// 规则库内置源（威胁情报库/爬虫地址库）展示名的多语言口径（2026-11-26 裁定：
// 英文界面不得出现中文；内置源展示名是产品预置内容，与默认策略目录同口径键化）。
//
// 钉三件事：
//  1) 渲染路径：规则库更新弹框的源名单元格与「关闭自动更新」确认框一律经
//     utils/librarySources 的 librarySourceLabel 渲染，`{{ row.display_name }}`
//     这类直出库内中文的写法必须消失；IP 名单只读弹框的名称/描述/分类同样不得
//     直出库内中文（内置 system=1 名单按预置显示码渲染）。
//  2) 未知码 fail-visible：码格式不对或缺词条时原样显示码并 console.warn。
//  3) 无键行（带外未知名源）回落 display_name 原文——那是数据不是预置文案。
//
// 运行：cd web && npm test
import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, member, section } from './_helpers.ts'
import { librarySourceLabel } from '../src/utils/librarySources.ts'

const RULES = code('src/views/security/SecurityRules.vue')

const captureWarnings = (run: () => void): string[] => {
  const warnings: string[] = []
  const original = console.warn
  console.warn = (message?: unknown) => { warnings.push(String(message)) }
  try { run() } finally { console.warn = original }
  return warnings
}

// 假 t：只认预置词条路径，其余原样返回键（vue-i18n 缺词条时的行为）。
const fakeT = (key: string): string => {
  const table: Record<string, string> = {
    'app.security.policies.defaults.presets.sourceUstc.name': 'USTC malicious IPs',
    'app.security.policies.defaults.presets.crawlerGoogle.name': 'Google official crawler IPs (common-crawlers)',
  }
  return table[key] ?? key
}

test('源名渲染：按 name_key 查词条（威胁源/爬虫源共用预置词条）', () => {
  assert.equal(
    librarySourceLabel({ name: 'ustc', display_name: '中科大恶意 IP（USTC）', name_key: 'default_preset.sourceUstc' }, fakeT),
    'USTC malicious IPs',
  )
  assert.equal(
    librarySourceLabel({ name: 'googlebot', display_name: 'Google 官方爬虫 IP（common-crawlers）', name_key: 'default_preset.crawlerGoogle' }, fakeT),
    'Google official crawler IPs (common-crawlers)',
  )
})

test('无键行（带外未知名源）回落 display_name；缺 display_name 回落 name', () => {
  assert.equal(librarySourceLabel({ name: 'acme_bot', display_name: '某带外爬虫' }, fakeT), '某带外爬虫')
  assert.equal(librarySourceLabel({ name: 'acme_bot' }, fakeT), 'acme_bot')
})

test('未知码 fail-visible：原样显示码并告警，不静默回落中文', () => {
  let missing = ''
  const warned = captureWarnings(() => {
    missing = librarySourceLabel({ name: 'ustc', display_name: '中科大恶意 IP（USTC）', name_key: 'default_preset.notRegistered' }, fakeT)
  })
  assert.equal(missing, 'default_preset.notRegistered')
  assert.equal(warned.length, 1)
  assert.match(warned[0], /预置稳定码缺少词条/)

  let badFormat = ''
  const warnedFormat = captureWarnings(() => {
    badFormat = librarySourceLabel({ name: 'ustc', display_name: '中科大恶意 IP（USTC）', name_key: 'source_ustc' }, fakeT)
  })
  assert.equal(badFormat, 'source_ustc')
  assert.equal(warnedFormat.length, 1)
})

test('规则库更新弹框：源名与关闭确认一律走键化函数，不直出 display_name', () => {
  // 来源行归一成共享弹框的行形状：源名只在归一处键化一次，模板不再直接触碰来源字段。
  const rows = section(RULES, 'const threatSourceRowsOf = ', 'const threatSourceRows = computed')
  assert.match(rows, /name: librarySourceLabel\(row, t\)/, '来源行名称必须经 librarySourceLabel 键化渲染')
  assert.doesNotMatch(rows, /display_name/, '来源行不得直出库内中文源名')
  assert.match(RULES, /threatSourceRowsOf\(threatSources\.value, 'threat'\)/)
  assert.match(RULES, /threatSourceRowsOf\(crawlerSources\.value, 'crawler'\)/)
  assert.doesNotMatch(RULES, /\{\{\s*row\.display_name\s*\}\}/)
  const toggle = member(RULES, 'const toggleSourceFlag = ')
  assert.match(toggle, /name: librarySourceLabel\(row, t\)/, '关闭自动更新确认框的源名必须本地化')
  assert.doesNotMatch(toggle, /row\.display_name \|\| row\.name/, '确认框不得直出库内中文源名')
})

test('源行类型声明 name_key（只下发字段）', () => {
  assert.match(RULES, /interface ThreatSource \{[^}]*name_key\?: string/, 'ThreatSource 缺 name_key？')
})

test('IP 名单只读弹框：内置行名称/描述/分类按预置码渲染，编辑行保留表单输入', () => {
  const dialog = section(RULES, 'v-model="ipListDialogVisible"', '</el-dialog>')
  // 内置行（system=1）不渲染库内中文输入，改渲染预置码文案
  assert.match(dialog, /v-if="editingIpListSystem" class="ip-list-preset-value">\{\{ ipListPresetName \}\}/)
  assert.match(dialog, /v-if="editingIpListSystem" class="ip-list-preset-value ip-list-preset-value--desc">\{\{ ipListPresetDescription \}\}/)
  assert.match(dialog, /v-if="editingIpListSystem" class="ip-list-preset-value">\{\{ ipListCategoryLabel\(ipListForm\.category\) \}\}/)
  // 可编辑行（用户名单）仍是表单输入
  assert.match(dialog, /v-else v-model="ipListForm\.name"/)
  assert.match(dialog, /v-else v-model="ipListForm\.description"/)
  // 弹框打开时记录 name_key；确认框用本地化名
  assert.match(member(RULES, 'const openIpListDialog = '), /editingIpListNameKey\.value = row\?\.name_key \?\? ''/)
  const save = member(RULES, 'const saveIpList = ')
  assert.match(save, /ipListDisplayName\.value/, '保存/清空确认框必须用本地化名单名')
  assert.doesNotMatch(save, /clearConfirmBody', \{ name \}/, '清空确认框不得直出库内中文名')
  assert.doesNotMatch(save, /ipListSaveConfirm', \{ action, name,/, '保存确认框不得直出库内中文名')
})

test('sweep 探针钩子：库行按钮带 data-lib-key，内置名单行带稳定类', () => {
  assert.match(code('src/views/SecurityRuleSets.vue'), /:data-lib-key="row\.key"/)
  assert.match(member(RULES, 'const ipListRowClassName = '), /ip-list-row--system/)
})
