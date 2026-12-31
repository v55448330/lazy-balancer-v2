import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'

const root = join(import.meta.dirname, '..')
const read = (rel: string): string => readFileSync(join(root, rel), 'utf8')

test('DS-SN-47 场景卡片数字显示服务端真实已生效站点数而非未应用范围', () => {
  const page = read('src/views/security/SecurityScenarios.vue')
  assert.ok(page.includes(':site-target-count="stateOf(entry.key)?.site_count ?? 0"'), '卡片必须绑定服务端 site_count（已绑定生效站点数）')
  assert.equal(page.includes('const siteTargetCountOf ='), false, '旧的只减全局排除的范围粗算函数必须移除')
  const zh = read('src/locales/zh/security.ts')
  const en = read('src/locales/en/security.ts')
  assert.ok(zh.includes('"scopeTargetBtn": "生效 · {n} 站"'))
  assert.ok(en.includes('"scopeTargetBtn": "Effective · {n}"'))
})

test('DS-SN-47 生效站点弹框提供「应用站点更改」一键落库并刷新视图', () => {
  const dlg = read('src/views/security/scenarios/ScenarioSiteBindingDialog.vue')
  assert.ok(dlg.includes("emit('apply-changes')"), '弹框按钮必须 emit apply-changes')
  assert.ok(dlg.includes("t('app.security.scenarios.binding.applyChangesBtn')"), '必须有「应用站点更改」主按钮词条')
  assert.ok(dlg.includes("t('app.security.scenarios.binding.pendingApplyBadge')"), '未应用草稿须在弹框顶部显示提示徽标')
  assert.ok(dlg.includes('hasPendingChanges?: boolean') && dlg.includes('applying?: boolean'))

  const page = read('src/views/security/SecurityScenarios.vue')
  assert.ok(page.includes('@apply-changes="applySiteChangesNow"'))
  const i = page.indexOf('const applySiteChangesNow =')
  assert.ok(i > 0)
  const fnBody = page.slice(i, i + 1100)
  assert.ok(fnBody.includes('applySecurityScenarios(intent.value, false)'), '弹框内应用必须真实提交 dry_run=false 落库')
  assert.ok(fnBody.includes('await fetchData()'), '应用后必须重读服务端视图刷新卡片 site_count 与弹框绑定数')
})

test('DS-SN-48 场景自定义规则按场景名与域名区分且描述走多语言词条', () => {
  const sec = read('src/views/security/SecurityRules.vue')
  assert.ok(sec.includes('const customRuleSiteDomain = (row: CustomRule): string =>'), '缺少提取域名标识的辅助函数')
  assert.ok(sec.includes('const customRuleDisplayDescription = (row: CustomRule): string =>'), '缺少场景规则多语言描述函数')
  assert.ok(sec.includes('customRuleDisplayDescription(row as CustomRule)'), '规则列表描述列必须渲染多语言描述')
  assert.ok(sec.includes('description: customRuleDisplayDescription(row)'), '只读查看弹框描述必须使用多语言描述')
  assert.equal(sec.includes('`${customRuleDisplayName(row)} · ${row.name}`'), false, '查看弹框名称不得拼接 scenario.hotlink 内部键')

  const zhV = read('src/locales/zh/views.ts')
  const enV = read('src/locales/en/views.ts')
  for (const k of ['scenarioDescHotlink', 'scenarioDescCsrf', 'scenarioDescDefault']) {
    assert.ok(zhV.includes(`'${k}':`), `zh 缺少 ${k}`)
    assert.ok(enV.includes(`'${k}':`), `en 缺少 ${k}`)
  }
  const zhS = read('src/locales/zh/security.ts')
  const enS = read('src/locales/en/security.ts')
  assert.ok(zhS.includes('"applyChangesBtn": "应用站点更改"'))
  assert.ok(enS.includes('"applyChangesBtn": "Apply site changes"'))
})
