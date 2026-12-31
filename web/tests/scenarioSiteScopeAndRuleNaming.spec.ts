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

test('DS-SN-47 生效站点弹框「预览并应用」统一走预览确认弹框而非直接静默保存', () => {
  const dlg = read('src/views/security/scenarios/ScenarioSiteBindingDialog.vue')
  assert.ok(dlg.includes("emit('apply-changes')"), '弹框按钮必须 emit apply-changes')
  assert.ok(dlg.includes("t('app.security.scenarios.bar.preview')"), '弹框按钮必须与页面主按钮同源显示「预览并应用」词条')
  assert.equal(dlg.includes('binding.applyChangesBtn'), false, '不再使用旧的直接应用按钮词条')
  assert.ok(dlg.includes("t('app.security.scenarios.binding.pendingApplyBadge')"), '未应用草稿须在弹框顶部显示提示徽标')
  assert.ok(dlg.includes('hasPendingChanges?: boolean') && dlg.includes('applying?: boolean'))

  const page = read('src/views/security/SecurityScenarios.vue')
  assert.ok(page.includes('@apply-changes="applySiteChangesNow"'))
  const i = page.indexOf('const applySiteChangesNow =')
  assert.ok(i > 0)
  const nextDecl = page.indexOf('\nconst ', i + 10)
  const fnBody = page.slice(i, nextDecl > 0 ? nextDecl : i + 900)
  assert.ok(fnBody.includes('applySecurityScenarios(intent.value, true)'), '弹框内必须先 dry_run=true 拉取预览')
  assert.ok(fnBody.includes("applyMode.value = 'preview'") && fnBody.includes('applyVisible.value = true'), '必须打开统一预览确认弹框')
  assert.ok(fnBody.includes('bindingVisible.value = false'), '打开预览框前关闭生效站点弹框避免双层叠加')
  assert.equal(fnBody.includes('applySecurityScenarios(intent.value, false)'), false, '弹框内不得绕过确认直接 dry_run=false 落库')
  // 判别自检：把 dry_run 预览改成 false 直接落库的样本必须被同一判据判红
  const mutated = fnBody.replace('applySecurityScenarios(intent.value, true)', 'applySecurityScenarios(intent.value, false)')
  assert.equal(mutated.includes('applySecurityScenarios(intent.value, false)'), true)
})

test('DS-SN-48 场景自定义规则名称与精炼用途描述走多语言词条，描述不重复域名且列宽防裁切', () => {
  const sec = read('src/views/security/SecurityRules.vue')
  assert.ok(sec.includes('const customRuleDisplayName = (row: CustomRule): string =>'), '缺少场景规则名称函数')
  assert.ok(sec.includes('const customRuleDisplayDescription = (row: CustomRule): string =>'), '缺少场景规则多语言描述函数')
  assert.ok(sec.includes('customRuleDisplayDescription(row as CustomRule)'), '规则列表描述列必须渲染多语言描述')
  assert.ok(sec.includes('description: customRuleDisplayDescription(row)'), '只读查看弹框描述必须使用多语言描述')
  assert.equal(sec.includes('`${customRuleDisplayName(row)} · ${row.name}`'), false, '查看弹框名称不得拼接 scenario.hotlink 内部键')

  // 描述函数体内不再拼接域名（domain 只属于名称），防止长描述被省略号截断
  const di = sec.indexOf('const customRuleDisplayDescription = (row: CustomRule): string =>')
  const descFn = sec.slice(di, di + 700)
  assert.equal(descFn.includes('${domain}'), false, '描述不得重复拼接域名')
  assert.equal(descFn.includes('customRuleSiteDomain(row)'), false, '描述函数不得调用域名提取拼接')

  // 列宽与防裁切结构：名称列 nowrap + 场景标签不压缩、描述列无 show-overflow-tooltip 省略
  assert.ok(sec.includes(':min-width="isEn ? 300 : 290"'), '名称列须按语言分档 min-width')
  assert.ok(sec.includes('class="custom-rule-name-cell"') && sec.includes('class="custom-rule-name-link"'), '名称须走 flex 容器与 nowrap 链接')
  assert.ok(sec.includes('class="custom-rule-scenario-tag"'), '场景标签须有独立防压缩类')
  assert.ok(sec.includes(':min-width="isEn ? 240 : 230"'), '描述列须按语言分档 min-width')
  assert.equal(sec.includes('class="custom-rule-scenario-tag" tone="primary" style='), false, '场景标签不得残留内联样式')

  const zhV = read('src/locales/zh/views.ts')
  const enV = read('src/locales/en/views.ts')
  for (const k of ['scenarioDescHotlink', 'scenarioDescCsrf', 'scenarioDescSensitive', 'scenarioDescDefault']) {
    assert.ok(zhV.includes(`'${k}':`) && enV.includes(`'${k}':`), `中英文缺少 ${k}`)
  }
  assert.ok(zhV.includes("'scenarioDescHotlink': '拦截非信任来源的盗链引用'"), 'zh 防盗链描述须为精炼用途短句')
  assert.equal(zhV.includes('scenarioDescHotlink\': \'防盗链场景生成'), false, '旧长描述句须已替换')
})
