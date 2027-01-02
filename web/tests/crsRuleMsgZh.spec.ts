// CRS 规则标题中文翻译表（方案 a）守卫：中文环境按翻译表渲染，英文环境与未知 msg 原样回落。
// 三处消费：规则下拉/规则弹框（crsRuleLabelView）、规则集按 ID 查规则、事件页与触发详情。
// 运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, registerModuleHooks } from './_helpers.ts'
import { STUB_API } from './_stubs.ts'
import { crsRuleMsgDisplay, cleanCrsRuleMsg } from '../src/utils/crsRuleMsg.ts'
import { CRS_RULE_MSG_ZH } from '../src/locales/zh/crsRuleMsg.ts'

registerModuleHooks({ '@/utils/api': STUB_API }, { resolveRelativeExtensionless: true })

// 与模块钩子顺序要求一致（同 crsExclusionPathScope.spec.ts）：钩子注册后再装载依赖 @/utils/api 的模块
const { crsRuleLabelView } = await import('../src/composables/useCrsRuleIndex.ts') as {
  crsRuleLabelView: (entry: { msg: string; category?: string }) => { label: string; fullLabel: string }
}

test('翻译表完整性：≥280 条、键已折叠空白、值非空无换行无直角引号、无原型键污染', () => {
  const keys = Object.keys(CRS_RULE_MSG_ZH)
  assert.ok(keys.length >= 280, `词条数 ${keys.length} < 280`)
  for (const k of keys) {
    assert.equal(k, cleanCrsRuleMsg(k), `键未归一: ${k}`)
    const v = CRS_RULE_MSG_ZH[k]
    assert.equal(typeof v, 'string')
    assert.ok(v.trim().length > 0 && v === v.trim(), `值为空或未 trim: ${k}`)
    assert.equal(/[\r\n\t]/.test(v), false, `值含换行/制表: ${k}`)
    assert.equal(v.includes('「') || v.includes('」'), false, `值含直角引号: ${k}`)
  }
  assert.equal(Object.prototype.hasOwnProperty.call(CRS_RULE_MSG_ZH, '__proto__'), false, '数据表不含 __proto__ 自有键')
})

test('crsRuleMsgDisplay：中文按翻译表、英文与未知 msg 原样回落、原型键穿透防护', () => {
  assert.equal(crsRuleMsgDisplay('SQL Injection Attack', 'zh-CN'), 'SQL 注入攻击')
  assert.equal(crsRuleMsgDisplay('HTTP Request Smuggling Attack', 'zh'), 'HTTP 请求走私攻击')
  // 含换行/缩进的原始 msg（索引原样）折叠后命中翻译表
  const longKey = Object.keys(CRS_RULE_MSG_ZH).find((k) => k.startsWith('Anomaly Scores:'))
  assert.ok(longKey, '表内含 Anomaly Scores 键')
  const longOut = crsRuleMsgDisplay(longKey.replace(' ', '\n  '), 'zh-CN')
  assert.ok(!longOut.includes('%{'), `含宏模板长键输出不得含裸宏: ${longOut}`)
  assert.ok(/异常评分/.test(longOut), `含宏模板长键应显示自然中文标题: ${longOut}`)
  // 英文语言一律返回英文原文（即便在翻译表中）
  assert.equal(crsRuleMsgDisplay('SQL Injection Attack', 'en-US'), 'SQL Injection Attack')
  assert.equal(crsRuleMsgDisplay('SQL Injection Attack', 'en'), 'SQL Injection Attack')
  // 未知 msg 原样回落（折叠空白后）
  assert.equal(crsRuleMsgDisplay('Brand  new\nunknown rule', 'zh-CN'), 'Brand new unknown rule')
  assert.equal(crsRuleMsgDisplay('', 'zh-CN'), '')
  // 原型键不命中表对象原型属性
  assert.equal(crsRuleMsgDisplay('constructor', 'zh-CN'), 'constructor')
  assert.equal(crsRuleMsgDisplay('toString', 'zh-CN'), 'toString')
  // 默认参数不传 locale 时读当前全局语言（测试默认 zh）
  assert.equal(crsRuleMsgDisplay('SQL Injection Attack'), 'SQL 注入攻击')
})

test('含宏模板键与运行时展开 msg 在中文界面均显示自然中文且不含裸宏', () => {
  const macroKeys = Object.keys(CRS_RULE_MSG_ZH).filter((k) => k.includes('%{'))
  assert.ok(macroKeys.length >= 8, `含宏模板条目应不少于 8 条，实际 ${macroKeys.length}`)
  for (const k of macroKeys) {
    const out = crsRuleMsgDisplay(k, 'zh-CN')
    assert.ok(out.length > 0 && !out.includes('%{'), `模板键不得输出裸宏 ${k} -> ${out}`)
    assert.match(out, /[一-龥]/, `中文界面模板键应显示中文标题: ${k} -> ${out}`)
  }

  assert.equal(crsRuleMsgDisplay('HTTP header is restricted by policy (%{MATCHED_VAR})', 'zh-CN'), 'HTTP 请求头受策略限制')
  const expandedHeader = crsRuleMsgDisplay('HTTP header is restricted by policy (REQUEST_HEADERS:User-Agent)', 'zh-CN')
  assert.ok(expandedHeader.startsWith('HTTP 请求头受策略限制') && !expandedHeader.includes('%{'), expandedHeader)
  assert.equal(crsRuleMsgDisplay('Inbound Anomaly Score Exceeded (Total Score: %{TX.BLOCKING_INBOUND_ANOMALY_SCORE})', 'zh-CN'), '入站异常评分超限')
  const expandedScore = crsRuleMsgDisplay('Inbound Anomaly Score Exceeded (Total Score: 15)', 'zh-CN')
  assert.ok(expandedScore.includes('入站异常评分超限') && expandedScore.includes('15') && !expandedScore.includes('%{'), expandedScore)
  const expandedParam = crsRuleMsgDisplay('HTTP Parameter Pollution (ARGS:q)', 'zh-CN')
  assert.ok(expandedParam.includes('HTTP 参数污染') && !expandedParam.includes('%{'), expandedParam)
  assert.ok(crsRuleMsgDisplay('Outbound Anomaly Score Exceeded (Total Score: %{tx.blocking_outbound_anomaly_score})', 'zh-CN').startsWith('出站异常评分超限'))
  assert.match(crsRuleMsgDisplay('Sampling: Disable the rule engine based on sampling_percentage %{TX.sampling_percentage} and random number %{TX.sampling_rnd100}', 'zh-CN'), /采样/)

  // 英文界面与原未知无宏 msg 回落语义不变
  assert.equal(crsRuleMsgDisplay('Inbound Anomaly Score Exceeded (Total Score: 15)', 'en-US'), 'Inbound Anomaly Score Exceeded (Total Score: 15)')
  assert.equal(crsRuleMsgDisplay('Some new rule without macro', 'zh-CN'), 'Some new rule without macro')
})

test('三处消费接线：crsRuleLabelView（规则弹框/下拉）、规则集按 ID 视图、事件 tooltip 与触发详情', () => {
  const v = crsRuleLabelView({ msg: 'SQL Injection Attack', category: 'ruleset.sqlInjection' })
  assert.equal(v.fullLabel, 'SQL 注入攻击')
  const hook = code('src/composables/useCrsRuleIndex.ts')
  assert.ok(hook.includes('crsRuleMsgDisplay'), 'crsRuleLabelView 走 crsRuleMsgDisplay')
  assert.ok(code('src/views/security/SecurityRules.vue').includes('crsRuleMsgDisplay(lookedUpRule.msg)'), '规则集按 ID 视图显示翻译后标题')
  assert.ok(code('src/components/events/TriggerDetailDialog.vue').includes('crsRuleMsgDisplay('), '触发详情显示翻译后标题')
  assert.ok(code('src/views/security/SecurityEvents.vue').includes('crsRuleMsgDisplay(row.rule_msg)'), '事件列表 tooltip 显示翻译后标题')
})
