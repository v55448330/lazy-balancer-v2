// 安全策略测试（安全策略页「策略测试」弹框）：
//   P1. 入口在安全策略页页头；规则弹框（SecurityRules.vue）不再有测试入口与旧接口调用。
//   P2. 先选请求方式再选策略：真实请求只能选已绑定策略，模拟请求可任选启用策略（绑定的在前）。
//   P3. 提交前校验：规则必选（策略不选=全部绑定策略），真实请求的来源 IP 必填且必须是 IP 字面量，curl / 路径按输入方式必填。
//   P4. 说明块：配置分区一条（模拟 vs 真实的差别），来源 IP 字段一条（防误封）。
//
// 运行：cd web && npm test
import { test } from 'node:test'
import assert from 'node:assert/strict'

import {
  clampPolicyIds,
  emptySecurityTestForm,
  isIpLiteral,
  payloadFor,
  groupPolicyOptions,
  policyOptionsFor,
  HTTP_HEADER_OPTIONS,
  validateSecurityTest,
  type SecurityTestPolicyOption,
  type SecurityTestRuleOption,
} from '../src/utils/securityTest.ts'
import { securityTestOutcomeTone, securityTestStatusTone } from '../src/utils/statusTone.ts'
import { code, openTags, section } from './_helpers.ts'

const POLICIES = 'src/views/security/SecurityPolicies.vue'
const DIALOG = 'src/views/security/SecurityTestDialog.vue'
const RULES = 'src/views/security/SecurityRules.vue'

const policy = (id: number, enabled = true): SecurityTestPolicyOption => ({ policy_id: id, name: `p${id}`, type: 'stage1', mode: 'blocking', enabled, waf: false, ip_control: false, geoip: false, custom_rules: 0, cc: false })
const rule = (bound: number[]): SecurityTestRuleOption => ({ caddy_id: 'r1', name: 'r', domain: 'a.test', listen_port: 80, enable_tls: false, policies: bound.map((id) => ({ policy_id: id, name: `p${id}`, mode: 'blocking' })) })

test('P1 入口在安全策略页页头，规则页不再有测试入口与旧接口调用', () => {
  const page = code(POLICIES)
  const entry = openTags(page, 'el-button').find((tag) => tag.includes('securityTestVisible = true'))
  assert.ok(entry, '安全策略页页头应有策略测试入口')
  // 入口不在只读分支里：模拟请求不改配置，只读节点也可用
  assert.ok(!/v-if="!isReadOnly"[^>]*>[\s\S]{0,200}securityTestVisible = true/.test(page.slice(page.indexOf('<template #actions>'), page.indexOf('</PageHeader>'))), '测试入口不应被只读分支包住')
  assert.ok(page.includes("<SecurityTestDialog v-model=\"securityTestVisible\" :read-only=\"isReadOnly\" />"), '应挂载策略测试弹框')
  const rules = code(RULES)
  assert.equal(rules.includes('/security/custom-rules/test'), false, '规则页不应再调用旧的规则测试接口')
  assert.equal(rules.includes('openRuleTest'), false, '规则弹框页脚不应再有测试按钮')
  assert.equal(rules.includes('rule-test-'), false, '旧测试区样式应清除')
})

test('P2 真实请求只给已绑定的启用策略；模拟请求绑定在前、其余启用策略在后，停用的不出现', () => {
  const all = [policy(1), policy(2), policy(3, false), policy(4)]
  const r = rule([4, 3, 1])
  assert.deepEqual(policyOptionsFor('real', r, all).map((p) => p.policy_id), [4, 1], '真实请求=绑定序，停用的剔除')
  assert.deepEqual(policyOptionsFor('simulate', r, all).map((p) => p.policy_id), [4, 1, 2], '模拟请求=绑定在前，未绑定的启用策略在后')
  assert.deepEqual(policyOptionsFor('simulate', null, all).map((p) => p.policy_id), [1, 2, 4], '未选规则时只有全部启用策略')
  // 按阶段分组：组序固定，组内保持执行序；未绑定的标 unbound
  const typed = (id: number, type: 'stage0' | 'stage1' | 'stage2' | 'stage3' | 'mixed', enabled = true) => ({ ...policy(id, enabled), type, waf: false, ip_control: false, geoip: false, custom_rules: 0, cc: false })
  const groups = groupPolicyOptions('simulate', rule([3, 1]), [typed(1, 'stage3'), typed(2, 'stage1'), typed(3, 'stage0')])
  assert.deepEqual(groups.map((g) => [g.type, g.policies.map((x) => [x.policy.policy_id, x.unbound])]), [
    ['stage0', [[3, false]]], ['stage1', [[2, true]]], ['stage3', [[1, false]]],
  ], '阶段 0 → 1 → 3；绑定序保留，未绑定排在同组后并标注')
  assert.ok(HTTP_HEADER_OPTIONS.includes('Content-Type') && HTTP_HEADER_OPTIONS.includes('User-Agent'), '请求头内置常见项')
  // 阶段值不认识的存量策略按混合归组，不得从候选里消失
  const legacy = groupPolicyOptions('simulate', rule([]), [typed(7, 'waf' as unknown as 'mixed')])
  assert.deepEqual(legacy.map((g) => [g.type, g.policies.map((x) => x.policy.policy_id)]), [['mixed', [7]]])
  // 切换后剔除不再可参与的已选项
  assert.deepEqual(clampPolicyIds([1, 2], policyOptionsFor('real', r, all)), [1])
  assert.deepEqual(clampPolicyIds([1], policyOptionsFor('simulate', r, all)), [1])
})

test('P3 提交前校验按字段顺序返回第一个问题；策略不强制选、没有 curl 输入', () => {
  const f = emptySecurityTestForm()
  assert.equal(validateSecurityTest(f), 'ruleRequired')
  f.ruleId = 'r1'
  // 策略不强制选：不选=该规则绑定的全部策略
  assert.equal(validateSecurityTest(f), null, '策略不选应可直接提交')
  f.mode = 'real'
  assert.equal(validateSecurityTest(f), 'sourceIpRequired')
  f.sourceIp = '203.0.113.9 '
  assert.equal(validateSecurityTest(f), null)
  f.sourceIp = '203.0.113.9/32'
  assert.equal(validateSecurityTest(f), 'sourceIpInvalid', '网段不是合法来源地址')
  f.sourceIp = 'example.com'
  assert.equal(validateSecurityTest(f), 'sourceIpInvalid')
  f.sourceIp = '2001:db8::1'
  assert.equal(validateSecurityTest(f), null, 'IPv6 合法')
  f.uri = '   '
  assert.equal(validateSecurityTest(f), 'uriRequired')
})

test('IP 字面量判定：IPv4 段越界、前缀、多段冒号、非十六进制都拒绝', () => {
  for (const ok of ['0.0.0.0', '255.255.255.255', '::1', '2001:db8:0:0:0:0:0:1', '::ffff:192.0.2.1', 'fe80::1%'])
    assert.equal(isIpLiteral(ok), ok !== 'fe80::1%', ok)
  for (const bad of ['256.1.1.1', '1.2.3', '10.0.0.0/8', 'a.b.c.d', '2001::db8::1', '12345::1', '2001:db8::x', '203.0.113.9 -v', ''])
    assert.equal(isIpLiteral(bad), false, bad)
})

test('提交体：策略不选时不带 policy_ids（后端取全部绑定策略）；真实请求带来源地址', () => {
  const f = emptySecurityTestForm()
  f.ruleId = 'r1'
  f.policyIds = [2, 1]
  f.uri = '/a?b=1'
  f.headers = [{ name: ' X-A ', value: '1' }, { name: '', value: 'drop' }]
  assert.deepEqual(payloadFor(f), {
    rule_id: 'r1', policy_ids: [2, 1],
    request: { method: 'GET', uri: '/a?b=1', client_ip: '203.0.113.1', body: '', headers: [{ name: 'X-A', value: '1' }] },
  })
  f.mode = 'real'
  f.sourceIp = ' 198.51.100.7 '
  // 真实请求不带模拟用的 client_ip（带上模拟残留的非法值会被后端拒绝）
  assert.deepEqual(payloadFor(f), { rule_id: 'r1', policy_ids: [2, 1], source_ip: '198.51.100.7', request: { method: 'GET', uri: '/a?b=1', body: '', headers: [{ name: 'X-A', value: '1' }] } })
  f.policyIds = []
  assert.equal('policy_ids' in payloadFor(f), false)
})

test('结果取色：拦截/失败=danger，命中未中断=warning，通过/信任=success，其余=info', () => {
  assert.equal(securityTestOutcomeTone('blocked'), 'danger')
  assert.equal(securityTestOutcomeTone('error'), 'danger')
  assert.equal(securityTestOutcomeTone('detected'), 'warning')
  assert.equal(securityTestOutcomeTone('inconclusive'), 'warning')
  assert.equal(securityTestOutcomeTone('passed'), 'success')
  assert.equal(securityTestOutcomeTone('trusted'), 'success')
  assert.equal(securityTestOutcomeTone('not_tested'), 'info')
  assert.equal(securityTestStatusTone('hit'), 'danger')
  assert.equal(securityTestStatusTone('miss'), 'success')
  assert.equal(securityTestStatusTone('not_executed'), 'info')
})

test('P2/P4 弹框结构：先选请求方式；策略候选走 policyOptionsFor；两个说明块写明关键差别', () => {
  const dlg = code(DIALOG)
  const modeAt = dlg.indexOf("v-model=\"form.mode\"")
  const policiesAt = dlg.indexOf("v-model=\"form.policyIds\"")
  assert.ok(modeAt > 0 && policiesAt > modeAt, '请求方式应在参与策略之前')
  assert.ok(dlg.includes('<el-option-group v-for="g in policyGroups"'), '策略候选应按阶段分组')
  assert.ok(dlg.includes('v-for="g in selectedGroups"'), '已选策略应按阶段展示摘要')
  // 没有模拟不了的阶段时 not_simulated 可能为空：结果区不得因此渲染失败
  assert.ok(dlg.includes('simResult?.not_simulated?.length'), 'not_simulated 缺省时不得崩')
  // 已选摘要的「未绑定」= 不在规则绑定集合里的，不得把绑定集合当成未绑定集合
  const sel = section(dlg, 'const selectedGroups = computed(', 'const POLICY_MODES')
  assert.ok(sel.includes('!bound.has(p.policy_id)'), '未绑定集合应为绑定集合的补集')
  assert.equal(dlg.includes('form.inputMode'), false, '不应再有输入方式开关')
  assert.equal(dlg.includes('form.curl'), false, '不应再有 curl 输入')
  assert.ok(dlg.includes('<CodeEditor v-model="form.body"') && dlg.includes('language="json" height="240px"'), '请求体应为加高的 JSON 高亮编辑器')
  assert.ok(dlg.includes('v-model="hd.name" class="st-header-name" filterable allow-create default-first-option'), '请求头名称应可选可输入')
  assert.ok(dlg.includes('v-if="form.mode === \'real\'"') && dlg.includes('v-model="form.sourceIp"'), '来源 IP 只在真实请求下出现')
  assert.ok(dlg.includes("form.value.mode === 'real' ? '/security/test/real' : '/security/test/simulate'"), '按请求方式调用对应接口')
  assert.ok(dlg.includes("validateSecurityTest(form.value)"), '提交前应校验')
  // 切换请求方式后清掉上一次的结果，避免结果区残留另一种方式的结论
  assert.ok(section(dlg, 'const onModeChange', 'const onRuleChange').includes('result.value = null'), '切换请求方式应清结果')
  // 来源是否生效是三态：没有事件时不下结论
  assert.ok(dlg.includes('realResult.source_effective !== undefined'), '无事件时不得判定来源未生效')
  const zh = code('src/locales/zh/security.ts').slice(code('src/locales/zh/security.ts').indexOf('"test": {'))
  const desc = zh.match(/"configDesc": "([^"]*)"/)
  const srcNote = zh.match(/"sourceIpNote": "([^"]*)"/)
  assert.ok(desc && desc[1].includes('不计入') === false && desc[1].includes('计入安全事件') && desc[1].includes('不产生安全事件'), '配置说明应写明模拟不产生事件、真实会计入')
  assert.ok(srcNote && srcNote[1].includes('127.0.0.1') && srcNote[1].includes('自动封禁'), '来源 IP 说明应点名回环地址与自动封禁')
  assert.equal(/「|」/.test(zh), false, '界面文本不使用直角引号')
})

test('结果区说明请求体为什么没被检查：后端给稳定原因键，界面按语言渲染，中英文键集一致', () => {
  const dlg = code(DIALOG)
  assert.ok(dlg.includes('simResult?.request_body_skipped'), '结果区应绑定 request_body_skipped（缺省不渲染）')
  assert.ok(dlg.includes('app.security.policies.test.bodySkipped.'), '原因按稳定键取词条，不解析后端文本')
  const reasons = (lang: 'zh' | 'en'): string[] => {
    const block = section(code(`src/locales/${lang}/security.ts`), '"bodySkipped": {', '\n    }')
    return [...block.matchAll(/"([a-z_]+)": "/g)].map((m) => m[1]).sort()
  }
  const zh = reasons('zh')
  assert.deepEqual(zh, ['empty_body', 'no_body_processor', 'no_values'], '三种原因各有说明')
  assert.deepEqual(reasons('en'), zh, '中英文键集一致')
})

test('结果区单独说明请求体解析失败：后端一个布尔事实，界面提示解析失败守卫不在模拟范围', () => {
  const dlg = code(DIALOG)
  assert.ok(dlg.includes('simResult?.request_body_parse_failed'), '结果区应绑定 request_body_parse_failed（缺省不渲染）')
  for (const lang of ['zh', 'en'] as const) {
    const note = code(`src/locales/${lang}/security.ts`).match(/"bodyParseFailed": "([^"]*)"/)
    assert.ok(note, `${lang} 应有解析失败的说明词条`)
    // 这条说明的核心是守卫不在模拟范围：少了它，用户会以为面板的结论已经算进了这条守卫
    assert.ok(lang === 'zh' ? note[1].includes('守卫不在模拟范围') : note[1].includes('not simulated'), `${lang} 的说明要点名守卫不在模拟范围`)
  }
})

test('策略测试弹框阶段分组词汇：阶段 1 为 IP 访问控制与地域拦截（不含 WAF，WAF 归阶段 3）', () => {
  for (const lang of ['zh', 'en'] as const) {
    const stage1 = code(`src/locales/${lang}/security.ts`).match(/"policyStage":\s*\{[^\n]*"stage1":\s*"([^"]*)"/)
    assert.ok(stage1, `${lang} 应有 policyStage.stage1 词条`)
    assert.doesNotMatch(stage1[1], /\bWAF\b/i, `${lang} 阶段 1 分组标题不得标 WAF`)
    assert.match(stage1[1], lang === 'zh' ? /IP 访问控制.*地域/ : /IP access control.*geo/i, `${lang} 阶段 1 应标明 IP 访问控制与地域`)
  }
})
