// 认证网关预校验（前端）与后端保存门同判据：
// ① 显式端口 1-65535（缺省 80/443 不经此门）——越界端口 Caddy 加载接受、运行期
//    每个认证子请求才 502，必须前置拒绝（后端稳定键 rule.forwardAuthGatewayPortInvalid）。
// ② 身份头名按 RFC 9110 token 字符集判（与后端 services.ValidForwardAuthIdentityHeader
//    = x/net httpguts.ValidHeaderFieldName 同判据）——旧判据 /[\s:]/ 会放行 /、@、
//    反斜杠、非 ASCII：这类头名合规网关无法按名回传，「认证后注入身份」静默落空
//   （后端稳定键 rule.forwardAuthHeaderNameInvalid）。
//
// 判别性：旧前端预校验只有地址前缀正则 + /[\s:]/ 头名判——越界端口与非法头名
// 都放行，以下判据对旧代码必须红。

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { forwardAuthGatewayPortOutOfRange, isValidForwardAuthIdentityHeader } from '../src/utils/ruleValidation.ts'
import { code, section } from './_helpers.ts'

test('认证网关显式端口越界判红，缺省端口不经此门', () => {
  // 越界 / 非数字端口：后端 ForwardAuthGatewayPortError 同判（写门同键拒绝）
  for (const address of ['http://gw.internal:0', 'http://gw.internal:65536', 'http://gw.internal:-1', 'http://gw.internal:abc']) {
    assert.equal(forwardAuthGatewayPortOutOfRange(address), true, `越界端口必须判出: ${address}`)
  }
  // 合法显式端口 + 缺省端口（80/443 由 scheme 补全，不进此门）
  for (const address of ['http://gw.internal:1', 'http://gw.internal:65535', 'https://gw.internal:7000', 'http://gw.internal', 'https://gw.internal']) {
    assert.equal(forwardAuthGatewayPortOutOfRange(address), false, `合法地址不得拒绝: ${address}`)
  }
})

test('身份头名按 RFC 9110 token 字符集判定', () => {
  // RFC 9110 token 专用字符（tchar）+ 字母数字全部合法（与后端 httpguts 同判据）
  for (const header of ['Remote-User', 'X.User+Info', 'X_Auth~Name', "X!#$%&'*+", 'a-b', 'A0']) {
    assert.equal(isValidForwardAuthIdentityHeader(header), true, `合法 token 不得拒绝: ${header}`)
  }
  // 空白、冒号、/、@、反斜杠、括号、控制字节、非 ASCII 一律非法
  for (const header of ['Remote/User', 'Remote User', 'Remote:User', 'Remote@User', 'Remote\\User', 'Remote(1)', '用户', 'a\tb']) {
    assert.equal(isValidForwardAuthIdentityHeader(header), false, `非法头名必须判出: ${header}`)
  }
  assert.equal(isValidForwardAuthIdentityHeader(''), false)
})

test('规则向导预校验接线：端口门与 token 门进 UPSTREAMS 步，失败走新键', () => {
  const page = code('src/views/Rules.vue')
  // code() 是剥注释视图：切片锚必须用代码行，不得用注释行。
  const precheck = section(page, 'wizardForm.forward_auth_enabled === 1) {', 'let copyWithBindings = false')
  // 显式端口门：判据单源在 ruleValidation（与后端同判据），失败走端口词条键
  assert.match(precheck, /forwardAuthGatewayPortOutOfRange\(faAddress\)/)
  assert.match(precheck, /t\('common\.app\.rules\.msgs\.forwardAuthGatewayPortRange'\)/)
  // 身份头名 token 门：/[\s:]/ 旧判据清零
  assert.match(precheck, /faHeaders\.some\(\(item\) => !isValidForwardAuthIdentityHeader\(item\)\)/)
  assert.doesNotMatch(precheck, /\[\s:\\s:\]/)
  assert.doesNotMatch(precheck, /\/\[\\s:\]\//, '旧头名判据（只拒空白/冒号）必须清零')
})

test('预校验词条 zh/en 成对在场且不含字面字符集（i18n 动词门口径）', () => {
  const zh = code('src/locales/zh/rules.ts')
  const en = code('src/locales/en/rules.ts')
  assert.match(zh, /forwardAuthGatewayPortRange: '认证网关地址端口须为 1-65535'/)
  assert.match(en, /forwardAuthGatewayPortRange: 'The authentication gateway port must be 1-65535\.'/)
  // 头清单口径 = token 字符集描述（不写字面字符集：字面字符集里的 %& 会被 i18n
  // 契约动词门当成模板动词）。
  assert.match(zh, /forwardAuthHeaderListFormat: '认证网关身份头清单须为 1-16 个头，只能用字母、数字及 RFC 9110 允许的符号'/)
  assert.match(en, /forwardAuthHeaderListFormat: 'The identity header list must contain 1-16 headers using letters, digits and RFC 9110 token symbols only\.'/)
  assert.doesNotMatch(zh, /不含空白\/冒号/, '旧口径（只拒空白/冒号）必须清零')
  assert.doesNotMatch(en, /without whitespace or colons/, '旧口径（只拒空白/冒号）必须清零')
})
