import { test } from 'node:test'
import assert from 'node:assert/strict'

import zhRules from '../src/locales/zh/rules.ts'
import zhSecurity from '../src/locales/zh/security.ts'
import zhViews from '../src/locales/zh/views.ts'

// stage0 信任命中释义在 4 处词条近乎逐字重复（单条最长
// 121 字，跨 rules.ts/security.ts/views.ts 三文件）。i18n 词条架构下强行合一
// 会破坏各处语境（trustTip 含内联/引用尾注、footnote1 嵌 {base} 占位、
// detectOn 带前缀）——降级为**跨文件语义片段一致钉测**：核心语义短语必须
// 在全部变体在场，任一处维护期漂移即红（防单点改动遗漏姊妹变体）。
//
// 取值必须按完整键路径直取词条对象：「首个含 key 的行」会被前置同名键静默
// 取错行（同名键在别的对象里前置出现即断言错对象）。

test('stage0 信任释义：流程弹框/阶段投影语义锚跨文件一致；向导三句为直白文案', () => {
  // 2026-11-30 用户裁定：向导里的 trustTip/detectOn/detectOff 改为直白文案（用户：“AI 味过重、
  // 看不懂”），不再承担术语锚；流程弹框脚注与阶段投影两处仍钉核心语义短语。
  const variants: Array<{ source: string; path: string; value: string }> = [
    { source: 'zh/rules.ts', path: 'app.rules.flow.trustModeHttpNote', value: zhRules.app.rules.flow.trustModeHttpNote },
    { source: 'zh/views.ts', path: 'app.views.stages.footnote1TrustBound', value: zhViews.app.views.stages.footnote1TrustBound },
  ]
  for (const { source, path, value } of variants) {
    assert.equal(typeof value, 'string', `${source}#${path} 缺词条（键路径漂移）`)
    assert.ok(value.includes('独立轻量检测事务'), `${source}#${path} 缺语义锚「独立轻量检测事务」`)
    const skipsAll = value.includes('跳过全部') || value.includes('跳过本段与全部安全阶段')
    assert.ok(skipsAll, `${source}#${path} 缺跳过语义锚`)
  }
  const stage0 = zhSecurity.app.security.policies.stage0
  const wizard: Array<[string, string, RegExp]> = [
    ['trustTip', stage0.trustTip, /直接放行.*不经过 IP 访问控制、CC 防护和 WAF 检测/],
    ['detectOn', stage0.detectOn, /照样直接放行.*记一条“检测”（不拦截）/],
    ['detectOff', stage0.detectOff, /直接放行，不记录安全事件/],
  ]
  for (const [key, value, plain] of wizard) {
    assert.equal(typeof value, 'string', `stage0.${key} 缺词条`)
    assert.match(value, plain, `stage0.${key} 直白文案锚`)
    assert.doesNotMatch(value, /独立轻量检测事务|引擎内检测降级|类型策略：|直通=/, `stage0.${key} 不得回流术语`)
  }
})
