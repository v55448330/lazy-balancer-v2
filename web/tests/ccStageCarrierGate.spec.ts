// CC 阶段组与渲染载体同门（处理流程 buildStageModel）：lb_human 只在
// human_verify_mode 非 off 时发射（services buildHumanHandler 对 off 返 nil），
// cc_detect_enabled=true 而 human_verify_mode=off 的组合没有 CC 载体，处理
// 流程不得为该组合画 CC 阶段组（与模拟面板 siteTestNotSimulated 同门收敛）。
// 判别自检：s2Capable 若回退为「cc_detect_enabled === true 独立成立」的组合
//（旧形态），本 spec 必须红。
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { repoCode } from './_helpers.ts'

test('处理流程 CC 阶段组判据必须携带 human 载体门', () => {
  const src = repoCode('web/src/utils/securityStages.ts')
  const gate = src.match(/const s2Capable = !!policy && \((.*)\)/)
  assert.ok(gate, 's2Capable 判据形态漂移：找不到 s2Capable 表达式（实现被重排时同步本钉测）')
  const expr = gate[1]
  // 载体门收敛后的唯一合法形态：阶段 2 类型 + humanOn（humanOn 即载体门）。
  assert.equal(
    expr.replace(/\s+/g, ' '), "inferPolicyType(policy) === 'stage2' || humanOn",
    `s2Capable 必须是「阶段 2 类型 || humanOn（载体门）」，当前：${expr.trim()}`,
  )
  // 判别自检（对旧代码必须红）：cc_detect_enabled 不得出现在判据里——
  // 旧形态「|| policy.cc_detect_enabled === true」（孤立 cc 位）与
  // 「|| (humanOn && policy.cc_detect_enabled === true)」（冗余子句）都禁止。
  assert.ok(
    !expr.includes('cc_detect_enabled'),
    `cc_detect_enabled 不得出现在 s2Capable（孤立 cc 位=宣称无载体防护；嵌 humanOn 子句=冗余），当前：${expr.trim()}`,
  )
})
