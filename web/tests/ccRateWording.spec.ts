// 请求速率阈值的界面口径契约。
//
// 引擎判据：同一规则 × 同一 IP 的统计窗口（W 秒，从该 IP 首个请求起算，满窗口
// 重置）内累计请求 > N×W 次才发起挑战。界面此前把阈值写成「N 次 / W 秒」——读起来
// 是「W 秒内 N 次」，比实际严格 W 倍（默认 40×10 时差 10 倍）。四处渲染点（向导
// 表单、策略列表摘要、策略投影行、触发详情弹框）必须同口径：N 次/秒 + 窗口内
// 总数 N×W。
//
// 运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, section } from './_helpers.ts'
import { ccWindowBudget } from '../src/utils/securityStages.ts'

const zhSec = code('src/locales/zh/security.ts')
const enSec = code('src/locales/en/security.ts')
const zhView = code('src/locales/zh/views.ts')
const enView = code('src/locales/en/views.ts')
const policies = code('src/views/security/SecurityPolicies.vue')
const stages = code('src/utils/securityStages.ts')
const trigDetail = code('src/components/events/TriggerDetailDialog.vue')

test('窗口预算 = 速率 × 窗口秒数；缺值按 0，不产生 NaN', () => {
  assert.equal(ccWindowBudget(40, 10), 400)
  assert.equal(ccWindowBudget(1, 1), 1)
  assert.equal(ccWindowBudget(0, 10), 0)
  assert.equal(ccWindowBudget(undefined, undefined), 0)
  assert.equal(ccWindowBudget(undefined, 30), 0)
})

test('向导表单：标签表达速率语义，单位写进说明开头，窗口内总数实时算出', () => {
  // 2026-12-20 用户裁定（DS-CC 行内几何）：数值输入框不放单位后缀，单位直接写在字段说明的开头
  // （不写「单位：」）；窗口秒数在「统计口径」分区，速率行只说速率；取值参考由「推荐配置」承担，
  // 窗口内总次数仍由速率字段的说明实时给出。
  assert.match(zhSec, /"ccRpsLabel": "请求速率"/, '标签不得再叫「突刺阈值」（它表达的是速率）')
  assert.match(zhSec, /"ccRpsExplain": "次\/秒，\{sec\} 秒内累计超过 \{total\} 次即触发[^"]*"/, '说明先给单位，再写明「{sec} 秒内累计超过 {total} 次」')
  assert.match(zhSec, /"ccRpsExplain": "[^"]*一次页面加载的瞬时并发不会触发[^"]*"/)
  assert.doesNotMatch(zhSec, /"ccRpsPer"|"ccRpsSec"|"ccRpsGuide"/, '速率行不再有输入框后缀，也不再在字段说明里堆取值参考')
  assert.match(zhSec, /"ccWindowLabel": "统计窗口"/)
  assert.match(zhSec, /"ccWindowTip": "秒，/)
  assert.doesNotMatch(zhSec, /"cc[A-Za-z0-9]+(Tip|Explain)": "单位：/, 'CC 步骤的说明不写「单位：」字样，直接写单位')
  assert.match(enSec, /"ccRpsLabel": "Request rate"/)
  assert.match(enSec, /"ccRpsExplain": "Requests per second;[^"]*\{total\}[^"]*"/)
  assert.doesNotMatch(enSec, /"cc[A-Za-z0-9]+(Tip|Explain)": "Unit: /, 'CC 步骤的英文说明同样不写「Unit:」前缀')
  assert.doesNotMatch(enSec, /"ccRpsPer"|"ccRpsGuide"/)
  // 页面：说明经 ccWindowBudget 给出 total；与其它触发条件同形——行内说明（放不下才下置），
  // 不固定成说明块；输入框没有 suffix 插槽（单位在说明里，控件与说明之间不夹第三种元素）。
  assert.match(policies, /human\.ccRpsExplain', \{[^}]*total: ccWindowBudget\(form\.cc_rps_limit, form\.cc_rps_window\)/)
  const ccBlock = section(policies, 'human.ccRpsLabel', '</el-form-item>')
  assert.match(ccBlock, /<FormNote :text="t\('app\.security\.policies\.human\.ccRpsExplain', \{ sec: form\.cc_rps_window, total: ccWindowBudget\(form\.cc_rps_limit, form\.cc_rps_window\) \}\)" \/>/, '速率说明是与其它触发条件同形的行内说明')
  assert.doesNotMatch(ccBlock, /<FormNote block/, '速率说明不得固定成控件下方的说明块')
  assert.doesNotMatch(ccBlock, /#suffix/, '单位不放进输入框')
  // 判别自检：把单位放回输入框后缀必须判红。
  assert.match('<el-input-number><template #suffix>次/秒</template></el-input-number>', /#suffix/)
})

test('四处渲染点同口径：列表摘要 / 投影行 / 触发详情都给出 N×W', () => {
  assert.match(zhSec, /"ccSpike": "请求速率 \{n\} 次\/秒（\{sec\} 秒内 >\{total\} 次）"/)
  assert.match(zhView, /'ccSpikeRowLabel': '请求速率'/)
  assert.match(zhView, /'ccSpikeSummary': '\{n\} 次\/秒 · \{sec\} 秒内 >\{total\} 次'/)
  assert.match(zhView, /'ccSpikeValue': '\{n\} 次\/秒 · \{sec\} 秒内 >\{total\} 次'/)
  assert.match(enSec, /"ccSpike": "[^"]*\{total\}[^"]*"/)
  assert.match(enView, /'ccSpikeSummary': '[^']*\{total\}[^']*'/)
  assert.match(enView, /'ccSpikeValue': '[^']*\{total\}[^']*'/)
  assert.doesNotMatch(zhView, /\{n\} 次 \/ \{sec\} 秒/, '投影/详情不得再把速率写成「N 次 / W 秒」')
  assert.match(policies, /summary\.ccSpike', \{[^}]*total: ccWindowBudget\(row\.cc_rps_limit, row\.cc_rps_window\)/)
  assert.match(stages, /stages\.ccSpikeSummary', \{ n: policy\.cc_rps_limit \?\? 0, sec: policy\.cc_rps_window \?\? 0, total: ccWindowBudget\(policy\.cc_rps_limit, policy\.cc_rps_window\) \}\)/)
  assert.match(trigDetail, /trigDetail\.ccSpikeValue', \{ n: policy\.cc_rps_limit \?\? 0, sec: policy\.cc_rps_window \?\? 0, total: ccWindowBudget\(policy\.cc_rps_limit, policy\.cc_rps_window\) \}\)/)
})
