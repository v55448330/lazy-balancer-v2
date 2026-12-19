// CC 防护步骤版式契约（DS-CC-3 / DS-CC-4，2026-12-19 用户裁定）：
//   - 阈值区拆为「统计口径」（统计窗口、样本下限）与「触发条件」（请求速率、4xx 比例、
//     4xx 次数、多 UA）两个分区——共用参数不再混在触发条件里像一行条件；
//   - 防护模式 / 触发后动作的分段控件每段 = 控件短档宽，按内容左对齐、不铺满；
//   - 触发条件填 0 / 关闭时说明切到「已关闭」；session_anomaly 前后端统一叫「多 UA」。
// 运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, repoCode } from './_helpers.ts'
import zhSecurity from '../src/locales/zh/security.ts'
import zhViews from '../src/locales/zh/views.ts'

const HUMAN = 'app.security.policies.human'

const ccStep = (): string => {
  const src = code('src/views/security/SecurityPolicies.vue')
  return src.slice(src.indexOf('currentStep === WIZARD_STEP.CC && typeAllowsCC'), src.indexOf('currentStep === WIZARD_STEP.STANDARD_HEADERS'))
}

test('DS-CC-3：阈值区是「统计口径」「触发条件」两个分区，字段归属固定', () => {
  const cc = ccStep()
  const order = ['whenLabel', 'ccScopeSection', 'ccCondSection', 'actionLabel'].map((key) => cc.indexOf(`<DialogSectionHeader :title="t('${HUMAN}.${key}')" />`))
  assert.ok(order.every((i) => i >= 0), `分区标题缺失：${order}`)
  assert.ok(order.every((v, i) => i === 0 || v > order[i - 1]!), `分区顺序错：${order}`)
  const has = (block: string, key: string): boolean => new RegExp(`:label="t\\('${HUMAN}\\.${key}'\\)"`).test(block)
  const scope = cc.slice(order[1]!, order[2]!)
  const cond = cc.slice(order[2]!, order[3]!)
  const SHARED = ['ccWindowLabel', 'ccMinReqLabel']
  const CONDITIONS = ['ccRpsLabel', 'cc4xxLabel', 'cc4xxCountLabel', 'ccSessionLabel']
  for (const key of SHARED) {
    assert.ok(has(scope, key), `统计口径缺 ${key}`)
    assert.ok(!has(cond, key), `共用参数 ${key} 不得混进触发条件`)
  }
  for (const key of CONDITIONS) {
    assert.ok(has(cond, key), `触发条件缺 ${key}`)
    assert.ok(!has(scope, key), `触发条件 ${key} 不得出现在统计口径`)
  }
  // 或关系说明覆盖四项条件：只属于触发条件分区
  assert.ok(cond.includes(`${HUMAN}.ccEvalTip`), '触发条件分区缺或关系说明')
  assert.ok(!scope.includes(`${HUMAN}.ccEvalTip`), '统计口径分区不得挂或关系说明')
  // R-1：把共用参数挪进触发条件分区的文本必须被同一条判定抓到
  assert.ok(has(cond + `<el-form-item :label="t('${HUMAN}.ccWindowLabel')">`, 'ccWindowLabel'))
})

test('DS-CC-4：CC 步骤单选组与 WAF 检测模式同形（普通单选，不铺满、不设段宽）', () => {
  const src = code('src/views/security/SecurityPolicies.vue')
  const cc = ccStep()
  const groups = [...cc.matchAll(/<el-radio-group\b[^>]*class="cc-choice-group"[^>]*>([\s\S]*?)<\/el-radio-group>/g)]
  assert.equal(groups.length, 3, '防护模式 / 触发后动作 / 验证方式三组')
  for (const g of groups) {
    assert.match(g[1]!, /<el-radio value=/, '选项用普通 el-radio')
    assert.doesNotMatch(g[1]!, /<el-radio-button\b/, '不得用分段按钮')
  }
  // 两个分区标题下的单选组不套字段壳：与 WAF 模式同一行容器
  assert.match(cc, /human\.whenLabel'\)" \/>\s*(?:<!--[\s\S]*?-->\s*)?<div class="mode-choice-row">\s*<el-radio-group class="cc-choice-group"/, '防护模式：标题 → .mode-choice-row → 单选组')
  assert.match(cc, /human\.actionLabel'\)" \/>\s*(?:<!--[\s\S]*?-->\s*)?<div v-if="ccIntervention === 'anomaly'" class="mode-choice-row">/, '触发后动作：标题 → .mode-choice-row')
  assert.match(src, /<div class="mode-choice-row">\s*<el-radio-group v-model="form\.mode" class="mode-radio-group"/, 'WAF 检测模式仍是同形容器的基准')
  const rules = [...src.matchAll(/\.cc-choice-group[^{]*\{([^}]*)\}/g)].map((m) => m[1]).join(';')
  assert.ok(!/min-width|width:\s*100%|flex:\s*1 1 0/.test(rules), `CC 单选组不设段宽 / 不铺满：${rules}`)
  // R-1：改回分段按钮必须判红
  assert.match('<el-radio-group class="cc-choice-group"><el-radio-button value="x">x</el-radio-button></el-radio-group>', /<el-radio-button\b/)
})

test('触发后动作的子参数标签不超出公共标签宽（切换动作时 label-width=auto 的标签列不变、输入框不横移）', () => {
  const human = zhSecurity.app.security.policies.human as Record<string, string>
  const width = (s: string): number => [...s].reduce((n, ch) => n + (/\p{Script=Han}/u.test(ch) ? 1 : 0.55), 0)
  const common = Math.max(...['ccWindowLabel', 'ccMinReqLabel', 'ccRpsLabel', 'cc4xxLabel', 'cc4xxCountLabel', 'ccSessionLabel', 'exemptPathsLabel'].map((k) => width(human[k]!)))
  for (const key of ['typeLabel', 'ttlLabel', 'ccQueueWaitLabel']) {
    assert.ok(width(human[key]!) <= common, `子参数标签 ${key}「${human[key]}」宽于公共标签（切换触发后动作时输入框会横移）`)
  }
  // 单位是输入框的一部分（el-input-number 的 suffix 插槽），不是控件外的文本或说明：
  // 控件与说明之间不夹第三种元素，行内 / 下置说明的间距与左缘才有唯一基准（D-2）。
  const src = code('src/views/security/SecurityPolicies.vue')
  assert.equal([...ccStep().matchAll(/<template #suffix>\{\{ t\('app\.security\.policies\.human\.\w+'\) \}\}<\/template>/g)].length, 6, '六个单位都放在输入框 suffix 插槽')
  assert.ok(!/cc-unit/.test(src), '控件外不得再有单位文本 / 单位说明（.cc-unit-text / FormNote cc-unit）')
})

test('触发条件填 0 / 关闭时说明切到已关闭；session_anomaly 前后端统一叫「多 UA」', () => {
  const src = code('src/views/security/SecurityPolicies.vue')
  for (const [field, tip, off] of [['cc_4xx_ratio', 'cc4xxTip', 'cc4xxOffTip'], ['cc_4xx_count', 'cc4xxCountTip', 'cc4xxCountOffTip']]) {
    assert.match(
      src,
      new RegExp(`<FormNote v-if="\\(form\\.${field} \\?\\? 0\\) > 0" :text="t\\('${HUMAN}\\.${tip}'[^>]*\\)" />\\s*<FormNote v-else :text="t\\('${HUMAN}\\.${off}'\\)" />`),
      `${field} 必须按值切换「规则 / 已关闭」两条说明`,
    )
  }
  assert.match(src, new RegExp(`<FormNote v-else :text="t\\('${HUMAN}\\.ccSessionOffTip'\\)" />`), '多 UA 关闭时说明切到已关闭')

  const human = zhSecurity.app.security.policies.human as Record<string, string>
  assert.equal(human.ccSessionLabel, '多 UA')
  const overview = zhSecurity.app.security.overview as unknown as { cc: Record<string, string> }
  assert.equal(overview.cc.triggerSession, '多 UA')
  const stages = zhViews.app.views.stages as Record<string, string>
  const trig = zhViews.app.views.trigDetail as Record<string, string>
  assert.equal(stages.ccSessionRowLabel, '多 UA')
  assert.equal(trig.ccReasonSessionAnomaly, '多 UA')
  // 名单备注与事件 rule_msg 由后端生成：归因词必须与界面同词
  assert.ok(repoCode('internal/services/autoban.go').includes('return "多 UA"'), '后端封禁归因词漂移')
  assert.ok(repoCode('internal/notify/aggregator.go').includes('return "多 UA"'), '通知聚合归因词漂移')
})
