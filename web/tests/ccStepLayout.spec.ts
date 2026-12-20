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
  // 单位直接写在字段说明的开头（DS-CC 行内几何，2026-12-20 用户裁定）：输入框没有 suffix 插槽，
  // 说明不写「单位：」字样，单位后用逗号接说明（与其它数值项「秒，读请求超时」同形）；
  // 控件与说明之间不夹第三种元素，行内 / 下置说明的间距与左缘才有唯一基准（D-2）。
  const src = code('src/views/security/SecurityPolicies.vue')
  assert.doesNotMatch(ccStep(), /<template #suffix>/, 'CC 步骤的数值输入框不放单位后缀')
  for (const [key, unit] of [
    ['ccWindowTip', '秒，'], ['ccMinReqTip', '个请求，'], ['ccRpsExplain', '次/秒，'],
    ['cc4xxTip', '%，'], ['cc4xxOffTip', '%，'], ['cc4xxCountTip', '次，'], ['cc4xxCountOffTip', '次，'],
    ['ccSessionTip', '个，'], ['ccQueueWaitTip', '秒，'], ['ttlTip', '分钟，'],
  ] as const) {
    assert.ok(human[key]!.startsWith(unit), `${key} 的说明必须以「${unit}」开头（去掉后缀后单位只能来自说明）`)
  }
  assert.ok(!/cc-unit/.test(src), '控件外不得有独立单位文本（.cc-unit-text / FormNote cc-unit）')
})

test('DS-CC-5 推荐配置：站点规模 + 节点数排在统计口径之前，选档即填六个条件，手改回落自定义', () => {
  const cc = ccStep()
  const order = ['whenLabel', 'ccPresetSection', 'ccScopeSection', 'ccCondSection', 'actionLabel'].map((key) => cc.indexOf(`<DialogSectionHeader :title="t('${HUMAN}.${key}')" />`))
  assert.ok(order.every((i) => i >= 0), `分区标题缺失：${order}`)
  assert.ok(order.every((v, i) => i === 0 || v > order[i - 1]!), `分区顺序错：${order}`)
  const preset = cc.slice(order[1]!, order[2]!)
  assert.match(preset, /<el-select v-model="ccProfile" style="width: var\(--form-control-w-mid\)">/)
  assert.match(preset, /<el-option value="custom" :label="t\('app\.security\.policies\.human\.ccProfileCustom'\)" disabled \/>/, '「自定义」只作显示、不可手选')
  for (const profile of ['personal', 'business', 'heavy', 'api']) assert.ok(preset.includes(`value="${profile}"`), `缺档位 ${profile}`)
  assert.match(preset, /<el-input-number v-model="ccPresetNodes" :min="1"/, '节点数可改')

  const src = code('src/views/security/SecurityPolicies.vue')
  // 取值与某档推荐值完全一致才显示该档；节点数就绪后才识别，识别本身不回写取值。
  assert.match(src, /ccProfile\.value = ccMatchProfile\(ccCurrentValues\(\), ccPresetNodes\.value\)/)
  assert.match(src, /if \(ccNodesReady\.value\) ccProfile\.value = ccMatchProfile/, '节点数未就绪不识别（避免先按单节点识别再被改写）')
  assert.match(src, /if \(ccNodesReady\.value && ccProfile\.value !== 'custom'\) applyCcPreset\(ccProfile\.value\)/, '节点数变化只带动仍等于推荐值的取值')
  assert.match(src, /online = 1 \+ \(res\.data \?\? \[\]\)\.filter\(\(node\) => node\.status === 'online'\)\.length/, '节点数默认取集群在线节点数（本节点 + 在线从节点）')
  assert.match(src, /ccPresetNodes\.value = online\s+ccNodesReady\.value = true/, '节点数落地后才识别档位')
  assert.match(src, /import \{[^}]*\bccMatchProfile\b[^}]*\bccRecommendValues\b[^}]*\} from '@\/utils\/ccRecommend'/, '推荐值与均摊规则单源在 utils/ccRecommend')
  // 判别自检：让「自定义」可手选必须判红。
  assert.doesNotMatch('<el-option value="custom" />', /disabled/)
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
