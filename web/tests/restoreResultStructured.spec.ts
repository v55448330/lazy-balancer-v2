// 还原/导入「完成」弹框的文案渲染守卫（web/docs/I18N.md 第 0 节）。
//
// 后端只下发「词条键 + 结构化参数」的文案节点树（data.notices / data.rule_warnings
// / data.restored）；界面按当前语言逐层渲染。此前的实现解析后端中文汇总句生成统计
// 徽章、用「以『规则 』开头」的正则给警告分桶、用「告警文本包含标记子串」决定按钮
// ——英文界面因此必然全中文。本 spec 钉住：
//   1. 节点渲染（词条/嵌套词条/拼接/数据文本）在 en 下不产生任何汉字；
//   2. 未登记的词条与槽位不符 → 渲染不出（显性失败，不回落中文母本）；
//   3. 组件与调用方只用结构化字段，不再解析正文；
//   4. 统计徽章用的名词键在中英两侧词条里都在场。

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { API_MESSAGE_EN, API_MESSAGE_ZH } from '../src/i18n/apiMessages.ts'
import { renderMessageNode, type MessageNode } from '../src/utils/apiMessage.ts'
import { code } from './_helpers.ts'

const HAN = /\p{Script=Han}/u

// 合成一份典型响应的文案节点树（形态与后端 i18n.Node 的 JSON 一致）：
// 自动封禁收敛说明是「多词条组合句」、证书质量警告是「嵌套词条参数」，
// 这两类正是最容易在英文界面夹中文的形状。
const versionNotice: MessageNode = {
  key: 'backup.importExportedProductVersionDiffers',
  params: ['2.4.2', '2.4.4'],
}
const autobanNotice: MessageNode = {
  parts: [
    { key: 'security.autoBanConfigChanged' },
    {
      parts: [
        {
          parts: [
            { key: 'security.autoBanStatsWindowChanged', params: ['5', '1'] },
            { key: 'security.autoBanStatsScopeChanged', params: ['blocked,logged', 'blocked'] },
          ],
          sep: '；',
        },
        { key: 'security.autoBanStatsCountersCleared' },
      ],
    },
  ],
}
const certWarning: MessageNode = {
  key: 'backup.importRuleCertificateWarning',
  params: [
    'rule-a1b2',
    'lb_a1b2',
    { key: 'cert.certChainPossiblyIncomplete' },
  ],
}
const sessionNotice: MessageNode = { key: 'backup.importSystemDataSessionsRevoked' }

// 最后一项是数据文本参数（规则名/域名/错误原文）：原样展示，不查词条——用户把
// 规则命名成中文时界面显示中文是数据，不是文案泄漏。
const syntheticNotices: MessageNode[] = [autobanNotice, versionNotice, sessionNotice, 'rule-name-a1b2']
const syntheticRuleWarnings: MessageNode[] = [certWarning]

test('节点渲染：en 下整棵树的渲染结果不含汉字', () => {
  for (const node of [...syntheticNotices, ...syntheticRuleWarnings]) {
    const text = renderMessageNode(node, 'en')
    if (text === null) assert.fail(`节点渲染失败（未登记的词条/槽位不符）: ${JSON.stringify(node)}`)
    assert.doesNotMatch(text, HAN, `英文渲染残留汉字: ${text}`)
  }
})

test('节点渲染：拼接节点在英文里换用 ASCII 分隔符，中文逐字沿用母本', () => {
  const zh = renderMessageNode(autobanNotice, 'zh-CN')
  assert.equal(
    zh,
    '自动封禁配置变更：统计窗口由 5 分钟改为 1 分钟；统计口径由 blocked,logged 改为 blocked，已清空自动封禁统计计数（旧计数不适用于新口径）',
    '中文渲染必须与改造前逐字相同（分句「；」、清桶句紧接）',
  )
  const en = renderMessageNode(autobanNotice, 'en')
  assert.ok(en?.includes('; '), `en 的分句符应换成 ASCII: ${en}`)
  assert.ok(!en?.includes('；'), `en 不得残留全角分号: ${en}`)
})

test('节点渲染：嵌套词条在英文里按键渲染（不夹中文母本）', () => {
  const en = renderMessageNode(certWarning, 'en')
  assert.equal(en, `Rule rule-a1b2 (lb_a1b2): ${API_MESSAGE_EN['cert.certChainPossiblyIncomplete']}`)
  const zh = renderMessageNode(certWarning, 'zh-CN')
  assert.equal(zh, `规则 rule-a1b2（lb_a1b2）：${API_MESSAGE_ZH['cert.certChainPossiblyIncomplete']}`)
})

test('节点渲染：未登记的键与槽位不符一律渲染不出（显性失败，不回落中文）', () => {
  assert.equal(renderMessageNode({ key: 'backup.thisKeyDoesNotExist' }, 'en'), null, '未登记的键必须返回 null')
  assert.equal(
    renderMessageNode({ key: 'backup.importRuleCertificateWarning', params: ['只有一格'] }, 'en'),
    null,
    '参数少于槽位必须返回 null（否则英文界面露出 %s）',
  )
  assert.equal(renderMessageNode({ key: 'backup.restoredRules' }, 'en'), 'Rules', '无槽词条直接取词条')
  assert.equal(renderMessageNode(7 as unknown as MessageNode, 'en'), null, '不认识的形态返回 null')
  // 有槽但没给参数：不能渲染出字面 %s。
  assert.equal(renderMessageNode({ key: 'backup.importExportedProductVersionDiffers' }, 'en'), null, '缺参数必须返回 null')
  // 参数本身渲染不出 → 整条渲染不出（不得只丢那一段）。
  assert.equal(
    renderMessageNode({ key: 'backup.importExportedProductVersionDiffers', params: [{ key: 'nope.missingKey' }, '2.4.4'] }, 'en'),
    null,
    '参数渲染失败必须整条失败',
  )
  // 拼接子节点渲染不出 → 整条渲染不出。
  assert.equal(
    renderMessageNode({ parts: [{ key: 'backup.restoredRules' }, { key: 'nope.missingKey' }], sep: '；' }, 'en'),
    null,
    '拼接子节点失败必须整条失败',
  )
})

test('拼接符表读取过 hasOwn：原型属性名不会被当成拼接符', () => {
  // 拼接符来自后端（外部字符串）：'constructor' 这类原型属性名若直接下标读，
  // 会把原生函数拼进文案。
  const text = renderMessageNode({
    parts: [{ key: 'backup.restoredRules' }, { key: 'backup.restoredUsers' }],
    sep: 'constructor',
  }, 'en')
  assert.equal(text, 'RulesconstructorUsers', '非表内拼接符原样使用')
})

test('统计徽章的名词键在中英两侧词条里都在场', () => {
  const keys = [
    'backup.restoredRules', 'backup.restoredUpstreams', 'backup.restoredUsers',
    'backup.restoredApiKeys', 'backup.restoredCaProviders', 'backup.restoredDnsConfigs',
    'backup.restoredCertJobs', 'backup.restoredSecurityPolicies', 'backup.restoredCustomRules',
    'backup.restoredBlockPages', 'backup.restoredIpLists', 'backup.restoredCrsVersions',
    'backup.restoredIp2RegionVersions', 'backup.restoredThreatSources',
    'backup.restoredCrawlerSources', 'backup.restoredNodes',
    'backup.restoredTlsRules', 'backup.restoredSkippedRules',
  ]
  for (const key of keys) {
    assert.ok(Object.prototype.hasOwnProperty.call(API_MESSAGE_EN, key), `${key} 缺英文词条（英文界面会露出键原文）`)
    assert.ok(Object.prototype.hasOwnProperty.call(API_MESSAGE_ZH, key), `${key} 缺中文母本`)
    assert.doesNotMatch(API_MESSAGE_EN[key] as string, HAN, `${key} 英文词条残留汉字`)
  }
})

test('弹框组件：只用结构化字段与按键渲染，不解析正文', () => {
  const dialog = code('src/components/settings/RestoreResultDialog.vue')
  assert.match(dialog, /import \{ renderMessageNode, type ApiMessageLocale, type MessageNode \} from '@\/utils\/apiMessage'/, '渲染入口单源在 utils/apiMessage')
  assert.match(dialog, /props\.restored\.map/, '统计徽章遍历结构化数组')
  assert.match(dialog, /props\.notices\.map/, '重要提示遍历结构化数组')
  assert.match(dialog, /props\.ruleWarnings\.map/, '规则警告遍历结构化数组')
  assert.match(dialog, /console\.warn\(/, '渲染失败必须显性暴露（console.warn + 键原文）')
  // 正文解析的形态一律禁止：任何 match/split/正则字面量都意味着组件又开始
  // 从文字里猜结构（徽章标签、规则级/全局分桶、按钮文案都是这么错的）。
  assert.doesNotMatch(dialog, /\.match\(|\.split\(|new RegExp|= *\/\^/, '不得再解析/分割正文')
  assert.doesNotMatch(dialog, /\.includes\(t\(/, '不得用文案子串做判断')
})
