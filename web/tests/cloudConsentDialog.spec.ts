// 云服务与威胁共享是两种不同的隐私确认；文案逐项列出真实字段，不使用“自愿”宣传口径。
// 两个确认共用 PrivacyConsentDialog：正文是「要点 + 字段明细」，薄壳只提供词条域。
import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, section } from './_helpers.ts'
import zhPrivacy from '../src/locales/zh/privacy.ts'
import enPrivacy from '../src/locales/en/privacy.ts'

const shared = (): string => code('src/components/settings/PrivacyConsentDialog.vue')

test('云服务同意弹框默认未勾选，未确认不能提交，组件自身零请求', () => {
  const src = shared()
  assert.match(src, /const ackChecked = ref\(false\)/)
  assert.match(src, /:disabled="!ackChecked"/)
  assert.match(src, /v-if="!view"/)
  assert.match(src, /emit\('confirm'\)/)
  assert.doesNotMatch(src, /request\.|\/license\//)
  const cloud = code('src/components/settings/CloudConsentDialog.vue')
  assert.match(cloud, /scope="app\.settings\.cloudConsent"/, '云服务同意按词条域交给共享弹框')
  assert.doesNotMatch(cloud, /request\.|\/license\//, '薄壳不发请求')
  // 六个要点按词条顺序渲染：每个要点有小标题与摘要，字段名与补充说明收进默认收起的明细。
  assert.deepEqual(Object.keys(zhPrivacy.app.settings.cloudConsent.items), ['identity', 'telemetry', 'backup', 'purpose', 'security', 'withdraw'])
  const render = section(src, 'const items = computed<ConsentItem[]>', 'const detailedItems = computed')
  assert.match(render, /Object\.keys\(raw\)/, '要点顺序与 id 取自词条')
  for (const part of ['title', 'summary', 'detail']) {
    assert.ok(render.includes(`items.\${id}.${part}`), `要点缺 ${part}`)
  }
  assert.match(render, /fields\.split\(\/,\\s\*\/\)\.filter\(Boolean\)/, '字段清单按逗号拆成标签')
  const template = src.slice(0, src.indexOf('<script setup'))
  assert.match(template, /<dl class="privacy-points">[\s\S]*?<dt class="privacy-point-title">\{\{ item\.title \}\}<\/dt>\s*<dd class="privacy-point-text">\{\{ item\.summary \}\}<\/dd>/, '要点 = 小标题 + 摘要')
  assert.match(template, /<el-collapse-transition>\s*<div v-if="detailsOpen" class="privacy-details">/, '字段明细默认收起')
  assert.ok(template.indexOf('privacy-details-toggle') < template.indexOf('class="privacy-details"'), '明细开关在明细之前')
})

test('威胁共享与云服务使用同一共享弹框、不同词条域和确认状态', () => {
  const cloud = code('src/components/settings/CloudConsentDialog.vue')
  const crowd = code('src/components/settings/CrowdConsentDialog.vue')
  assert.match(cloud, /<PrivacyConsentDialog\b/)
  assert.match(crowd, /<PrivacyConsentDialog\b/)
  assert.match(cloud, /scope="app\.settings\.cloudConsent"/)
  assert.match(crowd, /scope="app\.settings\.crowdConsent"/)
  assert.match(crowd, /:item-params="\{ recipient: \{ region: regionLabel \} \}"/, '接收方要点的区域参数')
  assert.notEqual(cloud, crowd)
})

test('中英隐私词条列明共享字段、传输加密、保留删除和撤回，无 voluntary 文案', () => {
  for (const locale of [zhPrivacy, enPrivacy] as const) {
    const settings = locale.app.settings
    const serialized = JSON.stringify(settings)
    assert.doesNotMatch(serialized, /自愿|voluntary/iu)

    const crowd = JSON.stringify(settings.crowdConsent)
    for (const field of ['IPv4', '/64', 'category', 'rule_id', 'hit_count', 'observed_at']) {
      assert.ok(crowd.toLocaleLowerCase('en').includes(field.toLocaleLowerCase('en')), `共享字段缺 ${field}: ${crowd}`)
    }
    for (const excluded of ['domain', 'URI', 'header', 'body']) {
      assert.ok(crowd.toLocaleLowerCase('en').includes(excluded.toLocaleLowerCase('en')), `排除字段缺 ${excluded}`)
    }
    assert.match(crowd, /HTTPS/)
    assert.match(crowd, /删除|delet/iu)
    assert.match(crowd, /撤回|withdraw/iu)

    const cloud = JSON.stringify(settings.cloudConsent)
    // 字段取自真实心跳与激活载荷（pro 覆盖层 cloudagent.NodeMetrics / WireMessage）：uptime_seconds 并不上报，不再要求出现。
    for (const concept of ['node_name', 'machine_fingerprint', 'license_key', 'lb_version', 'cpu_percent', 'requests_24h', 'blocked_24h', 'rule_hits', 'backup_id', 'plaintext_sha256', 'HTTPS']) {
      assert.ok(cloud.toLocaleLowerCase('en').includes(concept.toLocaleLowerCase('en')), `云服务说明缺 ${concept}`)
    }
    assert.match(cloud, /删除|delet/iu)
    assert.match(cloud, /撤回|withdraw/iu)
    // 界面只用「威胁数据共享」一个名称。
    assert.doesNotMatch(serialized, /众包|[Cc]rowd[- ]?[Ss]ource/)
  }
})
