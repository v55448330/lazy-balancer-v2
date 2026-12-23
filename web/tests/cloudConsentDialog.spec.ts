// 云服务与威胁共享是两种不同的隐私确认；文案逐项列出真实字段，不使用“自愿”宣传口径。
// 两个确认共用 PrivacyConsentDialog：正文是「要点 + 字段明细」，薄壳只提供词条域。
import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, repoCode, section } from './_helpers.ts'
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
  // 七个要点按词条顺序渲染：每个要点有小标题与摘要，字段名与补充说明收进默认收起的明细。
  assert.deepEqual(Object.keys(zhPrivacy.app.settings.cloudConsent.items), ['identity', 'telemetry', 'backup', 'purpose', 'diagnostics', 'security', 'withdraw'])
  assert.deepEqual(
    Object.keys(enPrivacy.app.settings.cloudConsent.items),
    Object.keys(zhPrivacy.app.settings.cloudConsent.items),
    '中英要点键同序成对',
  )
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
    // 字段取自真实心跳与激活载荷（pro 覆盖层 cloudagent.NodeMetrics / WireMessage）。
    for (const concept of ['node_name', 'machine_fingerprint', 'license_key', 'lb_version', 'cpu_percent', 'requests_24h', 'blocked_24h', 'rule_hits', 'backup_id', 'plaintext_sha256', 'HTTPS']) {
      assert.ok(cloud.toLocaleLowerCase('en').includes(concept.toLocaleLowerCase('en')), `云服务说明缺 ${concept}`)
    }
    // 诊断回执是真实传输路径：隐私说明必须逐字列出回执的全部字段（含子对象与其子项）。
    const diagnosticsFields = zhPrivacy.app.settings.cloudConsent.items.diagnostics.fields.split(/,\s*/)
    for (const field of [
      'version', 'node_name', 'uptime_seconds', 'node_mode', 'edition', 'features', 'license_active', 'rule_packs',
      'ip_feed', 'ip_feed.version', 'ip_feed.generated_at', 'ip_feed.tier1_count', 'ip_feed.tier2_count', 'ip_feed.synced_at',
      'metrics', 'tasks', 'tasks.total', 'tasks.running', 'tasks.stopped_by_engine',
    ]) {
      assert.ok(diagnosticsFields.includes(field), `诊断回执字段缺 ${field}`)
    }
    assert.equal(
      enPrivacy.app.settings.cloudConsent.items.diagnostics.fields,
      zhPrivacy.app.settings.cloudConsent.items.diagnostics.fields,
      '诊断回执字段清单中英逐字一致',
    )
    // 跨栈对账：清单的顶层键（无点 token）必须恰好等于后端 collectCloudDiagnostics
    // 回执 map 的顶层键全集——代码加键而词条不补（或反向）都会被这里判红。
    const goSrc = repoCode('internal/services/taskengine_wire_lazysoft.go')
    const body = goSrc.match(/func collectCloudDiagnostics\(\) map\[string\]any \{[\s\S]*?\n\treturn map\[string\]any\{([\s\S]*?)\n\t\}\n/)
    assert.ok(body, 'collectCloudDiagnostics 形状漂移：找不到回执 map 字面量')
    const topLevelKeys = [...body[1].matchAll(/^\t\t"([a-z_]+)":/gm)].map((m) => m[1])
    assert.ok(topLevelKeys.length >= 11, `顶层键数异常: ${topLevelKeys}`)
    const bareTokens = diagnosticsFields.filter((token) => !token.includes('.'))
    assert.deepEqual(bareTokens.sort(), topLevelKeys.sort(), '诊断回执清单顶层键必须与代码回执顶层键全集一致')
    // 判别自检：从清单里拿掉一个顶层键，同一对账判据必须判红。
    assert.notDeepEqual(
      bareTokens.filter((token) => token !== 'node_name').sort(),
      topLevelKeys.sort(),
      '判别自检：缺键清单必须被同一判据判红',
    )
    assert.match(cloud, /删除|delet/iu)
    assert.match(cloud, /撤回|withdraw/iu)
    // 界面只用「威胁数据共享」一个名称。
    assert.doesNotMatch(serialized, /众包|[Cc]rowd[- ]?[Ss]ource/)
  }
})
