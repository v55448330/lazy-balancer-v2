import test from 'node:test'
import assert from 'node:assert/strict'
import { code } from './_helpers.ts'

test('场景策略状态列为禁用开关而非状态标签，且不可改状态', () => {
  const src = code('src/views/security/SecurityPolicies.vue')
  assert.match(src, /<el-switch\s+v-if="policyLocked\(row as PolicySummary\)"[\s\S]*?:model-value="row\.enabled"[\s\S]*?disabled/, '锁定行必须渲染带 disabled 与 :model-value 的开关')
  assert.doesNotMatch(src, /<StatusTag v-if="policyLocked\(row as PolicySummary\)"[\s\S]*?status\.enabled/, '锁定行不得再渲染启用/停用文字 StatusTag 替代开关')
  // 判别自检：去掉 disabled 后的合成片段不得满足「disabled 开关」断言
  const noDisabled = src.replace(/<el-switch\s+v-if="policyLocked\(row as PolicySummary\)"([\s\S]*?)\/>/, (_m, g1) => `<el-switch v-if="policyLocked(row as PolicySummary)"${g1.replace(/\s+disabled(?=\s|\/?>)/, '')} />`)
  assert.doesNotMatch(noDisabled, /<el-switch\s+v-if="policyLocked\(row as PolicySummary\)"[^>]*\sdisabled\s*\/>/, '去掉 disabled 后不得仍匹配只读开关断言')
})

test('场景策略行显示绑定规则入口，打开的绑定弹框为只读视图可查看已绑定规则', () => {
  const page = code('src/views/security/SecurityPolicies.vue')
  assert.match(page, /v-if="policyTypeOf\(row as PolicySummary\) !== 'mixed'"[^>]*@click="openBindRulesDialog\(row as PolicySummary\)"[^>]*>[\s\S]*?bindRules/, '绑定规则按钮对非 mixed 场景策略也渲染')
  assert.match(page, /:readonly="bindRulesReadonly"/, 'SecurityBindingEditor 接收 readonly 标志')
  assert.match(page, /bindRulesReadonly\.value = policyLocked\(row as PolicySummary\)/, '托管策略打开绑定弹框时置为只读')

  const ed = code('src/components/SecurityBindingEditor.vue')
  assert.match(ed, /readonly\?: boolean/, 'SecurityBindingEditor 声明 readonly 可选 prop')
  assert.match(ed, /readonlyBoundRules/, '只读分支按真实绑定集合展示规则列表')
  assert.match(ed, /v-if="!readonly"[\s\S]*?saveBindings/, '只读时隐藏保存绑定按钮')
  assert.match(ed, /if \(props\.readonly\) return/, '只读时 submit 函数首行拦截不落写请求')
})

test('只读绑定列表样式全部位于 scoped style 块内，</style> 后无游离 CSS（含判别自检）', () => {
  const ed = code('src/components/SecurityBindingEditor.vue')
  const assertStylesInside = (src: string): void => {
    const lastClose = src.lastIndexOf('</style>')
    assert.ok(lastClose >= 0, '存在 </style>')
    assert.equal(src.slice(lastClose + '</style>'.length).trim(), '', '</style> 之后不得残留游离 CSS')
    const styleOpen = src.lastIndexOf('<style scoped>')
    const scoped = src.slice(styleOpen, lastClose)
    for (const cls of ['.readonly-banner', '.readonly-bound-list', '.readonly-bound-item', '.readonly-empty']) {
      assert.ok(scoped.includes(`${cls} {`), `${cls} 必须在 <style scoped> 内声明`)
    }
  }
  assertStylesInside(ed)
  // 判别自检：把 .readonly-banner 规则移到 </style> 外必须被判据抓住
  const broken = ed
    .replace(/\.readonly-banner\s*\{[^}]*\}/, '')
    .replace('</style>', '</style>\n.readonly-banner { margin: 0; }')
  assert.throws(() => assertStylesInside(broken), /游离 CSS|必须在 <style scoped> 内声明/)
})

test('点场景标题打开的编辑弹框禁止保存策略', () => {
  const src = code('src/views/security/SecurityPolicies.vue')
  assert.match(src, /:disabled="isReadOnly \|\| editingPolicyLocked"/, '保存按钮在场景托管编辑态禁用')
  assert.match(src, /if \(editingPolicyLocked\.value\) return/, 'handleSave 首行拦截托管策略保存')
  assert.match(src, /editingPolicyLocked\.value = !!row && policyLocked\(row\)/, 'openDialog 按行 policyLocked 设置编辑锁定标志（新建为 false）')
})
