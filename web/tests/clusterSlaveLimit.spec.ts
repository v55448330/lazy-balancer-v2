// 集群从节点数量上限（1 个）的前端落点：
//   L1. 上限随集群状态下发（slave_limit），主面板按「从节点数 ≥ 上限」禁用「生成注册令牌」并悬停说明；
//   L2. 上限未下发（0 / 缺省）时不禁用——从节点模式或旧后端不得把入口误禁；
//   L3. 词条 zh/en 同位成对且带 {limit} 插值。
//
// 运行：cd web && npm test
import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, openTags, section } from './_helpers.ts'

const SETTINGS = 'src/views/settings/ClusterSettings.vue'
const PANEL = 'src/views/settings/cluster/ClusterMasterPanel.vue'

test('L1 上限随集群状态下发，到上限禁用生成注册令牌并说明原因', () => {
  const settings = code(SETTINGS)
  const computed = section(settings, 'const slaveLimitReached = computed(', 'const generateRegisterToken = async')
  assert.ok(computed.includes('status.value?.slave_limit'), '上限应取自集群状态 slave_limit')
  assert.ok(computed.includes('nodes.value.length >= limit'), '应按从节点数与上限比较')
  assert.equal((settings.match(/:slave-limit-reached="slaveLimitReached"/g) ?? []).length, 2, '两处主面板用法都应传入到上限状态')
  const panel = code(PANEL)
  const btn = openTags(panel, 'el-button').find((tag) => tag.includes("$emit('generate-token')"))
  assert.ok(btn, '应有生成注册令牌按钮')
  assert.ok(btn.includes(':disabled="readOnly || slaveLimitReached"'), '到上限应禁用')
  assert.ok(panel.includes("t('common.app.views.cluster.slaveLimitReachedTip'"), '应给出到上限的说明')
})

test('L2 上限未下发（0 / 缺省）时不禁用入口', () => {
  const computed = section(code(SETTINGS), 'const slaveLimitReached = computed(', 'const generateRegisterToken = async')
  assert.ok(computed.includes('limit > 0 &&'), '上限为 0 或缺省时不得禁用')
})

test('L3 词条 zh/en 同位成对且带 limit 插值', () => {
  for (const lang of ['zh', 'en']) {
    const src = code(`src/locales/${lang}/views.ts`)
    const m = src.match(/'slaveLimitReachedTip': (["'])(.*?)\1,/)
    assert.ok(m, `${lang} 缺 slaveLimitReachedTip`)
    assert.ok(m![2].includes('{limit}'), `${lang} 词条应带 {limit}`)
    if (lang === 'zh') assert.equal(/[「」]/.test(m![2]), false, '界面文本不使用直角引号')
  }
})

// 判别自检：去掉守卫所钉的标记后断言会失败。
test('判别自检：去掉到上限禁用标记后断言会失败', () => {
  const panel = code(PANEL)
  const guard = (src: string) => src.includes(':disabled="readOnly || slaveLimitReached"')
  assert.equal(guard(panel), true)
  assert.equal(guard(panel.replace(':disabled="readOnly || slaveLimitReached"', ':disabled="readOnly"')), false)
})
