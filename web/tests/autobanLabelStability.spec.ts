// 自动封禁弹框：同一表单在不同档位下出现的标签，最长者不得长于「所有档共有」的最长标签。
// 背景：label-width="auto" 取当前渲染标签的最大宽度——若只在某些档位出现的标签更长
// （如「首次封禁时长」6 字 vs 公共最长「统计时间窗」5 字），切换档位会让整列控件横移。
// 固定标签宽已废止（DESIGN_SPEC §27.35），所以约束落在文案：按状态出现的标签不得更长。
import { test } from 'node:test'
import assert from 'node:assert/strict'

import { i18n } from '../src/i18n/index.ts'

const HAN = /\p{Script=Han}/gu
const hanLength = (s: string): number => (s.match(HAN) ?? []).length
const zh = (key: string): string => {
  const v = i18n.global.t(key, 'zh-CN')
  assert.ok(v && v !== key, `缺词条 ${key}`)
  return v
}

test('自动封禁表单：按档位出现的标签不长于共有标签（切档不横移）', () => {
  // 所有档位都渲染的标签。
  const sharedKeys = [
    'app.security.events.confirmAttackLabel', 'app.security.events.suspiciousBehaviorLabel',
    'app.security.events.windowLabel', 'app.security.events.thresholdLabel',
    'app.security.events.escalationLabel', 'app.security.events.countingModeLabel',
    'app.security.events.floorRatioLabel',
  ]
  // 只在部分档位/状态下出现：累犯升级开启后的时长标签、证据分层的倍数标签。
  const conditionalKeys = [
    'app.security.events.firstBanDuration', 'app.security.events.suspicionMultiplierLabel',
  ]
  const sharedMax = Math.max(...sharedKeys.map((k) => hanLength(zh(k))))
  for (const key of conditionalKeys) {
    const len = hanLength(zh(key))
    assert.ok(len <= sharedMax, `${key}「${zh(key)}」${len} 字，长于共有最长标签 ${sharedMax} 字——切档会让整列表单横移`)
  }
})
