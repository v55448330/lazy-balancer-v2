// 安全策略编辑向导「异常阈值」下拉存量禁用档互斥渲染测试。
// 运行：cd web && node --test tests/p3w3_11_threshold_options.spec.ts

import { test } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { createRequire } from 'node:module'

const WEB_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const webRequire = createRequire(path.join(WEB_ROOT, 'package.json'))
const { parse } = webRequire('@vue/compiler-sfc')

type SfcProp = { type?: number; name?: string; arg?: { content?: string }; exp?: { content?: string } }
type SfcNode = { type?: number; tag?: string; props?: SfcProp[]; children?: SfcNode[]; branches?: SfcNode[] }

function renderedThresholdValues(threshold: number): number[] {
  const file = path.join(WEB_ROOT, 'src/views/security/SecurityPolicies.vue')
  const { descriptor } = parse(fs.readFileSync(file, 'utf8'))
  let selectNode: SfcNode | undefined
  const walk = (node: SfcNode | undefined): void => {
    if (!node || typeof node !== 'object') return
    if (node.type === 1 && node.tag === 'el-select') {
      const childrenProps = JSON.stringify((node.children || []).map((c) => c.props ?? []))
      if (childrenProps.includes('form.anomaly_threshold')) selectNode = node
    }
    if (Array.isArray(node.children)) node.children.forEach(walk)
    if (Array.isArray(node.branches)) node.branches.forEach(walk)
  }
  walk(descriptor.template.ast as SfcNode)
  assert.ok(selectNode, '必须定位到异常阈值 el-select')

  const values: number[] = []
  for (const child of (selectNode as SfcNode).children ?? []) {
    if (child.type !== 1 || child.tag !== 'el-option') continue
    const props = child.props ?? []
    const ifProp = props.find((p) => p.type === 7 && p.name === 'if')
    const valProp = props.find(
      (p) => p.type === 7 && p.name === 'bind' && p.arg?.content === 'value',
    )
    assert.ok(valProp?.exp?.content, 'el-option 必须有静态 :value')
    if (ifProp && ifProp.exp?.content) {
      const cond = new Function('form', `return (${ifProp.exp.content});`) as (form: { anomaly_threshold: number }) => boolean
      if (!cond({ anomaly_threshold: threshold })) continue
    }
    values.push(Number(new Function(`return (${valProp.exp.content});`)()))
  }
  return values
}

test('异常阈值为存量值 3 时下拉仅渲染 value=3 存量档而不混入 value=1 存量档', () => {
  assert.deepEqual(renderedThresholdValues(3), [3, 5, 10, 15, 20])
})

test('异常阈值为存量值 1 时下拉仅渲染 value=1 存量档（对照）', () => {
  assert.deepEqual(renderedThresholdValues(1), [1, 5, 10, 15, 20])
})

test('异常阈值为常规档 5 或 20 时下拉不渲染存量禁用项（对照）', () => {
  assert.deepEqual(renderedThresholdValues(5), [5, 10, 15, 20])
  assert.deepEqual(renderedThresholdValues(20), [5, 10, 15, 20])
})
