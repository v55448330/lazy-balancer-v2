import { test } from 'node:test'
import assert from 'node:assert/strict'

import zhViews from '../src/locales/zh/views.ts'
import enViews from '../src/locales/en/views.ts'
import { PROXY_TIMEOUT_FIELDS, proxyTimeoutSummary } from '../src/utils/proxyTimeouts.ts'

const zhStreamDesc: string = zhViews.app.views.proxyTimeout.streamDesc
const enStreamDesc: string = enViews.app.views.proxyTimeout.streamDesc

test('流式超时控件与预览接线保持完整（对照）', () => {
  const field = PROXY_TIMEOUT_FIELDS.find((item) => item.key === 'proxy_stream_timeout')
  assert.ok(field, '缺少 proxy_stream_timeout 字段定义')
  assert.ok(field.label.trim().length > 0, '字段标签不得为空')
  assert.ok(field.desc.trim().length > 0, '字段说明不得为空')
  assert.equal(field.min, 0, '0 = 继承全局的语义不变')
  assert.ok(proxyTimeoutSummary({
    proxy_dial_timeout: 0,
    proxy_response_header_timeout: 0,
    proxy_read_timeout: 0,
    proxy_write_timeout: 0,
    proxy_stream_timeout: 30,
    proxy_flush_interval: 0,
    proxy_stream_close_delay: 0,
  }).includes(field.label))
})

test('流式超时说明限定于 WebSocket/101 升级隧道，不再承诺普通 SSE/LLM 总时长上限', () => {
  assert.match(zhStreamDesc, /WebSocket|101/, `中文说明须点明 WebSocket/101 隧道，实际：${zhStreamDesc}`)
  assert.match(enStreamDesc, /WebSocket|101/i, `English description must name WebSocket/101 tunnels, got: ${enStreamDesc}`)

  // 若保留 SSE/LLM 字样，只能以「不含/排除」等排除语义出现，不能作为受该超时限制的流类型。
  if (/SSE|LLM/i.test(zhStreamDesc)) {
    assert.match(zhStreamDesc, /不含|不包括|除外|不适用/, `中文说明提及 SSE/LLM 时须明确排除，实际：${zhStreamDesc}`)
  }
  if (/SSE|LLM/i.test(enStreamDesc)) {
    assert.match(enStreamDesc, /exclud|not\b|except/i, `English copy mentioning SSE/LLM must exclude them, got: ${enStreamDesc}`)
  }

  const field = PROXY_TIMEOUT_FIELDS.find((item) => item.key === 'proxy_stream_timeout')
  assert.ok(field)
  assert.match(field.desc, /WebSocket|101/, `控件 tooltip 使用的 desc 须同步新语义，实际：${field.desc}`)
})
