import { test } from 'node:test'
import assert from 'node:assert/strict'

import zhViews from '../src/locales/zh/views.ts'
import enViews from '../src/locales/en/views.ts'
import { PROXY_TIMEOUT_FIELDS } from '../src/utils/proxyTimeouts.ts'

const zhWriteDesc: string = zhViews.app.views.proxyTimeout.writeDesc
const enWriteDesc: string = enViews.app.views.proxyTimeout.writeDesc

test('写超时控件接线与相邻超时字段区分保持正常（对照）', () => {
  const writeField = PROXY_TIMEOUT_FIELDS.find((item) => item.key === 'proxy_write_timeout')
  const readField = PROXY_TIMEOUT_FIELDS.find((item) => item.key === 'proxy_read_timeout')
  assert.ok(writeField && readField)
  assert.notEqual(writeField.label, readField.label)
  assert.ok(writeField.desc.trim().length > 0)
  assert.ok(zhViews.app.views.proxyTimeout.readDesc.trim().length > 0)
})

test('写超时说明指向发往上游后端的写入，而非向客户端写入', () => {
  assert.match(zhWriteDesc, /上游/, `中文写超时说明须指明上游方向，实际：${zhWriteDesc}`)
  assert.doesNotMatch(zhWriteDesc, /向客户端|客户端两次写入/, `中文写超时说明不得再写向客户端写入，实际：${zhWriteDesc}`)

  assert.match(enWriteDesc, /upstream/i, `English write timeout copy must name the upstream, got: ${enWriteDesc}`)
  assert.doesNotMatch(enWriteDesc, /writes to the client|to the client\b/i, `English write timeout copy must not target the client, got: ${enWriteDesc}`)

  const field = PROXY_TIMEOUT_FIELDS.find((item) => item.key === 'proxy_write_timeout')
  assert.ok(field)
  assert.match(field.desc, /上游/, `控件与预览使用的 desc 须同步上游语义，实际：${field.desc}`)
})
