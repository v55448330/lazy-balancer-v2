// 拦截页预览「API · JSON」页签的派生结果必须与后端 defaultBlockPageJSONMessage 一致：
// HTML 实体反转义（html.UnescapeString 对应浏览器 DOM 文本解码）+ TrimSpace + 200 Unicode
// 码点截断，缺标题回落 "Request blocked"。
// 运行：cd web && node --test tests/p3w3_12_block_page_json_parity.spec.ts

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { JSDOM } from 'jsdom'

// 浏览器原生 DOM 解码宿主（DOMParser 与 textarea 两种解码实现均依赖 DOM 全局）。
const dom = new JSDOM('<!doctype html><html><body></body></html>')
for (const key of ['window', 'document', 'DOMParser']) {
  Object.defineProperty(globalThis, key, {
    value: key === 'window' ? dom.window : dom.window[key as 'document' | 'DOMParser'],
    writable: true,
    configurable: true,
  })
}

const { resolveBlockPageJson } = (await import('../src/utils/blockPagePreview.ts')) as {
  resolveBlockPageJson: (json: string, html: string) => string
}

const derivedMessage = (json: string, html: string): string => {
  const parsed = JSON.parse(resolveBlockPageJson(json, html)) as { message: string }
  return parsed.message
}

test('拦截页 JSON 预览对照：自定义 JSON 原样返回、纯文本标题与无标题回落正确', () => {
  assert.equal(resolveBlockPageJson('  {"message":"custom"} \n', '<title>X</title>'), '{"message":"custom"}')
  assert.equal(derivedMessage('', '<html><head><title>  Access Denied  </title></head></html>'), 'Access Denied')
  assert.equal(derivedMessage('', '<html><body>plain body</body></html>'), 'Request blocked')
})

test('拦截页 JSON 预览派生：title 中的 HTML 实体须解码为真实字符而非实体字面量', () => {
  const html = '<html><head><title>Blocked &amp; Denied &lt;Admin&gt; &quot;quoted&quot;</title></head></html>'
  assert.equal(
    derivedMessage('', html),
    'Blocked & Denied <Admin> "quoted"',
    '预览 JSON 的 message 与后端 defaultBlockPageJSONMessage 的 html.UnescapeString 结果不一致',
  )
})

test('拦截页 JSON 预览派生：超过 200 个 Unicode 字符的标题按码点截断到 200', () => {
  const longTitle = '网'.repeat(199) + '🚫🚫🚫'
  const msg = derivedMessage('', `<html><head><title>${longTitle}</title></head></html>`)
  assert.equal(Array.from(msg).length, 200, `应按 Unicode 码点截到 200，实际 ${Array.from(msg).length}`)
  assert.equal(msg, '网'.repeat(199) + '🚫', '截断不得切碎 emoji 代理对或截错长度')
})
