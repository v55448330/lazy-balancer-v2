import { test } from 'node:test'
import assert from 'node:assert/strict'

import { generalizeUA } from '../src/utils/uaGeneralize.ts'

test('iPhone Safari UA 归类为 iOS 而非 macOS', () => {
  const ua = 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Mobile/15E148 Safari/604.1'
  assert.equal(generalizeUA(ua), 'Safari 17 / iOS')
})

test('iPad 移动 Safari UA 归类为 iOS 而非 macOS', () => {
  const ua = 'Mozilla/5.0 (iPad; CPU OS 17_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Mobile/15E148 Safari/604.1'
  assert.equal(generalizeUA(ua), 'Safari 17 / iOS')
})

test('iPad 桌面模式 Macintosh + Mobile UA 归类为 iOS 而非 macOS', () => {
  const ua = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Mobile/15E148 Safari/604.1'
  assert.equal(generalizeUA(ua), 'Safari 17 / iOS')
})

test('真实 Mac 桌面与 Android 对照仍归 macOS / Android', () => {
  const macUA = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15'
  assert.equal(generalizeUA(macUA), 'Safari 17 / macOS')
  const androidUA = 'Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36'
  assert.equal(generalizeUA(androidUA), 'Chrome 120 / Android')
})

test('Edge/Chrome/Firefox/curl 各桌面与无 OS 分支覆盖', () => {
  assert.equal(generalizeUA('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 Edg/120.0.2210.91'), 'Edge 120 / Windows')
  assert.equal(generalizeUA('Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36'), 'Chrome 121 / Linux')
  assert.equal(generalizeUA('Mozilla/5.0 Firefox/115.0 Gecko/20100101'), 'Firefox 115')
  assert.equal(generalizeUA('curl/8.4.0'), 'curl 8')
  assert.equal(generalizeUA('curl/custom'), 'curl')
  assert.equal(generalizeUA('Mozilla/5.0 Chrome/abc Safari/537.36'), 'Chrome')
})

test('非版本型客户端与空值/未知 UA 分支覆盖', () => {
  assert.equal(generalizeUA('PostmanRuntime/7.37.3'), 'Postman')
  assert.equal(generalizeUA('python-requests/2.31.0'), 'Python Requests')
  assert.equal(generalizeUA('Go-http-client/1.1 (Linux)'), 'Go Client / Linux')
  assert.equal(generalizeUA(''), '-')
  assert.equal(generalizeUA('CustomBot/1.0 (X11; Linux)'), 'CustomBot/1.0 (X11; Linux)')
})
