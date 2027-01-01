// sweep-en-cjk.mjs 模板正文回读探针失败时进程退出码门禁测试。
// 运行：cd web && node --test tests/p3w3_11_sweep_readback.spec.ts

import { test } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..')
const SWEEP_SCRIPT = path.join(REPO_ROOT, 'scripts/sweep-en-cjk.mjs')
const ZH_BODY = '{"text":"中文正文：这是模板正文，不得翻译"}'

const PRELOAD_MJS = `
const BASE = 'http://sweep-mock.local'
const zhBody = ${JSON.stringify(ZH_BODY)}
const corrupt = process.env.SWEEP_MOCK_CORRUPT === '1'

globalThis.fetch = async (url, opts = {}) => {
  const u = String(url)
  const method = opts.method || 'GET'
  const mk = (status, obj) => ({ status, text: async () => (typeof obj === 'string' ? obj : JSON.stringify(obj)), json: async () => obj })
  if (u.endsWith('/json/version')) return mk(200, { webSocketDebuggerUrl: 'ws://sweep-mock/cdp' })
  if (u.includes('/api/v1/users/me')) return mk(200, { data: { username: 'admin', role: 'admin' } })
  if (u.includes('/api/v1/notification/channels') && method === 'POST') return mk(200, { data: { id: 12345 } })
  if (u.includes('/api/v1/notification/channels/12345') && method === 'DELETE') return mk(200, { code: 0 })
  if (u.includes('/api/v1/notification/channels') && method === 'GET') {
    const stored = corrupt ? 'CORRUPTED' : zhBody
    return mk(200, { data: { channels: [{ id: 12345, style_config: JSON.stringify({ daily_payload_template: stored }) }] } })
  }
  return mk(404, 'not found')
}

export class MockWebSocket {
  constructor(url) {
    this.url = url
    this.listeners = { open: [], message: [], error: [] }
    queueMicrotask(() => this.emit('open', {}))
  }
  addEventListener(type, fn) { this.listeners[type].push(fn) }
  emit(type, data) { for (const fn of this.listeners[type] || []) fn(data) }
  send(raw) {
    const msg = JSON.parse(raw)
    let result = {}
    if (msg.method === 'Target.createTarget') result = { targetId: 't1' }
    else if (msg.method === 'Target.attachToTarget') result = { sessionId: 's1' }
    else if (msg.method === 'Runtime.evaluate') {
      const expr = msg.params?.expression || ''
      let value = true
      if (expr === 'document.readyState') value = 'complete'
      else if (expr.includes('Script=Han')) value = { url: BASE + '/', title: 'x', lines: [], textLength: 500, head: ['Dashboard'] }
      else if (expr.includes('document.documentElement.lang')) value = 'en'
      result = { result: { value } }
    }
    queueMicrotask(() => this.emit('message', { data: JSON.stringify({ id: msg.id, result }) }))
  }
  close() {}
}
globalThis.WebSocket = MockWebSocket
process.env.SWEEP_BASE = BASE

const origSetTimeout = globalThis.setTimeout
globalThis.setTimeout = (fn, ms, ...args) => {
  const t = origSetTimeout(fn, ms, ...args)
  if (ms >= 30000) t.unref()
  return t
}
`

type SweepReport = {
  totalHanLines: number
  templateRoundtrip?: { ok: boolean; step: string }
}

function runSweep(corrupt: boolean): { status: number | null; stderr: string; report: SweepReport } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lb-sweep-probe-'))
  try {
    const mockPath = path.join(dir, 'mock.mjs')
    const outPath = path.join(dir, 'report.json')
    fs.writeFileSync(mockPath, PRELOAD_MJS)
    const r = spawnSync(
      process.execPath,
      ['--import', mockPath, SWEEP_SCRIPT, '--token', 'dummy-token', '--template-roundtrip', '--out', outPath],
      {
        cwd: REPO_ROOT,
        encoding: 'utf8',
        timeout: 60_000,
        env: { ...process.env, SWEEP_MOCK_CORRUPT: corrupt ? '1' : '0', NO_COLOR: '1' },
      },
    )
    const report = JSON.parse(fs.readFileSync(outPath, 'utf8')) as SweepReport
    return { status: r.status, stderr: r.stderr, report }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true })
  }
}

test('模板正文回读被改写（探针 ok=false）且界面 0 汉字时脚本退出码非零', () => {
  const res = runSweep(true)
  assert.equal(res.report.totalHanLines, 0, '夹具前提：英文页面本身 0 行汉字')
  assert.equal(res.report.templateRoundtrip?.ok, false, '夹具前提：回读不一致探针返回 ok=false')
  assert.equal(res.report.templateRoundtrip?.step, 'readback')
  assert.notEqual(
    res.status,
    0,
    `模板回读探针失败（ok=false）必须令进程非零退出，实际退出码=${res.status}\nstderr=${res.stderr.slice(-500)}`,
  )
})

test('模板正文原样落库回读（探针 ok=true）且界面 0 汉字时脚本退出码为 0（对照）', () => {
  const res = runSweep(false)
  assert.equal(res.report.totalHanLines, 0)
  assert.equal(res.report.templateRoundtrip?.ok, true)
  assert.equal(res.status, 0, `干净扫描应退出 0，实际=${res.status}\nstderr=${res.stderr.slice(-500)}`)
})
