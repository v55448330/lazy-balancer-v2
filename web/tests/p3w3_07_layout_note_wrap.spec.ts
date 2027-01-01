import { test } from 'node:test'
import assert from 'node:assert/strict'
import http from 'node:http'
import type { Server as HttpServer } from 'node:http'
import crypto from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { spawn } from 'node:child_process'
import type { Socket } from 'node:net'
import { createRequire } from 'node:module'
import { fileURLToPath } from 'node:url'

const WEB = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = path.join(WEB, 'scripts/check-layout-standards.mjs')
const require = createRequire(path.join(WEB, 'package.json'))
const { JSDOM } = require('jsdom') as {
  JSDOM: new (html: string, opts: Record<string, unknown>) => { window: Window }
}

interface GateResult {
  code: number | null
  output: string
  violations: Array<{ check?: string; reason?: string }>
}

interface CdpMessage {
  id?: number
  method?: string
  params?: { expression?: string }
}

function runLayoutGate(noteHeight: number, noteWidth = 560): Promise<GateResult> {
  const { promise, resolve, reject } = Promise.withResolvers<GateResult>()
  const dom = new JSDOM(`<!DOCTYPE html><html><body>
    <div class="ds-card"><div class="el-card__body">
      <div class="form-note-block is-section">一二三四五六七八九十甲乙丙丁戊</div>
    </div></div>
  </body></html>`, { url: 'http://127.0.0.1:1/', pretendToBeVisual: true, runScripts: 'outside-only' })

  const w = dom.window
  const wTyped = w as unknown as { HTMLElement: { prototype: HTMLElement }; eval: (code: string) => unknown }
  const origGetComputedStyle = w.getComputedStyle.bind(w)
  w.getComputedStyle = ((el: Element, pseudo?: string | null) => {
    if (pseudo === '::before') return { height: '32px' } as CSSStyleDeclaration
    const base = origGetComputedStyle(el)
    return new Proxy(base, {
      get(target, prop: string | symbol): unknown {
        if (prop === 'paddingLeft' || prop === 'paddingRight') return '10px'
        if (prop === 'paddingTop' || prop === 'paddingBottom') return '0px'
        if (prop === 'lineHeight') return '16px'
        if (prop === 'fontSize') return '12px'
        if (prop === 'display') return 'block'
        if (prop === 'visibility') return 'visible'
        const v = target[prop as keyof CSSStyleDeclaration]
        return typeof v === 'function' ? (v as (...args: unknown[]) => unknown).bind(target) : v
      },
    })
  }) as typeof w.getComputedStyle
  Object.defineProperty(wTyped.HTMLElement.prototype, 'innerText', { get() { return this.textContent || '' }, configurable: true })
  wTyped.HTMLElement.prototype.getBoundingClientRect = function (this: HTMLElement) {
    if (this.classList.contains('ds-card')) {
      return { left: 0, top: 0, right: 640, bottom: 120, width: 640, height: 120 } as DOMRect
    }
    if (this.classList.contains('el-card__body')) {
      return { left: 0, top: 0, right: 620, bottom: 100, width: 620, height: 100 } as DOMRect
    }
    if (this.classList.contains('form-note-block')) {
      return { left: 10, top: 10, right: 10 + noteWidth, bottom: 10 + noteHeight, width: noteWidth, height: noteHeight } as DOMRect
    }
    return { left: 0, top: 0, right: 0, bottom: 0, width: 0, height: 0 } as DOMRect
  }

  const wsClients = new Set<Socket>()
  const sendWs = (socket: Socket, obj: unknown) => {
    const data = Buffer.from(JSON.stringify(obj))
    let header: Buffer
    if (data.length < 126) {
      header = Buffer.from([0x81, data.length])
    } else if (data.length < 65536) {
      header = Buffer.alloc(4)
      header[0] = 0x81; header[1] = 126
      header.writeUInt16BE(data.length, 2)
    } else {
      header = Buffer.alloc(10)
      header[0] = 0x81; header[1] = 127
      header.writeBigUInt64BE(BigInt(data.length), 2)
    }
    socket.write(Buffer.concat([header, data]))
  }

  const handleCdp = (msg: CdpMessage, socket: Socket) => {
    const reply = (result: unknown) => sendWs(socket, { id: msg.id, result })
    if (msg.method === 'Runtime.evaluate') {
      const expr = msg.params?.expression || ''
      if (expr === 'document.readyState') {
        reply({ result: { type: 'string', value: 'complete' } })
        return
      }
      if (expr.includes('cardNotes') && expr.includes('misaligned')) {
        const val: unknown = wTyped.eval(expr)
        reply({ result: { type: 'object', value: JSON.parse(JSON.stringify(val)) } })
        return
      }
      if (expr.includes("localStorage.setItem('token'")) {
        reply({ result: { type: 'string', value: 'OK' } })
        return
      }
      reply({ result: { type: 'boolean', value: false } })
      return
    }
    reply({})
  }

  const server: HttpServer = http.createServer((req, res) => {
    const u = new URL(req.url || '/', 'http://127.0.0.1')
    res.setHeader('Content-Type', 'application/json')
    if (u.pathname === '/json/version') {
      res.end(JSON.stringify({ Browser: 'FakeCDP/1.0' }))
    } else if (u.pathname === '/json/new') {
      res.end(JSON.stringify({ id: 'T1', type: 'page', webSocketDebuggerUrl: `ws://127.0.0.1:${(server.address() as { port: number }).port}/ws` }))
    } else if (u.pathname === '/json/list') {
      res.end(JSON.stringify([]))
    } else if (u.pathname.startsWith('/json/close/')) {
      res.end('{}')
    } else {
      res.statusCode = 404
      res.end('{}')
    }
  })

  server.on('upgrade', (req, socket: Socket) => {
    const key = req.headers['sec-websocket-key'] || ''
    const accept = crypto.createHash('sha1').update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64')
    socket.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`)
    wsClients.add(socket)
    let buf = Buffer.alloc(0)
    socket.on('data', (chunk: Buffer) => {
      buf = Buffer.concat([buf, chunk])
      while (buf.length >= 2) {
        const opcode = buf[0] & 0x0f
        let len = buf[1] & 0x7f
        let hdr = 2
        if (len === 126) {
          if (buf.length < 4) return
          len = buf.readUInt16BE(2); hdr = 4
        } else if (len === 127) {
          if (buf.length < 10) return
          len = Number(buf.readBigUInt64BE(2)); hdr = 10
        }
        const masked = (buf[1] & 0x80) !== 0
        const maskLen = masked ? 4 : 0
        if (buf.length < hdr + maskLen + len) return
        const payload = Buffer.from(buf.subarray(hdr + maskLen, hdr + maskLen + len))
        if (masked) {
          const mask = buf.subarray(hdr, hdr + 4)
          for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i % 4]
        }
        buf = buf.subarray(hdr + maskLen + len)
        if (opcode === 1) handleCdp(JSON.parse(payload.toString('utf8')) as CdpMessage, socket)
        else if (opcode === 8) socket.end()
      }
    })
    socket.on('close', () => wsClients.delete(socket))
    socket.on('error', () => {})
  })

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'lb-note-layout-'))
  const tokenFile = path.join(tmpDir, 'token.txt')
  const outJson = path.join(tmpDir, 'out.json')
  fs.writeFileSync(tokenFile, 'test-token')

  const cleanup = () => {
    for (const s of wsClients) s.destroy()
    server.close()
    fs.rmSync(tmpDir, { recursive: true, force: true })
  }

  server.listen(0, '127.0.0.1', () => {
    const port = (server.address() as { port: number }).port
    const child = spawn(process.execPath, [
      SCRIPT,
      '--base', `http://127.0.0.1:${port}`,
      '--cdp', `http://127.0.0.1:${port}`,
      '--token-file', tokenFile,
      '--only', 'FM 设置页',
      '--settle', '30',
      '--json', outJson,
    ], { stdio: ['ignore', 'pipe', 'pipe'] })
    let out = '', err = ''
    child.stdout.on('data', (c) => { out += c })
    child.stderr.on('data', (c) => { err += c })
    const timer = setTimeout(() => {
      child.kill('SIGKILL')
      cleanup()
      reject(new Error('布局门禁子进程超时'))
    }, 30000)
    child.on('close', (code) => {
      clearTimeout(timer)
      let violations: Array<{ check?: string; reason?: string }> = []
      try {
        if (fs.existsSync(outJson)) {
          const parsed = JSON.parse(fs.readFileSync(outJson, 'utf8')) as { violations?: Array<{ check?: string; reason?: string }> }
          violations = parsed.violations || []
        }
      } catch {}
      cleanup()
      resolve({ code, output: out + '\n' + err, violations })
    })
  })
  return promise
}

test('正常对照：2 行短说明判通过且横向溢出违规能被抓出', async () => {
  const shortOk = await runLayoutGate(32, 560)
  assert.equal(shortOk.code, 0, `2 行且铺满的短说明应判通过，实际 exit=${shortOk.code}，输出尾部：\n${shortOk.output.slice(-800)}`)
  assert.equal(shortOk.violations.length, 0)

  const overflow = await runLayoutGate(32, 700)
  assert.equal(overflow.code, 1, `横向溢出违规必须触发非零退出，实际 exit=${overflow.code}`)
  assert.ok(overflow.violations.some((v) => (v.reason || '').includes('横向溢出')), `应报告横向溢出违规，实际：${JSON.stringify(overflow.violations)}`)
})

test('目标：短说明折成 4 行（64px / 16px 行高）必须被判违规并非零退出', async () => {
  const r = await runLayoutGate(64, 560)
  assert.equal(r.code, 1, `期望 15 字短说明折成 4 行触发退出码 1，实际退出码 ${r.code}（门禁漏报），输出尾部：\n${r.output.slice(-800)}`)
  assert.ok(r.violations.some((v) => /短说明.*折成\s*4\s*行/.test(v.reason || '')), `应输出短说明折成 4 行的违规明细，实际：${JSON.stringify(r.violations)}`)
})
