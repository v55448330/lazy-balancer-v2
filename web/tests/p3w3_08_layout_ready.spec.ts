import { test } from 'node:test'
import assert from 'node:assert/strict'
import http from 'node:http'
import type { Socket } from 'node:net'
import { execFile } from 'node:child_process'
import { promisify } from 'node:util'
import { createHash } from 'node:crypto'
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

const execFileAsync = promisify(execFile)
const webDir = fileURLToPath(new URL('..', import.meta.url))
const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'

// 假 CDP 端点：驱动真实 CLI 脚本，记录 document.readyState 轮询次数并返回可控序列。
async function runLayoutGate(loadingBeforeComplete: number) {
  let readyPolls = 0
  const sockets = new Set<Socket>()
  let wsUrl = ''

  const sendFrame = (socket: Socket, op: number, payload: Buffer) => {
    const len = payload.length
    let header: Buffer
    if (len < 126) {
      header = Buffer.from([0x80 | op, len])
    } else if (len <= 0xffff) {
      header = Buffer.alloc(4)
      header[0] = 0x80 | op
      header[1] = 126
      header.writeUInt16BE(len, 2)
    } else {
      header = Buffer.alloc(10)
      header[0] = 0x80 | op
      header[1] = 127
      header.writeBigUInt64BE(BigInt(len), 2)
    }
    socket.write(Buffer.concat([header, payload]))
  }

  const server = http.createServer((req, res) => {
    const path = (req.url || '').split('?')[0]
    res.setHeader('content-type', 'application/json')
    if (path === '/json/version') {
      res.end(JSON.stringify({ Browser: 'FakeCDP/1.0', webSocketDebuggerUrl: wsUrl }))
    } else if (path === '/json/new') {
      res.end(JSON.stringify({ id: 't1', type: 'page', webSocketDebuggerUrl: wsUrl }))
    } else if (path === '/json/list') {
      res.end(JSON.stringify([{ id: 't1', type: 'page', webSocketDebuggerUrl: wsUrl }]))
    } else if (path.startsWith('/json/close/')) {
      res.end(JSON.stringify('Target is closing'))
    } else {
      res.statusCode = 404
      res.end('{}')
    }
  })

  server.on('upgrade', (req, socket: Socket) => {
    sockets.add(socket)
    socket.on('close', () => sockets.delete(socket))
    const key = req.headers['sec-websocket-key'] || ''
    const accept = createHash('sha1').update(String(key) + WS_GUID).digest('base64')
    socket.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`)

    let buf = Buffer.alloc(0)
    socket.on('data', (chunk) => {
      buf = Buffer.concat([buf, chunk])
      while (true) {
        if (buf.length < 2) return
        const op = buf[0] & 0x0f
        const masked = (buf[1] & 0x80) !== 0
        let len = buf[1] & 0x7f
        let off = 2
        if (len === 126) {
          if (buf.length < 4) return
          len = buf.readUInt16BE(2)
          off = 4
        } else if (len === 127) {
          if (buf.length < 10) return
          len = Number(buf.readBigUInt64BE(2))
          off = 10
        }
        const maskLen = masked ? 4 : 0
        if (buf.length < off + maskLen + len) return
        let payload = buf.subarray(off + maskLen, off + maskLen + len)
        if (masked) {
          const mask = buf.subarray(off, off + 4)
          const unmasked = Buffer.allocUnsafe(len)
          for (let i = 0; i < len; i++) unmasked[i] = payload[i] ^ mask[i % 4]
          payload = unmasked
        }
        buf = buf.subarray(off + maskLen + len)

        if (op === 0x8) {
          socket.end()
          return
        }
        if (op === 0x9) {
          sendFrame(socket, 0x0a, payload)
          continue
        }
        if (op !== 0x1) continue
        const msg = JSON.parse(payload.toString('utf8'))
        let value: unknown = {}
        if (msg.method === 'Runtime.evaluate') {
          const expr = String(msg.params?.expression || '')
          if (expr === 'document.readyState') {
            readyPolls++
            value = readyPolls <= loadingBeforeComplete ? 'loading' : 'complete'
          } else if (expr.includes("localStorage.setItem('token'")) {
            value = 'OK'
          } else {
            value = true
          }
          sendFrame(socket, 0x1, Buffer.from(JSON.stringify({ id: msg.id, result: { result: { value } } })))
          continue
        }
        value = {}
        sendFrame(socket, 0x1, Buffer.from(JSON.stringify({ id: msg.id, result: value })))
      }
    })
  })

  const listening = Promise.withResolvers<void>()
  server.listen(0, '127.0.0.1', () => listening.resolve())
  await listening.promise
  const address = server.address()
  if (!address || typeof address === 'string') throw new Error('fake CDP server failed to bind')
  const origin = `http://127.0.0.1:${address.port}`
  wsUrl = `ws://127.0.0.1:${address.port}/devtools/page/t1`

  const tokenDir = mkdtempSync(join(tmpdir(), 'p3w3-08-token-'))
  const tokenFile = join(tokenDir, 'token.txt')
  writeFileSync(tokenFile, 'fake-session-token', { mode: 0o600 })

  try {
    const { stdout, stderr } = await execFileAsync(
      process.execPath,
      [
        'scripts/check-layout-standards.mjs',
        '--base', 'http://example.invalid',
        '--cdp', origin,
        '--token-file', tokenFile,
        '--settle', '10',
        '--only', '__no_group_matches_this_filter__',
      ],
      { cwd: webDir, timeout: 20000 },
    )
    return { code: 0, stdout, stderr, readyPolls }
  } catch (err: unknown) {
    const e = err as { code?: number | string; stdout?: string; stderr?: string }
    return { code: typeof e.code === 'number' ? e.code : -1, stdout: String(e.stdout || ''), stderr: String(e.stderr || err), readyPolls }
  } finally {
    rmSync(tokenDir, { recursive: true, force: true })
    for (const s of sockets) s.destroy()
    const closed = Promise.withResolvers<void>()
    server.close(() => closed.resolve())
    await closed.promise
  }
}

test('readyState 首轮即 complete 时一次轮询通过并正常退出', async () => {
  const res = await runLayoutGate(0)
  assert.equal(res.code, 0, `脚本应退出 0：\n${res.stdout}\n${res.stderr}`)
  assert.equal(res.readyPolls, 1, '页面已 complete 时首轮即可跳出等待')
})

test('readyState 前三次为 loading 时必须等到 complete 才退出轮询', async () => {
  const res = await runLayoutGate(3)
  assert.equal(res.code, 0, `脚本应退出 0：\n${res.stdout}\n${res.stderr}`)
  assert.ok(
    res.readyPolls >= 4 && res.readyPolls <= 40,
    `前 3 次 readyState='loading'、第 4 次 'complete' 时应至少轮询 4 次（且不超过 40 次上限），实际轮询 ${res.readyPolls} 次`,
  )
})
