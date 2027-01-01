// test-all.sh --fast 对纯 go.mod/go.sum 变更执行整模块测试的门禁测试。
// 运行：cd web && node --test tests/p3w3_11_fast_gomod.spec.ts

import { test } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..')
const MODULES = ['.', 'caddydeps', 'caddygeoip', 'caddyl4sec', 'geoipnames', 'lbhuman', 'lbreqmon', 'wafiplist']
const PRE_CHECK_STUBS = [
  'tests/shuffle-gate-selftest.sh',
  'tests/race-gate-selftest.sh',
  'tests/affected-packages-selftest.sh',
  'tests/gate-phases-selftest.sh',
  'check-startup-chain.sh',
  'tests/startup-chain-gate-selftest.sh',
  'check-dockerfile-copy-manifest.sh',
  'tests/dockerfile-copy-gate-selftest.sh',
]

function writeExec(file: string, content: string): void {
  fs.mkdirSync(path.dirname(file), { recursive: true })
  fs.writeFileSync(file, content)
  fs.chmodSync(file, 0o755)
}

function runGit(sb: string, args: string[]): void {
  const r = spawnSync('git', args, { cwd: sb, encoding: 'utf8' })
  assert.equal(r.status, 0, `git ${args.join(' ')} failed: ${r.stderr}`)
}

function makeSandbox(): string {
  const sb = fs.mkdtempSync(path.join(os.tmpdir(), 'lb-fast-gomod-'))
  for (const rel of ['test-all.sh', 'lib/affected-packages.sh', 'lib/gate-phases.sh']) {
    const dst = path.join(sb, 'scripts', rel)
    fs.mkdirSync(path.dirname(dst), { recursive: true })
    fs.copyFileSync(path.join(REPO_ROOT, 'scripts', rel), dst)
  }
  fs.chmodSync(path.join(sb, 'scripts/test-all.sh'), 0o755)
  for (const rel of PRE_CHECK_STUBS) {
    writeExec(path.join(sb, 'scripts', rel), '#!/usr/bin/env bash\nexit 0\n')
  }
  for (const m of MODULES) {
    const pkgName = m === '.' ? 'main' : m.replace(/\//g, '_')
    const modPath = m === '.' ? 'example.com/root' : `example.com/${m}`
    let gomod = `module ${modPath}\n\ngo 1.26\n`
    if (m === '.' || m === 'caddygeoip' || m === 'caddyl4sec') {
      const rel = m === '.' ? './geoipnames' : '../geoipnames'
      gomod += `\nreplace lazy-balancer-v2/geoipnames => ${rel}\n`
    }
    const dir = m === '.' ? sb : path.join(sb, m)
    fs.mkdirSync(dir, { recursive: true })
    fs.writeFileSync(path.join(dir, 'go.mod'), gomod)
    fs.writeFileSync(path.join(dir, 'go.sum'), '')
    fs.writeFileSync(path.join(dir, m === '.' ? 'main.go' : 'doc.go'), `package ${pkgName}\n`)
  }
  writeExec(
    path.join(sb, 'bin/go'),
    '#!/usr/bin/env bash\n' +
      'for a in "$@"; do if [ "$a" = "list" ]; then printf \'%s\\n\' "$PWD"; break; fi; done\n' +
      'if [ -n "${GO_CALL_LOG:-}" ]; then printf \'%s|%s\\n\' "$PWD" "$*" >> "$GO_CALL_LOG"; fi\n' +
      'exit 0\n',
  )
  writeExec(path.join(sb, 'bin/docker'), '#!/usr/bin/env bash\nexit 1\n')

  runGit(sb, ['init', '-q'])
  runGit(sb, ['config', 'user.email', 'test@example.com'])
  runGit(sb, ['config', 'user.name', 'Test'])
  runGit(sb, ['add', '.'])
  runGit(sb, ['commit', '-qm', 'init'])
  return sb
}

function runFastGate(sb: string, flag: string): { status: number | null; stdout: string; callsByModule: Map<string, string[][]> } {
  const callsLog = path.join(sb, 'calls.log')
  fs.rmSync(callsLog, { force: true })
  const r = spawnSync('bash', ['./scripts/test-all.sh', flag], {
    cwd: sb,
    encoding: 'utf8',
    timeout: 60_000,
    env: {
      ...process.env,
      PATH: `${path.join(sb, 'bin')}:${process.env.PATH}`,
      GO_CALL_LOG: callsLog,
      NO_COLOR: '1',
    },
  })
  const callsByModule = new Map<string, string[][]>()
  if (fs.existsSync(callsLog)) {
    for (const line of fs.readFileSync(callsLog, 'utf8').trim().split('\n')) {
      if (!line) continue
      const sep = line.indexOf('|')
      const cwd = line.slice(0, sep)
      const args = line.slice(sep + 1).trim().split(/\s+/)
      if (args[0] !== 'test') continue
      const rel = path.relative(sb, cwd) || '.'
      if (!callsByModule.has(rel)) callsByModule.set(rel, [])
      callsByModule.get(rel)!.push(args)
    }
  }
  return { status: r.status, stdout: r.stdout + r.stderr, callsByModule }
}

function hasFullModuleTest(callsByModule: Map<string, string[][]>, module: string): boolean {
  return (callsByModule.get(module) ?? []).some((args) => args[0] === 'test' && args.includes('./...'))
}

for (const flag of ['--fast', '--fast-deep']) {
  test(`仅根模块 go.mod/go.sum 变更时 ${flag} 对根模块执行整模块全量测试且不报「不含 Go」`, () => {
    const sb = makeSandbox()
    try {
      fs.appendFileSync(path.join(sb, 'go.mod'), '\n// dependency bump\n')
      fs.appendFileSync(path.join(sb, 'go.sum'), 'example.com/dep v1.0.0 h1:abc=\n')
      const res = runFastGate(sb, flag)
      assert.equal(res.status, 0, `脚本应正常通过，实际退出 ${res.status}:\n${res.stdout.slice(-1500)}`)
      assert.ok(
        hasFullModuleTest(res.callsByModule, '.'),
        `纯根模块 go.mod/go.sum 变更必须触发根模块 go test ./... 全量，实际 go test 调用=${JSON.stringify([...res.callsByModule.entries()])}\n输出尾部:\n${res.stdout.slice(-600)}`,
      )
      assert.ok(!res.stdout.includes('变更面不含 Go/前端代码'), `go.mod 变更不应提示「变更面不含 Go/前端代码」:\n${res.stdout.slice(-500)}`)
    } finally {
      fs.rmSync(sb, { recursive: true, force: true })
    }
  })
}

test('嵌套模块 go.mod 变更触发本模块及 replace 依赖方模块整模块全量测试', () => {
  const sb = makeSandbox()
  try {
    fs.appendFileSync(path.join(sb, 'geoipnames/go.mod'), '\n// dependency bump\n')
    const res = runFastGate(sb, '--fast')
    assert.equal(res.status, 0, `脚本应正常通过，实际退出 ${res.status}:\n${res.stdout.slice(-1500)}`)
    assert.ok(
      hasFullModuleTest(res.callsByModule, 'geoipnames'),
      `geoipnames/go.mod 变更须触发 geoipnames 整模块 go test ./...，实际调用=${JSON.stringify([...res.callsByModule.entries()])}`,
    )
    assert.ok(
      hasFullModuleTest(res.callsByModule, '.'),
      `geoipnames 被根模块 replace 引用，其 go.mod 变更须升级根模块为整模块 go test ./...，实际调用=${JSON.stringify([...res.callsByModule.entries()])}`,
    )
    assert.ok(!res.stdout.includes('变更面不含 Go/前端代码'), `嵌套 go.mod 变更不应提示「变更面不含 Go/前端代码」:\n${res.stdout.slice(-500)}`)
  } finally {
    fs.rmSync(sb, { recursive: true, force: true })
  }
})

test('纯文档变更时 --fast 不跑模块 go test 并提示仅文档配置（对照）', () => {
  const sb = makeSandbox()
  try {
    fs.writeFileSync(path.join(sb, 'NOTES.md'), 'docs only\n')
    const res = runFastGate(sb, '--fast')
    assert.equal(res.status, 0, res.stdout.slice(-1000))
    assert.equal(res.callsByModule.size, 0, `纯文档变更不应执行任何模块 go test，实际=${JSON.stringify([...res.callsByModule.entries()])}`)
    assert.ok(res.stdout.includes('变更面不含 Go/前端代码'), `应保留纯文档提示:\n${res.stdout.slice(-500)}`)
  } finally {
    fs.rmSync(sb, { recursive: true, force: true })
  }
})
