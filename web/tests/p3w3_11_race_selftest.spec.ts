// race-gate-selftest.sh 对「注释掉竞态命令」静默失效变异的判红测试。
// 运行：cd web && node --test tests/p3w3_11_race_selftest.spec.ts

import { test } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..')
const TEST_ALL_SRC = fs.readFileSync(path.join(REPO_ROOT, 'scripts/test-all.sh'), 'utf8')
const GATE_PHASES_SRC = fs.readFileSync(path.join(REPO_ROOT, 'scripts/lib/gate-phases.sh'), 'utf8')
const SELFTEST_SRC = fs.readFileSync(path.join(REPO_ROOT, 'scripts/tests/race-gate-selftest.sh'), 'utf8')

type Mutate = (parts: { testAll: string; gatePhases: string }) => { testAll: string; gatePhases: string }

function commentLines(source: string, predicate: (line: string) => boolean, expectedCount: number): string {
  let hit = 0
  const out = source
    .split('\n')
    .map((line) => {
      if (predicate(line)) {
        hit++
        return '  # ' + line.trimStart()
      }
      return line
    })
    .join('\n')
  assert.equal(hit, expectedCount, `夹具变异须精确命中 ${expectedCount} 行，实际命中 ${hit} 行`)
  return out
}

function runRaceSelftest(mutate: Mutate): { status: number | null; output: string } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lb-race-selftest-'))
  try {
    const writeRel = (rel: string, content: string, mode = 0o755): void => {
      const full = path.join(dir, rel)
      fs.mkdirSync(path.dirname(full), { recursive: true })
      fs.writeFileSync(full, content)
      fs.chmodSync(full, mode)
    }
    writeRel('scripts/tests/race-gate-selftest.sh', SELFTEST_SRC)
    const base = { testAll: TEST_ALL_SRC, gatePhases: GATE_PHASES_SRC }
    const parts = mutate(base)
    writeRel('scripts/test-all.sh', parts.testAll)
    writeRel('scripts/lib/gate-phases.sh', parts.gatePhases)
    writeRel(
      'bin/go',
      '#!/usr/bin/env bash\nfor a in "$@"; do if [ "$a" = "-list" ]; then printf \'TestAlphaConcurrent\\n\'; break; fi; done\nexit 0\n',
    )
    for (const [rel, content] of [
      ['scripts/test-all.sh', parts.testAll],
      ['scripts/lib/gate-phases.sh', parts.gatePhases],
    ] as const) {
      const syntax = spawnSync('bash', ['-n', path.join(dir, rel)], { input: content, encoding: 'utf8' })
      assert.equal(syntax.status, 0, `变异后脚本必须 bash 语法合法（模拟静默注释而非语法报错）：${syntax.stderr}`)
    }
    const r = spawnSync('bash', [path.join(dir, 'scripts/tests/race-gate-selftest.sh')], {
      cwd: dir,
      encoding: 'utf8',
      timeout: 30_000,
      env: { ...process.env, PATH: `${path.join(dir, 'bin')}:${process.env.PATH}`, NO_COLOR: '1' },
    })
    return { status: r.status, output: (r.stdout || '') + (r.stderr || '') }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true })
  }
}

test('未改动的竞态门接线在基线夹具上通过自检（对照）', () => {
  const res = runRaceSelftest((p) => p)
  assert.equal(res.status, 0, `基线自检应绿，实际退出 ${res.status}:\n${res.output}`)
})

test('嵌套模块 wafiplist/caddygeoip 的 -race 命令被单行注释后自检必须判红', () => {
  const res = runRaceSelftest((p) => ({
    ...p,
    gatePhases: commentLines(
      p.gatePhases,
      (l) => l.includes('(cd "$module" && go test -race -count=1 -timeout=10m ./...)'),
      1,
    ),
  }))
  assert.notEqual(res.status, 0, `嵌套模块 -race 命令被注释后自检仍为绿（status=${res.status}），竞态门可被静默关闭\n${res.output}`)
})

test('services 并发 -run 竞态命令及续行被成组注释后自检必须判红', () => {
  const res = runRaceSelftest((p) => ({
    ...p,
    gatePhases: commentLines(
      p.gatePhases,
      (l) => l.includes('go test -race -timeout=10m -count=1 -run "${race_run_filter}" ./internal/services') || l.includes('gate_fail "go test -race (services 并发面)"'),
      2,
    ),
  }))
  assert.notEqual(res.status, 0, `services 定向 -race 命令被成组注释后自检仍为绿（status=${res.status}）\n${res.output}`)
})

test('test-all.sh 中 gate_run 竞态门调用被注释后自检必须判红', () => {
  const res = runRaceSelftest((p) => ({
    ...p,
    testAll: commentLines(p.testAll, (l) => l.trim() === 'gate_run "go test -race" gate_race', 1),
  }))
  assert.notEqual(res.status, 0, `test-all.sh 的 gate_run 竞态调用被注释后自检仍为绿（status=${res.status}）\n${res.output}`)
})
