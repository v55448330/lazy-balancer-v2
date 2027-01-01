// 间距守卫判别力自检：main.css 中把越档 px 与 var() 混写的声明必须被守卫判红；
// 未改动样式与合规 var() 混写声明必须放行。夹具置于临时目录，不改动仓库文件。

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { appendFileSync, cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { spawnSync } from 'node:child_process'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const webRoot = fileURLToPath(new URL('..', import.meta.url))

const makeSpaceFixture = (t: { after: (fn: () => void) => void }): string => {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'space-guard-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  mkdirSync(path.join(dir, 'tests'), { recursive: true })
  writeFileSync(path.join(dir, 'package.json'), '{"type":"module"}\n')
  symlinkSync(path.join(webRoot, 'node_modules'), path.join(dir, 'node_modules'), 'dir')
  cpSync(path.join(webRoot, 'src'), path.join(dir, 'src'), { recursive: true })
  for (const name of ['_helpers.ts', 'dsSpaceFocus.spec.ts']) {
    writeFileSync(path.join(dir, 'tests', name), readFileSync(path.join(webRoot, 'tests', name)))
  }
  return dir
}

const runSpaceGuard = (dir: string): { status: number | null; out: string } => {
  const env: NodeJS.ProcessEnv = { ...process.env, GOMAXPROCS: '4' }
  delete env.NODE_TEST_CONTEXT
  const res = spawnSync(process.execPath, ['--test', '--test-reporter=tap', 'tests/dsSpaceFocus.spec.ts'], {
    cwd: dir,
    encoding: 'utf8',
    timeout: 60000,
    env,
  })
  if (res.error) throw res.error
  return { status: res.status, out: `${res.stdout ?? ''}\n${res.stderr ?? ''}` }
}

test('混合 var() 声明中的越档 px 被间距守卫拦截', (t) => {
  t.test('正常对照：未改动 main.css 与合规 var() 混写均通过', () => {
    const cleanDir = makeSpaceFixture(t)
    const clean = runSpaceGuard(cleanDir)
    assert.equal(clean.status, 0, `未改动基线应通过：\n${clean.out}`)
    assert.match(clean.out, /# pass 3/, `基线子进程必须真实执行守卫用例：\n${clean.out}`)

    const okDir = makeSpaceFixture(t)
    appendFileSync(path.join(okDir, 'src/styles/main.css'), '\n.p3w3-ok-space { padding: 8px var(--card-pad); }\n')
    const ok = runSpaceGuard(okDir)
    assert.equal(ok.status, 0, `合规 8px 与 var() 混写应放行：\n${ok.out}`)
  })

  t.test('越档 13px 与 var() 混写判红', () => {
    const dir = makeSpaceFixture(t)
    const cssPath = path.join(dir, 'src/styles/main.css')
    appendFileSync(cssPath, '\n.p3w3-mixed-space { padding: 13px var(--card-pad); }\n')
    const res = runSpaceGuard(dir)
    assert.notEqual(res.status, 0, `守卫放行了 13px var(--card-pad) 混写越档间距：\n${res.out}`)
  })
})
