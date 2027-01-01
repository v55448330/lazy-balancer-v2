// 标签长度守卫判别力自检：新增中文超长动态绑定标签必须被守卫判红，
// 未改动源码基线必须通过。夹具置于临时目录，不改动仓库文件。

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { spawnSync } from 'node:child_process'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const webRoot = fileURLToPath(new URL('..', import.meta.url))
const targetVue = 'src/views/settings/cluster/ClusterStatusCard.vue'

const makeLabelFixture = (t: { after: (fn: () => void) => void }): string => {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'label-guard-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  mkdirSync(path.join(dir, 'tests'), { recursive: true })
  writeFileSync(path.join(dir, 'package.json'), '{"type":"module"}\n')
  symlinkSync(path.join(webRoot, 'node_modules'), path.join(dir, 'node_modules'), 'dir')
  cpSync(path.join(webRoot, 'src'), path.join(dir, 'src'), { recursive: true })
  writeFileSync(path.join(dir, 'tests', 'formLabelLength.spec.ts'), readFileSync(path.join(webRoot, 'tests', 'formLabelLength.spec.ts')))
  return dir
}

const runLabelGuard = (dir: string): { status: number | null; out: string } => {
  const env: NodeJS.ProcessEnv = { ...process.env, GOMAXPROCS: '4' }
  delete env.NODE_TEST_CONTEXT
  const res = spawnSync(process.execPath, ['--test', '--test-reporter=tap', 'tests/formLabelLength.spec.ts'], {
    cwd: dir,
    encoding: 'utf8',
    timeout: 60000,
    env,
  })
  if (res.error) throw res.error
  return { status: res.status, out: `${res.stdout ?? ''}\n${res.stderr ?? ''}` }
}

test('新增中文超长动态标签被标签长度守卫拦截', (t) => {
  t.test('正常对照：未改动源码通过守卫', () => {
    const dir = makeLabelFixture(t)
    const res = runLabelGuard(dir)
    assert.equal(res.status, 0, `未改动基线应通过：\n${res.out}`)
    assert.match(res.out, /# pass 1/, `基线子进程必须真实执行守卫用例：\n${res.out}`)
  })

  t.test('动态绑定 10 汉字标签判红', () => {
    const dir = makeLabelFixture(t)
    const vuePath = path.join(dir, targetVue)
    let src = readFileSync(vuePath, 'utf8')
    assert.ok(src.startsWith('<template>\n'), '夹具模板起始锚点缺失')
    assert.ok(src.includes('<script setup lang="ts">\n'), '夹具脚本锚点缺失')
    src = src.replace('<template>\n', '<template>\n  <el-form-item :label="mutLabel"></el-form-item>\n')
    src = src.replace('<script setup lang="ts">\n', "<script setup lang=\"ts\">\nconst mutLabel = '确认攻击打底比例与窗口'\n")
    writeFileSync(vuePath, src)
    const res = runLabelGuard(dir)
    assert.notEqual(res.status, 0, `守卫放行了新增 10 汉字动态标签（:label="mutLabel"）：\n${res.out}`)
  })
})
