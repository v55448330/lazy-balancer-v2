// 覆盖率门禁口径单源：test:coverage = scripts/coverage-gate.mjs 定向门禁，数值
// 只在 coverage-gate.mjs 落地（阻断=改动 src/**/*.ts 逐文件分支 ≥55 + 必须有
// 覆盖率行；全量 80/91/88 只作参考打印）。scripts/test-all.sh 的说明注释里的
// 「阈值 X/Y/Z」是参考水位描述，必须与 coverage-gate.mjs 的 ADVISORY 三元组
// 一致——说明与实现两处口径曾分叉（维护者据旧说明误判「还有余量」），故按
// raw 视图双向对账（断言对象是注释，必须 raw）。
//
// 运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { execFileSync, spawnSync } from 'node:child_process'
import process from 'node:process'
import { code, repoSource } from './_helpers.ts'

const webRoot = new URL('..', import.meta.url).pathname
const coverageScript = (): string => {
  const pkg = JSON.parse(code('package.json')) as { scripts: Record<string, string> }
  return pkg.scripts['test:coverage'] ?? ''
}

const gateScript = (): string => code('scripts/coverage-gate.mjs')

test('test:coverage 走定向门禁脚本（不得退回全局内建阈值参数）', () => {
  // 判别自检：旧形态（npm script 内联三项 --test-coverage-* 阈值）必须被抓红
  const OLD = `node --test --experimental-test-coverage --test-coverage-lines=80 --test-coverage-branches=91 "tests/**/*.spec.ts"`
  assert.match(OLD, /--test-coverage-branches=/, '自检：旧形态必须含内建阈值参数')
  const coverage = coverageScript()
  assert.equal(coverage, 'node scripts/coverage-gate.mjs', `test:coverage 必须走定向门禁脚本: ${coverage}`)
  assert.doesNotMatch(coverage, /--test-coverage-(lines|branches|functions)=/, 'npm script 不得内联全局阈值（阻断口径已改改动文件定向）')
})

test('改动集基准=最近发布 tag（干净树/发版构建仍有阻断力）', () => {
  // 判别自检（对旧实现必红）：旧口径基准=HEAD——提交之后、干净工作树上
  // `git diff HEAD` 为空 → 改动集为空 → 门禁零阻断（全局棘轮被删）。同一棵
  // 「自 tag 以来有提交、工作树干净」的树：tag 基准必须有改动文件与阻断力。
  const evalInNode = `(async () => {
    const { resolveChangedFiles } = await import((await import('node:url')).pathToFileURL('scripts/coverage-gate.mjs'))
    // 模拟树：自 v2.5.1-beta 以来有一个提交改了 hasOwn.ts（磁盘上真实存在的文件，
    // 改动集的存在性过滤才会放行），工作树干净（diff HEAD 为空）
    const ok = (out) => ({ ok: true, out, err: '' })
    const run = (args) => {
      if (args[0] === 'tag') return ok('v2.5.1-beta\\n')
      if (args[0] === 'describe') return ok('v2.5.1-beta\\n')
      if (args[0] === 'diff' && args[2] === 'v2.5.1-beta') return ok('web/src/utils/hasOwn.ts\\n')
      return ok('')
    }
    const resolved = resolveChangedFiles(run)
    const oldForm = resolveChangedFiles((args) => (args[0] === 'diff' && args[2] === 'HEAD') ? ok('') : ok('v2.5.1-beta\\n'))
    console.log(JSON.stringify({ resolved, oldForm }))
  })()`
  const out = execFileSync(process.execPath, ['--input-type=module', '-e', evalInNode], { encoding: 'utf8', cwd: webRoot })
  const { resolved, oldForm } = JSON.parse(out.trim().split('\n').pop() ?? '{}') as { resolved: { baseRef: string; files: string[] }; oldForm: { baseRef: string; files: string[] } }
  assert.deepEqual(oldForm.files, [], '自检：旧口径（HEAD 基准）在干净树必须得到空改动集（零阻断——这就是要修的形态）')
  assert.equal(resolved.baseRef, 'v2.5.1-beta', '基准必须是 describe 解析出的发布 tag')
  assert.deepEqual(resolved.files, ['src/utils/hasOwn.ts'], 'tag 基准下同一棵干净树必须仍有改动文件（阻断力不随提交/干净树消失）')
  // 真实 git 面：describe 调用必须在脚本里（tag 基准不是文本装饰，是实际执行的解析）
  assert.match(gateScript(), /'describe', '--tags', '--match', 'v\[0-9\]\*'/, '缺发布 tag 解析调用')
  assert.match(gateScript(), /--name-only', baseRef/, 'diff 必须以 baseRef 为基准（不得退回字面 HEAD）')
})

test('测试子进程异常死亡必须判失败（signal/非正退出码 ≠ 假绿）', () => {
  // 判别自检（对旧实现必红）：旧实现 `process.exit(testExit)` 在 close 的
  // code=null（OOM/SIGKILL/CI 超时杀死）时以 0 退出——门禁假绿。实测旧语义：
  // node -e "process.exit(null)" 的退出码是 0。
  // 自检前置（旧实现假绿根源的实证）：process.exit(null) 的退出码是 0
  const exitNullDemo = spawnSync(process.execPath, ['-e', 'process.exit(null)'])
  assert.equal(exitNullDemo.status, 0, '自检前置：process.exit(null) 必须以 0 退出（这就是旧实现的假绿形态）')
  const evalInNode2 = `(async () => {
    const { testRunExitCode } = await import((await import('node:url')).pathToFileURL('scripts/coverage-gate.mjs'))
    console.log(JSON.stringify({
      killed: testRunExitCode(null, 'SIGKILL'),
      nullCode: testRunExitCode(null, null),
      pass: testRunExitCode(0, null),
      fail: testRunExitCode(1, null),
      fail3: testRunExitCode(3, null),
    }))
  })()`
  const out2 = JSON.parse(execFileSync(process.execPath, ['--input-type=module', '-e', evalInNode2], { encoding: 'utf8', cwd: webRoot }).trim())
  assert.notEqual(out2.killed, 0, 'signal 终止必须非零退出（旧实现此处=0 假绿）')
  assert.notEqual(out2.nullCode, 0, 'code=null（无 signal）必须非零退出（旧实现此处=0 假绿）')
  assert.equal(out2.pass, 0)
  assert.equal(out2.fail, 1)
  assert.equal(out2.fail3, 3, '测试自身的非零退出码照常透传')
  assert.match(gateScript(), /signal !== null/, 'close 的 signal 必须参与失败判定')
})

test('git 解析失败与「无 tag」必须区分（异常失败非零退出，不得当「无改动」放行）', () => {
  // 判别自检（对旧实现必红）：旧实现 catch { return '' } 把 git 失败与无改动
  // 混同——tarball/tag 对象损坏时静默回落 HEAD 或空改动集并 exit 0。
  const evalInNode3 = `(async () => {
    const { resolveChangedFiles } = await import((await import('node:url')).pathToFileURL('scripts/coverage-gate.mjs'))
    const ok = (out) => ({ ok: true, out, err: '' })
    const fail = (err) => ({ ok: false, out: '', err, status: 128 })
    const results = {}
    // (a) 确定无 v* tag（tag --list 为空）→ 回落 HEAD 工作树口径，不抛
    results.noTag = (() => {
      try {
        const r = resolveChangedFiles((args) => args[0] === 'tag' ? ok('') : args[0] === 'diff' ? ok('web/src/utils/hasOwn.ts\\n') : ok(''))
        return { baseRef: r.baseRef, files: r.files.length }
      } catch (e) { return { threw: String(e) } }
    })()
    // (b) 有 v* tag 但 describe 失败（tag 对象损坏形态）→ 必须抛
    results.describeBroken = (() => {
      try {
        resolveChangedFiles((args) => args[0] === 'tag' ? ok('v2.5.1-beta\\n') : args[0] === 'describe' ? fail('fatal: bad object') : ok(''))
        return 'no-throw'
      } catch { return 'threw' }
    })()
    // (c) diff 失败 → 必须抛（不得当「本轮无改动」）
    results.diffBroken = (() => {
      try {
        resolveChangedFiles((args) => args[0] === 'tag' ? ok('v2.5.1-beta\\n') : args[0] === 'describe' ? ok('v2.5.1-beta\\n') : args[0] === 'diff' ? fail('fatal: unable to read') : ok(''))
        return 'no-throw'
      } catch { return 'threw' }
    })()
    // (d) ls-files 失败 → 必须抛
    results.lsBroken = (() => {
      try {
        resolveChangedFiles((args) => args[0] === 'tag' ? ok('v2.5.1-beta\\n') : args[0] === 'describe' ? ok('v2.5.1-beta\\n') : args[0] === 'diff' ? ok('') : fail('fatal: not a git repository'))
        return 'no-throw'
      } catch { return 'threw' }
    })()
    console.log(JSON.stringify(results))
  })()`
  const out3 = JSON.parse(execFileSync(process.execPath, ['--input-type=module', '-e', evalInNode3], { encoding: 'utf8', cwd: webRoot }).trim())
  assert.equal(out3.noTag.baseRef, 'HEAD', '确定无 v* tag（tag --list 为空）才允许回落 HEAD')
  assert.equal(out3.noTag.files, 1, '回落 HEAD 后 diff 正常返回时改动集照常解析')
  assert.equal(out3.describeBroken, 'threw', '有 tag 但 describe 失败必须抛（异常失败 ≠ 无 tag）')
  assert.equal(out3.diffBroken, 'threw', 'diff 失败必须抛（不得当「本轮无改动」exit 0）')
  assert.equal(out3.lsBroken, 'threw', 'ls-files 失败必须抛')
})

test('定向阈值与参考水位只在 coverage-gate.mjs 落地（55 ∈ [55,91)，ADVISORY=80/91/88）', () => {
  const gate = gateScript()
  // 判别自检：阈值越界（54 放水 / 91 贴线假红回潮）必须被判据拒绝
  const inRange = (n: number): boolean => n >= 55 && n < 91
  assert.equal(inRange(54), false, '自检：54 必须被判为放水')
  assert.equal(inRange(91), false, '自检：91 必须被判为贴线回潮')
  assert.equal(inRange(55), true)
  const blocking = Number((/MIN_CHANGED_BRANCH_PERCENT = (\d+)/.exec(gate)?.[1]) ?? NaN)
  assert.ok(Number.isFinite(blocking) && inRange(blocking), `阻断阈值必须在 [55, 91): ${blocking}`)
  const advisory = /ADVISORY = \{ lines: (\d+), branches: (\d+), functions: (\d+) \}/.exec(gate)
  assert.ok(advisory, 'ADVISORY 参考三元组缺失')
  assert.deepEqual([advisory[1], advisory[2], advisory[3]], ['80', '91', '88'], 'ADVISORY 必须是旧全局阈值 80/91/88（只作参考打印）')
})

test('test-all.sh 说明注释的参考水位与 coverage-gate.mjs 一致（raw 双向对账）', () => {
  const gate = gateScript()
  const advisory = /ADVISORY = \{ lines: (\d+), branches: (\d+), functions: (\d+) \}/.exec(gate)
  assert.ok(advisory, 'ADVISORY 缺失')
  const declared = [...repoSource('scripts/test-all.sh').matchAll(/阈值 (\d+)\/(\d+)\/(\d+)/g)].map(
    (match) => `${match[1]}/${match[2]}/${match[3]}`,
  )
  assert.deepEqual(
    declared,
    [`${advisory[1]}/${advisory[2]}/${advisory[3]}`],
    `scripts/test-all.sh 的参考水位说明必须与 coverage-gate.mjs ADVISORY 一致（实际 ${declared.join(' | ') || '缺失'}）——`
    + '换口径时两处必须同改，否则读者按旧说明判断「还有余量」',
  )
})
