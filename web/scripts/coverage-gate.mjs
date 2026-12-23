#!/usr/bin/env node
// 覆盖率定向门禁（改动文件口径）——DESIGN_SPEC §27.9。
//
// 为什么不再用全局阈值阻断：全局分支阈值 91 贴着实测区间上沿（V8 分支统计非确定，
// 纯数据/词条改动也会 90.9x% 假红），门禁自身成了假红源。
//
// 新口径：
//   - 阻断 1：本轮改动（git 对 HEAD 的已修改 + 未跟踪，限 src/**/*.ts、排除 *.d.ts
//     与 src/types/** 纯声明面）逐文件分支覆盖率 ≥ MIN_CHANGED_BRANCH_PERCENT（55）。
//     55 是「塌方检测」下限：改动模块没配真测试会落到 0-40%；不取 60+ 是给 V8
//     单文件分支统计的非确定抖动（实测 ±0.3-1pt）留余量，避免贴线假红回潮。
//   - 阻断 2：上述改动文件必须出现在覆盖率报告里（未被任何 spec 加载 = 无行 = 红）。
//   - 参考（不阻断）：全量行/分支/函数覆盖率与旧全局阈值（80/91/88）的对比照常打印，
//     供观察全量水位，不作为门。
//   - .vue 组件不进 node 覆盖率面（由字面量钉测 spec 承担），不在本门范围。
import { spawn, execFileSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { resolve as pathResolve } from 'node:path'
import { existsSync } from 'node:fs'

export const MIN_CHANGED_BRANCH_PERCENT = 55
export const ADVISORY = { lines: 80, branches: 91, functions: 88 }
const webRoot = fileURLToPath(new URL('..', import.meta.url))

// 改动集基准=最近发布 tag（git describe 可达的 v* tag）：「本轮」= 自上一发布以来
// 的改动文件——提交之后、干净工作树上（发版构建、test-all.sh 的 npm run build）
// `git diff HEAD` 为空，若以 HEAD 为基准门禁将零阻断（全局棘轮被删）。取不到可达
// tag（首次发布前）回落 HEAD 工作树口径，并在输出里打印一行说明。
// runGit 以参数注入（纯函数）：spec 用假 runner 判别「tag 基准 vs HEAD 基准」。
// runGit 的返回契约：{ ok: boolean, out: string, err: string }（失败时 err 带原因）。
export const resolveChangedFiles = (runGit) => {
  const gitFail = (args, r) => {
    throw new Error(`git ${args.join(' ')} 失败（exit 非 0）：${r.err.trim() || '无 stderr'}`)
  }
  const must = (args) => {
    const r = runGit(args)
    if (!r.ok) gitFail(args, r)
    return r.out
  }
  // 先行 tag --list 判定「是否真的没有 v* tag」：describe 失败有两种形态——
  // 无可达 tag（回落 HEAD 工作树口径）与 git 异常失败（tarball/tag 对象损坏等，
  // 必须非零退出，不得静默当「无 tag」）。
  let baseRef = 'HEAD'
  let baselineSource = 'HEAD'
  const tagList = must(['tag', '--list', 'v[0-9]*'])
  if (tagList.trim() !== '') {
    const described = must(['describe', '--tags', '--match', 'v[0-9]*', '--abbrev=0', 'HEAD']).trim()
    if (described !== '') {
      baseRef = described
      baselineSource = described
    }
  }
  // :(top) 魔法前缀：pathspec 锚定仓库根——npm script 可能从任意目录调用本脚本。
  const modified = must(['diff', '--name-only', baseRef, '--', ':(top)web/src'])
  const untracked = must(['ls-files', '--others', '--exclude-standard', '--', ':(top)web/src'])
  const files = [...new Set(`${modified}\n${untracked}`.split('\n'))]
    .map((f) => f.replace(/^web\//, ''))
    // 本轮删除的文件会出现在 diff 名单里但磁盘上已不存在（永远无覆盖率行）——
    // 落出改动集；存活文件的覆盖义务不受影响。
    .filter((f) => existsSync(webRoot + f))
    .filter((f) => /^src\/.+\.ts$/.test(f) && !f.endsWith('.d.ts') && !f.startsWith('src/types/'))
    .sort()
  return { baseRef, baselineSource, files }
}

export const changedSrcFiles = () => {
  const run = (args) => {
    try {
      return { ok: true, out: execFileSync('git', args, { cwd: webRoot, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }), err: '' }
    } catch (e) {
      return { ok: false, out: '', err: String(e.stderr ?? e.message ?? e) }
    }
  }
  return resolveChangedFiles(run)
}

// 覆盖率表是按目录缩进的树：目录行指标为空，文件行的路径由「同名目录栈 + 文件名」拼出。
// 形态：ℹ src | | | | → ℹ  stores | | | | → ℹ   auth.ts | 74.41 | 60.26 | ...
export const parseCoverageRows = (output) => {
  const files = new Map()
  let allFiles = null
  const dirStack = []
  for (const m of output.matchAll(/^ℹ (.*?)(?: *\|(.*)|)$/gm)) {
    const left = m[1]
    const metrics = (m[2] ?? '').split('|').map((c) => c.trim())
    if (left.includes('|') || left.includes('start of coverage') || left.includes('end of coverage')) continue
    if (/^-+$/.test(left.trim())) continue
    const depth = left.length - left.trimStart().length
    const name = left.trim()
    if (name === '' || name === 'file') continue
    const numeric = metrics.slice(0, 3).map((c) => Number.parseFloat(c))
    const hasMetrics = numeric.every((n) => Number.isFinite(n))
    if (!hasMetrics) {
      dirStack.length = depth
      dirStack.push(name)
      continue
    }
    if (name === 'all files') {
      allFiles = { lines: numeric[0], branches: numeric[1], functions: numeric[2] }
      continue
    }
    const path = [...dirStack.slice(0, depth), name].join('/')
    files.set(path, { lines: numeric[0], branches: numeric[1], functions: numeric[2] })
  }
  return { files, allFiles }
}

// 测试子进程异常死亡（OOM/SIGKILL/CI 超时）时 close 的 code=null、signal 非 null：
// 旧实现 `process.exit(testExit)` 在该形态 exit(null)=0 → 门禁假绿。非正数退出码
// 或带 signal 一律判失败（1）；测试自身 >0 的退出码照常透传。
export const testRunExitCode = (code, signal) => {
  if (signal !== null) return 1
  if (typeof code !== 'number') return 1
  if (code === 0) return 0
  return code > 0 ? code : 1
}

const runTests = () => new Promise((resolve) => {
  const child = spawn(process.execPath, [
    '--test',
    '--experimental-test-coverage',
    '--test-coverage-include=src/**/*.ts',
    '--test-coverage-exclude=tests/**',
    'tests/**/*.spec.ts',
  ], { cwd: webRoot, stdio: ['ignore', 'pipe', 'pipe'] })
  let output = ''
  for (const stream of [child.stdout, child.stderr]) {
    stream.on('data', (chunk) => {
      output += chunk
      process.stdout.write(chunk)
    })
  }
  child.on('close', (code, signal) => resolve({ code, signal, output }))
})

// CLI 门：直接执行才跑门禁；作为模块导入（校验/演示脚本逻辑）只暴露纯函数。
const invokedDirectly = Boolean(process.argv[1]) && fileURLToPath(import.meta.url) === pathResolve(process.argv[1])
if (invokedDirectly) await runGate()

async function runGate() {
  let resolved
  try {
    resolved = changedSrcFiles()
  } catch (e) {
    console.error(`\n[coverage-gate] 改动集解析失败（不得当「无改动」放行）：${e instanceof Error ? e.message : String(e)}`)
    process.exit(1)
  }
  const { baselineSource, files: changed } = resolved
  if (baselineSource === 'HEAD') {
    console.log('[coverage-gate] 未取到可达的 v* 发布 tag：改动集回落工作树口径（diff HEAD + 未跟踪）。')
  }
  const { code: testExit, signal: testSignal, output } = await runTests()
  const testVerdict = testRunExitCode(testExit, testSignal)
  if (testVerdict !== 0) {
    const why = testSignal !== null
      ? `测试进程异常终止（signal ${testSignal}，OOM/超时形态）`
      : `测试未全绿（exit ${testExit}）`
    console.error(`\n[coverage-gate] ${why}——先修测试再谈覆盖率。`)
    process.exit(testVerdict)
  }

  const { files, allFiles } = parseCoverageRows(output)

  if (allFiles) {
    const fmt = (v, threshold) => `${v.toFixed(2)}%（参考阈值 ${threshold}，不阻断）`
    console.log(`\n[coverage-gate] 全量水位（参考，不阻断）：行 ${fmt(allFiles.lines, ADVISORY.lines)}｜分支 ${fmt(allFiles.branches, ADVISORY.branches)}｜函数 ${fmt(allFiles.functions, ADVISORY.functions)}`)
  }

  if (changed.length === 0) {
    console.log('[coverage-gate] 本轮无 src/**/*.ts 改动文件——定向门无事可断（全量水位见上）。')
    process.exit(0)
  }

  const missing = changed.filter((f) => !files.has(f))
  const below = changed
    .filter((f) => files.has(f))
    .map((f) => ({ f, branches: files.get(f).branches }))
    .filter(({ branches }) => branches < MIN_CHANGED_BRANCH_PERCENT)

  console.log(`[coverage-gate] 基准=${baselineSource}（最近发布 tag），改动文件 ${changed.length} 个；分支覆盖率阈值 ${MIN_CHANGED_BRANCH_PERCENT}%：`)
  for (const f of changed) {
    const row = files.get(f)
    const mark = !row ? '?? 无覆盖率行' : `${row.branches.toFixed(2)}%${row.branches < MIN_CHANGED_BRANCH_PERCENT ? ' ✗' : ' ✓'}`
    console.log(`  ${f.padEnd(56)} ${mark}`)
  }

  if (missing.length > 0) {
    console.error(`\n[coverage-gate] 改动文件未被任何 spec 加载（无覆盖率行，等于零覆盖）：\n  ${missing.join('\n  ')}\n为改动的运行期模块补真测试（纯声明面已排除 src/types/**）。`)
    process.exit(1)
  }
  if (below.length > 0) {
    console.error(`\n[coverage-gate] 改动文件分支覆盖率低于 ${MIN_CHANGED_BRANCH_PERCENT}%：\n  ${below.map(({ f, branches }) => `${f} ${branches.toFixed(2)}%`).join('\n  ')}\n给新代码补真测试；不要靠重跑或降阈值。`)
    process.exit(1)
  }
  console.log('[coverage-gate] 定向分支覆盖率门通过。')
  process.exit(0)
}
