import { test } from 'node:test'
import assert from 'node:assert/strict'
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { spawnSync } from 'node:child_process'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

import { i18n } from '../src/i18n/index.ts'

const webDir = fileURLToPath(new URL('../', import.meta.url))

// 在临时 web 副本里放置「带 {limit} 词条 + {} 实参」的合成调用点，实跑词条插值守卫。
// 仓库工作树不被改动；守卫修复后必须把空对象字面量识别为空键集合并报出缺失。
const runGuardWithArgExpr = (argExpr: string): { status: number; output: string } => {
  const tmp = mkdtempSync(path.join(tmpdir(), 'p3w3-16-i18n-guard-'))
  try {
    const tmpWeb = path.join(tmp, 'web')
    mkdirSync(tmpWeb, { recursive: true })
    cpSync(path.join(webDir, 'src'), path.join(tmpWeb, 'src'), { recursive: true })
    const tmpTests = path.join(tmpWeb, 'tests')
    mkdirSync(tmpTests, { recursive: true })
    for (const name of ['_helpers.ts', 'i18nPlaceholderArgs.spec.ts']) {
      writeFileSync(path.join(tmpTests, name), readFileSync(path.join(webDir, 'tests', name)))
    }
    symlinkSync(path.join(webDir, 'node_modules'), path.join(tmpWeb, 'node_modules'))

    // 向临时 locale 副本注入双侧词条，避免依赖任何具体业务文件排版。
    for (const [rel, label] of [
      ['src/locales/zh/views.ts', "'p3w3ProbeLimit': '最多 {limit} 条',"],
      ['src/locales/en/views.ts', "'p3w3ProbeLimit': 'Up to {limit} items',"],
    ] as const) {
      const file = path.join(tmpWeb, rel)
      const text = readFileSync(file, 'utf8')
      const anchor = "'eventAction': {"
      if (!text.includes(anchor)) throw new Error(`locale 锚点缺失: ${rel}`)
      writeFileSync(file, text.replace(anchor, `${anchor}\n    ${label}`))
    }
    const key = 'common.app.views.eventAction.p3w3ProbeLimit'
    writeFileSync(
      path.join(tmpWeb, 'src', 'p3w3_placeholder_probe.ts'),
      `export const runProbe = (t: (k: string, a?: Record<string, unknown>) => string) => t('${key}', ${argExpr})\n`,
    )

    const childEnv = { ...process.env }
    // 本测试本身跑在 node --test 子进程里；不清除 NODE_TEST_CONTEXT 会让内层 node --test 直接跳过文件。
    delete childEnv.NODE_TEST_CONTEXT
    delete childEnv.NODE_TEST_WORKER_ID
    const res = spawnSync(process.execPath, ['--test', 'tests/i18nPlaceholderArgs.spec.ts'], {
      cwd: tmpWeb,
      encoding: 'utf8',
      timeout: 120_000,
      env: childEnv,
    })
    return { status: res.status ?? -1, output: `${res.stdout}\n${res.stderr}` }
  } finally {
    rmSync(tmp, { recursive: true, force: true })
  }
}

test('正常对照：传齐 {limit} 实参的调用点通过词条插值守卫，空对象实参在运行时渲染为空缺', () => {
  const baseline = runGuardWithArgExpr('{ limit: 100 }')
  assert.equal(baseline.status, 0, `传齐占位符实参时不应报违规：\n${baseline.output.slice(-2000)}`)

  const prevLocale = i18n.global.locale.value
  try {
    i18n.global.locale.value = 'zh-CN'
    const rendered = i18n.global.t('common.app.views.audit.deepPageExceeded', {})
    assert.ok(!rendered.includes('1000'), '缺实参时 vue-i18n 不会替调用方补值')
  } finally {
    i18n.global.locale.value = prevLocale
  }
})

test('词条插值守卫必须拦截 t(key, {}) 空对象字面量漏传占位符', () => {
  const emptyArgs = runGuardWithArgExpr('{}')
  assert.notEqual(
    emptyArgs.status,
    0,
    `t('带 {limit} 占位符词条', {}) 被守卫完全跳过、判定通过；空对象字面量必须按空键集合报缺失。\n尾部输出：\n${emptyArgs.output.slice(-2000)}`,
  )
  assert.match(emptyArgs.output, /p3w3ProbeLimit/, `守卫失败原因应是该合成调用点占位符缺失，实际输出：\n${emptyArgs.output.slice(-2000)}`)
  assert.match(emptyArgs.output, /limit/)
})
