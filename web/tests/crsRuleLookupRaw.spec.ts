// 按规则 ID 看原文的端到端数据流钉测：后端 rule-index 下发的 raw 必须经 useCrsRuleIndex 索引缓存保留，
// 不能被 .map 字段挑选剥掉（2026-12-28 实拍发现：标题有、原文深色块为空，根因即此处漏带 raw）。
import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, registerModuleHooks, drainMicrotasks } from './_helpers.ts'
import { installStubHost, STUB_API } from './_stubs.ts'

registerModuleHooks({ '@/utils/api': STUB_API }, { resolveRelativeExtensionless: true })

// 例外原因：必须先用 registerModuleHooks 替换 @/utils/api 为 STUB_API，再装载依赖它的 useCrsRuleIndex；
// 静态 import 会在钩子注册前装载真实 api.ts（axios + DOM 依赖），node --test 下直接失败。
const { useCrsRuleIndex, issueCrsIndexSession } = await import('../src/composables/useCrsRuleIndex.ts') as {
  useCrsRuleIndex: () => {
    byId: { value: Map<string, { id: string; msg: string; file: string; raw?: string }> }
    ensureForDialog: (session: number) => Promise<void>
  }
  issueCrsIndexSession: () => number
}

test('按 ID 查原文：索引缓存保留后端 raw，byId 可取到完整 SecRule 原文（非空）', async () => {
  installStubHost()
  const rawText = 'SecRule REQUEST_URI "@contains /admin" \\\n    "id:942100,phase:1,block,msg:\'SQL Injection Attack Detected via libinjection\'"'
  const g = globalThis as unknown as { __get: (url: string, cfg?: unknown) => Promise<unknown> }
  g.__get = async (url: string) => {
    assert.equal(url, '/security/crs/rule-index')
    return { data: { version: 'v4.28.0', rules: [{ id: '942100', msg: 'SQL Injection Attack Detected via libinjection', file: 'REQUEST-942-SQLI.conf', category: 'ruleset.sqli', raw: rawText }] } }
  }
  const { byId, ensureForDialog } = useCrsRuleIndex()
  await ensureForDialog(issueCrsIndexSession())
  await drainMicrotasks()
  const entry = byId.value.get('942100')
  assert.ok(entry, 'byId 应含 942100')
  assert.equal(entry!.raw, rawText, '索引条目必须保留后端下发的 raw（被 .map 剥掉时此处为 undefined）')

  // 视图侧消费钉：lookedUpRule.raw 来自 entry.raw 并交给 SyntaxHighlight 渲染
  const view = code('src/views/security/SecurityRules.vue')
  assert.ok(view.includes('lookedUpRule.raw'), '视图 SyntaxHighlight 绑定 lookedUpRule.raw')
  assert.ok(view.includes('entry.raw'), 'lookedUpRule 赋值取自索引 entry.raw')
})
