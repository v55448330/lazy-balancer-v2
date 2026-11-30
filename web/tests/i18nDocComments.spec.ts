// 多语言架构注释守卫：后端双语已裁撤——后端目录只保留「键 + 中文母本」，英文
// 译文归前端词条（src/locales/apiMessages.en.json 等），生成器与生成物随新架
// 构输出。相关文件的注释不得再描述已删除的后端英文列/后端英文次选结构：
//   「zh 母本 + en 译文成对」「后端遗留英文（次选）」「后端英文列」等措辞会
//   误导下一个改词条的人按双语结构登记/改动（如给 catalog 手工补 en 列）。
//
// 只读扫描，不解析 Go：对目标文件原文逐行匹配禁用措辞（注释本身就是要看的
// 内容，不能用剥注释视图）。目标文件=后端目录两份 + 前端生成器 + 生成物
// （生成物随脚本重生成同步消失，不单独手改）。
//
// 运行：cd web && node --test tests/i18nDocComments.spec.ts

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { repoSource, source } from './_helpers.ts'

const TARGETS: Array<{ path: string; read: (p: string) => string }> = [
  { path: 'internal/i18n/catalog_gen.go', read: repoSource },
  { path: 'internal/i18n/catalog_manual.go', read: repoSource },
  { path: 'scripts/gen-api-messages.ts', read: source },
  { path: 'src/i18n/apiMessages.ts', read: source },
]

// 禁用措辞=描述「后端还带英文列/英文次选」的旧架构表述。现行口径的反例
//（「只有键 + 中文母本」「英文译文归前端」）不在表内，判别自检钉住不误伤。
const FORBIDDEN: Array<{ pattern: RegExp; why: string }> = [
  { pattern: /zh 母本\s*\+\s*en/, why: '「zh 母本 + en」描述后端英文列（已裁撤：后端只有中文母本）' },
  { pattern: /en 译文成对/, why: '「en 译文成对」描述后端成对英文译文（已裁撤：英文译文归前端）' },
  { pattern: /后端遗留英文/, why: '「后端遗留英文」描述后端英文兜底（已裁撤）' },
  { pattern: /英文次选/, why: '「英文次选」描述后端英文作为次选语言（已裁撤）' },
  { pattern: /后端英文(列|兜底|文案)/, why: '「后端英文列/兜底/文案」描述后端英文结构（已裁撤）' },
]

test('判别自检：禁用措辞有牙，且不误伤现行口径表述', () => {
  const matched = (line: string): string[] => FORBIDDEN.filter(({ pattern }) => pattern.test(line)).map(({ why }) => why)
  // 有牙：旧架构表述逐条命中。
  assert.ok(matched('目录：zh 母本 + en 译文成对；新增词条在此登记。').length >= 2)
  assert.ok(matched('/** 英文译文（前端词条优先，后端遗留英文次选；…）。 */').length >= 2)
  assert.ok(matched('// 后端英文列已随多语言架构裁撤。').length === 1)
  // 不误伤：现行口径表述零命中。
  assert.deepEqual(matched('后端目录（internal/i18n/catalog_*.go）只有「键 + 中文母本」'), [])
  assert.deepEqual(matched('一条后端消息词条：只有键与中文母本，英文译文归前端（src/locales/apiMessages.en.json）。'), [])
  assert.deepEqual(matched('/** 中文母本（后端 message 的兜底原文同源）。 */'), [])
})

test('多语言注释：目标文件不得再描述已删除的后端英文列/英文次选', () => {
  const violations: string[] = []
  for (const { path, read } of TARGETS) {
    const lines = read(path).split('\n')
    lines.forEach((line, i) => {
      for (const { pattern, why } of FORBIDDEN) {
        if (pattern.test(line)) violations.push(`${path}:${i + 1}: ${why}\n    ${line.trim()}`)
      }
    })
  }
  assert.deepEqual(
    violations,
    [],
    `注释仍在描述已删除的后端双语结构（后端目录=键 + 中文母本，英文译文归前端），共 ${violations.length} 处：\n${violations.join('\n')}`,
  )
})
