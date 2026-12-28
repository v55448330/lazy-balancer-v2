// 界面文案语言守卫：英文界面不得出现中文（2026-11-25 约定）。
//
// 边界（必读，改动前先看多语言标准第 0 节与设计规范 §25）：
//   界面文案 = 控件标签、占位符、提示、按钮、弹框标题/副标题、结果汇总标签与
//   告警原因、空态、表格列名、校验提示 —— 只允许经 `t()`/`tSafe()` 取词条，
//   源码里出现中文字面量即违规。
//   用户内容 = 通知模板正文（有独立的「正文语言」选项，保存入库的就是消息
//   正文）、规则名、用户名、证书域名、后端错误原文、审计历史 detail、用户
//   自定义拦截页正文 —— 这些必须在英文界面原样显示，不得翻译、键化或报违规。
//
// 判据读 AST（字符串字面量/模板串/正则），不读注释与 JSDoc——注释里写中文
// 说明是合规的。豁免只有三种形态，每条都必须带理由：
//   FILE_EXEMPTIONS     整份文件是「数据/协议值表」而非文案来源；
//   SYMBOL_EXEMPTIONS   某个常量是「用户内容/正文模板」的按语言预设；
//   TEMPLATE_EXEMPTIONS 模板里的协议枚举值（value="…"）与语言自称（中文/English）。
// 豁免条目带腐烂检查：条目若不再命中任何一处，测试失败（防止豁免长期漂移成
// 空壳）。
//
// 运行：cd web && npm test（本文件也可单独跑：node --test tests/noHardcodedCjk.spec.ts）

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import ts from 'typescript'

const HAN = /\p{Script=Han}/u

// ── 判定形态 ──────────────────────────────────────────────────────────────

/** 一处命中：位置 + 文本 + 分类。分类决定豁免（见 classifyLiteral）。 */
interface Hit {
  file: string
  line: number
  text: string
  cls: string
}

/** 豁免后仍被记录的命中（用于腐烂检查与报告计数）。 */
interface ExemptHit extends Hit { reason: string }

/**
 * 整份文件豁免：文件本身是数据表/协议值表，不是文案来源。
 * path 相对 web/。
 */
const FILE_EXEMPTIONS: ReadonlyArray<{ path: string; reason: string }> = [
  { path: 'src/utils/worldBorders.ts', reason: '省级行政区中文名 → 边界点集（地理数据表，作绘制查表，不渲染文案）' },
  { path: 'src/utils/chinaProvinces.ts', reason: '省级行政区中文名表（地理数据，作查表与级联取值）' },
  { path: 'src/utils/admin1Provinces.ts', reason: '国家中文名 → 一级行政区表（后端 ip2region 中文地名侧数据）' },
  { path: 'src/utils/threatShared.ts', reason: '地名归一/后缀表（解析后端 geo 中文字段：省/市/自治区…）' },
  { path: 'src/utils/threatGlobe.ts', reason: '中国定位常量与中文地名匹配（威胁大屏取景/聚合）' },
  { path: 'src/utils/auditActionTone.ts', reason: '审计动作库值（zh）→ 色调表；库值是协议值' },
  { path: 'src/utils/securityStages.ts', reason: '地址列表分类枚举（IP_LIST_CATEGORIES 原样上送后端）与库值比较' },
  { path: 'src/utils/triggeredFilter.ts', reason: '触发类型库值枚举（筛选参数原样上送后端）' },
  { path: 'src/utils/eventDefaultTemplates.ts', reason: '事件通知缺省模板的 zh 分支（模板正文=用户内容，按 lang 取）' },
  { path: 'src/utils/dailySamples.ts', reason: '日报预览样例值（模板正文示例内容，不是界面文案）' },
  { path: 'src/utils/mdPreview.ts', reason: '通知模板 markdown 版式与宽松解析（模板正文=内容；含 zh 版式词）' },
  { path: 'src/utils/mfaErrors.ts', reason: 'MFA 401 的后端文案白名单（message_key 缺失时的旧响应兜底，不是渲染文案）' },
]

/**
 * 符号级豁免：某个常量承载「用户内容/正文模板」的按语言预设，不是界面文案。
 * file 相对 web/，symbol 为最外层声明名。
 */
const SYMBOL_EXEMPTIONS: ReadonlyArray<{ file: string; symbol: string; reason: string }> = [
  {
    file: 'src/views/notifications/NotificationCenter.vue',
    symbol: 'TPL_LABELS',
    reason: '通知模板预设正文标签（zh/en 两套版式）：弹框内「正文语言」选择即消息语言，'
      + '保存入库的是正文本身；中文模板正文在英文面板下必须原样显示中文（用户内容，非界面文案）',
  },
  {
    file: 'src/views/notifications/ChannelCards.vue',
    symbol: 'bindParts',
    reason: '测试消息正文里的固定标记「绑定测试」高亮（内容侧解析，渲染的是消息本身）',
  },
  {
    file: 'src/utils/bulkApplyResult.ts',
    symbol: 'CADDY_APPLY_FAILED_MARKER',
    reason: '后端退化 200 的 zh message 兜底标记（message_key 缺失时才用，分类语义同 mfaErrors 白名单；不是渲染文案）',
  },
  {
    file: 'src/views/security/SecurityPolicies.vue',
    symbol: 'regionCascaderOptions',
    reason: '地域级联的提交值（value 用库值/中文地名与后端匹配，label 全部走词条）',
  },
  {
    file: 'src/utils/geoRegions.ts',
    symbol: 'OVERSEAS_PROTOCOL_VALUE',
    reason: '后端 GeoIP regions 协议哨兵值（勾选海外父节点提交的协议值，与策略页 regionCascaderOptions 同源），非界面文案',
  },
]

/**
 * 模板片段豁免：SFC 模板里出现中文但属协议值/语言自称的两类形态。
 * needle 必须在对应文件源码里真实出现（腐烂检查）。
 */
const TEMPLATE_EXEMPTIONS: ReadonlyArray<{ file: string; needle: string; reason: string }> = [
  { file: 'src/views/security/SecurityEvents.vue', needle: 'value="爬虫Bot"', reason: '触发类型协议枚举值（标签由 t() 渲染）' },
  { file: 'src/views/security/SecurityEvents.vue', needle: 'value="地域拦截"', reason: '触发类型协议枚举值' },
  { file: 'src/views/security/SecurityEvents.vue', needle: 'value="IP 访问控制"', reason: '触发类型协议枚举值' },
  { file: 'src/views/security/SecurityEvents.vue', needle: 'value="信任名单"', reason: '触发类型协议枚举值' },
  { file: 'src/views/security/SecurityEvents.vue', needle: 'value="请求体异常"', reason: '触发类型协议枚举值' },
  { file: 'src/views/security/SecurityEvents.vue', needle: 'value="WAF·自定义"', reason: '触发类型协议枚举值' },
  { file: 'src/views/security/SecurityEvents.vue', needle: 'value="CC 防护"', reason: '触发类型协议枚举值' },
  { file: 'src/views/security/SecurityPolicies.vue', needle: "form.ip_acl_mode === '绕过'", reason: 'ACL 模式协议值比较（库值）' },
  { file: 'src/components/LanguageSwitcher.vue', needle: "? '中' : 'EN'", reason: '语言自称（选项显示中文语言名，切换目标即中文）' },
  { file: 'src/components/LanguageSwitcher.vue', needle: '>中文</el-dropdown-item>', reason: '语言自称（中文语言名的本地显示）' },
  { file: 'src/views/notifications/NotificationCenter.vue', needle: 'value="zh">中文', reason: '语言自称（正文语言选项显示中文语言名）' },
]

// ── 扫描面 ────────────────────────────────────────────────────────────────

const webRootPath = fileURLToPath(new URL('../', import.meta.url))
const srcRoot = join(webRootPath, 'src')

/** 不进扫描面的路径：词条表（唯一中文母本存放处）与生成文件。 */
const excludedPath = (rel: string): boolean =>
  rel.startsWith('src/locales/')
  || rel === 'src/i18n/apiMessages.ts'
  || rel.endsWith('.d.ts')
  || rel.endsWith('.spec.ts')

const collectSourceFiles = (): string[] => {
  const files: string[] = []
  const walk = (dir: string): void => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const path = join(dir, entry.name)
      if (entry.isDirectory()) walk(path)
      else if (entry.name.endsWith('.ts') || entry.name.endsWith('.vue')) files.push(path)
    }
  }
  walk(srcRoot)
  return files
    .map((path) => path.slice(webRootPath.length))
    .filter((rel) => !excludedPath(rel))
    .sort()
}

const isFileExempt = (rel: string): string | undefined => FILE_EXEMPTIONS.find((e) => e.path === rel)?.reason

/**
 * 命中处所在的**最外层**声明名（符号级豁免用）：从内向外遍历，取最后命中的
 * 命名声明——`const bindParts = (s) => { const kw = '绑定测试' }` 的符号是
 * bindParts 而不是内层 kw（豁免按「这段代码属于哪个预设常量」判定）。
 */
const enclosingSymbol = (node: ts.Node): string => {
  let symbol = '<module>'
  for (let p: ts.Node | undefined = node; p; p = p.parent) {
    if (ts.isVariableDeclaration(p) || ts.isFunctionDeclaration(p) || ts.isClassDeclaration(p)
      || ts.isMethodDeclaration(p)) {
      const name = p.name as ts.Node | undefined
      if (name && ts.isIdentifier(name)) symbol = name.text
      else symbol = '<anonymous>'
    }
  }
  return symbol
}

/** 匹配「后端文案/库值」的调用名：这些位置的字符串是协议值，不是文案。 */
const COMPARE_CALLEES: Record<string, true> = {
  includes: true,
  startsWith: true,
  endsWith: true,
  indexOf: true,
  lastIndexOf: true,
  match: true,
  matchAll: true,
  test: true,
  search: true,
  split: true,
  localeCompare: true,
}

const EQUALITY_OPERATORS = new Set([
  ts.SyntaxKind.EqualsEqualsEqualsToken,
  ts.SyntaxKind.ExclamationEqualsEqualsToken,
  ts.SyntaxKind.EqualsEqualsToken,
  ts.SyntaxKind.ExclamationEqualsToken,
])

/**
 * 字面量分类。返回分类名：
 *   propKey  对象字面量的键（中文库值/查表键）——豁免
 *   compare  等值比较 / 匹配调用（includes 等）的操作数——豁免
 *   devlog   console.* 的实参（开发者日志，不出现在界面）——豁免
 *   regex    正则字面量（宽松解析器字符类）——豁免，但在报告里单列「解析」类
 *   其余（propValue / return / array / template-string / arg:… / copy）为界面文案
 */
const classifyLiteral = (node: ts.Node, sf: ts.SourceFile): string => {
  let subject: ts.Node = node
  if (ts.isTemplateHead(subject) || ts.isTemplateMiddle(subject) || ts.isTemplateTail(subject)
    || ts.isTemplateSpan(subject)) {
    subject = subject.parent
  }
  const isTemplate = ts.isTemplateExpression(subject)
  const parent = subject.parent
  if (!parent) return 'copy'
  if (!isTemplate && ts.isPropertyAssignment(parent)) {
    return parent.name === node ? 'propKey' : 'propValue'
  }
  if (ts.isBinaryExpression(parent) && EQUALITY_OPERATORS.has(parent.operatorToken.kind)) return 'compare'
  if (ts.isCaseClause(parent)) return 'compare'
  if (ts.isCallExpression(parent)) {
    const callee = parent.expression
    const calleeText = callee.getText(sf)
    if (calleeText.startsWith('console.')) return 'devlog'
    const name = ts.isPropertyAccessExpression(callee)
      ? callee.name.text
      : (ts.isIdentifier(callee) ? callee.text : '')
    if (COMPARE_CALLEES[name]) return 'compare'
    return `arg:${calleeText.replace(/\s+/g, '').slice(0, 40)}`
  }
  if (ts.isReturnStatement(parent)) return 'return'
  if (ts.isArrayLiteralExpression(parent)) return 'array'
  return 'copy'
}

/** 与豁免无关的分类：判定为界面文案的分类集合。 */
const isViolationClass = (cls: string): boolean =>
  cls !== 'propKey' && cls !== 'compare' && cls !== 'devlog' && cls !== 'regex'

interface FileScan {
  violations: Hit[]
  exempt: ExemptHit[]
  /** 正则字面量里的中文（解析本地化正文的遗留点，报告单列，不计违规）。 */
  regexHits: Hit[]
}

const pushHit = (
  out: Hit[],
  file: string,
  sf: ts.SourceFile,
  node: ts.Node,
  lineOffset: number,
  text: string,
  cls: string,
): void => {
  const pos = sf.getLineAndCharacterOfPosition(node.getStart(sf))
  out.push({ file, line: pos.line + 1 + lineOffset, text: text.replace(/\s+/g, ' ').slice(0, 120), cls })
}

/** 扫一段 TypeScript/JavaScript 源码（SFC 的 script 块或 .ts 文件）。 */
const scanScript = (
  out: Hit[],
  file: string,
  code: string,
  lineOffset: number,
): void => {
  const sf = ts.createSourceFile(file, code, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
  const visit = (node: ts.Node): void => {
    if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) {
      if (HAN.test(node.text)) pushHit(out, file, sf, node, lineOffset, node.text, classifyLiteral(node, sf))
    } else if (ts.isTemplateExpression(node)) {
      const parts: ts.Node[] = [node.head, ...node.templateSpans.map((span) => span.literal)]
      for (const part of parts) {
        const text = (part as ts.TemplateLiteralLikeNode).text
        if (HAN.test(text)) pushHit(out, file, sf, part, lineOffset, text, classifyLiteral(part, sf))
      }
    } else if (ts.isRegularExpressionLiteral(node)) {
      if (HAN.test(node.text)) pushHit(out, file, sf, node, lineOffset, node.text, 'regex')
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
}

/** SFC 块切分：取每个 `<script ...>…</script>` 的内容与起始行号。 */
const scriptBlocks = (sfc: string): { code: string; lineOffset: number }[] => {
  const blocks: { code: string; lineOffset: number }[] = []
  const re = /<script[^>]*>/g
  let m: RegExpExecArray | null
  while ((m = re.exec(sfc)) !== null) {
    const start = m.index + m[0].length
    const end = sfc.indexOf('</script>', start)
    if (end < 0) break
    blocks.push({ code: sfc.slice(start, end), lineOffset: sfc.slice(0, start).split('\n').length - 1 })
    re.lastIndex = end
  }
  return blocks
}

/** SFC 模板区：内容与起始行号（顶层 <template>…</template>，Vue 约定首尾各一）。 */
const templateRegion = (sfc: string): { body: string; lineOffset: number } | null => {
  const open = /<template(\s[^>]*)?>/.exec(sfc)
  if (!open) return null
  const start = open.index + open[0].length
  // 顶层闭合标签取最后一次出现（内层 <template v-if> 不计）。
  const end = sfc.lastIndexOf('</template>')
  if (end < start) return null
  return { body: sfc.slice(start, end), lineOffset: sfc.slice(0, start).split('\n').length - 1 }
}

const templateExemptionFor = (file: string, line: string): string | undefined => {
  for (const ex of TEMPLATE_EXEMPTIONS) {
    if (ex.file === file && line.includes(ex.needle)) return ex.reason
  }
  return undefined
}

/** 扫模板区：剥 HTML 注释后，按行找汉字；命中行若被模板豁免条目覆盖则豁免。 */
const scanTemplate = (out: Hit[], exempt: ExemptHit[], file: string, sfc: string): void => {
  const region = templateRegion(sfc)
  if (!region) return
  const stripped = region.body.replace(/<!--[\s\S]*?-->/g, (comment) => comment.replace(/[^\n]/g, ' '))
  const lines = stripped.split('\n')
  lines.forEach((line, index) => {
    if (!HAN.test(line)) return
    const lineNo = index + 1 + region.lineOffset
    const hit: Hit = { file, line: lineNo, text: line.trim().slice(0, 120), cls: 'template' }
    const reason = templateExemptionFor(file, line)
    if (reason) exempt.push({ ...hit, reason: `模板豁免：${reason}` })
    else out.push(hit)
  })
}

/** 扫一份源文件（.ts 整份 / .vue 的 script 块 + 模板区）。 */
const scanSource = (rel: string, text: string): FileScan => {
  const violations: Hit[] = []
  const exempt: ExemptHit[] = []
  const regexHits: Hit[] = []
  const sink: Hit[] = []
  if (rel.endsWith('.vue')) {
    for (const block of scriptBlocks(text)) scanScript(sink, rel, block.code, block.lineOffset)
    scanTemplate(violations, exempt, rel, text)
  } else {
    scanScript(sink, rel, text, 0)
  }
  const fileReason = isFileExempt(rel)
  for (const hit of sink) {
    if (hit.cls === 'regex') { regexHits.push(hit); continue }
    if (!isViolationClass(hit.cls)) { exempt.push({ ...hit, reason: `分类豁免：${hit.cls}` }); continue }
    if (fileReason) { exempt.push({ ...hit, reason: `整文件豁免：${fileReason}` }); continue }
    // 符号级豁免：命中处所在最外层声明名。
    const symbolReason = symbolExemptionFor(rel, text, hit)
    if (symbolReason) { exempt.push({ ...hit, reason: `符号豁免：${symbolReason}` }); continue }
    violations.push(hit)
  }
  return { violations, exempt, regexHits }
}

/**
 * 符号级豁免判定：用一次 AST 定位该行命中的最外层声明名。
 * 为避免重复解析，按文件缓存「行号 → 最外层声明名」。
 */
const symbolByLineCache = new Map<string, Map<number, string>>()

const symbolsByLine = (rel: string, text: string): Map<number, string> => {
  const cached = symbolByLineCache.get(rel)
  if (cached) return cached
  const map = new Map<number, string>()
  const record = (code: string, lineOffset: number): void => {
    const sf = ts.createSourceFile(rel, code, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
    const visit = (node: ts.Node): void => {
      if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)
        || ts.isTemplateExpression(node) || ts.isRegularExpressionLiteral(node)) {
        const start = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1 + lineOffset
        const end = sf.getLineAndCharacterOfPosition(node.getEnd()).line + 1 + lineOffset
        const symbol = enclosingSymbol(node)
        for (let line = start; line <= end; line++) map.set(line, symbol)
      }
      ts.forEachChild(node, visit)
    }
    visit(sf)
  }
  if (rel.endsWith('.vue')) {
    for (const block of scriptBlocks(text)) record(block.code, block.lineOffset)
  } else {
    record(text, 0)
  }
  symbolByLineCache.set(rel, map)
  return map
}

const symbolExemptionFor = (rel: string, text: string, hit: Hit): string | undefined => {
  const candidates = SYMBOL_EXEMPTIONS.filter((e) => e.file === rel)
  if (candidates.length === 0) return undefined
  const symbol = symbolsByLine(rel, text).get(hit.line)
  if (!symbol) return undefined
  return candidates.find((e) => e.symbol === symbol)?.reason
}

// ── 守卫 ──────────────────────────────────────────────────────────────────

const scanAll = (): { files: string[]; violations: Hit[]; exempt: ExemptHit[]; regexHits: Hit[] } => {
  const files = collectSourceFiles()
  const violations: Hit[] = []
  const exempt: ExemptHit[] = []
  const regexHits: Hit[] = []
  for (const rel of files) {
    const result = scanSource(rel, readFileSync(join(webRootPath, rel), 'utf8'))
    violations.push(...result.violations)
    exempt.push(...result.exempt)
    regexHits.push(...result.regexHits)
  }
  return { files, violations, exempt, regexHits }
}

test('英文界面源码不得硬编码中文（界面文案只走词条）', () => {
  const scan = scanAll()
  // 排查辅助：CJK_GUARD_DUMP=1 时把按文件聚合的豁免清单打到 stdout（分批修复时
  // 用来确认某文件还剩多少处待处理）。
  if (process.env.CJK_GUARD_DUMP === '1') {
    const byFile = new Map<string, number>()
    for (const hit of scan.exempt) byFile.set(hit.file, (byFile.get(hit.file) ?? 0) + 1)
    const regexByFile = new Map<string, number>()
    for (const hit of scan.regexHits) regexByFile.set(hit.file, (regexByFile.get(hit.file) ?? 0) + 1)
    console.log(`[cjk-guard] files=${scan.files.length} violations=${scan.violations.length} exempt=${scan.exempt.length} regex=${scan.regexHits.length}`)
    for (const [file, count] of [...byFile.entries()].sort((a, b) => b[1] - a[1])) {
      console.log(`[cjk-guard] exempt ${count}\t${file}\tregex=${regexByFile.get(file) ?? 0}`)
    }
  }
  const { files, violations } = scan
  // 扫描面下限：目录结构变化会让守卫空转。
  assert.ok(files.length > 200, `只扫到 ${files.length} 个源文件——扫描面异常`)

  const byFile = new Map<string, Hit[]>()
  for (const hit of violations) {
    const list = byFile.get(hit.file) ?? []
    list.push(hit)
    byFile.set(hit.file, list)
  }
  const lines = [...byFile.entries()]
    .sort((a, b) => b[1].length - a[1].length)
    .flatMap(([file, hits]) => [
      `${file}（${hits.length}）`,
      ...hits.map((h) => `  ${h.file}:${h.line}: [${h.cls}] ${h.text}`),
    ])
  const exemptSummary = new Map<string, number>()
  for (const hit of scan.exempt) {
    const key = hit.reason.slice(0, hit.reason.indexOf('：')) || hit.reason
    exemptSummary.set(key, (exemptSummary.get(key) ?? 0) + 1)
  }
  assert.deepEqual(
    lines,
    [],
    `源码里有 ${violations.length} 处中文字面量属于界面文案（英文界面会露中文）：\n${lines.join('\n')}\n`
    + '修法：改为 t()/tSafe() 词条；若是用户内容/协议值，按理由加入本文件对应的豁免表。\n'
    + `另有 ${scan.regexHits.length} 处正则字面量含中文（解析后端本地化正文的遗留点，报告单列）；`
    + `${scan.exempt.length + scan.regexHits.length + violations.length} 处汉字字面量已按理由豁免：${[...exemptSummary.entries()].map(([k, n]) => `${k}×${n}`).join('、')}`,
  )
})

test('豁免条目不得腐烂：整文件豁免的文件存在，符号与模板片段仍命中', () => {
  const { exempt } = scanAll()
  const exemptFiles = new Set(exempt.map((h) => h.file))
  const missingFiles = FILE_EXEMPTIONS
    .filter((e) => !exemptFiles.has(e.path))
    .map((e) => e.path)
  assert.deepEqual(missingFiles, [], '整文件豁免已不再命中任何中文（文件改名或已清理）——删除该条目')

  for (const entry of SYMBOL_EXEMPTIONS) {
    const hit = exempt.some((h) => h.file === entry.file && h.reason === `符号豁免：${entry.reason}`)
    assert.ok(hit, `符号豁免 ${entry.file}#${entry.symbol} 不再命中任何中文——删除该条目`)
  }
  for (const entry of TEMPLATE_EXEMPTIONS) {
    const text = readFileSync(join(webRootPath, entry.file), 'utf8')
    assert.ok(text.includes(entry.needle), `模板豁免片段「${entry.needle}」在 ${entry.file} 已不存在——删除该条目`)
  }
})

test('判别自检：字面量违规被识别，注释/键名/协议比较/日志不误报', () => {
  const tsSource = [
    "const label = '保存'",                                   // 违规：文案字面量
    "const tip = `共 ${n} 条`",                               // 违规：正文拼接
    "const MAP: Record<string, string> = { '失败': 'failed' }", // 豁免：对象键（库值）
    "if (msg === '已过期') { }",                              // 豁免：等值比较
    "if (msg.includes('失败')) { }",                          // 豁免：匹配调用
    "console.warn('中文日志')",                                // 豁免：开发者日志
    "const re = /（过期时间）/u",                              // 豁免：正则（报告单列）
    '// 注释里的中文不算',
    '/* 块注释中文也不算 */',
    '/** JSDoc 中文 */',
  ].join('\n')
  const scan = scanSource('src/synthetic.ts', tsSource)
  assert.deepEqual(scan.violations.map((h) => `${h.line}:${h.cls}`), ['1:copy', '2:copy', '2:copy'])
  assert.equal(scan.violations[0]?.text, '保存')
  assert.equal(scan.regexHits.length, 1, '正则字面量单列，不计违规')
  assert.deepEqual(
    scan.exempt.map((h) => h.cls),
    ['propKey', 'compare', 'compare', 'devlog'],
    '对象键/等值比较/匹配调用/开发者日志四类必须走分类豁免，不进违规',
  )

  const vueSource = [
    '<template>',
    '  <!-- 模板注释中文不算 -->',
    '  <el-button>保存</el-button>',
    '  <el-option :label="t(\'a.b\')" value="爬虫Bot" />',
    '  <span>{{ mode === \'绕过\' ? t(\'a.c\') : \'\' }}</span>',
    '</template>',
    '<script setup lang="ts">',
    'const x = \'提示\'',
    '</script>',
  ].join('\n')
  const vueScan = scanSource('src/synthetic.vue', vueSource)
  const texts = vueScan.violations.map((h) => h.text)
  assert.ok(texts.some((t) => t.includes('保存')), '模板正文里的中文必须判违规')
  assert.ok(texts.some((t) => t === '提示'), 'SFC script 里的中文字面量必须判违规')
  assert.ok(!texts.some((t) => t.includes('注释')), '注释不得判违规')
})
