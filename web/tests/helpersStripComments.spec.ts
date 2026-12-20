// _helpers.stripComments 自测：注释剥离必须保留字符串与正则字面量——
// 正则里的 `//`/`/*` 被误当注释会吞掉其后的真实引用（死代码扫描假绿/假红）。
//
// 运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'

import { code, member, section, stripComments, webFiles, webRelative } from './_helpers.ts'

test('section：缺 start / 缺 end / 顺序倒置一律抛错（边界不得空转）', () => {
  assert.throws(() => section('abc', 'x', 'c'), /missing start marker/)
  assert.throws(() => section('abc', 'a', 'x'), /missing end marker/)
  // end 只出现在 start 之前：不得返回倒置切片，必须抛错
  assert.throws(() => section('ba', 'a', 'b'), /missing end marker/)
  assert.equal(section('abc', 'a', 'c'), 'ab')
})

// member() 的**基础形状**自测单源在本文件（helper 自己的 spec）；其它 spec 只钉
// 自己依赖的增量形态（如 threatGlobe 的顶层 `;` 声明与声明头注释配对），避免同一
// 判据在两个文件各写一遍后口径漂移。
test('member：缺 marker / 无函数体 / 括号不平衡一律抛错', () => {
  assert.throws(() => member('const a = 1\n', 'const b'), /missing member/)
  assert.throws(() => member('const a = 1\n', 'const a'), /member has no body/)
  // 花括号未闭合：若 helper 改成「容错返回剩余文本」，数百条文本钉会同时空转，
  // 必须硬失败。
  assert.throws(() => member('function f() {\n  if (x) {\n', 'function f'), /unbalanced braces/)
})

test('member：单表达式箭头体不得顺延到下一个成员（越界切片）', () => {
  const src = 'const h = () => ({ a: 1 })\nconst k = () => {\n  return 9\n}\n'
  // 切片若顺延到 const k，match 可被邻接成员满足（假绿）、doesNotMatch 假红
  assert.throws(() => member(src, 'const h = '), /member has no block body/)
  // 块体成员仍正常切到自身收尾
  const k = member(src, 'const k = ')
  assert.match(k, /return 9/)
  assert.doesNotMatch(k, /const h/, '切片不得回吞前一个成员')
})

// 多行返回类型：`): {\n … } => {` 里首个 `{\n` 是类型注解。若把它当函数体，切片在
// 类型块收尾处结束，函数体整段不进切片——后续所有 doesNotMatch 恒真。
test('member：多行返回类型不得被当函数体（切片必须进入真实块体）', () => {
  const src = [
    'const f = (',
    '  x: number,',
    '): {',
    '  a: number',
    '} => {',
    '  return x',
    '}',
    'const g = () => {',
    '  return 2',
    '}',
    '',
  ].join('\n')
  const slice = member(src, 'const f = ')
  assert.match(slice, /return x/, '切片必须进入真实函数体')
  assert.doesNotMatch(slice, /return 2/, '切片不得吞下下一个成员')
  assert.doesNotMatch(slice, /const g/, '切片不得越界到下一个成员')
})

test('member：参数表内多行对象类型与函数声明返回类型同样跳过', () => {
  const paramType = 'function f(opts: {\n  a: number\n}): string {\n  return String(opts.a)\n}\n'
  assert.match(member(paramType, 'function f('), /return String/)
  const returnType = 'function g(): {\n  a: number\n} {\n  return 1\n}\nfunction h() {\n  return 2\n}\n'
  const slice = member(returnType, 'function g(')
  assert.match(slice, /return 1/)
  assert.doesNotMatch(slice, /function h/, '返回类型块后的函数体才算收尾')
})

test('section/member：注释里的同名 marker 不得命中（切片落进注释=假绿）', () => {
  const src = [
    'const k = 1',
    '// 说明：const k2 与 const k9 的旧形态如下，return 语义无关',
    'const k2 = (): string => {',
    "  return 'k'",
    '}',
    '',
  ].join('\n')
  // 注释里出现 marker：跳过注释，切到真实声明
  const seg = section(src, 'const k2', 'return')
  assert.doesNotMatch(seg, /说明/, 'section 起点不得落在注释中段')
  assert.match(seg, /const k2 = /)
  const slice = member(src, 'const k2')
  assert.match(slice, /return 'k'/)
  assert.doesNotMatch(slice, /说明/)
  // 只存在于注释里的 marker：代码里没有 → 硬失败（不得切到注释中段）
  assert.throws(() => section(src, 'const k9', 'x'), /missing start marker/)
  // 文档钉（断言对象本就是注释）仍按字面命中
  assert.match(section(src, '// 说明：', 'const k2'), /return 语义无关/)
})

test('member：模板量 ${} 内嵌对象既不提前收尾也不越界', () => {
  const src = 'const f = () => {\n  const s = `a${ { b: 1 } }c`\n  return s\n}\nconst g = () => {\n  return 2\n}\n'
  const slice = member(src, 'const f = ')
  assert.match(slice, /return s/)
  assert.doesNotMatch(slice, /return 2/, '切片不得吞下下一个成员')
})

test('matchBrace：正则字面量里的花括号不参与配对（缺正则态会提前收尾/越界）', () => {
  // 正则里的 `}` 若按代码计，切片在正则中途收尾，后续断言全部空转。
  const src = 'const f = () => {\n  const re = /[}]/\n  return re\n}\nconst g = () => {\n  return 2\n}\n'
  const slice = member(src, 'const f = ')
  assert.match(slice, /return re/)
  assert.doesNotMatch(slice, /return 2/, '切片不得吞下下一个成员')
  // 箭头后的 `/` 是正则起点（`>` 不是表达式收尾）；正则里的 `{` 不得开新层。
  const arrow = 'const f = () => {\n  const ok = () => /{/.test(\'{\')\n  return ok\n}\nconst g = () => {\n  return 2\n}\n'
  const arrowSlice = member(arrow, 'const f = ')
  assert.match(arrowSlice, /return ok/)
  assert.doesNotMatch(arrowSlice, /return 2/)
})

test('matchBrace：除号/行注释/字符串收尾后的斜杠不得误入正则态', () => {
  // 除号后的 `//` 是行注释：误入正则态会把注释后的真实 `}` 吞掉（越界）。
  const div = 'const f = () => {\n  const r = total / count // }\n  return r\n}\nconst g = () => {\n  return 2\n}\n'
  const divSlice = member(div, 'const f = ')
  assert.match(divSlice, /return r/)
  assert.doesNotMatch(divSlice, /return 2/, '行注释里的 } 不得改变配对')
  // 字符串收尾后的 `/` 是除号；模板量收尾同理。
  const str = "const f = () => {\n  const r = 'x' / 2\n  const t = `y` / 3\n  return r + t\n}\nconst g = () => {\n  return 2\n}\n"
  const strSlice = member(str, 'const f = ')
  assert.match(strSlice, /return r \+ t/)
  assert.doesNotMatch(strSlice, /return 2/)
  // 正则收尾后的 `/` 是除号（正则不是表达式起点的合法前驱）。
  const re = 'const f = () => {\n  const r = /a/ / 2\n  return r\n}\nconst g = () => {\n  return 2\n}\n'
  const reSlice = member(re, 'const f = ')
  assert.match(reSlice, /return r/)
  assert.doesNotMatch(reSlice, /return 2/)
})

test('行注释与块注释被剥离，字符串字面量保留', () => {
  const src = "const a = 1 // trailing\n/* block */ const b = '// not comment'\nconst c = `/* tpl */`"
  const out = stripComments(src)
  assert.doesNotMatch(out, /trailing|block/)
  assert.match(out, /'\/\/ not comment'/)
  assert.match(out, /`\/\* tpl \*\/`/)
})

test('正则字面量内的注释记号不触发剥离', () => {
  // 关键：代码与正则同行——`//`/`/*` 被误当注释会吞掉同行后续真实引用
  const src = "const re = /\\/\\//; afterCall(re)\nconst re2 = /\\/\\*/g; secondCall(re2)"
  const out = stripComments(src)
  assert.match(out, /\/\\\/\\\/\/; afterCall\(re\)/, '正则后的同行代码不得被当行注释吞掉')
  assert.match(out, /g; secondCall\(re2\)/, '正则内的 /* 不得吞掉同行后续代码')
})

test('关键字后的斜杠按正则处理（return/typeof/case）', () => {
  const src = 'function f() { return /a\\/\\/b/.test(x) }\nf()'
  const out = stripComments(src)
  assert.match(out, /f\(\)\s*$/, 'return 后的正则不得截断后续代码')
})

test('除法语义不误判为正则（操作数为标识符/数字/闭括号）', () => {
  const src = 'const q = a / b\nconst r = x / 2 // note\nconst s = (1 + 2) / 3'
  const out = stripComments(src)
  assert.match(out, /a \/ b/)
  assert.match(out, /x \/ 2/)
  assert.doesNotMatch(out, /note/)
  assert.match(out, /\(1 \+ 2\) \/ 3/)
})

test('Vue 模板注释剥离', () => {
  const out = stripComments('<div><!-- hidden --><span>ok</span></div>')
  assert.doesNotMatch(out, /hidden/)
  assert.match(out, /<span>ok<\/span>/)
})

test('同行模板注释：闭合/自闭合标签之后的 <!-- --> 同样剥离', () => {
  // 斜杠启发式若把 `</div>`、`<br />` 里的 `/` 当成正则起点，该行余下文本会被
  // 吞成「正则」，同行注释永不剥离——注释里复述代码即假绿，注释文字被当代码
  // 即误红（`section()` 可从注释中段起切）。
  const src = [
    '<div>x</div><!-- hidden-a -->',
    '<br /> <!-- hidden-b -->',
    '<span>y</span> <!-- hidden-c -->',
  ].join('\n')
  const out = stripComments(src)
  assert.doesNotMatch(out, /hidden-[abc]/)
  assert.match(out, /<div>x<\/div>/, '闭合标签本身不得被当正则吞掉')
  assert.match(out, /<br \/>/, '自闭合标签本身必须保留')
  assert.match(out, /<span>y<\/span>/)
})

test('同行注释里的代码形态不得被当成代码：section 必须抛错', () => {
  const src = 'const a = 1\n<div /> <!-- const target = 2 -->\nconst b = 3\n'
  assert.throws(() => section(src, 'const target', 'const b'), /missing start marker/)
  assert.doesNotMatch(stripComments(src), /const target/)
})

test('URL scheme 不构成行注释（`: //` 形态）', () => {
  const src = '<code>lazy-balancer://docs/setup</code>\nconst after = 1'
  const out = stripComments(src)
  assert.match(out, /lazy-balancer:\/\/docs\/setup/, 'URL 必须原样保留')
  assert.match(out, /const after = 1/, 'URL 之后的内容不得被当作注释剥掉')
})

test('全量 .vue 剥注释后不残留 <!--（潜在形态转为机检）', () => {
  const files = webFiles('src', ['.vue'])
  assert.ok(files.length >= 40, `扫描面过小（${files.length} 个 .vue）——目录枚举失效`)
  const dirty = files.filter((file) => code(file).includes('<!--'))
  assert.deepEqual(dirty, [], '模板注释未被剥离：code() 视图会咽下注释里的代码形态（断言被注释满足=假绿）')
})

test('脚本存在性断言文件禁止裸 source()/repoSource() 回流', () => {
  // 这些 spec 的断言对象是「脚本/Go 里某段实现仍在」：注释化实现是最常见的
  // 临时停用手段，raw 视图下注释里的代码仍满足断言（假绿）。已全量改走
  // code()/repoCode()，此门禁止把裸导入加回来（新增文件按同一判别表处理：
  // 模板文案/注释钉用 raw，代码存在性用 code）。
  const locked = [
    'viewsWiringGuards.spec.ts',
    'rulesUi.spec.ts',
    'securityBulk.spec.ts',
    'securityPoliciesWiring.spec.ts',
    'authRole.spec.ts',
    // 断言对象全是脚本/Go 实现（无模板文案钉），已全量改走 code()/repoCode()。
    'ingestionHealth.spec.ts',
    'autobanStatus.spec.ts',
    'certJobStatus.spec.ts',
    'countUpTween.spec.ts',
    'importFailure.spec.ts',
    'importPreview.spec.ts',
  ]
  // 只钉「裸调用」这一形态：裸**导入**已由下方递归扫描（offenders，未见
  // allowedRaw 即失败）严格蕴含——`locked` 里没有一个文件登记在 allowedRaw，
  // 在这里再写一遍导入断言是同一结论的第二份实现，删掉不会放宽守卫。
  for (const name of locked) {
    const text = readFileSync(new URL(`./${name}`, import.meta.url), 'utf8')
    assert.doesNotMatch(text, /(^|[^A-Za-z_.])(?:source|repoSource)\(/m, `${name} 仍有裸取源调用`)
  }

  // 扫描面改为递归枚举 tests/ 下全部 spec（单层 glob 会让子目录里的新 spec
  // 整体漏出守卫），只放行「raw 用于模板文案/注释文档钉」的文件清单。新增
  // 裸 source/repoSource 使用必须在清单里显式登记并确认其断言对象是文案/注释。
  const specFiles = (readdirSync(new URL('./', import.meta.url), { recursive: true }) as string[])
    .map((name) => name.replace(/\\/g, '/'))
    .filter((name) => name.endsWith('.spec.ts'))
    .sort()
  assert.ok(specFiles.length > 80, `扫描面过小（tests 下仅 ${specFiles.length} 个 spec）——递归枚举失效`)
  const rawImport = /import \{[^}]*\b(?:source|repoSource)\b[^}]*\} from '\.\/_helpers\.ts'|import \* as [A-Za-z_$][\w$]* from '\.\/_helpers\.ts'/
  // 合成自检：判据必须能识别裸导入形态（含命名空间导入——`import * as x` 后
  // 仍可 `x.source(...)` 绕过本守卫）、且不误伤 code/repoCode 导入。
  assert.ok(rawImport.test("import { source } from './_helpers.ts'"), '判据抓不到裸 source 导入')
  assert.ok(rawImport.test("import { code, repoSource } from './_helpers.ts'"), '判据抓不到裸 repoSource 导入')
  assert.ok(rawImport.test("import * as rawHelpers from './_helpers.ts'"), '判据抓不到命名空间导入形态')
  assert.doesNotMatch("import { code, repoCode } from './_helpers.ts'", rawImport, '判据误伤剥注释视图导入')
  assert.doesNotMatch("import * as helpers from '../src/utils/hasOwn.ts'", rawImport, '判据误伤非 _helpers 的命名空间导入')
  const readSpec = (name: string): string => readFileSync(new URL(`./${name}`, import.meta.url), 'utf8')
  const allowedRaw = new Set([
    // 删除类守卫：语义是「符号不得再出现」，连注释/字符串残留也算审计残留，
    // 剥注释视图会放过这类残留。
    'aclAssociateSidesRemoved.spec.ts',
    // 全体断言为模板文案/文档注释钉（用例名标注「文档钉」）；代码存在性断言
    // 一律走 code()/repoCode()，注释掉实现必须能红。
    'frontendWiringContracts.spec.ts',
    // B4/B5 设计守卫：断言对象是**令牌声明/契约文本**（main.css 令牌区、
    // threat-screen-tokens.css 声明、StatusTag 模板形态），不是代码存在性；
    // 代码存在性断言在四个 spec 内一律走 code()。
    'dsColor.spec.ts',
    'dsTag.spec.ts',
    'dsChart.spec.ts',
    'dsWidgets.spec.ts',
    'infraWiring.spec.ts',
    'securityStagesPure.spec.ts',
    // 面板边界 marker 是 HTML 注释：先在 raw 上切片、再剥注释做代码断言。
    'panelUiWiring.spec.ts',
    // DS-UP-2：裸 source 只用于读 zh/en 词条文件（形态文案 zh/en 成对、
    // 「无法判定」只属于 unknown 态）；组件/API 的存在性断言一律走 code()。
    'appUpgradePanel.spec.ts',
    // 注释文案钉（断言对象是过时注释本身，剥注释后无法判定）。
    'viewStateContracts.spec.ts',
    // 注释文案钉（负钉排查改 raw）：断言对象是过时注释承诺本身
    //（「MFA 自身端点整体豁免」/「等待下次轮询同步」），剥注释后恒真。
    'mfaErrors.spec.ts',
    'ruleToggleRollback.spec.ts',
    // 注释文案钉：断言对象是过时注释本身，剥注释后无法判定（用例名标注文档钉）。
    'feCoreContracts.spec.ts',
    'settingsWiringContracts.spec.ts',
    // 省界文件头注释与真实资源计数一致性钉。
    'admin1Provinces.spec.ts',
    // 覆盖率门槛说明（scripts/test-all.sh 的注释）与 package.json 数值的
    // 双向对账：断言对象是说明文字，剥注释后无法判定漂移。
    'coverageThresholdSource.spec.ts',
    // 模板类型门守卫：断言对象是模板里的诊断屏蔽注释（vue-ignore / ts-expect-error
    // 指令），剥注释后这些屏蔽手段不可见（用例名标注「不得…绕过」）。
    'templateTypeGate.spec.ts',
    // 注释文案钉：断言 allow 空名单的 fail-closed 说明，剥注释后无法判定。
    'securityStagesModel.spec.ts',
    // 注释文案钉：自动封禁配置弹框「喂入门」注释口径（断言对象是注释本身，
    // 剥注释后无法判定）；其余代码存在性断言走 code()。
    'ccProtectionContracts.spec.ts',
    // API 文档钉：断言对象是 apidocs.go 的示例 JSON 与说明文字（raw 视图），
    // 后端代码存在性断言仍走 repoCode()。
    'auditLogTotalStale.spec.ts',
    // 设计令牌区 marker（ds-tokens:begin/end）是 CSS 注释：先在 raw 上切片，
    // 再对切片内的 --token 声明做值断言；剥注释后标记消失、令牌区无法定位。
    'dsTokens.spec.ts',
    // 注释文案钉：多语言架构头注释（后端目录「只有键 + 中文母本」、生成器
    // 「英文全部来自前端词条」）——断言对象是过时注释承诺本身，剥注释后无法判定。
    'i18nDocComments.spec.ts',
    // 页面骨架/卡片守卫用 Vue 官方编译器解析 SFC 模板 AST（页签/插槽/根元素是
    // 结构判定，行级 code() 文本无法表达）；main.css 的 .ds-card 基线走
    // cssDeclarations 读原始 CSS。断言对象是结构而非「某段代码仍存在」。
    'dsPageSkeleton.spec.ts',
    // B2/B3 设计契约值断言（令牌/几何/分页/空态槽/间距尺/焦点环）：对象是 CSS 声明
    // 与模板结构，不是「某段代码仍存在」，与 dsTokens/dsPageSkeleton 同族。
    'dsTable.spec.ts',
    'dsForm.spec.ts',
    'dsControls.spec.ts',
    'dsSpaceFocus.spec.ts',
  ])
  // 本文件自身含判据的合成样本字符串（非真实导入），排除自扫描。
  const offenders = specFiles.filter((name) => name !== 'helpersStripComments.spec.ts' && rawImport.test(readSpec(name)) && !allowedRaw.has(name))
  assert.deepEqual(offenders, [], '新增裸 source/repoSource 使用：断言对象是代码存在性时改 code()/repoCode()；确属文案/文档钉才登记进 allowedRaw')
  const deadEntries = [...allowedRaw].filter((name) => !rawImport.test(readSpec(name)))
  assert.deepEqual(deadEntries, [], 'allowedRaw 存在不再使用 raw 的文件——删除死条目')
})

// webFiles 的键口径：相对 `web/` 的路径。旧实现按 `rel.indexOf(dir)` 取**首次**
// 出现位置切路径——检出路径本身含同名段时（CI 上 /home/ci/src/app/web/src/…）
// 键会错位成 src/app/web/src/utils/x.ts，所有「键与硬编码路径比较」的守卫集体
// 假红；取不到前缀时静默返回绝对路径则是 fail-open。此处钉锚定与硬失败。
test('webFiles 键锚定 web/ 根：路径含同名段不错位，根外路径硬失败', () => {
  const root = fileURLToPath(new URL('../', import.meta.url))
  assert.ok(root.endsWith('/'), '测试前提：web 根路径以分隔符结尾')
  assert.equal(webRelative(`${root}src/utils/api.ts`), 'src/utils/api.ts')
  assert.equal(webRelative(`${root}tests/_helpers.ts`), 'tests/_helpers.ts')
  // 同名段重复出现时按完整相对路径返回（不按首个 `src` 抢位）
  assert.equal(webRelative(`${root}src/src/x.ts`), 'src/src/x.ts')
  // 根外路径不得 fail-open 成绝对路径
  assert.throws(() => webRelative('/etc/passwd'), /不在/, 'web/ 之外的路径必须硬失败')
  assert.throws(() => webRelative(`${root}../outside.ts`), /不在/, '向上越界同样硬失败')
  assert.throws(() => webRelative(root.slice(0, -1)), /不在/, '根目录本身不是文件键')
  // 真实产出必须全部落在扫描目录下（键口径漂移会让所有目录扫描守卫假红）
  const files = webFiles('src', ['.ts'])
  assert.ok(files.length > 50, `扫描面过小（${files.length}）`)
  assert.deepEqual(files.filter((file) => !file.startsWith('src/')), [], 'webFiles 键必须锚定 web/ 根')
})
