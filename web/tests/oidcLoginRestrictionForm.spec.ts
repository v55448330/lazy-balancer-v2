// OIDC 登录限制表单契约（2026-12-25 用户裁定）：
//   裁定 A：未启用 OIDC 即清空表单与配置，只有启用才会保存配置；
//   裁定 B：OIDC 用户首次登录必须在主节点完成（从节点只做提示、不建会话）；
//   追加：新登录的 OIDC 用户建为待启用，由管理员启用并分配角色后方可登录。
//
// 交互落点：弹框顶部「启用」开关——关闭即清空并禁用全部字段；保存 = 启用并保存。
// 后端「禁用保存 = 整份清空」之后，旧的「暂停使用」按钮会静默删光配置，已撤销。
//
// 运行：cd web && node --test tests/oidcLoginRestrictionForm.spec.ts

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, openTags, repoCode, section } from './_helpers.ts'
import {
  OIDC_RESTRICTION_FIELDS,
  OIDC_RESTRICTION_KEYS,
  buildOidcLoginRestriction,
  typeOidcLoginRestriction,
} from '../src/utils/oidcLoginRestriction.ts'
import { tSafe } from '../src/i18n/tSafe.ts'

// 多个断言点共用：返回错误文案（合法时为 null），便于 match / equal。
const errorOf = (input: Record<string, string | boolean>): string | null => {
  const result = typeOidcLoginRestriction(input as never)
  return result.ok ? null : result.error
}

const page = (): string => code('src/views/settings/OIDCSettings.vue')
// section 只在非注释代码里找标记：锚用第 4 步徽标（真实节点），不用步骤上方的 HTML 注释。
const step4 = (): string => section(page(), '<div class="oidc-step-badge">4</div>', '</el-form>')

test('启用开关在弹框顶部；关闭时整表单禁用（字段不得各自为政）', () => {
  const form = openTags(page(), 'el-form')
  assert.equal(form.length, 1, '弹框只应有一个 el-form')
  assert.match(form[0], /:disabled="formFrozen \|\| !form\.enabled"/, 'el-form 必须按启用开关整体禁用')
  // 开关本身位于 el-form 之外（否则表单禁用时连开关也关不掉）
  const switchAt = page().indexOf('v-model="form.enabled"')
  const formAt = page().indexOf('<el-form ')
  assert.ok(switchAt > 0 && switchAt < formAt, '启用开关必须排在 el-form 之前（表单外），否则禁用态下无法再打开')
})

test('启用开关行与步骤卡片的字段左缘对齐（同一组尺寸变量，且变量挂在带 scope 属性的原生节点上）', () => {
  // 2026-12-25 实测：开关行在卡片之外，比卡片内的字段靠左 49px（边框 1 + 内边距 12 + 徽标 24 + 间距 12）。
  // 开关行用同一表达式内缩；改徽标 / 内边距时自动跟随。
  const style = section(page(), '<style scoped>', '</style>')
  assert.match(style, /\.oidc-body \{\s*--step-border: 1px;/, '尺寸变量必须定义在 .oidc-body 上')
  assert.match(style, /--step-inset: calc\(var\(--step-border\) \+ var\(--step-pad\) \+ var\(--step-badge\) \+ var\(--step-gap\)\)/, '内缩量必须由同一组变量算出')
  assert.match(style, /\.oidc-enable-row \{ padding-left: var\(--step-inset\); \}/)
  assert.match(style, /\.oidc-step \{[^}]*gap: var\(--step-gap\);[^}]*border: var\(--step-border\) solid[^}]*padding: var\(--step-pad\);/, '卡片必须消费同一组变量（否则两边会漂移）')
  assert.match(style, /\.oidc-step-badge \{[^}]*width: var\(--step-badge\); height: var\(--step-badge\);/)
  // 陷阱：el-dialog 的根节点 teleport 之后不带本组件的 scope 属性，scoped 样式里写 `.oidc-dialog { --x: … }`
  // 匹配不到任何节点，变量落空后所有消费它的卡片样式一起塌陷（实测：内边距 / 边框 / 间距归零、徽标缩成 6px）。
  // 变量只能挂在本模板的原生节点上，且该节点必须是开关行与全部卡片的祖先。
  assert.doesNotMatch(style, /\.oidc-dialog \{/, '不得把变量挂在 el-dialog 的 class 上（该节点无 scope 属性）')
  const template = section(page(), '<template>', '<script setup')
  const bodyOpen = template.indexOf('<div class="oidc-body">')
  const bodyClose = template.lastIndexOf('</div>\n\n    <el-alert v-if="lastTest"')
  assert.ok(bodyOpen > 0 && bodyClose > bodyOpen, '缺 .oidc-body 包裹')
  const wrapped = template.slice(bodyOpen, bodyClose)
  assert.ok(wrapped.includes('class="mb12 oidc-enable-row"') && wrapped.includes('<el-form :disabled="formFrozen || !form.enabled">'), '.oidc-body 必须同时包住启用开关行与整个 el-form')
})
test('「暂停使用」已撤销：局部 PUT { enabled: false } 会清空配置，不得再有入口', () => {
  const p = page()
  assert.doesNotMatch(p, /toggleEnabled/, 'toggleEnabled 已撤销')
  assert.doesNotMatch(p, /pauseBtn|pauseConfirm|pauseTitle|confirmPause/, '暂停按钮及其确认文案已撤销')
  assert.doesNotMatch(p, /request\.put\('\/settings\/oidc', \{ enabled: on \}\)/, '不得再有局部启用/暂停 PUT')
})

test('保存 = 启用并保存：载荷恒带 enabled:true 与全部登录限制键', () => {
  const save = section(page(), 'const save = async () => {', '\nconst ')
  assert.match(save, /enabled: true,/, '保存载荷必须启用（未启用 = 清空，不走保存）')
  // 七键的单源是 buildOidcLoginRestriction（展开进载荷）：SFC 里逐键手写会多出一份可漂移的清单。
  // 这里钉「展开调用」+「构造函数确实给出全部七键」。
  assert.match(save, /\.\.\.buildOidcLoginRestriction\(restriction\.value\)/, '载荷必须展开构造函数结果')
  const payload = buildOidcLoginRestriction(typed({ ...base, allowAllUsers: false, allowedGroups: 'ops' }))
  const expectedKeys = [...OIDC_RESTRICTION_FIELDS.map((field) => OIDC_RESTRICTION_KEYS[field]), 'allow_all_users']
  assert.deepEqual(Object.keys(payload).sort(), [...expectedKeys].sort(), '载荷键集合必须恰好是七个（不多不少）')
})

test('关闭启用开关后保存 = 清空配置：必须确认且写明后果', () => {
  const save = section(page(), 'const save = async () => {', '\nconst ')
  const clearing = section(save, 'if (!form.enabled) {', 'saving.value = true')
  assert.match(clearing, /await ElMessageBox\.confirm\(/)
  assert.match(clearing, /messages\.disableConfirm/)
  assert.ok(code('src/locales/zh/settings.ts').includes('将被清空'), '确认文案必须写明配置会被清空')
  // 停用是局部 PUT：只带 enabled，不得携带名单键——契约：缺省=不动、[]=清除。
  // 未启用的保存本身就会把配置整份清空（后端），这里多带任何键都是多余且易误删半份。
  assert.match(clearing, /request\.put\('\/settings\/oidc', \{ enabled: false \}\)/)
  assert.doesNotMatch(clearing, /allow|denied/i, '停用 PUT 不得携带登录限制键')
})

test('登录限制步骤：允许全体开关 + 六个名单字段全部接线', () => {
  const s4 = step4()
  assert.match(s4, /v-model="form\.allowAllUsers"/)
  // 六个名单字段由 v-for 按 OIDC_RESTRICTION_FIELDS 单源生成（逐字段手写会多一份可漂移清单）。
  assert.match(s4, /v-for="field in restrictionFields"/, '六个名单字段应由 v-for 单源生成')
  assert.match(s4, /v-model="form\[field\]"/)
  // 允许全体开启时名单字段隐藏（两者互斥，后端 400）；不是「禁用但可见」。
  // 外层用 <template v-if>：不产生多余 DOM 节点。
  assert.match(s4, /<template v-if="!form\.allowAllUsers">/, '允许全体时名单字段应隐藏')
  // restrictionFields 就是单源常量本身——不得另抄一份字段清单。
  assert.match(page(), /const restrictionFields = OIDC_RESTRICTION_FIELDS as readonly OidcRestrictionField\[\]/)
})

test('读取回填七个字段；解析/类型化单源 utils/oidcLoginRestriction', () => {
  const p = page()
  assert.match(p, /from '@\/utils\/oidcLoginRestriction'/)
  const load = section(p, 'const load = async', 'let probeInFlight')
  // 缺省视为允许全体：旧后端 / 存量配置没有该键，语义就是“全体”。
  assert.match(load, /form\.allowAllUsers = res\.data\.allow_all_users !== false/)
  assert.match(load, /form\.enabled = enabled\.value/, '开关必须回填真实启用态')
  // 六个名单字段按同一映射循环回填；映射单源 OIDC_RESTRICTION_KEYS（跨栈钉见文末）。
  assert.match(load, /for \(const field of restrictionFields\) form\[field\] = restrictionText\(res\.data\[OIDC_RESTRICTION_KEYS\[field\]\]\)/, '六个名单字段应按同一映射循环回填')
  for (const field of OIDC_RESTRICTION_FIELDS) {
    const key = OIDC_RESTRICTION_KEYS[field]
    assert.ok(code('src/views/settings/OIDCSettings.vue').includes(`${key}?: string[] | null`), `响应类型缺 ${key}`)
  }
})

test('本地先拦互斥与分隔符（后端同样 400，但保存门会先跑一次 discovery 探测）', () => {
  const save = section(page(), 'const save = async () => {', '\nconst ')
  const typedAt = save.indexOf('typeOidcLoginRestriction(')
  const probeAt = save.indexOf('await runProbe()')
  const buildAt = save.indexOf('...buildOidcLoginRestriction(restriction.value)')
  assert.ok(typedAt > 0 && probeAt > typedAt, '本地校验（类型化）必须早于探测——探测要打 IdP，非法输入不该先花那几秒')
  assert.ok(buildAt > probeAt, '载荷必须用已通过校验的类型化结果构造')
  assert.match(save, /if \(!restriction\.ok\) \{ const restrictionError = restriction\.error; toast\.warning\(restrictionError\); return \}/, '校验失败必须提示并中止保存')
})

// ── 纯函数行为 ────────────────────────────────────────────────
const base = { allowedEmails: '', allowedEmailDomains: '', allowedGroups: '', deniedEmails: '', deniedEmailDomains: '', deniedGroups: '' }
// 取类型化后的值：不合法直接抛出（带原文案），调用点不必对联合类型断言。
const typed = (input: Record<string, string | boolean>) => {
  const result = typeOidcLoginRestriction(input as never)
  if (!result.ok) throw new Error(`expected a valid restriction, got: ${result.error}`)
  return result.value
}

test('类型化：允许全体 + 任一名单 = 互斥错误', () => {
  for (const field of OIDC_RESTRICTION_FIELDS) {
    assert.match(errorOf({ ...base, allowAllUsers: true, [field]: 'a' }) ?? '', /不能与登录限制同时设置/, `${field} 与允许全体并存必须报错`)
  }
  assert.equal(errorOf({ ...base, allowAllUsers: true }), null)
})

test('类型化：不允许全体且六项全空 = 必须选一项', () => {
  assert.match(errorOf({ ...base, allowAllUsers: false }) ?? '', /请选择/)
  assert.equal(errorOf({ ...base, allowAllUsers: false, allowedGroups: 'ops' }), null)
})

test('类型化：拒绝组条目含分隔符（空格/分号）拒收并点名条目；逗号是分隔符', () => {
  assert.match(errorOf({ ...base, allowAllUsers: false, deniedGroups: 'Domain Admins' }) ?? '', /Domain Admins/)
  assert.equal(errorOf({ ...base, allowAllUsers: false, deniedGroups: 'x; y' }), null, '分号与逗号都是分隔符，切分后两条均合法')
  assert.equal(errorOf({ ...base, allowAllUsers: false, deniedGroups: 'a,b' }), null)
})

test('类型化：邮箱条目形态（本地部分@域），域条目不含 @', () => {
  assert.match(errorOf({ ...base, allowAllUsers: false, allowedEmails: 'not-an-email' }) ?? '', /not-an-email/)
  assert.equal(errorOf({ ...base, allowAllUsers: false, allowedEmails: 'a@b.io' }), null)
  assert.match(errorOf({ ...base, allowAllUsers: false, allowedEmailDomains: 'a@b.io' }) ?? '', /a@b\.io/)
  assert.equal(errorOf({ ...base, allowAllUsers: false, allowedEmailDomains: 'b.io' }), null)
})

test('类型化：邮箱去重不区分大小写并保留原大小写；域转小写', () => {
  const result = typed({ ...base, allowAllUsers: false, allowedEmails: 'A@b.io, a@b.io', allowedEmailDomains: 'E.IO e.io' })
  assert.deepEqual(result.allowedEmails, ['A@b.io'])
  assert.deepEqual(result.allowedEmailDomains, ['e.io'])
})

test('类型化：预算（101 条 / 单条 129 字符）本地先拦', () => {
  const many = Array.from({ length: 101 }, (_, i) => `g${i}`).join(',')
  assert.match(errorOf({ ...base, allowAllUsers: false, allowedGroups: many }) ?? '', /最多 100 条/)
  assert.equal(errorOf({ ...base, allowAllUsers: false, allowedGroups: many.split(',').slice(0, 100).join(',') }), null)
  assert.match(errorOf({ ...base, allowAllUsers: false, allowedGroups: 'x'.repeat(129) }) ?? '', /128/)
})

test('构造载荷：文本 → 数组，全部七键恒在（[]=清除）', () => {
  const result = typed({
    ...base, allowAllUsers: false, allowedEmails: 'a@b.io, c@d.io', allowedEmailDomains: 'E.io', allowedGroups: 'Platform Ops', deniedGroups: 'x; y',
  })
  assert.deepEqual(buildOidcLoginRestriction(result), {
    allow_all_users: false,
    allowed_emails: ['a@b.io', 'c@d.io'],
    allowed_email_domains: ['e.io'],
    allowed_groups: ['Platform Ops'],
    denied_emails: [],
    denied_email_domains: [],
    denied_groups: ['x', 'y'],
  })
})

test('词条：六个字段标签 ≤ 6 汉字、错误文案可直接渲染（无缺键占位）', () => {
  for (const field of OIDC_RESTRICTION_FIELDS) {
    const label = tSafe(`common.app.oidcLoginRestriction.label.${field}`)
    assert.ok(label && !label.includes('oidcLoginRestriction'), `缺词条 label.${field}`)
    assert.ok([...label].length <= 6, `标签 ${field}「${label}」超过 6 字`)
  }
  for (const key of ['allowAllRequired', 'allowAllWithRestriction', 'invalidDomain', 'invalidEmail', 'deniedGroupSeparator']) {
    const text = tSafe(`common.app.oidcLoginRestriction.${key}`)
    assert.ok(text && !text.includes('oidcLoginRestriction'), `缺词条 ${key}`)
  }
})

// ── 跨栈 ──────────────────────────────────────────────────────
test('跨栈：前端字段名与后端 json tag 同源', () => {
  const go = repoCode('internal/handlers/auth_oidc.go')
  for (const field of OIDC_RESTRICTION_FIELDS) {
    const key = OIDC_RESTRICTION_KEYS[field]
    assert.ok(go.includes(`json:"${key}"`) || go.includes(`json:"${key},omitempty"`), `后端缺 json tag ${key}`)
  }
  assert.ok(go.includes('json:"allow_all_users"'), '后端缺 json tag allow_all_users')
})

test('跨栈：后端「禁用保存 = 清空」与首登门用例在位（改一侧即另一侧的前提消失）', () => {
  const tests = ['internal/handlers/auth_oidc_login_restriction_test.go', 'internal/handlers/auth_oidc_test.go']
    .map((f) => repoCode(f)).join('\n')
  for (const name of [
    'TestOIDCSettingsUpdate_disablingClearsTheConfig',
    'TestOIDCSettingsUpdate_loginRestrictionValidation',
    'TestOIDCCallback_firstLoginCreatesDisabledUserWithoutSession',
    'TestOIDCCallback_slaveRejectsFirstLogin',
  ]) {
    assert.ok(tests.includes(`func ${name}(`), `后端缺用例 ${name}`)
  }
})
