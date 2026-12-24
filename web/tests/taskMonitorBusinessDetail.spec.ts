import test from 'node:test'
import assert from 'node:assert/strict'
import { code, repoCode, section } from './_helpers.ts'
import { i18n } from '../src/i18n/index.ts'

// 任务监控业务摘要钉测：专业版任务族的业务事实（规则包版本/最近上报/最近备份/
// 授权状态/最近统计）走独立结构化 business_detail（后端稳定键 + 参数，文案在
// 词条 zh/en）在详情弹框「业务摘要」项渲染。业务串不进状态镜像（执行态词表=
// running/idle/failed——词表归一会把业务串丢弃并记虚假装配告警），也不进状态列/
// 名称列（通用任务视图裁定：任务列表只呈现通用字段）。

const vue = code('src/views/settings/TaskMonitor.vue')
const svc = repoCode('internal/services/taskmonitor.go')
const wire = repoCode('internal/services/taskengine_wire_lazysoft.go')

test('后端 TaskInfo 下发结构化 business_detail（稳定键 + 参数，不进状态镜像）', () => {
  assert.match(svc, /type TaskBusinessDetail struct \{/, '业务摘要必须独立结构化（不得塞回 StatusMirror）')
  assert.match(svc, /BusinessDetail \*TaskBusinessDetail `json:"business_detail,omitempty"`/, 'TaskInfo 须携带 business_detail（omitempty）')
  assert.match(svc, /BusinessDetail: proTaskBusinessDetail\(m\.ID\)/, '聚合行须按任务族读取业务摘要')
})

test('专业版任务族不再挂业务文本 StatusFn（词表外业务串不得进状态镜像）', () => {
  // 命名形态守卫（*StatusText 域）：任何业务文本状态函数都不得再挂回 StatusFn
  // ——枚举名单会随函数删除而漏防新成员，形态匹配对新增业务文本函数同样红。
  assert.doesNotMatch(
    wire,
    /StatusFn:\s+\w*StatusText\b/,
    '业务文本 StatusFn 挂接必须移除——状态镜像=执行态词表（running/idle/failed）',
  )
})

test('详情弹框业务摘要项消费 business_detail（键化渲染，未知稳定码 fail-visible）', () => {
  assert.match(vue, /detail\.businessSummary/, '详情弹框须有业务摘要条目（detail.businessSummary）')
  assert.match(vue, /const taskBusinessDetailKeys: Record<string, true> = \{/, '稳定码词表须显式登记（未知码不渲染）')
  assert.match(vue, /const detailBusinessText = computed/, '详情弹框消费 computed 业务摘要文本')
  // 宿主行可携带并入子步骤的次要摘要（extra）：详情弹框按序逐行渲染（并入的原任务业务事实不丢）。
  const extraRendering = /extra\?: TaskBusinessDetail\[\]/
  assert.match(vue, extraRendering, 'TaskBusinessDetail 须声明次要摘要（extra）')
  assert.match(vue, /detailTask\.value\?\.business_detail\?\.extra/, '详情弹框须渲染次要摘要（extra）')
  assert.doesNotMatch('interface TaskBusinessDetail { key: string; args?: Record<string, string> }', extraRendering, '判别自检：旧的单摘要结构必须被这条断言拒绝')
  assert.match(vue, /business_detail 不是稳定码/, '未知稳定码 fail-visible（warn + 不渲染），不得回显原始键串')
})

test('后端 business.<后缀> 键值集合与前端稳定码白名单跨栈对表（漂移即红）', () => {
  // 后端只下发语言无关稳定键（T() 不参与，键不经 apimsg 登记）；键集合两侧
  // 必须相等：后端多出白名单外的键=前端不渲染（静默丢失业务事实），白名单
  // 多出后端不产的键=死词条。
  const emitted = [...svc.matchAll(/Key:\s*"business\.([A-Za-z]+)"/g)].map((match) => match[1])
  const whitelist = [...section(vue, 'const taskBusinessDetailKeys', '\n}').matchAll(/([A-Za-z]+): true/g)].map((match) => match[1])
  // 非空门（两侧同删/同空时 deepEqual 会空过——键集合必须真实存在才有对表意义）。
  assert.ok(whitelist.length >= 8, `前端稳定码白名单不得为空（实取 ${whitelist.length}）`)
  assert.ok(emitted.length >= 8, `后端下发的 business.<后缀> 键不得为空（实取 ${emitted.length}）`)
  assert.deepEqual([...new Set(emitted)].sort(), [...new Set(whitelist)].sort(), 'business_detail 键集合跨栈漂移')
})

test('业务摘要不进名称列与状态列（业务事实只进详情弹框）', () => {
  const taskColumn = section(vue, '<el-table-column :label="t(\'app.settings.taskMonitor.col.task\')"', '</el-table-column>')
  const statusColumn = section(vue, '<el-table-column :label="t(\'app.settings.taskMonitor.col.status\')"', '</el-table-column>')
  for (const [name, col] of [['名称列', taskColumn], ['状态列', statusColumn]] as const) {
    assert.doesNotMatch(col, /businessDetailText|business_detail/, `${name}不得渲染业务摘要（列表只呈现通用字段）`)
  }
})

test('业务摘要词条 zh/en 成对（键集一致 + 备份结果子键成对 + 无直角引号）', () => {
  const messages = i18n.global.messages.value as Record<string, Record<string, any>>
  const wantKeys = [
    'rulePackVersion', 'crowdTelemetryLastReport', 'cloudBackupLastRun', 'backupResult',
    'licenseUpdateExpired', 'licenseUpdateServiceUntil', 'licensePerpetual', 'licenseExpiresAt', 'ruleStatsLatest',
  ].sort()
  for (const loc of ['zh-CN', 'en'] as const) {
    const tm = ((messages[loc].app as Record<string, any>).settings as Record<string, any>).taskMonitor as Record<string, any>
    assert.deepEqual(Object.keys(tm.business).sort(), wantKeys, `${loc}: business 词条键集必须成对同位`)
    assert.deepEqual(Object.keys(tm.business.backupResult).sort(), ['failed', 'success'], `${loc}: 备份结果子键成对`)
    assert.deepEqual(Object.keys(tm.detail).includes('businessSummary'), true, `${loc}: detail.businessSummary 活键`)
    for (const value of Object.values(tm.business) as string[]) {
      assert.ok(!String(value).includes('「'), `${loc}: 词条不得使用直角引号「」`)
    }
  }
})
