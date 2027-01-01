// DS-SN-55 地域树选折叠、固定名单精简与分路径限流卡片式交互守卫（含判别自检）
import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code } from './_helpers.ts'
import { toGeoTreeModel, fromGeoTreeModel, collapseGeoTreeChecked } from '../src/utils/geoRegions.ts'

const DLG = 'src/views/security/scenarios/ScenarioSettingsDialog.vue'
const POL = 'src/views/security/SecurityPolicies.vue'

test('DS-SN-55 地域弹框宽度按内容比例收窄，固定名单无多余说明且词条同步清理', () => {
  const dlg = code(DLG)
  assert.ok(dlg.includes('width="fit-content"') && dlg.includes('scenario-dialog-region'), '弹框 width=fit-content 且地域场景挂紧凑宽度修饰类 scenario-dialog-region')
  assert.ok(dlg.includes('.scenario-dialog-region .scenario-settings-scroll { width: min(540px, 80vw); }'), '地域弹框内容容器收窄避免大片留白')

  const editor = code('src/views/security/scenarios/ScenarioIpListEditor.vue')
  assert.ok(!editor.includes('listEditor.note'), '固定名单编辑器不得再渲染 listEditor.note')
  for (const loc of ['zh', 'en']) {
    const src = code(`src/locales/${loc}/security.ts`)
    assert.ok(!src.includes('"listEditor": {\n        "note":'), `${loc} listEditor.note 词条已删除`)
    assert.ok(src.includes('"ruleTitle"') && src.includes('"entriesPrefixInvalid"') && src.includes('"entriesCodesInvalid"'), `${loc} 新词条齐套`)
  }
})

test('DS-SN-55 分路径限流卡片式：数字走短档令牌、方法按钮平铺、非法输入显式拦截不静默丢（含判别自检）', () => {
  const dlg = code(DLG)
  assert.ok(dlg.includes('class="scenario-rate-grid"'), '窗口/次数/状态码/动作为两列网格')
  assert.ok(dlg.includes('style="width: var(--form-control-w-long)"'), '路径前缀多选取长档令牌宽')
  assert.ok(dlg.includes(':max-collapse-tags="1"'), '状态码多选折叠标签单行不撑高卡片')
  assert.ok(dlg.includes('note.entriesPrefixInvalid') && dlg.includes('note.entriesCodesInvalid'), '非法前缀或状态码显式提示阻止保存')
  const entriesBlock = (src: string): string => src.slice(src.indexOf("else if (key === 'entries')"), src.indexOf("else if (key === 'login_paths')"))
  assert.ok(!entriesBlock(dlg).includes("item.startsWith('/')"), 'entries 保存时不得静默过滤掉非斜杠前缀用户输入')

  // 判别自检：若在 entries 序列化里恢复静默过滤写法，断言必须判失败
  const mutated = dlg.replace("else if (key === 'entries') {\n      params.entries", "else if (key === 'entries') {\n      const __f = draft.entries.filter((row) => row.path_prefixes.some((item) => item.startsWith('/')))\n      void __f;\n      params.entries")
  assert.ok(entriesBlock(mutated).includes("item.startsWith('/')"), '判别自检：entries 里恢复静默过滤时可被识别')
})

test('DS-SN-55 地域树选模型与后端 GeoIP 协议一致（海外哨兵、省名覆盖全省、取消子项差集）', () => {
  const tree = { provinces: ['广东', '海外'], cities: { 广东: ['广州', '深圳'] }, countries: ['Japan', 'United States'] }
  const model = toGeoTreeModel(['海外'], tree)
  assert.deepEqual(model, ['海外'], '海外回显只 1 个哨兵')
  assert.deepEqual(fromGeoTreeModel(model, tree), ['海外'], '海外存储仍为协议哨兵')
  assert.deepEqual(toGeoTreeModel(['广东'], tree), ['广东'], '省父级存省名，后端 geoipLocOperator 覆盖全部市')
  const checkedAfterUncheck = collapseGeoTreeChecked(['广东/广州'], tree)
  assert.deepEqual(checkedAfterUncheck, ['广东/广州'], '取消深圳后只剩广州，不存省名把深圳带回')
  for (const p of [code(DLG), code(POL)]) {
    assert.ok(p.includes('el-tree-select') && p.includes('collapseGeoTreeChecked'))
  }
})
