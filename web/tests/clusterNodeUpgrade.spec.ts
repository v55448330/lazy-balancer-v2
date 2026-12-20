import assert from 'node:assert/strict'
import test from 'node:test'
import { code, section } from './_helpers.ts'
import { clusterNodeUpgradeActivity, type ClusterNodeUpgradeActivity } from '../src/utils/clusterNodeUpgrade.ts'
import { clusterNodeUpgradeTone } from '../src/utils/statusTone.ts'

const panelPath = 'src/views/settings/cluster/ClusterMasterPanel.vue'
const pagePath = 'src/views/settings/ClusterSettings.vue'
const dialogPath = 'src/components/settings/UpgradeOptionsDialog.vue'
const apiPath = 'src/api/appUpgrade.ts'
const utilPath = 'src/utils/clusterNodeUpgrade.ts'

test('a reported upgrade status becomes one line in the node list only when there is something to say', () => {
  // 在途：排队与执行中都算，带上阶段与目标版本。
  assert.deepEqual(clusterNodeUpgradeActivity({ state: 'queued', stage: 'prepared', target_version: 'v2.5.0', updated_at: '2026-12-21T00:00:00Z' }),
    { kind: 'active', stage: 'prepared', targetVersion: 'v2.5.0', updatedAt: '2026-12-21T00:00:00Z', errorKey: '' })
  assert.equal(clusterNodeUpgradeActivity({ state: 'running', stage: 'pulling' })?.kind, 'active')
  // 未成功的终态：失败、已回滚、已取消——原因优先取持久化的 error_key。
  assert.deepEqual(clusterNodeUpgradeActivity({ state: 'failed', stage: 'failed', error_key: 'upgrade.healthGateFailed', target_version: 'v2.5.0' }),
    { kind: 'failed', stage: 'failed', targetVersion: 'v2.5.0', updatedAt: '', errorKey: 'upgrade.healthGateFailed' })
  assert.equal(clusterNodeUpgradeActivity({ state: 'rolled_back', stage: 'rolled_back' })?.kind, 'rolledBack')
  assert.equal(clusterNodeUpgradeActivity({ state: 'canceled' })?.kind, 'canceled')
  // 空闲与已完成：版本号本身已说明结果，不占标签；从未上报、字段缺失同理。
  for (const idle of [undefined, null, {}, { state: '' }, { state: 'idle' }, { state: 'completed', stage: 'completed', target_version: 'v2.5.0' }]) {
    assert.equal(clusterNodeUpgradeActivity(idle), null, JSON.stringify(idle))
  }
  // 语义色（statusTone 单源）：在途 = warning；失败 / 已回滚 = danger；已取消 = info；没有活动 = info。
  const activityOf = (state: string): ClusterNodeUpgradeActivity => clusterNodeUpgradeActivity({ state, stage: state }) ?? { kind: 'canceled', stage: '', targetVersion: '', updatedAt: '', errorKey: '' }
  assert.equal(clusterNodeUpgradeTone(activityOf('running')), 'warning')
  assert.equal(clusterNodeUpgradeTone(activityOf('failed')), 'danger')
  assert.equal(clusterNodeUpgradeTone(activityOf('rolled_back')), 'danger')
  assert.equal(clusterNodeUpgradeTone(activityOf('canceled')), 'info')
  assert.equal(clusterNodeUpgradeTone(null), 'info')
  // 判别自检：把「所有非空闲状态」都说成升级中，失败会被显示成仍在进行。
  const legacyAlwaysActive = (upgrade?: { state?: string }): string | null => (upgrade?.state && upgrade.state !== 'idle' ? 'active' : null)
  assert.equal(legacyAlwaysActive({ state: 'failed' }), 'active', 'discriminant: a failed upgrade must not be presented as still running')
  assert.equal(clusterNodeUpgradeActivity({ state: 'failed' })?.kind, 'failed')
})

test('the node list offers the upgrade entry and shows each node\'s app version with its upgrade activity (DS-UP-4)', () => {
  const panel = code(panelPath)
  const zh = code('src/locales/zh/views.ts')
  const en = code('src/locales/en/views.ts')

  // 节点列表只发事件：检查与启动都归页面（弹框宿主），面板不碰升级接口。
  assert.doesNotMatch(panel, /@\/api\/appUpgrade/, 'the list is a pure projection; the page hosts the dialog and the requests')
  const upgradeClick = "@click=\"$emit('upgrade', row as ClusterNodeWithSyncError)\""
  const upgradeButton = section(panel, upgradeClick, '</el-button>')
  assert.ok(upgradeButton.length > 0, 'the row action emits upgrade')
  const upgradeClickAt = panel.indexOf(upgradeClick)
  assert.ok(upgradeClickAt > 0, 'the row action emits upgrade')
  const head = panel.slice(Math.max(0, upgradeClickAt - 400), upgradeClickAt)
  const lastOpen = head.slice(head.lastIndexOf('<el-button'))
  assert.match(lastOpen, /v-if="!readOnly && row\.status === 'online'"/, 'only approved online nodes can be upgraded, and never in the read-only state')
  assert.match(lastOpen, /link type="primary" size="small"/, 'row actions are small link buttons (DS-TB-8)')
  assert.match(lastOpen, /:disabled="upgradeBusyId !== null"/, 'an in-flight row action disables the whole row like the other node actions')
  assert.match(upgradeButton, /t\('common\.app\.views\.cluster\.upgrade'\)/)
  // 操作列宽度按语言取内容预算：五个行内操作在英文下也不得折行或出省略号。
  assert.match(panel, /const operationColumnWidth = computed\(\(\) => locale\.value === 'en' \? 320 : 300\)/)
  assert.match(panel, /<el-table-column :label="t\('common\.app\.views\.cluster\.colActions'\)" :width="operationColumnWidth"/)

  // 应用版本列：上报的版本 + 有事可说时的状态标签（悬停给出目标版本、阶段或原因与时间）。
  const appVersionColumn = section(panel, "t('common.app.views.cluster.colAppVersion')", '</el-table-column>')
  assert.match(appVersionColumn, /min-width="210"/)
  assert.match(appVersionColumn, /health\?\.lb_version/, 'the reported app version is shown; the cluster config version stays in its own column')
  assert.match(appVersionColumn, /upgradeActivityOf\(row as ClusterNodeWithSyncError\)/)
  assert.match(appVersionColumn, /:tone="clusterNodeUpgradeTone\(upgradeActivityOf\(row as ClusterNodeWithSyncError\)\)"/, 'tone comes from the statusTone single source (DS-TG-3)')
  assert.match(appVersionColumn, /\{\{ upgradeActivityLabelOf\(row as ClusterNodeWithSyncError\) \}\}/)
  assert.match(appVersionColumn, /:show-after="200"/, 'tooltips share the single hover delay (DS-NT-5/6)')
  // 标签只按稳定标识映射；不读后端中文、不猜状态。
  assert.doesNotMatch(appVersionColumn, /升级中|Upgrading|升级失败|失败原因/)

  // 词条 zh/en 成对。
  const clusterBlock = (locale: string): string => section(locale, "'cluster': {", "\n  },")
  for (const key of ['colAppVersion', 'upgrade', 'upgradeActivity', 'upgradeActivityTip', 'upgradeCanceled', 'upgradeFailed', 'upgradeFailedTip', 'upgradeRolledBack']) {
    assert.match(clusterBlock(zh), new RegExp(`'${key}':\\s*'[^']+'`), `zh ${key}`)
    assert.match(clusterBlock(en), new RegExp(`'${key}':\\s*'[^']+'`), `en ${key}`)
  }
  assert.match(clusterBlock(zh), /'upgrade':\s*'升级版本'/)
  assert.match(clusterBlock(zh), /'colAppVersion':\s*'应用版本'/)
  assert.match(clusterBlock(zh), /'upgradeActivityTip':\s*'目标版本 \{version\} · \{stage\} · \{time\}'/)
  assert.match(clusterBlock(zh), /'upgradeFailedTip':\s*'升级到 \{version\} 未成功：\{reason\}'/)

  // 判别自检：去掉在线条件（离线节点也给升级）后，上面的在线条件断言必须失败。
  const offlineUpgradable = lastOpen.replace("row.status === 'online'", "true")
  assert.notEqual(offlineUpgradable, lastOpen, 'discriminant: dropping the online condition must be detectable')
  assert.doesNotMatch(offlineUpgradable, /v-if="!readOnly && row\.status === 'online'"/, 'discriminant: an upgrade entry offered to offline nodes must fail DS-UP-4')
})

test('the page hosts the shared upgrade dialog for a node and only sends channel and version (DS-UP-4)', () => {
  const page = code(pagePath)
  const dialog = code(dialogPath)
  const api = code(apiPath)
  const util = code(utilPath)

  // 接口：两条主节点端点；启动只报通道与版本，浏览器不传镜像、令牌或命令。
  assert.match(api, /export interface ClusterNodeUpgradeCheckResult extends AppUpgradeCheckResult \{\s+active: boolean\s+\}/)
  assert.match(api, /request\.post<APIResponse<ClusterNodeUpgradeCheckResult>>\(`\/cluster\/nodes\/\$\{nodeId\}\/app-upgrade\/check`, undefined, \{ silent: true \}\)/)
  assert.match(api, /request\.post<APIResponse<ClusterNodeUpgradeStartResult>>\(`\/cluster\/nodes\/\$\{nodeId\}\/app-upgrade`, \{ channel, version \}, \{ silent: true \}\)/)
  const nodeStart = section(api, 'export async function startClusterNodeUpgrade', '\n}\n')
  assert.doesNotMatch(nodeStart, /preflight_token|image_ref|image_digest|imageRef|signature/, 'the browser chooses a version; the signed manifest never travels from the browser')
  assert.match(api, /export interface ClusterNodeUpgradeStartResult \{\s+queued: boolean\s+target_version: string\s+id: string\s+status: AppUpgradeStatus\s+\}/)

  // 同一个弹框：页面只挂一份 UpgradeOptionsDialog，副标题点名节点；不为从节点另造弹框。
  assert.equal((page.match(/<UpgradeOptionsDialog\b/g) || []).length, 1, 'exactly one shared dialog host on the page')
  assert.doesNotMatch(page, /class="[^"]*node-upgrade-dialog|NodeUpgradeDialog/, 'no second dialog implementation for nodes')
  assert.match(dialog, /subject\?: string/, 'the shared dialog takes an optional subject (the node) for its subtitle')
  assert.match(dialog, /const headerSubtitle = computed\(\(\) => props\.subject \? `\$\{props\.subject\} · \$\{subtitle\}` : subtitle\)/)
  const host = section(page, '<UpgradeOptionsDialog', '/>')
  assert.match(host, /v-model="upgradeDialogVisible"/)
  assert.match(host, /:options="upgradeOptions"/)
  assert.match(host, /:subject="upgradeSubject"/)
  assert.match(host, /:active="upgradeActive"/)
  assert.match(host, /:starting="upgradeStarting"/)
  assert.match(host, /@start="startNodeUpgrade"/)

  // 调用链：行内操作 → openNodeUpgrade → checkClusterNodeUpgrade（各一处）；启动 → startClusterNodeUpgrade（一处，只带通道与版本）。
  assert.match(page, /import UpgradeOptionsDialog from '@\/components\/settings\/UpgradeOptionsDialog\.vue'/)
  assert.match(page, /import \{[^}]*\bcheckClusterNodeUpgrade\b[^}]*\bstartClusterNodeUpgrade\b[^}]*\} from '@\/api\/appUpgrade'/)
  assert.equal((page.match(/checkClusterNodeUpgrade\(/g) || []).length, 1)
  assert.equal((page.match(/startClusterNodeUpgrade\(/g) || []).length, 1)
  const open = section(page, 'const openNodeUpgrade = async', 'const startNodeUpgrade = async')
  assert.match(open, /upgradeActive\.value = result\.active/, 'the in-flight state reported for this node gates the start button')
  assert.match(page, /@upgrade="openNodeUpgrade"/, 'the list is wired to the handler')
  assert.match(open, /if \(isReadOnlyProp\.value \|\| upgradeBusyId\.value !== null\) return/, 'read-only state and a second click while one is running do nothing')
  const start = section(page, 'const startNodeUpgrade = async', '\n}\n')
  assert.match(start, /startClusterNodeUpgrade\(node\.id, option\.channel, option\.version\)/)
  assert.match(start, /!option\?\.preflight\?\.ready \|\| isReadOnlyProp\.value \|\| upgradeActive\.value/, 'the start is refused unless the option is ready, the page is writable and the node has no upgrade in flight')
  assert.match(start, /await fetchNodes\(\)/, 'the list refreshes after a successful handoff so the reported progress shows up')

  // 结论口径与节点自身升级一致：已是最新不按失败报；检查 / 启动失败走顶部动态提示，不在列表或弹框里报错。
  assert.match(open, /if \(key === 'upgrade\.noNewerVersion'\) \{[\s\S]*?mfaAwareSuccess\(t\('app\.settings\.appUpgrade\.upToDate'\)\)[\s\S]*?return/)
  assert.match(open, /toast\.error\(`\$\{t\('app\.settings\.appUpgrade\.preflightFailed'\)\}：\$\{upgradeMessage\(key\)\}`\)/)
  assert.match(start, /toast\.error\(`\$\{t\('app\.settings\.appUpgrade\.startFailed'\)\}：\$\{upgradeMessage\(appUpgradeErrorKey\(error\)\)\}`\)/)
  assert.doesNotMatch(page, /createVisibilityIntervals[\s\S]{0,200}app-upgrade/, 'the master starts no polling of its own; progress comes from the node report')
  assert.match(page, /apiMessageText\(\{ message_key: key \}, locale\.value === 'en' \? 'en' : 'zh-CN'\) \?\? appUpgradeStageLabel\(key, t, te\)/, 'cluster.* and upgrade.* stable keys both resolve to localized text')
  // 纯工具不依赖 Vue / i18n 单例：规格可直接加载。
  assert.doesNotMatch(util, new RegExp("from 'vue'|from '@/i18n"))

  // 判别自检：让浏览器自带镜像信息，或让页面绕开共享弹框，上面的断言必须失败。
  const browserPicksImage = api.replace('{ channel, version }', '{ channel, version, image_ref: option.imageRef }')
  assert.doesNotMatch(browserPicksImage, /app-upgrade`, \{ channel, version \}, \{ silent: true \}\)/, 'discriminant: browser-supplied image facts must fail DS-UP-4')
  const secondDialog = page.replace('<UpgradeOptionsDialog', '<NodeUpgradeDialog')
  assert.notEqual(secondDialog, page, 'discriminant: replacing the shared dialog must be detectable')
})
