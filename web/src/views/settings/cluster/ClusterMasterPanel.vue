<template>
  <SectionCard v-if="settingsOnly" class="controls-card" :title="status.node_mode === 'slave' ? t('common.app.views.cluster.syncSettingsSlaveTitle') : t('common.app.views.cluster.syncSettingsMasterTitle')">
    <template #icon><el-icon><Setting /></el-icon></template>
    <template #actions>
      <!-- 到版本上限：入口禁用，悬停说明原因（移除从节点后恢复） -->
      <el-tooltip :disabled="!slaveLimitReached" :content="t('common.app.views.cluster.slaveLimitReachedTip', { limit: slaveLimit ?? 0 })" placement="top" :show-after="200">
        <span class="token-btn-wrap">
          <el-button type="primary" size="small" :loading="tokenLoading" :disabled="readOnly || slaveLimitReached" @click="$emit('generate-token')">{{ t('common.app.views.cluster.generateToken') }}</el-button>
        </span>
      </el-tooltip>
    </template>
    <el-form label-position="left" label-width="auto" class="settings-form settings-grid settings-grid--notes" :disabled="readOnly">
      <el-form-item v-for="item in syncSwitchItems" :key="item.key" :label="item.label">
        <el-switch
          :model-value="item.locked ? true : status[item.key]"
          :disabled="readOnly || item.locked === true"
          :loading="settingsLoading"
          @change="(v: string | number | boolean) => handleSwitchChange(item.key, v)"
        />
        <!-- 说明与帮助图标直接挂在内容区（flex 容器）：单句放得下就与开关同行，放不下才
             下置。旧写法把两者包进行内 span（非 flex 容器）→ FormNote 一律判为下置，帮助
             图标再被挤到第三行（2026-11-30 用户实测「明明有宽度仍然换行」）。帮助图标
             紧跟开关、说明在其后：FormNote 以「前一个非说明兄弟」为控件测可用宽度。 -->
        <FieldHelpIcon :content="syncSwitchFreezeHint" />
        <FormNote :text="item.tip" />
      </el-form-item>
    </el-form>
  </SectionCard>

  <SectionCard v-if="!settingsOnly" class="settings-" :title="t('common.app.views.cluster.nodeList')">
    <template #icon><el-icon><List /></el-icon></template>
    <template #actions>
      <span class="card-tip">{{ t('common.app.views.cluster.autoRefreshTip') }}</span>
    </template>

    <!-- el-table 的 data 只接受可变数组；这里只读投影（组件不会写回），断言仅抹平 readonly 修饰 -->
      <el-table class="ds-table" :data="nodes as ClusterNodeWithSyncError[]" row-key="id" v-loading="loading" stripe>
      <el-table-column prop="name" :label="t('common.app.views.cluster.colName')" min-width="90" show-overflow-tooltip />
      <el-table-column :label="t('common.app.views.cluster.colAddress')" min-width="130" show-overflow-tooltip>
        <template #default="{ row }"><span class="mono-value">{{ row.ip_address }}:{{ row.port }}</span></template>
      </el-table-column>
      <!-- 状态列 96：内容区 64px，放得下「离线」标签（42px）且不出省略号（2026-12-19 用户反馈：
           70px 时内容区只有 38px，标签被裁出省略号）。离线时长行只在算出时长时显示——刚批准、
           还没有任何上报的节点 last_seen 为空，此前会剩一个孤零零的「离线」和标签重复。 -->
      <el-table-column :label="t('common.app.views.cluster.colStatus')" width="96" class-name="node-status-col">
        <template #default="{ row }">
          <el-tooltip :show-after="200" v-if="versionIncompatibilityError(row as ClusterNodeWithSyncError)" :content="versionIncompatibilityError(row as ClusterNodeWithSyncError)" placement="top">
            <StatusTag tone="danger">{{ t('common.app.views.cluster.versionIncompatible') }}</StatusTag>
          </el-tooltip>
          <!-- 状态 hover 展示从节点四个规则库版本（跟随主节点同步，名称与
               规则库列表严格一致；缺失显示「—」） -->
          <el-tooltip :show-after="200" v-else-if="nodeLibraryVersions(row as ClusterNodeWithSyncError)" placement="top">
            <template #content>
              <div v-for="item in nodeLibraryVersions(row as ClusterNodeWithSyncError)" :key="item.label">{{ item.label }}：{{ item.version }}</div>
            </template>
            <StatusTag :tone="clusterNodeTone(row.status)">{{ statusLabel(row.status) }}</StatusTag>
          </el-tooltip>
          <StatusTag v-else :tone="clusterNodeTone(row.status)">{{ statusLabel(row.status) }}</StatusTag>
          <div v-if="row.status === 'offline' && offlineDuration(row.last_seen)" class="offline-duration">{{ t('common.app.views.cluster.offlineFor', { duration: offlineDuration(row.last_seen) }) }}</div>
        </template>
      </el-table-column>
      <el-table-column :label="t('common.app.views.cluster.colConfigVersion')" min-width="110">
        <template #default="{ row }">
          <el-popover v-if="row.section_sync?.length" placement="top" trigger="hover" :width="460" :show-after="150" :popper-options="popperViewportSafe">
            <template #reference>
              <div class="version-cell">
                <span class="version-nums">{{ row.reported_version }}<template v-if="row.reported_version < row.current_version"> → {{ row.current_version }}</template></span>
                <!-- UI(用户裁定):合并状态标签消除换行——分区滞后优先
                     (节级哈希不一致蕴含版本待同步,hover 明细见 popover 分区列表);
                     两者同现时不再双标签叠行,单标签+数字紧凑呈现。 -->
                <StatusTag v-if="laggingSectionCount(row as ClusterNodeWithSyncError) > 0" tone="warning">{{ t('common.app.views.cluster.sectionLagging', { count: laggingSectionCount(row as ClusterNodeWithSyncError) }) }}</StatusTag>
                <StatusTag v-else-if="row.reported_version < row.current_version" tone="warning">{{ t('common.app.views.cluster.pendingSync') }}</StatusTag>
                <StatusTag v-else-if="row.reported_version === row.current_version" tone="success">{{ t('common.app.views.cluster.synced') }}</StatusTag>
                <!-- reported>current 罕见形态(主版本回退)——不误显已同步-->
                <StatusTag v-else tone="info">{{ t('common.app.views.cluster.versionAbnormal') }}</StatusTag>
              </div>
            </template>
            <div class="section-sync-panel">
              <div class="popover-title">{{ t('common.app.views.cluster.sectionSyncTitle') }}</div>
              <div v-for="section in row.section_sync" :key="section.section" class="section-sync-row">
                <div class="section-sync-head">
                  <span class="section-sync-label">{{ section.label }}</span>
                  <StatusTag v-if="!section.synced" tone="warning">{{ t('common.app.views.cluster.lagging') }}</StatusTag>
                  <StatusTag v-else tone="success">{{ t('common.app.views.cluster.synced') }}</StatusTag>
                </div>
                <!-- 全量哈希(2026-09-19 用户裁定):宽度有富裕,完整展示便于
                     与对端 DB/节点比对取证;滞后行追加主端哈希行。 -->
                <div class="section-sync-hash mono-value">{{ section.hash || t('common.app.views.cluster.noRecord') }}</div>
                <div v-if="!section.synced" class="section-sync-hash section-sync-hash-master">{{ t('common.app.views.cluster.masterHash', { hash: section.master_hash }) }}</div>
              </div>
            </div>
          </el-popover>
          <div v-else class="version-cell version-cell-wrap">
            <span class="version-nums">{{ row.reported_version }}<template v-if="row.reported_version < row.current_version"> → {{ row.current_version }}</template></span>
            <StatusTag v-if="row.reported_version < row.current_version" tone="warning">{{ t('common.app.views.cluster.pendingSync') }}</StatusTag>
            <StatusTag v-else-if="row.reported_version === row.current_version" tone="success">{{ t('common.app.views.cluster.synced') }}</StatusTag>
            <!-- reported>current 罕见形态(主版本回退)——不误显已同步-->
            <StatusTag v-else tone="info">{{ t('common.app.views.cluster.versionAbnormal') }}</StatusTag>
            <span v-if="row.is_approved" class="section-sync-stale">{{ t('common.app.views.cluster.noSectionReport') }}</span>
          </div>
        </template>
      </el-table-column>
      <!-- 应用版本（DS-UP-4）：从节点上报的应用版本，与配置版本（集群同步的版本号）不是一回事。
           升级在途或未成功时在版本旁给出状态标签，悬停是目标版本、阶段（或原因）与时间；
           空闲与已完成不占标签——版本号本身已说明结果。 -->
      <el-table-column :label="t('common.app.views.cluster.colAppVersion')" min-width="210">
        <template #default="{ row }">
          <el-tooltip v-if="upgradeActivityOf(row as ClusterNodeWithSyncError)" :show-after="200" :content="upgradeActivityTipOf(row as ClusterNodeWithSyncError)" placement="top">
            <div class="version-cell version-cell-wrap">
              <span class="version-nums">{{ (row as ClusterNodeWithSyncError).health?.lb_version || '—' }}</span>
              <StatusTag :tone="clusterNodeUpgradeTone(upgradeActivityOf(row as ClusterNodeWithSyncError))">{{ upgradeActivityLabelOf(row as ClusterNodeWithSyncError) }}</StatusTag>
            </div>
          </el-tooltip>
          <span v-else class="version-nums">{{ (row as ClusterNodeWithSyncError).health?.lb_version || '—' }}</span>
        </template>
      </el-table-column>
      <el-table-column v-if="showHealthColumn" :label="t('common.app.views.cluster.colHealth')" width="90">
        <template #default="{ row }">
          <el-tooltip :show-after="200" v-if="row.health" :content="healthSummary(row.health)" placement="top">
            <StatusTag :tone="successOrDangerTone(row.health.caddy_ok)">
              {{ row.health.caddy_ok ? t('common.app.views.cluster.healthy') : t('common.app.views.cluster.abnormal') }}
            </StatusTag>
          </el-tooltip>
          <FormNote v-else :text="t('common.app.views.cluster.notAvailable')" />
        </template>
      </el-table-column>
      <el-table-column v-if="showLastSeenColumn" :label="t('common.app.views.cluster.colLastSeen')" class-name="is-time" width="176">
        <template #default="{ row }">{{ formatDate(row.last_seen) || '-' }}</template>
      </el-table-column>
      <el-table-column :label="t('common.app.views.cluster.colActions')" :width="operationColumnWidth" :fixed="operationColumnFixed">
        <template #default="{ row }">
          <template v-if="row.status === 'pending' || !row.is_approved">
            <div class="row-actions">
            <el-button link type="primary" size="small" :loading="pendingNodeId === row.id" :disabled="readOnly || pendingNodeId !== null" @click="$emit('approve', row as ClusterNodeWithSyncError)">{{ t('common.app.views.cluster.approve') }}</el-button>
            <el-button link type="danger" size="small" :disabled="readOnly || pendingNodeId !== null" @click="$emit('reject', row as ClusterNodeWithSyncError)">{{ t('common.app.views.cluster.reject') }}</el-button>
            </div>
          </template>
          <template v-else>
            <div class="row-actions">
              <el-button v-if="!readOnly" link type="primary" size="small" @click="$emit('edit-config', row as ClusterNodeWithSyncError)">{{ t('common.app.views.cluster.configure') }}</el-button>
              <el-button v-if="!readOnly" link type="primary" size="small" :loading="loginNodeId === row.id" :disabled="row.status !== 'online' || loginNodeId !== null" @click="$emit('login', row as ClusterNodeWithSyncError)">{{ t('common.app.views.cluster.login') }}</el-button>
              <el-button v-if="!readOnly && row.status === 'online'" link type="warning" size="small" @click="$emit('service-control', row as ClusterNodeWithSyncError)">{{ t('common.app.views.cluster.service') }}</el-button>
              <el-button v-if="!readOnly && row.status === 'online'" link type="primary" size="small" :loading="upgradeBusyId === row.id" :disabled="upgradeBusyId !== null" @click="$emit('upgrade', row as ClusterNodeWithSyncError)">{{ t('common.app.views.cluster.upgrade') }}</el-button>
              <el-button link type="danger" size="small" :loading="pendingNodeId === row.id" :disabled="readOnly || pendingNodeId !== null" @click="$emit('remove', row as ClusterNodeWithSyncError)">{{ t('common.app.views.cluster.remove') }}</el-button>
            </div>
          </template>
        </template>
      </el-table-column>
      <template #empty><EmptyState :description="t('common.app.views.cluster.emptyNodes')" :image-size="60" /></template>
    </el-table>
  </SectionCard>
</template>

<script setup lang="ts">
import FormNote from '@/components/common/FormNote.vue'
import EmptyState from '@/components/common/EmptyState.vue'
import { computed } from 'vue'
import { useWindowSize } from '@vueuse/core'
import { useI18n } from 'vue-i18n'
import { formatDate } from '@/utils/date'
import { appUpgradeStageLabel } from '@/utils/appUpgradeStageLabel'
import { CLUSTER_SYNC_SWITCHES } from '@/utils/clusterSyncSwitches'
import { clusterNodeUpgradeActivity, type ClusterNodeUpgradeActivityKind } from '@/utils/clusterNodeUpgrade'
import { popperViewportSafe } from '@/utils/popper'
import { List, Setting } from '@element-plus/icons-vue'
import FieldHelpIcon from '@/components/common/FieldHelpIcon.vue'
import SectionCard from '@/components/common/SectionCard.vue'
import type { ClusterHealth, ClusterNode, ClusterNodeStatus, ClusterNodeWithSyncError, ClusterStatus } from '@/types'
import StatusTag from '@/components/common/StatusTag.vue'
import { clusterNodeTone, clusterNodeUpgradeTone, successOrDangerTone } from '@/utils/statusTone'

// 面板文案走 i18n(批次 D cluster 域,common.app.views.cluster.*)。
const { t, te, locale } = useI18n()

const props = defineProps<{
  settingsOnly?: boolean
  readonly status: ClusterStatus
  readonly nodes: readonly ClusterNodeWithSyncError[]
  readonly loading: boolean
  readonly tokenLoading: boolean
  readonly settingsLoading: boolean
  readonly pendingNodeId: number | null
  readonly loginNodeId: number | null
  /** 正在替它检查升级的节点（行内「升级版本」在途）：与其它行内操作互斥。 */
  readonly upgradeNodeId?: number | null
  readonly readOnly: boolean
  readonly slaveLimitReached?: boolean
  readonly slaveLimit?: number
}>()

const emit = defineEmits<{
  (event: 'generate-token'): void
  (event: 'update-sync-field', field: string, value: boolean): void
  (event: 'approve', node: ClusterNode): void
  (event: 'reject', node: ClusterNode): void
  (event: 'remove', node: ClusterNode): void
  (event: 'login', node: ClusterNode): void
  (event: 'service-control', node: ClusterNode): void
  (event: 'upgrade', node: ClusterNode): void
  (event: 'edit-config', node: ClusterNode): void
}>()

const { width: viewportWidth } = useWindowSize()
const upgradeBusyId = computed<number | null>(() => props.upgradeNodeId ?? null)
const operationColumnFixed = computed<'right' | false>(() => viewportWidth.value > 1440 ? 'right' : false)
// 五个行内操作（配置 / 登录 / 服务 / 升级版本 / 删除）按语言取内容预算：英文更长，不得折行或出省略号。
const operationColumnWidth = computed(() => locale.value === 'en' ? 320 : 300)
// 窄屏优先保留业务列，隐藏健康/最后上报，避免水平滚动。
const showHealthColumn = computed(() => viewportWidth.value >= 1380)
const showLastSeenColumn = computed(() => viewportWidth.value >= 1580)
// 三分类单源 utils/clusterSyncSwitches（父级确认文案同源）；行内注释记录的
// 合并裁定（全局配置并入系统数据、证书文件随 rules 开关、文件差量并入安全
// 防护）随单源一并保留。
const syncSwitchItems = CLUSTER_SYNC_SWITCHES

const syncSwitchFreezeHint = t('common.app.views.cluster.syncFreezeHint')

const handleSwitchChange = (field: string, value: string | number | boolean): void => {
  if (props.readOnly) return
  if (typeof value === 'boolean') emit('update-sync-field', field, value)
}

const statusLabel = (status: ClusterNodeStatus): string => {
  if (status === 'online') return t('common.app.views.cluster.statusOnline')
  if (status === 'pending') return t('common.app.views.cluster.statusPending')
  return t('common.app.views.cluster.statusOffline')
}

const healthSummary = (health: ClusterHealth): string => {
  const summary = t('common.app.views.cluster.healthSummary', {
    caddy: health.caddy_ok ? t('common.app.views.cluster.healthy') : t('common.app.views.cluster.abnormal'),
    rules: health.rules_count,
    certs: health.certs_expiring_30d,
  })
  return health.last_sync_error ? `${summary} · ${health.last_sync_error}` : summary
}

// 规则库版本行——名称与 SecurityRules 规则库列表严格一致（单源语义：
// CRS 规则库 / IP 地理库 / 威胁情报库 / 爬虫地址库），缺失显示「—」。
// 名称走 i18n（批次 D cluster 域）：tooltip 内容在渲染时解析。
const NODE_LIBRARY_FIELDS = [
  { label: t('common.app.views.cluster.libCrs'), key: 'crs_version' },
  { label: t('common.app.views.cluster.libIpGeo'), key: 'ip2region_version' },
  { label: t('common.app.views.cluster.libThreat'), key: 'threat_version' },
  { label: t('common.app.views.cluster.libCrawler'), key: 'crawler_version' },
] as const satisfies readonly { readonly label: string; readonly key: keyof ClusterHealth }[]

const nodeLibraryVersions = (node: ClusterNodeWithSyncError): { label: string; version: string }[] | null => {
  const health = node.health
  if (!health) return null
  const rows = NODE_LIBRARY_FIELDS.map(({ label, key }) => ({ label, version: health[key] || '—' }))
  // 四个版本全缺失时不挂 tooltip（与服务端未上报版本同形，避免空 tooltip）
  return rows.some(row => row.version !== '—') ? rows : null
}

const offlineDuration = (lastSeen: string | null | undefined): string => {
  if (!lastSeen) return ''
  const last = new Date(lastSeen).getTime()
  if (Number.isNaN(last)) return ''
  const elapsed = Math.max(0, Math.floor((Date.now() - last) / 1000))
  if (elapsed < 60) return `${elapsed}s`
  if (elapsed < 3600) return `${Math.floor(elapsed / 60)}m`
  if (elapsed < 86400) return `${Math.floor(elapsed / 3600)}h`
  return `${Math.floor(elapsed / 86400)}d`
}

const laggingSectionCount = (node: ClusterNodeWithSyncError): number => node.section_sync?.filter(section => !section.synced).length ?? 0

// 升级动态（DS-UP-4）：从节点上报的升级状态先归类（utils/clusterNodeUpgrade），再按归类取词条——
// 在途给目标版本、阶段与时间；未成功给目标版本与原因（原因优先取持久化的稳定键）。
const upgradeActivityOf = (node: ClusterNodeWithSyncError) => clusterNodeUpgradeActivity(node.health?.app_upgrade)
function upgradeActivityLabelKey(kind: ClusterNodeUpgradeActivityKind): string {
  switch (kind) {
    case 'active': return 'upgradeActivity'
    case 'failed': return 'upgradeFailed'
    case 'rolledBack': return 'upgradeRolledBack'
    case 'canceled': return 'upgradeCanceled'
  }
}
const upgradeActivityLabelOf = (node: ClusterNodeWithSyncError): string => {
  const activity = upgradeActivityOf(node)
  return activity ? t(`common.app.views.cluster.${upgradeActivityLabelKey(activity.kind)}`) : ''
}
const upgradeActivityTipOf = (node: ClusterNodeWithSyncError): string => {
  const activity = upgradeActivityOf(node)
  if (!activity) return ''
  if (activity.kind === 'active') {
    return t('common.app.views.cluster.upgradeActivityTip', {
      version: activity.targetVersion || '—',
      stage: appUpgradeStageLabel(activity.stage, t, te),
      time: activity.updatedAt ? formatDate(activity.updatedAt) : '—',
    })
  }
  return t('common.app.views.cluster.upgradeFailedTip', {
    version: activity.targetVersion || '—',
    reason: appUpgradeStageLabel(activity.errorKey || activity.stage, t, te),
  })
}


const versionIncompatibilityError = (node: ClusterNodeWithSyncError): string => {
	const error = (node.health?.last_sync_error ?? '').trim()
	if (!error) return ''
	const code = node.health?.sync_error_code
	if (code) {
		return code === 'schema_too_new' || code === 'schema_too_old' ? error : ''
	}
	const normalized = error.toLowerCase()
  const isSnapshotError = normalized.includes('快照') || normalized.includes('snapshot')
  const hasVersionMismatch = normalized.includes('版本过旧')
    || normalized.includes('version incompatible')
    || normalized.includes('version mismatch')
    || (normalized.includes('schema') && (
      normalized.includes('过旧')
      || normalized.includes('要求')
      || normalized.includes('支持')
      || normalized.includes('upgrade')
      || normalized.includes('incompatible')
    ))
  return isSnapshotError && hasVersionMismatch ? error : ''
}

</script>

<style scoped>
.token-btn-wrap { display: inline-flex; }
/* + 2026-09-17 用户实证修正:原豁免覆盖
   全表所有含标签列(配置版本/健康同被压成块级,单行标签失去垂直居中)。
   精确化为「仅状态列且离线时长存在时」才块级叠行——在线(单标签)与
   配置版本/健康列回全局 inline-flex 居中规则。 */
:deep(.el-table td.node-status-col .cell:has(.offline-duration)) { display: block; }

:deep(.el-card__body), .el-card { height: 100%; }
.card-tip { font-size: var(--fs-note); color: var(--text-muted); white-space: nowrap; flex-shrink: 0; }
/* i18n:zh 短文案的设计 nowrap 在 en 长文案下全部裁切——统一解除,恢复自然折行(对齐控件列) */
.settings-form :deep(.el-form-item__label) { white-space: normal; word-break: keep-all; overflow-wrap: break-word; }
.settings-form :deep(.el-form-item__content) { flex-wrap: wrap; }
/* 帮助图标紧跟开关后：与开关留 8（与行内说明的左间距同值），不贴在一起。 */
.settings-form :deep(.field-help-icon) { margin-left: var(--form-note-gap); }
.mono-value { font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; }
.version-cell { display: flex; align-items: center; gap: 6px; flex-wrap: nowrap; min-width: 0; }
.version-cell-wrap { flex-wrap: wrap; }
/* stale 分支三元素可超 170px——该分支恢复 wrap,主分支
   (两元素版本号+标签)保持 nowrap 消除换行。 */
.version-nums { font-variant-numeric: tabular-nums; white-space: nowrap; }
.offline-duration { font-size: var(--fs-note); color: var(--text-muted); margin-top: 2px; }
.section-sync-stale { font-size: var(--fs-note); color: var(--text-muted); }
.section-sync-panel { display: flex; flex-direction: column; gap: 6px; }
.section-sync-row { display: flex; flex-direction: column; gap: 2px; font-size: var(--fs-note); padding: 4px 0; }
.section-sync-row + .section-sync-row { border-top: 1px dashed var(--el-border-color-lighter); }
.section-sync-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.section-sync-label { color: var(--text-primary); }
.section-sync-hash { font-size: var(--fs-caption); color: var(--text-muted); word-break: break-all; line-height: 1.5; }
.section-sync-hash-master { color: var(--el-color-warning); }
/* 操作列版式走全局 .row-actions（DESIGN_SPEC §27 / DS-TB-8）。 */


</style>
