<template>
  <el-table :data="libRows" size="small" class="ds-table lib-table">
    <el-table-column :label="t('common.app.views.secRules.common.name')" min-width="340">
      <template #default="{ row }">
        <div class="lib-name">
          <span class="lib-icon" :class="row.iconClass"><el-icon><component :is="row.icon" /></el-icon></span>
          <div class="lib-name-text">
            <div class="lib-name-main">{{ row.name }}</div>
            <div v-if="row.sub" class="lib-name-sub">{{ row.sub }}</div>
          </div>
        </div>
      </template>
    </el-table-column>
    <el-table-column :label="t('common.app.views.secRules.lib.colVersion')" width="120">
      <template #default="{ row }"><span class="lib-version" :title="row.versionRaw || row.version">{{ row.version }}</span></template>
    </el-table-column>
    <el-table-column class-name="is-num" :label="t('common.app.views.secRules.lib.colCountSize')" width="240">
      <template #default="{ row }"><span class="lib-count">{{ row.count }}</span></template>
    </el-table-column>
    <el-table-column :label="t('common.app.views.secRules.common.status')" width="110">
      <template #default="{ row }">
        <StatusTag v-if="row.status" :tone="libraryTone(row.status)">{{ libraryStatusLabel(row.status) }}</StatusTag>
        <span v-else class="text-secondary">—</span>
      </template>
    </el-table-column>
    <el-table-column :label="t('common.app.views.secRules.lib.colAutoUpdate')" width="90">
      <template #default="{ row }">
        <span v-if="!row.autoUpdateKnown" class="text-secondary" :title="t('common.app.views.secRules.lib.autoUpdateUnknownTip')">—</span>
        <el-switch
          v-else
          :model-value="row.autoUpdate"
          :loading="row.commercial ? managedAutoUpdateSaving : props.autoUpdateSaving?.has(row.key) === true"
          :disabled="libAutoUpdateDisabled(row as SecurityLibraryRow)"
          @change="(value: string | number | boolean) => toggleLibAutoUpdate(row as SecurityLibraryRow, value === true)"
        />
      </template>
    </el-table-column>
    <el-table-column v-if="!isSlaveNode" :label="t('common.app.views.secRules.lib.colLastUpdate')" class-name="is-time" width="176">
      <template #default="{ row }">{{ row.lastChecked }}</template>
    </el-table-column>
    <el-table-column v-if="!isSlaveNode" :label="t('common.app.views.secRules.lib.colNextUpdate')" class-name="is-time" width="176">
      <template #default="{ row }">{{ row.nextUpdate }}</template>
    </el-table-column>
    <el-table-column :label="t('common.app.views.secRules.common.actions')" :width="locale.startsWith('zh') ? 120 : 160">
      <template #default="{ row }">
        <div class="row-actions">
          <el-button size="small" link type="primary" :data-lib-key="row.key" @click="openLibDialog(row as SecurityLibraryRow)">{{ t('common.app.views.secRules.lib.updateDetail') }}</el-button>
        </div>
      </template>
    </el-table-column>
  </el-table>
  <div v-if="isSlaveNode" class="slave-note">
    <StatusTag tone="info">{{ t('common.app.views.secRules.lib.followSlave') }}</StatusTag>
  </div>

  <RuleLibUpdateDialog
    v-model:visible="managedDefenseDialogVisible"
    :icon="Lock"
    :title="t('common.app.taskNames.managedDefenseUpdate')"
    :subtitle="t('common.app.views.secRules.lib.managedDialogSubtitle')"
    tone-class="lib-icon--crs"
    :sources-title="t('common.app.views.secRules.lib.managedSourceSection')"
    :rows="managedSourceRows"
    :days="managedSchedule.days"
    :time="managedSchedule.time"
    :schedule-disabled="managedScheduleControlDisabled"
    :schedule-unavailable-hint="managedScheduleHint"
    :schedule-saving="managedScheduleSaving"
    :tz="scheduleTz"
    :logs="managedDefenseUpdateLog"
    :logs-error="managedDefenseLogsError"
    v-model:auto-refresh="managedDefenseLogAutoRefresh"
    log-key="task:rule-pack-update"
    :log-label="t('common.app.views.secRules.lib.managedUpdateLog')"
    :running="managedDefenseRunning"
    :update-disabled="managedDefenseSyncDisabled"
    :updating="managedDefenseSyncing"
    @opened="onManagedDefenseDialogOpened"
    @closed="onManagedDefenseDialogClosed"
    @save-schedule="saveManagedSchedule"
    @toggle-auto-update="(row, value) => toggleManagedSourceAutoUpdate(row.source as ManagedContentRow, value)"
    @log-container="managedDefenseLogRef = $event"
    @update="syncManagedDefense"
  >
    <template #sources-note>
      <FormNote v-if="!commercialLibraryLoaded" block><p>{{ t('common.app.views.secRules.lib.managedContentLoading') }}</p></FormNote>
      <FormNote v-else-if="commercialLibraryError" block :tone="licenseOverview ? 'warning' : 'error'">
        <p>{{ t(licenseOverview ? 'common.app.views.secRules.lib.managedContentRefreshFailed' : 'common.app.views.secRules.lib.managedContentLoadFailed') }}</p>
      </FormNote>
      <!-- 云服务关闭是独立于授权的状态：内容保留在磁盘，但不再更新、也不再进入策略生效。 -->
      <FormNote v-else-if="cloudServicesOff" block><p>{{ t('common.app.views.secRules.lib.cloudServicesOffNote') }}</p></FormNote>
    </template>
  </RuleLibUpdateDialog>
</template>

<script lang="ts">
import type { Component } from 'vue'

export interface SecurityLibraryRow {
  key: string
  icon: Component
  iconClass: string
  name: string
  sub: string
  version: string
  versionRaw?: string
  count: string
  status: string
  autoUpdate: boolean
  autoUpdateKnown: boolean
  lastChecked: string
  nextUpdate: string
  commercial?: boolean
}
</script>

<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { Aim, Lock } from '@element-plus/icons-vue'
import { ElMessageBox } from 'element-plus'

import FormNote from '@/components/common/FormNote.vue'
import RuleLibUpdateDialog from '@/components/RuleLibUpdateDialog.vue'
import StatusTag from '@/components/common/StatusTag.vue'
import { useLibUpdateDialog } from '@/composables/useLibUpdateDialog'
import { createVisibilityIntervals } from '@/composables/useVisibilityIntervals'
import { useAuthStore } from '@/stores/auth'
import type { APIResponse } from '@/types'
import type { LicenseOverview } from '@/types/license'
import type { RuleLibSourceRow } from '@/types/ruleLibrary'
import { request, mfaAwareSuccess } from '@/utils/api'
import { formatDate } from '@/utils/date'
import { compactManagedVersion, managedLibraryContentDate } from '@/utils/managedLibraryVersion'
import { toast } from '@/utils/feedback'
import { formatInt } from '@/utils/formatInt'
import { hasOwn } from '@/utils/hasOwn'
import { licenseFeatureEnabled } from '@/utils/licenseCapabilities'
import { libraryHealthTag, libraryStatusLabel, type LibraryHealthTag } from '@/utils/securityLibraries'
import { libraryTone } from '@/utils/statusTone'

const props = defineProps<{
  rows: SecurityLibraryRow[]
  autoUpdateSaving?: ReadonlySet<string>
  /** 定时更新排程所用时区（基础设置；父页面统一加载，各库弹框共用）。 */
  scheduleTz?: string
}>()

const emit = defineEmits<{
  'open-update': [row: SecurityLibraryRow]
  'toggle-auto-update': [row: SecurityLibraryRow, value: boolean]
  'managed-health': [tag: LibraryHealthTag]
}>()

const { t, tm, locale } = useI18n()
const authStore = useAuthStore()
const isAdmin = computed(() => authStore.user?.role === 'admin')
const isSlaveNode = computed(() => authStore.isSlaveNode)
const isReadOnly = computed(() => authStore.readOnlyReason !== null)

const COMMERCIAL_LIBRARY_KEY = 'commercial-lazy'
const MANAGED_DEFENSE_TASK_ID = 'rule-pack-update'
const licenseOverview = ref<LicenseOverview | null>(null)
const commercialLibraryLoaded = ref(false)
const commercialLibraryError = ref(false)

const fetchCommercialLibraries = async (): Promise<void> => {
  try {
    const res = await request.get<APIResponse<LicenseOverview>>('/license', { silent: true })
    if (!res.data) throw new TypeError('missing license overview')
    licenseOverview.value = res.data
    commercialLibraryError.value = false
  } catch {
    commercialLibraryError.value = true
  } finally {
    commercialLibraryLoaded.value = true
  }
}

interface ManagedDefenseTaskRun {
  started_at?: string
  finished_at?: string
  result?: string
}
interface ManagedDefenseTaskInfo {
  id: string
  status: string
  loop_on?: boolean
  next_run_at?: string
  role_applicable?: boolean
  last_run?: ManagedDefenseTaskRun
}

const managedDefenseTask = ref<ManagedDefenseTaskInfo | null>(null)
const managedDefenseTaskLoaded = ref(false)
const managedDefenseTaskError = ref(false)
const managedAutoUpdateSaving = ref(false)
let managedDefenseTaskSeq = 0

const fetchManagedDefenseTask = async (): Promise<void> => {
  const seq = ++managedDefenseTaskSeq
  try {
    const res = await request.get<APIResponse<{ tasks: ManagedDefenseTaskInfo[] }>>('/system/tasks', { silent: true })
    if (seq !== managedDefenseTaskSeq) return
    if (!res.data || !Array.isArray(res.data.tasks)) throw new TypeError('missing managed defense task list')
    managedDefenseTask.value = res.data.tasks.find((task) => task.id === MANAGED_DEFENSE_TASK_ID) ?? null
    managedDefenseTaskError.value = false
  } catch {
    if (seq !== managedDefenseTaskSeq) return
    managedDefenseTaskError.value = true
  } finally {
    if (seq === managedDefenseTaskSeq) managedDefenseTaskLoaded.value = true
  }
}

const managedDefenseTaskKnown = computed(() => managedDefenseTaskLoaded.value && !managedDefenseTaskError.value && managedDefenseTask.value !== null)
const managedDefenseNextUpdate = computed(() => {
  const task = managedDefenseTask.value
  return managedDefenseTaskKnown.value && task?.loop_on === true && task.role_applicable !== false ? task.next_run_at || '—' : '—'
})

// —— 定时更新排程（与威胁情报库 / 爬虫库弹框同构：星期 + 时间；保存即生效）——
// 排程随授权状态载荷返回；不可读时 schedule_known=false，编辑器整体禁用，
// 不得用默认值冒充库内排程。
const SCHEDULE_UNKNOWN_HINT = t('common.app.views.secRules.lib.scheduleUnknownHint')
const managedSchedule = computed(() => {
  const defense = licenseOverview.value?.managed_defense
  return { days: defense?.schedule_days ?? [], time: defense?.schedule_time ?? '' }
})
const managedScheduleHint = computed(() => {
  if (!commercialLibraryLoaded.value || commercialLibraryError.value || !licenseOverview.value?.managed_defense?.schedule_known) return SCHEDULE_UNKNOWN_HINT
  return ''
})
const managedScheduleControlDisabled = computed(() => isReadOnly.value || isSlaveNode.value || !isAdmin.value || cloudServicesOff.value)
const managedScheduleSaving = ref(false)
const saveManagedSchedule = async ({ days, time }: { days: number[]; time: string }) => {
  if (managedScheduleControlDisabled.value) return
  if (managedScheduleHint.value) { toast.warning(managedScheduleHint.value); return }
  managedScheduleSaving.value = true
  try {
    const res = await request.put<APIResponse<LicenseOverview['managed_defense']>>('/license/managed-defense/schedule', { days, time })
    // 响应即最新状态：直接回写，避免整份授权状态重拉。
    if (licenseOverview.value && res.data) licenseOverview.value.managed_defense = res.data
    mfaAwareSuccess(t('common.app.views.secRules.lib.scheduleSaved'))
    await fetchManagedDefenseTask()
  } catch { /* 全局拦截器已 toast */ } finally { managedScheduleSaving.value = false }
}
const managedDefenseLicensed = computed(() => licenseFeatureEnabled(licenseOverview.value, 'commercial_waf') || licenseFeatureEnabled(licenseOverview.value, 'commercial_ip'))
const managedDefenseServiceExpired = computed(() => licenseOverview.value?.status.update_service_expired === true)
// 云服务是云端功能的统一前置门：在线节点关闭云服务后，Lazy 威胁库不再更新、不再生效，相关入口置灰。
const cloudServicesOff = computed(() => licenseOverview.value?.cloud_services_usable === false)
const managedDefenseTaskControlDisabled = computed(() => isReadOnly.value || isSlaveNode.value || !isAdmin.value || !managedDefenseLicensed.value || managedDefenseServiceExpired.value || cloudServicesOff.value || !managedDefenseTaskKnown.value || managedAutoUpdateSaving.value)
const managedDefenseSyncDisabled = computed(() => isReadOnly.value || isSlaveNode.value || !isAdmin.value || !managedDefenseLicensed.value || managedDefenseServiceExpired.value || cloudServicesOff.value || managedDefenseSyncing.value)

const managedWafInstalled = computed(() => (licenseOverview.value?.rule_packs.length ?? 0) > 0)
const managedIpInstalled = computed(() => Boolean(licenseOverview.value?.ip_feed.synced_at))
const managedWafRuleCount = computed(() => (licenseOverview.value?.rule_packs ?? []).reduce((total, pack) => total + pack.rule_count, 0))
const managedIpAddressCount = computed(() => {
  const feed = licenseOverview.value?.ip_feed
  return managedIpInstalled.value ? (feed?.tier1_count ?? 0) + (feed?.tier2_count ?? 0) : 0
})
// 规则库表格「数量 / 大小」列与其它库同一写法：数字在前、单位在后（CRS「706 条规则」、
// 名单库「44,242 条」）；两类内容不相加。一类未安装时该段显示 —，都未安装时整格只有 —。
const managedLibraryCount = computed(() => {
  if (commercialLibraryError.value) return '—'
  const rules = managedWafInstalled.value ? t('common.app.views.secRules.lib.managedRuleCount', { count: formatInt(managedWafRuleCount.value) }) : '—'
  const addresses = managedIpInstalled.value ? formatInt(managedIpAddressCount.value) : '—'
  if (rules === '—' && addresses === '—') return '—'
  return `${rules} · ${addresses}`
})
const managedPackageVersionSnapshot = computed(() => {
  if (!licenseOverview.value) return '—'
  // 版本 = 两类内容日期的最大值（与威胁情报库同口径）；内容指纹只在没有任何日期时兜底。
  const version = managedLibraryContentDate(licenseOverview.value) || compactManagedVersion(licenseOverview.value.managed_defense?.policy_version || '')
  if (version) return version
  return managedWafInstalled.value || managedIpInstalled.value ? '—' : t('common.app.views.secRules.lib.notInstalled')
})
const managedPackageVersion = computed(() => commercialLibraryError.value ? '—' : compactManagedVersion(managedPackageVersionSnapshot.value))
const managedLatestUpdateSnapshot = computed(() => {
  const overview = licenseOverview.value
  if (!overview) return '—'
  const timestamps = overview.rule_packs.map((pack) => pack.updated_at).filter((value) => Number.isFinite(Date.parse(value)))
  if (overview.ip_feed.synced_at && Number.isFinite(Date.parse(overview.ip_feed.synced_at))) timestamps.push(overview.ip_feed.synced_at)
  const latest = timestamps.sort((left, right) => Date.parse(left) - Date.parse(right)).pop()
  return latest ? formatDate(latest) || '—' : '—'
})
const managedLatestUpdate = computed(() => commercialLibraryError.value ? '—' : managedLatestUpdateSnapshot.value)

const commercialLibraryRow = computed<SecurityLibraryRow | null>(() => {
  if (!commercialLibraryLoaded.value) return null
  const overview = licenseOverview.value
  const wafEnabled = licenseFeatureEnabled(overview, 'commercial_waf')
  const ipEnabled = licenseFeatureEnabled(overview, 'commercial_ip')
  const failed = commercialLibraryError.value
  const contentFailed = Boolean(overview?.managed_defense?.rule_packs?.error_code || overview?.managed_defense?.ip_feed?.error_code)
  const installed = managedWafInstalled.value || managedIpInstalled.value
  return {
    key: COMMERCIAL_LIBRARY_KEY,
    icon: Aim,
    iconClass: 'lib-icon--threat',
    name: t('common.app.views.secRules.lib.managedLibrary'),
    sub: t('common.app.views.secRules.lib.managedLibraryScope'),
    version: managedPackageVersion.value,
    versionRaw: managedPackageVersionSnapshot.value,
    count: managedLibraryCount.value,
    status: failed || contentFailed ? 'failed' : cloudServicesOff.value || (!wafEnabled && !ipEnabled) ? 'disabled' : installed ? 'idle' : 'not-installed',
    autoUpdate: managedDefenseTask.value?.loop_on === true,
    autoUpdateKnown: managedDefenseTaskKnown.value,
    lastChecked: managedLatestUpdate.value,
    nextUpdate: managedDefenseNextUpdate.value,
    commercial: true,
  }
})

const libRows = computed<SecurityLibraryRow[]>(() => [
  ...props.rows,
  ...(commercialLibraryRow.value ? [commercialLibraryRow.value] : []),
])

const libAutoUpdateDisabled = (row: SecurityLibraryRow): boolean => {
  if (isReadOnly.value || isSlaveNode.value) return true
  if (row.commercial) return managedDefenseTaskControlDisabled.value
  return props.autoUpdateSaving?.has(row.key) === true
}

const openLibDialog = (row: SecurityLibraryRow): void => {
  if (row.commercial) {
    managedDialog.open()
    return
  }
  emit('open-update', row)
}

const toggleLibAutoUpdate = async (row: SecurityLibraryRow, val: boolean): Promise<void> => {
  if (libAutoUpdateDisabled(row)) return
  if (row.commercial) {
    await toggleManagedDefenseAutoUpdate(val)
    return
  }
  emit('toggle-auto-update', row, val)
}

const toggleManagedDefenseAutoUpdate = async (val: boolean): Promise<void> => {
  if (managedDefenseTaskControlDisabled.value || !managedDefenseTask.value) return
  if (!val) {
    try {
      await ElMessageBox.confirm(t('common.app.views.secRules.lib.managedAutoUpdateOffConfirm'), t('common.app.views.secRules.lib.autoUpdateOffTitle'), {
        type: 'warning',
        confirmButtonText: t('common.app.views.secRules.lib.confirmOff'),
        cancelButtonText: t('common.app.views.secRules.common.cancel'),
      })
    } catch {
      return
    }
  }
  managedAutoUpdateSaving.value = true
  const previous = managedDefenseTask.value.loop_on === true
  managedDefenseTask.value.loop_on = val
  try {
    await request.post(`/system/tasks/${MANAGED_DEFENSE_TASK_ID}/toggle`, { enabled: val })
  } catch {
    if (managedDefenseTask.value) managedDefenseTask.value.loop_on = previous
    managedAutoUpdateSaving.value = false
    return
  }
  managedAutoUpdateSaving.value = false
  mfaAwareSuccess(t('common.app.views.secRules.msgs.updated'))
  await fetchManagedDefenseTask()
}

const managedDefenseErrorLabel = (code: string): string => {
  const labels = tm('app.settings.license.managedDefense.errors') as Record<string, string>
  return hasOwn(labels, code) ? labels[code] : code
}

interface ManagedContentRow {
  key: 'waf' | 'ip'
  name: string
  description: string
  /** count=带实体说明的完整文案（进 title）；countValue=单元格里显示的纯数字（窄列不折行）。 */
  count: string
  countValue: string
  version: string
  autoUpdate: boolean
  autoUpdateKnown: boolean
  status: string
  error: string
}

const managedContentRows = computed<ManagedContentRow[]>(() => {
  const overview = licenseOverview.value
  if (!overview) return []
  const wafStatus = overview.managed_defense?.rule_packs
  const ipStatus = overview.managed_defense?.ip_feed
  const wafError = wafStatus?.error_code
  const ipError = ipStatus?.error_code
  const wafEnabled = licenseFeatureEnabled(overview, 'commercial_waf')
  const ipEnabled = licenseFeatureEnabled(overview, 'commercial_ip')
  return [
    {
      key: 'waf',
      name: t('common.app.views.secRules.lib.managedWafLibrary'),
      description: t('common.app.views.secRules.lib.managedWafLibraryScope'),
      count: managedWafInstalled.value ? t('common.app.views.secRules.lib.managedRuleCount', { count: formatInt(managedWafRuleCount.value) }) : '—',
      countValue: managedWafInstalled.value ? formatInt(managedWafRuleCount.value) : '—',
      // 未安装时版本列显示「—」：未安装的事实由状态标签表达，英文「Not installed」在 110px 的版本列会被截断。
      version: wafStatus?.version || '—',
      // 开关显示有效状态：来源未获授权时不会自动更新（且开关不可改），不得把保存的偏好显示成开。
      autoUpdate: wafEnabled && wafStatus?.auto_update === true,
      autoUpdateKnown: wafStatus?.auto_update_known === true,
      status: wafError ? 'failed' : !wafEnabled || cloudServicesOff.value ? 'disabled' : managedWafInstalled.value ? 'idle' : 'not-installed',
      error: wafError ? managedDefenseErrorLabel(wafError) : '',
    },
    {
      key: 'ip',
      name: t('common.app.views.secRules.lib.managedIpLibrary'),
      description: t('common.app.views.secRules.lib.managedIpLibraryScope'),
      count: managedIpInstalled.value ? t('common.app.views.secRules.lib.managedIpAddressCount', { count: formatInt(managedIpAddressCount.value) }) : '—',
      countValue: managedIpInstalled.value ? formatInt(managedIpAddressCount.value) : '—',
      version: ipStatus?.version || '—',
      autoUpdate: ipEnabled && ipStatus?.auto_update === true,
      autoUpdateKnown: ipStatus?.auto_update_known === true,
      status: ipError ? 'failed' : !ipEnabled || cloudServicesOff.value ? 'disabled' : managedIpInstalled.value ? 'idle' : 'not-installed',
      error: ipError ? managedDefenseErrorLabel(ipError) : '',
    },
  ]
})

// 卡头健康标签与同卡其它库同口径（加载中 / 读取失败 / 更新失败 / 未安装 / 已关闭 / 正常）：
// Lazy 威胁库的数据只在本组件读取，算好后上报给持有标签组的父页面。
const managedHealthTag = computed<LibraryHealthTag>(() => {
  const name = t('common.app.views.secRules.lib.managedLibrary')
  if (!commercialLibraryLoaded.value || !licenseOverview.value) return libraryHealthTag(name, { loaded: false, loadError: false })
  if (commercialLibraryError.value) return libraryHealthTag(name, { loadError: true })
  const rows = managedContentRows.value
  const taskFailed = managedDefenseTaskKnown.value && managedDefenseTask.value?.status === 'failed'
  if (rows.some((row) => row.status === 'failed') || taskFailed) return libraryHealthTag(name, { loadError: false, status: 'failed' })
  if (rows.some((row) => row.status === 'not-installed')) return libraryHealthTag(name, { loadError: false, status: 'not-installed' })
  if (rows.length > 0 && rows.every((row) => row.status === 'disabled')) return libraryHealthTag(name, { loadError: false, status: 'disabled' })
  return libraryHealthTag(name, { loadError: false, status: 'success' })
})
watch(managedHealthTag, (tag) => emit('managed-health', tag), { immediate: true })

const managedSourceAutoUpdateSaving = ref(new Set<string>())
const managedSourceAutoUpdateDisabled = (row: ManagedContentRow): boolean => {
  const licensed = licenseFeatureEnabled(licenseOverview.value, row.key === 'waf' ? 'commercial_waf' : 'commercial_ip')
  return isReadOnly.value || isSlaveNode.value || !isAdmin.value || !licensed || managedDefenseServiceExpired.value || cloudServicesOff.value || !row.autoUpdateKnown || managedSourceAutoUpdateSaving.value.has(row.key)
}
const toggleManagedSourceAutoUpdate = async (row: ManagedContentRow, value: boolean): Promise<void> => {
  if (managedSourceAutoUpdateDisabled(row) || value === row.autoUpdate) return
  if (!value) {
    try {
      await ElMessageBox.confirm(t('common.app.views.secRules.lib.managedSourceAutoUpdateOffConfirm', { name: row.name }), t('common.app.views.secRules.lib.autoUpdateOffTitle'), {
        type: 'warning',
        confirmButtonText: t('common.app.views.secRules.lib.confirmOff'),
        cancelButtonText: t('common.app.views.secRules.common.cancel'),
      })
    } catch {
      return
    }
  }
  const source = row.key === 'waf' ? 'rule_packs' : 'ip_feed'
  managedSourceAutoUpdateSaving.value.add(row.key)
  try {
    await request.put('/license/managed-defense/auto-update', { source, auto_update: value })
    mfaAwareSuccess(t('common.app.views.secRules.msgs.updated'))
    await fetchCommercialLibraries()
  } finally {
    managedSourceAutoUpdateSaving.value.delete(row.key)
  }
}

// 弹框来源行：共享弹框只认归一后的行形状——版本空 = 尚未更新（与其它库同一占位），
// 状态标签随 status 键取色取词，开关位在未获授权或保存途中不可改。
const managedSourceRows = computed<RuleLibSourceRow[]>(() => managedContentRows.value.map((row) => ({
  key: row.key,
  name: row.name,
  sub: row.description,
  count: row.countValue === '—' ? '' : row.countValue,
  version: row.version === '—' ? '' : compactManagedVersion(row.version),
  status: row.status,
  statusTitle: row.error || undefined,
  autoUpdate: row.autoUpdate,
  autoUpdateKnown: row.autoUpdateKnown,
  autoUpdateDisabled: managedSourceAutoUpdateDisabled(row),
  autoUpdateLoading: managedSourceAutoUpdateSaving.value.has(row.key),
  autoUpdateAria: t('common.app.views.secRules.lib.managedSourceAutoUpdateAria', { name: row.name }),
  source: row,
})))

// —— 更新详情弹框：与其余规则库更新弹框同一会话范式（useLibUpdateDialog，DS-LG-12）——
// 端点走任务引擎：「立即更新」= 手动触发 rule-pack-update 任务（在跑 409 → 直接轮询
// 进度），状态 = 任务列表里该任务的那一行，日志 = 该任务的任务日志。任务状态 / 包
// 版本 / 最近更新归规则库表格的列，弹框内不再重复。
interface ManagedDefenseUpdateState {
  running: boolean
  status: string
  started_at: string
  finished_at: string
  result: string
}
const managedDefenseLogRef = ref<HTMLDivElement | null>(null)
// 托管内容状态（GET /license + 任务列表）重取：打开更新弹框、弹框观察到更新成功、弹框关闭
// 三个时点都取一次（2026-12-19 用户反馈：更新成功后卡头的 Lazy 威胁库标签没跟着变）。
// 关闭弹框也取，覆盖「运行还没被弹框观察到成功就关掉」的情况；否则要等 60 秒轮询。
const refreshManagedDefenseState = (): void => {
  void Promise.all([fetchCommercialLibraries(), fetchManagedDefenseTask()])
}
const managedDialog = useLibUpdateDialog<ManagedDefenseUpdateState>({
  apiPrefix: '/license/managed-defense',
  endpoints: {
    trigger: `/system/tasks/${MANAGED_DEFENSE_TASK_ID}/trigger`,
    status: '/system/tasks',
    logs: `/system/tasks/${MANAGED_DEFENSE_TASK_ID}/logs`,
  },
  logContainer: managedDefenseLogRef,
  errorLabel: 'Lazy threat library',
  normalizeStatus: (data) => {
    const tasks = (data as { tasks?: ManagedDefenseTaskInfo[] } | null)?.tasks
    const task = Array.isArray(tasks) ? tasks.find((item) => item.id === MANAGED_DEFENSE_TASK_ID) : undefined
    if (!task) return null
    return {
      running: task.status === 'running',
      status: task.status,
      started_at: task.last_run?.started_at ?? '',
      finished_at: task.last_run?.finished_at ?? '',
      result: task.last_run?.result ?? '',
    }
  },
  isRunning: (info) => info?.running === true,
  isFinished: (info) => info.running !== true,
  isSuccess: (info) => info.result === 'success',
  onSuccess: refreshManagedDefenseState,
  onOpen: refreshManagedDefenseState,
})
const {
  visible: managedDefenseDialogVisible,
  logs: managedDefenseUpdateLog,
  logsError: managedDefenseLogsError,
  autoRefresh: managedDefenseLogAutoRefresh,
  updating: managedDefenseRunning,
  starting: managedDefenseSyncing,
  onOpened: onManagedDefenseDialogOpened,
  onClosed: onManagedDefenseDialogClosedBase,
  confirmUpdate: confirmManagedDefenseUpdate,
} = managedDialog
// 弹框关闭：先结束弹框会话，再重取托管内容状态（模板 @closed 绑定的就是这一份）。
const onManagedDefenseDialogClosed = (): void => {
  onManagedDefenseDialogClosedBase()
  refreshManagedDefenseState()
}

const syncManagedDefense = async (): Promise<void> => {
  if (managedDefenseSyncDisabled.value) return
  await confirmManagedDefenseUpdate()
}

const managedDefenseRefreshTimer = createVisibilityIntervals({
  intervals: [{
    tick: () => {
      void fetchCommercialLibraries()
      void fetchManagedDefenseTask()
    },
    ms: 60_000,
  }],
})
onMounted(() => {
  void fetchCommercialLibraries()
  void fetchManagedDefenseTask()
  managedDefenseRefreshTimer.start()
})
onUnmounted(() => {
  managedDefenseRefreshTimer.stop()
  managedDialog.dispose()
})
</script>

<style scoped>
.slave-note { margin-top: var(--form-note-gap); }
.lib-name { display: flex; align-items: center; gap: 12px; min-width: 0; }
.lib-icon { flex-shrink: 0; width: 28px; height: 28px; display: flex; align-items: center; justify-content: center; }
.lib-icon--crs { background: var(--primary-bg); color: var(--primary); }
.lib-icon--ip { background: var(--success-bg); color: var(--el-color-success-dark-2); }
.lib-icon--threat { background: var(--danger-bg); color: var(--danger); }
.lib-icon--crawler { background: var(--warning-bg); color: var(--el-color-warning-dark-2); }
.lib-name-text { min-width: 0; }
.lib-name-main { font-weight: 600; color: var(--el-text-color-primary); }
.lib-name-sub { color: var(--text-secondary); font-size: 12px; overflow-wrap: anywhere; }
.lib-version { font-family: 'SF Mono', 'Monaco', 'Menlo', monospace; font-size: 12px; white-space: nowrap; }
.lib-count { font-variant-numeric: tabular-nums; }
</style>
