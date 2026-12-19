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

  <el-dialog
  v-model="managedDefenseDialogVisible"
  width="min(960px, 94vw)"
  destroy-on-close
  @opened="onManagedDefenseDialogOpened"
  @closed="onManagedDefenseDialogClosed"
  class="dlg-form"
>
    <template #header>
      <DialogHeader :icon="Lock" :title="t('common.app.taskNames.managedDefenseUpdate')" :subtitle="t('common.app.views.secRules.lib.managedDialogSubtitle')" tone-class="lib-icon--crs" />
    </template>

    <DialogSectionHeader :title="t('common.app.views.secRules.updateDialogs.threatSourceSection')" />
    <FormNote v-if="!commercialLibraryLoaded" block><p>{{ t('common.app.views.secRules.lib.managedContentLoading') }}</p></FormNote>
    <FormNote v-else-if="commercialLibraryError" block :tone="licenseOverview ? 'warning' : 'error'">
      <p>{{ t(licenseOverview ? 'common.app.views.secRules.lib.managedContentRefreshFailed' : 'common.app.views.secRules.lib.managedContentLoadFailed') }}</p>
    </FormNote>
    <div class="dialog-panel dialog-panel--flush library-sources-panel">
      <el-table :data="managedContentRows" size="small" class="ds-table threat-source-table">
        <el-table-column :label="t('common.app.views.secRules.updateDialogs.colSource')" min-width="260">
          <template #default="{ row }">
            <div class="lib-name-text">
              <div class="lib-name-main">{{ row.name }}</div>
              <div class="lib-name-sub">{{ row.description }}</div>
            </div>
          </template>
        </el-table-column>
        <el-table-column class-name="is-num" :label="t('common.app.views.secRules.lib.colCountSize')" width="100">
          <template #default="{ row }"><span class="lib-count" :title="row.count">{{ row.countValue }}</span></template>
        </el-table-column>
        <el-table-column :label="t('common.app.views.secRules.lib.colVersion')" width="110">
          <template #default="{ row }"><span class="lib-version managed-source-version" :title="row.version">{{ compactManagedVersion(row.version) }}</span></template>
        </el-table-column>
        <el-table-column :label="t('common.app.views.secRules.common.status')" width="110">
          <template #default="{ row }">
            <StatusTag :tone="libraryTone(row.status)" :title="row.error || undefined">{{ libraryStatusLabel(row.status) }}</StatusTag>
          </template>
        </el-table-column>
        <el-table-column :label="t('common.app.views.secRules.lib.colAutoUpdate')" width="90">
          <template #default="{ row }">
            <span v-if="!row.autoUpdateKnown" class="text-secondary" :title="t('common.app.views.secRules.lib.autoUpdateUnknownTip')">—</span>
            <el-switch
              v-else
              :model-value="row.autoUpdate"
              :loading="managedSourceAutoUpdateSaving.has(row.key)"
              :disabled="managedSourceAutoUpdateDisabled(row as ManagedContentRow)"
              :aria-label="t('common.app.views.secRules.lib.managedSourceAutoUpdateAria', { name: row.name })"
              @change="(value: string | number | boolean) => toggleManagedSourceAutoUpdate(row as ManagedContentRow, value === true)"
            />
          </template>
        </el-table-column>
      </el-table>
    </div>

    <RuleLibScheduleEditor
      :days="managedSchedule.days"
      :time="managedSchedule.time"
      :disabled="managedScheduleControlDisabled"
      :unavailable-hint="managedScheduleHint"
      :saving="managedScheduleSaving"
      :tz="scheduleTz"
      @save="saveManagedSchedule"
    />
    <DialogSectionHeader :title="t('common.app.views.secRules.lib.managedStatusTitle')" />
    <FormNote v-if="managedDefenseTaskError" block tone="warning"><p>{{ t('common.app.views.secRules.lib.managedTaskLoadFailed') }}</p></FormNote>
    <div class="dialog-panel">
      <FormRow :label="t('common.app.views.secRules.lib.managedTaskStatus')">
        <StatusTag v-if="managedDefenseTask" :tone="libraryTone(managedDefenseTask.status)">{{ libraryStatusLabel(managedDefenseTask.status) }}</StatusTag>
        <span v-else class="text-secondary">—</span>
      </FormRow>
      <FormRow :label="t('common.app.views.secRules.lib.managedPackageVersion')">
        <span class="lib-version" :title="managedPackageVersionSnapshot">{{ managedPackageVersionSnapshot }}</span>
      </FormRow>
      <FormRow :label="t('common.app.views.secRules.lib.managedLastUpdate')">
        <span>{{ managedLatestUpdateSnapshot }}</span>
      </FormRow>
    </div>

    <DialogSectionHeader :title="t('common.app.views.secRules.updateDialogs.updateLog')" />
    <div class="log-toolbar">
      <el-switch v-model="managedDefenseLogAutoRefresh" :active-text="t('common.app.views.secRules.updateDialogs.autoRefresh')" />
      <LogToolbarActions :text="managedDefenseUpdateLog" :paused="!managedDefenseLogAutoRefresh" @update:paused="managedDefenseLogAutoRefresh = !$event" />
      <el-text v-if="managedDefenseLogError" type="danger" size="small">{{ t('common.app.views.secRules.lib.managedLogLoadFailed') }}</el-text>
    </div>
    <div class="dialog-panel dialog-panel--flush">
      <div ref="managedDefenseUpdateLogRef" class="update-log-container update-log-container--compact">
        <div v-if="managedDefenseLogTruncated" class="log-meta">{{ t('common.app.views.logStorage.truncatedNotice') }}</div>
        <pre v-if="managedDefenseUpdateLog" class="update-log-content">{{ managedDefenseUpdateLog }}</pre>
        <EmptyState v-else-if="!managedDefenseLogError" :description="t('common.app.views.secRules.updateDialogs.emptyUpdateLog')" :image-size="60" />
      </div>
    </div>
    <template #footer>
      <div style="display: flex; align-items: center;">
        <LogStorageBar log-key="task:rule-pack-update" :label="t('common.app.views.secRules.lib.managedUpdateLog')" style="margin-right: auto" />
        <el-button size="default" @click="managedDefenseDialogVisible = false">{{ t('common.app.views.secRules.common.close') }}</el-button>
        <el-button size="default" type="primary" :disabled="managedDefenseSyncDisabled" :loading="managedDefenseSyncing" @click="syncManagedDefense">{{ t('common.app.views.secRules.updateDialogs.updateNow') }}</el-button>
      </div>
    </template>
  </el-dialog>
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

import DialogHeader from '@/components/DialogHeader.vue'
import DialogSectionHeader from '@/components/DialogSectionHeader.vue'
import EmptyState from '@/components/common/EmptyState.vue'
import FormNote from '@/components/common/FormNote.vue'
import FormRow from '@/components/common/FormRow.vue'
import LogToolbarActions from '@/components/common/LogToolbarActions.vue'
import LogStorageBar from '@/components/LogStorageBar.vue'
import RuleLibScheduleEditor from '@/components/RuleLibScheduleEditor.vue'
import StatusTag from '@/components/common/StatusTag.vue'
import { useLogTailPolling } from '@/composables/useLogTailPolling'
import { createVisibilityIntervals } from '@/composables/useVisibilityIntervals'
import { useAuthStore } from '@/stores/auth'
import type { APIResponse } from '@/types'
import type { LicenseOverview } from '@/types/license'
import { request, mfaAwareSuccess } from '@/utils/api'
import { formatDate } from '@/utils/date'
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

interface ManagedDefenseTaskInfo {
  id: string
  status: string
  loop_on?: boolean
  next_run_at?: string
  role_applicable?: boolean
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
const managedScheduleControlDisabled = computed(() => isReadOnly.value || isSlaveNode.value || !isAdmin.value)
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
const managedDefenseTaskControlDisabled = computed(() => isReadOnly.value || isSlaveNode.value || !isAdmin.value || !managedDefenseLicensed.value || managedDefenseServiceExpired.value || !managedDefenseTaskKnown.value || managedAutoUpdateSaving.value)
const managedDefenseSyncDisabled = computed(() => isReadOnly.value || isSlaveNode.value || !isAdmin.value || !managedDefenseLicensed.value || managedDefenseServiceExpired.value || managedDefenseSyncing.value)

const managedWafInstalled = computed(() => (licenseOverview.value?.rule_packs.length ?? 0) > 0)
const managedIpInstalled = computed(() => Boolean(licenseOverview.value?.ip_feed.synced_at))
const managedWafRuleCount = computed(() => (licenseOverview.value?.rule_packs ?? []).reduce((total, pack) => total + pack.rule_count, 0))
const managedIpAddressCount = computed(() => {
  const feed = licenseOverview.value?.ip_feed
  return managedIpInstalled.value ? (feed?.tier1_count ?? 0) + (feed?.tier2_count ?? 0) : 0
})
const managedLibraryCount = computed(() => {
  if (commercialLibraryError.value) return '—'
  return t('common.app.views.secRules.lib.managedLibraryCounts', {
    rules: managedWafInstalled.value ? formatInt(managedWafRuleCount.value) : '—',
    addresses: managedIpInstalled.value ? formatInt(managedIpAddressCount.value) : '—',
  })
})
const managedPackageVersionSnapshot = computed(() => {
  if (!licenseOverview.value) return '—'
  const version = licenseOverview.value.managed_defense?.policy_version
  if (version) return version
  return managedWafInstalled.value || managedIpInstalled.value ? '—' : t('common.app.views.secRules.lib.notInstalled')
})
const compactManagedVersion = (raw: string): string => {
  if (raw === '—' || raw === t('common.app.views.secRules.lib.notInstalled')) return raw
  const date = raw.match(/^(\d{4}\.\d{2}\.\d{2})/)
  if (date) return date[1]
  if (raw.startsWith('mds-') && raw.length > 12) return `mds-${raw.slice(4, 12)}`
  return raw
}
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
    status: failed || contentFailed ? 'failed' : !wafEnabled && !ipEnabled ? 'disabled' : installed ? 'idle' : 'not-installed',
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
    openManagedDefenseDialog()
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
      status: wafError ? 'failed' : !wafEnabled ? 'disabled' : managedWafInstalled.value ? 'idle' : 'not-installed',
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
      status: ipError ? 'failed' : !ipEnabled ? 'disabled' : managedIpInstalled.value ? 'idle' : 'not-installed',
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
  return isReadOnly.value || isSlaveNode.value || !isAdmin.value || !licensed || managedDefenseServiceExpired.value || !row.autoUpdateKnown || managedSourceAutoUpdateSaving.value.has(row.key)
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

const managedDefenseDialogVisible = ref(false)
const managedDefenseUpdateLogRef = ref<HTMLDivElement | null>(null)
const managedDefenseUpdateLog = ref('')
const managedDefenseLogError = ref(false)
const managedDefenseLogTruncated = ref(false)
const managedDefenseLogAutoRefresh = ref(true)
const managedDefenseSyncing = ref(false)
const managedDefenseLogs = useLogTailPolling({
  interval: 5000,
  content: managedDefenseUpdateLog,
  container: managedDefenseUpdateLogRef,
  isActive: () => managedDefenseDialogVisible.value,
  fetch: async () => {
    const res = await request.get<APIResponse<{ content: string; truncated?: boolean }>>(`/system/tasks/${MANAGED_DEFENSE_TASK_ID}/logs`, { silent: true })
    if (!managedDefenseDialogVisible.value) return null
    if (!res.data) throw new TypeError('missing managed defense logs')
    managedDefenseLogError.value = false
    managedDefenseLogTruncated.value = res.data.truncated === true
    return res.data.content.trim()
  },
  onError: () => { managedDefenseLogError.value = true },
})

const openManagedDefenseDialog = (): void => {
  managedDefenseDialogVisible.value = true
  managedDefenseUpdateLog.value = ''
  managedDefenseLogError.value = false
  managedDefenseLogTruncated.value = false
  if (managedDefenseLogAutoRefresh.value) managedDefenseLogs.start()
  else void managedDefenseLogs.refresh()
  void fetchManagedDefenseTask()
}
const onManagedDefenseDialogOpened = (): void => {
  void fetchCommercialLibraries()
  void fetchManagedDefenseTask()
}
const onManagedDefenseDialogClosed = (): void => {
  managedDefenseLogs.stop()
  managedDefenseUpdateLog.value = ''
  managedDefenseLogTruncated.value = false
}
watch(managedDefenseLogAutoRefresh, (enabled) => {
  if (!managedDefenseDialogVisible.value) return
  if (enabled) managedDefenseLogs.start()
  else managedDefenseLogs.stop()
})

const syncManagedDefense = async (): Promise<void> => {
  if (managedDefenseSyncDisabled.value) return
  managedDefenseSyncing.value = true
  try {
    await request.post('/license/sync')
    mfaAwareSuccess(t('common.app.views.secRules.lib.managedSyncDone'))
    await Promise.all([fetchCommercialLibraries(), fetchManagedDefenseTask()])
  } catch {
    // 请求层已提示；保留弹框以查看分类状态与共享任务日志。
  } finally {
    managedDefenseSyncing.value = false
  }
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
  managedDefenseLogs.stop()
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
.managed-source-version { overflow-wrap: anywhere; }
.lib-count { font-variant-numeric: tabular-nums; }
.update-log-container { min-height: 320px; max-height: 480px; overflow: auto; background: var(--surface-code-soft); padding: 12px; }
.update-log-container--compact { min-height: 200px; max-height: 240px; }
.update-log-content { margin: 0; color: var(--border); font-family: 'SF Mono', 'Monaco', 'Menlo', 'Consolas', monospace; font-size: 12px; line-height: 1.7; white-space: pre-wrap; word-break: break-all; }
:deep(.dh-icon.lib-icon--crs) { background: var(--primary-bg); color: var(--primary); }
</style>
