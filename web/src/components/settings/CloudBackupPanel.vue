<template>
  <!-- 云备份页签内容：计划设置、运行状态、恢复密钥、云端历史（下载 / 恢复）。
       与「本地备份」页签结构相同；页签首次显示才读取云端，动作按钮由弹框页脚经 expose 调用。 -->
  <FormNote v-if="!licensed" block><p>{{ t('app.settings.cloudBackup.proHint') }}</p></FormNote>
  <!-- 云服务关闭是独立于授权的状态：说明去哪里开启，不套用「离线授权无凭据」的文案。 -->
  <FormNote v-else-if="cloudServicesOff" block><p>{{ t('app.settings.license.cloudServicesOffNote') }}</p></FormNote>
  <template v-else>
    <FormNote v-if="cloudUnavailable" block><p>{{ t('app.settings.cloudBackup.cloudUnavailable') }}</p></FormNote>
    <template v-else>
      <InlineErrorState
        v-if="loadFailed"
        :message="t('app.settings.cloudBackup.loadFailed')"
        :reason="loadErrorReason"
        :retry-label="t('app.settings.basic.actions.retry')"
        :retrying="listLoading"
        @retry="fetchStatus"
      />
      <el-form v-else label-position="left" label-width="auto" class="cloud-backup-form" @submit.prevent>
        <DialogSectionHeader :title="t('app.settings.cloudBackup.scheduleHeading')" />
        <el-form-item :label="t('app.settings.cloudBackup.enableLabel')">
          <el-switch v-model="form.enabled" :disabled="busy || !loaded" />
          <FormNote :text="t('app.settings.cloudBackup.enableHint')" />
        </el-form-item>
        <el-form-item :label="t('app.settings.cloudBackup.intervalLabel')">
          <el-select v-model="form.interval_hours" :disabled="busy || !loaded" style="width: var(--form-control-w-short)">
            <el-option
              v-for="hours in CLOUD_BACKUP_INTERVALS"
              :key="hours"
              :value="hours"
              :label="hours >= 24 && hours % 24 === 0 ? t('app.settings.cloudBackup.intervalDays', { n: hours / 24 }) : t('app.settings.cloudBackup.intervalHours', { n: hours })"
            />
          </el-select>
        </el-form-item>
        <el-form-item :label="t('app.settings.cloudBackup.keepLabel')">
          <el-select v-model="form.keep" :disabled="busy || !loaded" style="width: var(--form-control-w-short)">
            <el-option v-for="keep in CLOUD_BACKUP_KEEP" :key="keep" :value="keep" :label="t('app.settings.cloudBackup.keepCount', { n: keep })" />
          </el-select>
        </el-form-item>
        <template v-if="recoveryKeyValue">
          <DialogSectionHeader :title="t('app.settings.cloudBackup.recoveryKeyTitle')" />
          <FormNote block tone="warning"><p>{{ t('app.settings.cloudBackup.recoveryKeyHint') }}</p></FormNote>
          <div class="recovery-key-panel">
            <span class="license-code">{{ recoveryKeyValue }}</span>
            <el-button size="small" type="primary" plain @click="copyRecoveryKey">{{ t('app.settings.cloudBackup.copyBtn') }}</el-button>
          </div>
        </template>
      </el-form>
      <!-- 与本地备份页签同一结构：历史区的标题行给出上次 / 下次备份，表头之下是历史列表。 -->
      <section class="cloud-backup-list-section">
        <DialogSectionHeader :title="t('app.settings.cloudBackup.historyHeading')" :description="cloudHistorySummary" />
        <div class="dialog-panel dialog-panel--flush cloud-restore-list">
          <el-table class="ds-table" v-loading="historyLoading" :data="backups" size="small" :max-height="360">
            <el-table-column class-name="is-time" :label="t('app.settings.cloudBackup.colTime')" width="176">
              <template #default="{ row }">{{ formatDate(row.created_at) }}</template>
            </el-table-column>
            <el-table-column :label="t('app.settings.cloudBackup.colNode')" min-width="120" show-overflow-tooltip>
              <template #default="{ row }">{{ row.node_name || row.node_id || '—' }}</template>
            </el-table-column>
            <el-table-column :label="t('app.settings.cloudBackup.colVersion')" width="100">
              <template #default="{ row }">{{ row.lb_version || '—' }}</template>
            </el-table-column>
            <el-table-column :label="t('app.settings.cloudBackup.colSize')" width="90">
              <template #default="{ row }">{{ row.size_bytes > 0 ? formatBytes(row.size_bytes) : '-' }}</template>
            </el-table-column>
            <!-- 与本地备份历史同一组动作：下载得到与本地备份同格式的文件，可经「导入」还原。 -->
            <el-table-column :label="t('app.settings.basic.autoBackup.colActions')" width="140">
              <template #default="{ row }">
                <div class="row-actions">
                  <el-button link type="primary" size="small" :disabled="busy" @click="openDownload(row as CloudBackupItem)">
                    {{ t('app.settings.basic.autoBackup.download') }}
                  </el-button>
                  <el-button link type="warning" size="small" :disabled="busy" @click="openCloudRestore(row as CloudBackupItem)">
                    {{ t('app.settings.cloudBackup.restoreAction') }}
                  </el-button>
                </div>
              </template>
            </el-table-column>
            <template #empty><EmptyState :description="emptyText" :image-size="70" /></template>
          </el-table>
        </div>
      </section>
    </template>
  </template>

  <CloudRestoreDialog v-model:visible="restoreVisible" :backup="restoreBackup" :disabled="disabled" />

  <!-- 下载云备份：本节点上传的备份凭设备密钥即可解开，其他节点上传的需要恢复密钥（与还原同一条取回链）。 -->
  <el-dialog v-model="downloadVisible" width="min(480px, 94vw)" class="dlg-form" destroy-on-close append-to-body :close-on-click-modal="false">
    <template #header>
      <DialogHeader :icon="Download" :title="t('app.settings.cloudBackup.downloadTitle')" />
    </template>
    <el-form label-position="left" label-width="auto" @submit.prevent="downloadToFile">
      <el-form-item :label="t('app.restore.recoveryKeyLabel')">
        <el-input
          v-model="downloadKey"
          type="password"
          show-password
          autocomplete="off"
          style="width: var(--form-control-w-long)"
          :placeholder="t('app.restore.recoveryKeyPlaceholder')"
          :disabled="downloading"
          @keyup.enter="downloadToFile"
        />
        <FormNote block scope="field"><p>{{ t('app.settings.cloudBackup.downloadKeyHint') }}</p></FormNote>
      </el-form-item>
    </el-form>
    <template #footer>
      <el-button size="default" :disabled="downloading" @click="downloadVisible = false">{{ t('app.settings.basic.actions.cancel') }}</el-button>
      <el-button size="default" type="primary" :loading="downloading" @click="downloadToFile">{{ t('app.settings.basic.autoBackup.download') }}</el-button>
    </template>
  </el-dialog>
</template>

<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { ElMessageBox } from 'element-plus'
import { useI18n } from 'vue-i18n'
import { Download } from '@element-plus/icons-vue'

import DialogHeader from '@/components/DialogHeader.vue'
import DialogSectionHeader from '@/components/DialogSectionHeader.vue'
import EmptyState from '@/components/common/EmptyState.vue'
import FormNote from '@/components/common/FormNote.vue'
import InlineErrorState from '@/components/common/InlineErrorState.vue'
import CloudRestoreDialog from '@/components/settings/CloudRestoreDialog.vue'
import type { APIResponse } from '@/types'
import type { CloudBackupItem, CloudBackupSettingsResponse } from '@/types/license'
import { ApiRequestError, mfaAwareSuccess, request } from '@/utils/api'
import { normalizeCloudBackupStatus } from '@/utils/cloudBackupStatus'
import { copyText } from '@/utils/copy'
import { saveBlob } from '@/utils/download'
import { formatDate } from '@/utils/date'
import { toast } from '@/utils/feedback'
import { formatBytes } from '@/utils/formatBytes'

defineOptions({ name: 'CloudBackupPanel' })

const props = defineProps<{
  licensed: boolean
  disabled: boolean
  /** 本节点关闭了云服务：云备份整体不可用（表单、立即备份、恢复密钥都不渲染）。 */
  cloudServicesOff?: boolean
}>()

const { t } = useI18n()
const CLOUD_BACKUP_INTERVALS = [6, 12, 24, 48, 168] as const
const CLOUD_BACKUP_KEEP = [7, 14, 30] as const

const form = ref({ enabled: false, interval_hours: 24, keep: 14 })
const status = ref<CloudBackupSettingsResponse | null>(null)
const backups = ref<CloudBackupItem[]>([])
const loaded = ref(false)
const loadFailed = ref(false)
const cloudUnavailable = ref(false)
const loadErrorReason = ref('')
const saving = ref(false)
const running = ref(false)
const recoveryLoading = ref(false)
const listLoading = ref(false)
const downloading = ref(false)
const recoveryKeyValue = ref('')
let recoveryGeneration = 0
let disposed = false
const busy = computed(() => saving.value || running.value || recoveryLoading.value || listLoading.value || downloading.value)
// 页脚动作的统一禁用态：未读到可用状态（读取失败 / 云端不可用）或已有动作在途时不可再发。
const blocked = computed(() => busy.value || !loaded.value)
// 转圈只在读取在途或首读未返回时出现：读取失败 / 云端不可用后由空态文字说明，不得压着文字常转。
const historyLoading = computed(
  () => listLoading.value || (!loaded.value && !loadFailed.value && !cloudUnavailable.value)
)

// 上次备份带上结果：失败的那次也是「上次」，不能说成「上次成功」。
const lastRunText = computed(() => {
  // 没有状态数据（读取失败）是「未知」，不得说成「尚未执行」。
  if (!status.value) return '—'
  const result = status.value.last_result
  const time = status.value.last_run_at ? formatDate(status.value.last_run_at) : ''
  if (!time) return t('app.settings.cloudBackup.lastNever')
  if (result !== 'success' && result !== 'failed') return time
  return t('app.settings.cloudBackup.lastRunWithResult', {
    time,
    result: t(result === 'success' ? 'app.settings.cloudBackup.lastSuccess' : 'app.settings.cloudBackup.lastFailed'),
  })
})
const nextRunLabel = computed(() => status.value?.next_run_at ? formatDate(status.value.next_run_at) : '—')
const usageLabel = computed(() => {
  const used = status.value?.cloud_usage_bytes
  if (!used || used <= 0) return ''
  const quota = status.value?.cloud_quota_bytes
  const usedText = formatBytes(used)
  return quota && quota > 0 ? t('app.settings.cloudBackup.usageValue', { used: usedText, quota: formatBytes(quota) }) : usedText
})
// 历史区标题行：上次（带结果）/ 下次备份，云端有用量时接在后面。
const cloudHistorySummary = computed(() => {
  const summary = t('app.settings.cloudBackup.historySummary', { last: lastRunText.value, next: nextRunLabel.value })
  return usageLabel.value ? `${summary} · ${usageLabel.value}` : summary
})
const emptyText = computed(() => t(loadFailed.value ? 'app.settings.cloudBackup.restoreLoadFailed' : 'app.settings.cloudBackup.restoreEmpty'))

const applyState = (data: CloudBackupSettingsResponse): void => {
  form.value = {
    enabled: data.enabled === true,
    interval_hours: data.interval_hours || 24,
    keep: data.keep || 14,
  }
  status.value = normalizeCloudBackupStatus(data)
  backups.value = data.backups ?? []
  loaded.value = true
}

const isCloudBackupSettingsResponse = (data: CloudBackupSettingsResponse | undefined): data is CloudBackupSettingsResponse => {
  if (!data) return false
  return typeof data.enabled === 'boolean'
    && typeof data.interval_hours === 'number' && Number.isFinite(data.interval_hours)
    && typeof data.keep === 'number' && Number.isFinite(data.keep)
}

const fetchStatus = async (): Promise<void> => {
  if (!props.licensed || listLoading.value) return
  listLoading.value = true
  loadFailed.value = false
  cloudUnavailable.value = false
  loadErrorReason.value = ''
  try {
    const res = await request.get<APIResponse<CloudBackupSettingsResponse>>('/settings/cloud-backup', { silent: true })
    if (disposed) return
    if (res.data?.licensed === false) {
      // 离线专业版/无云端能力是成功响应声明的合法状态，不是读取失败。
      loaded.value = false
      status.value = null
      backups.value = []
      cloudUnavailable.value = true
    } else if (isCloudBackupSettingsResponse(res.data)) applyState(res.data)
    else {
      loaded.value = false
      loadFailed.value = true
      loadErrorReason.value = t('app.settings.cloudBackup.statusUnavailable')
    }
  } catch (error) {
    if (disposed) return
    loaded.value = false
    loadFailed.value = true
    loadErrorReason.value = error instanceof Error && error.message
      ? error.message
      : t('app.settings.cloudBackup.statusUnavailable')
  } finally {
    listLoading.value = false
  }
}

// 页签首次显示才挂载本组件：挂载即读一次云端状态，切走页签即卸载。
onMounted(() => {
  void fetchStatus()
})

const saveSettings = async (): Promise<void> => {
  if (!props.licensed || props.disabled || saving.value || !loaded.value) return
  saving.value = true
  try {
    await request.put('/settings/cloud-backup', { ...form.value })
    mfaAwareSuccess(t('app.settings.cloudBackup.saved'))
    await fetchStatus()
  } catch {
    // 全局拦截器展示稳定消息键；表单保留用户已填值。
  } finally {
    saving.value = false
  }
}

const runNow = async (): Promise<void> => {
  if (!props.licensed || props.disabled || running.value || !loaded.value) return
  running.value = true
  try {
    try {
      await ElMessageBox.confirm(t('app.settings.cloudBackup.runConfirm'), t('app.settings.cloudBackup.runBtn'), {
        type: 'info',
        confirmButtonText: t('app.settings.cloudBackup.runBtn'),
        cancelButtonText: t('app.settings.basic.actions.cancel'),
      })
    } catch {
      return
    }
    await request.post('/settings/cloud-backup/run')
    mfaAwareSuccess(t('app.settings.cloudBackup.runStarted'))
    await fetchStatus()
  } catch {
    // 全局拦截器展示 409/502 等真实失败原因。
  } finally {
    running.value = false
  }
}

const showRecoveryKey = async (): Promise<void> => {
  if (!props.licensed || props.disabled || recoveryLoading.value || !loaded.value) return
  const generation = ++recoveryGeneration
  recoveryLoading.value = true
  try {
    const res = await request.get<APIResponse<{ recovery_key: string }>>('/settings/cloud-backup/recovery-key', { silent: true })
    if (generation !== recoveryGeneration || disposed) return
    recoveryKeyValue.value = res.data?.recovery_key ?? ''
  } catch (error) {
    if (generation !== recoveryGeneration || disposed) return
    if (error instanceof ApiRequestError && error.status === 409 && error.messageKey === 'cloudBackup.recoveryKeyShownOnce') {
      toast.warning(t('app.settings.cloudBackup.shownOnceNotice'))
    }
  } finally {
    if (generation === recoveryGeneration) recoveryLoading.value = false
  }
}

const copyRecoveryKey = async (): Promise<void> => {
  if (await copyText(recoveryKeyValue.value)) mfaAwareSuccess(t('app.settings.cloudBackup.copied'))
}

const restoreVisible = ref(false)
const restoreBackup = ref<CloudBackupItem | null>(null)
const openCloudRestore = (item: CloudBackupItem): void => {
  if (!props.licensed || props.disabled || busy.value) return
  restoreBackup.value = item
  restoreVisible.value = true
}

const downloadVisible = ref(false)
const downloadKey = ref('')
const downloadTarget = ref<CloudBackupItem | null>(null)
const openDownload = (item: CloudBackupItem): void => {
  if (!props.licensed || props.disabled || busy.value) return
  downloadTarget.value = item
  downloadVisible.value = true
}
const downloadToFile = async (): Promise<void> => {
  const item = downloadTarget.value
  if (!item || downloading.value) return
  downloading.value = true
  try {
    // 备份含证书与私钥，体积可能较大，禁用默认超时。
    const key = downloadKey.value.trim()
    const blob = await request.post<Blob>(
      '/settings/cloud-backup/download',
      { backup_id: item.backup_id, ...(key ? { recovery_key: key } : {}) },
      { responseType: 'blob', timeout: 0, headers: { 'Content-Type': 'application/json' } },
    )
    saveBlob(blob, `cloud-${item.backup_id.replace(/[^\w.-]/g, '')}.lbbak`)
    downloadVisible.value = false
  } catch {
    // 全局拦截器已提示（含 Blob 错误体解析）；弹框保留，可改恢复密钥重试。
  } finally {
    downloading.value = false
  }
}

onUnmounted(() => {
  disposed = true
  recoveryGeneration++
  recoveryKeyValue.value = ''
})

defineExpose({ fetchStatus, saveSettings, runNow, showRecoveryKey, saving, running, recoveryLoading, busy, blocked })
</script>

<style scoped>
.license-code { overflow-wrap: anywhere; }
.recovery-key-panel { display: flex; align-items: center; gap: var(--sp-12); }
.recovery-key-panel .license-code { flex: 1; }
.cloud-restore-list { margin-bottom: var(--sp-12); }
.cloud-backup-list-section { margin-top: 16px; }
</style>
