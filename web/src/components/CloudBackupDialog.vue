<template>
  <el-dialog v-model="visible" class="dlg-form" width="min(960px, 94vw)" destroy-on-close @opened="onOpened" @close="onClose">
    <template #header>
      <DialogHeader :icon="UploadFilled" :title="t('app.settings.cloudBackup.card')" :subtitle="t('app.settings.cloudBackup.dialogSubtitle')" />
    </template>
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
      <el-form label-position="left" label-width="auto" class="cloud-backup-form" @submit.prevent>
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
        <DialogSectionHeader :title="t('app.settings.cloudBackup.statusHeading')" />
        <el-form-item :label="t('app.settings.cloudBackup.lastRunLabel')"><span>{{ lastRunLabel }}</span></el-form-item>
        <el-form-item :label="t('app.settings.cloudBackup.lastResultLabel')"><StatusTag :tone="backupResultTone(status?.last_result)">{{ lastResultLabel }}</StatusTag></el-form-item>
        <el-form-item :label="t('app.settings.cloudBackup.nextRunLabel')"><span>{{ nextRunLabel }}</span></el-form-item>
        <el-form-item v-if="usageLabel" :label="t('app.settings.cloudBackup.usageLabel')"><span>{{ usageLabel }}</span></el-form-item>
        <template v-if="recoveryKeyValue">
          <DialogSectionHeader :title="t('app.settings.cloudBackup.recoveryKeyTitle')" />
          <FormNote block tone="warning"><p>{{ t('app.settings.cloudBackup.recoveryKeyHint') }}</p></FormNote>
          <div class="recovery-key-panel">
            <span class="license-code">{{ recoveryKeyValue }}</span>
            <el-button size="small" type="primary" plain @click="copyRecoveryKey">{{ t('app.settings.cloudBackup.copyBtn') }}</el-button>
          </div>
        </template>
        <DialogSectionHeader :title="t('app.settings.cloudBackup.historyHeading')" />
        <div class="dialog-panel dialog-panel--flush cloud-restore-list">
          <el-table class="ds-table" v-loading="historyLoading" :data="backups" size="small" :max-height="360">
            <el-table-column class-name="is-time" :label="t('app.settings.cloudBackup.colTime')" width="176">
              <template #default="{ row }">{{ formatDate(row.created_at) }}</template>
            </el-table-column>
            <el-table-column :label="t('app.settings.cloudBackup.colNode')" min-width="140" show-overflow-tooltip>
              <template #default="{ row }">{{ row.node_name || row.node_id || '—' }}</template>
            </el-table-column>
            <el-table-column :label="t('app.settings.cloudBackup.colVersion')" width="110">
              <template #default="{ row }">{{ row.lb_version || '—' }}</template>
            </el-table-column>
            <el-table-column :label="t('app.settings.cloudBackup.colSize')" width="100">
              <template #default="{ row }">{{ row.size_bytes > 0 ? formatBytes(row.size_bytes) : '-' }}</template>
            </el-table-column>
            <el-table-column :label="t('app.settings.cloudBackup.restoreAction')" width="90">
              <template #default="{ row }">
                <div class="row-actions">
                  <el-button link type="primary" size="small" :disabled="busy" @click="openCloudRestore(row as CloudBackupItem)">
                    {{ t('app.settings.cloudBackup.restoreAction') }}
                  </el-button>
                </div>
              </template>
            </el-table-column>
            <template #empty><EmptyState :description="emptyText" :image-size="70" /></template>
          </el-table>
        </div>
      </el-form>
      </template>
    </template>
    <template #footer>
      <div class="cloud-backup-footer">
        <div v-if="licensed && !cloudUnavailable && !cloudServicesOff" class="cloud-backup-footer__secondary">
          <el-button size="default" plain :loading="running" :disabled="busy || !loaded" @click="runNow">{{ t('app.settings.cloudBackup.runBtn') }}</el-button>
          <el-button size="default" :loading="recoveryLoading" :disabled="busy || !loaded" @click="showRecoveryKey">{{ t('app.settings.cloudBackup.recoveryKeyBtn') }}</el-button>
        </div>
        <el-button size="default" @click="visible = false">{{ t('app.settings.basic.actions.close') }}</el-button>
        <el-button v-if="licensed && !cloudUnavailable && !cloudServicesOff" size="default" type="primary" :loading="saving" :disabled="busy || !loaded" @click="saveSettings">{{ t('app.settings.cloudBackup.saveBtn') }}</el-button>
      </div>
    </template>
  </el-dialog>

  <CloudRestoreDialog
    v-model:visible="restoreVisible"
    :backup="restoreBackup"
    :disabled="disabled"
    @success="$emit('restored')"
  />
</template>

<script setup lang="ts">
import { computed, onUnmounted, ref } from 'vue'
import { ElMessageBox } from 'element-plus'
import { useI18n } from 'vue-i18n'
import { UploadFilled } from '@element-plus/icons-vue'

import DialogHeader from '@/components/DialogHeader.vue'
import DialogSectionHeader from '@/components/DialogSectionHeader.vue'
import EmptyState from '@/components/common/EmptyState.vue'
import FormNote from '@/components/common/FormNote.vue'
import InlineErrorState from '@/components/common/InlineErrorState.vue'
import StatusTag from '@/components/common/StatusTag.vue'
import CloudRestoreDialog from '@/components/settings/CloudRestoreDialog.vue'
import type { APIResponse } from '@/types'
import type { CloudBackupItem, CloudBackupSettingsResponse } from '@/types/license'
import { ApiRequestError, mfaAwareSuccess, request } from '@/utils/api'
import { normalizeCloudBackupStatus } from '@/utils/cloudBackupStatus'
import { copyText } from '@/utils/copy'
import { formatDate } from '@/utils/date'
import { toast } from '@/utils/feedback'
import { formatBytes } from '@/utils/formatBytes'
import { backupResultTone } from '@/utils/statusTone'

const props = defineProps<{
  visible: boolean
  licensed: boolean
  disabled: boolean
  /** 本节点关闭了云服务：云备份整体不可用（表单、立即备份、恢复密钥都不渲染）。 */
  cloudServicesOff?: boolean
}>()
const emit = defineEmits<{
  (e: 'update:visible', value: boolean): void
  (e: 'restored'): void
}>()

const { t } = useI18n()
const visible = computed({
  get: () => props.visible,
  set: (value: boolean) => emit('update:visible', value),
})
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
const recoveryKeyValue = ref('')
let recoveryGeneration = 0
const busy = computed(() => saving.value || running.value || recoveryLoading.value || listLoading.value)
// 转圈只在读取在途或首读未返回时出现：读取失败 / 云端不可用后由空态文字说明，不得压着文字常转。
const historyLoading = computed(
  () => listLoading.value || (!loaded.value && !loadFailed.value && !cloudUnavailable.value)
)

const lastRunLabel = computed(() => status.value?.last_run_at ? formatDate(status.value.last_run_at) : '—')
const lastResultLabel = computed(() => {
  // 读取失败等没有状态数据的情形是「未知」，不得说成「尚未执行」。
  if (!status.value) return '—'
  const result = status.value.last_result
  if (!result) return t('app.settings.cloudBackup.lastNever')
  if (result === 'success') return t('app.settings.cloudBackup.lastSuccess')
  if (result === 'failed') return t('app.settings.cloudBackup.lastFailed')
  return result
})
const nextRunLabel = computed(() => status.value?.next_run_at ? formatDate(status.value.next_run_at) : '—')
const emptyText = computed(() => t(loadFailed.value ? 'app.settings.cloudBackup.restoreLoadFailed' : 'app.settings.cloudBackup.restoreEmpty'))
const usageLabel = computed(() => {
  const used = status.value?.cloud_usage_bytes
  if (!used || used <= 0) return ''
  const quota = status.value?.cloud_quota_bytes
  const usedText = formatBytes(used)
  return quota && quota > 0 ? t('app.settings.cloudBackup.usageValue', { used: usedText, quota: formatBytes(quota) }) : usedText
})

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
  if (!props.licensed || !props.visible) return
  listLoading.value = true
  loadFailed.value = false
  cloudUnavailable.value = false
  loadErrorReason.value = ''
  try {
    const res = await request.get<APIResponse<CloudBackupSettingsResponse>>('/settings/cloud-backup', { silent: true })
    if (!props.visible) return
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
    if (props.visible) {
      loaded.value = false
      loadFailed.value = true
      loadErrorReason.value = error instanceof Error && error.message
        ? error.message
        : t('app.settings.cloudBackup.statusUnavailable')
    }
  } finally {
    listLoading.value = false
  }
}

const onOpened = (): void => {
  if (props.licensed) void fetchStatus()
}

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
    if (generation !== recoveryGeneration || !props.visible) return
    recoveryKeyValue.value = res.data?.recovery_key ?? ''
  } catch (error) {
    if (generation !== recoveryGeneration || !props.visible) return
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

const onClose = (): void => {
  recoveryGeneration++
  recoveryLoading.value = false
  recoveryKeyValue.value = ''
  restoreVisible.value = false
  restoreBackup.value = null
  loaded.value = false
  cloudUnavailable.value = false
}

onUnmounted(() => {
  recoveryGeneration++
  recoveryKeyValue.value = ''
})
</script>

<style scoped>
.license-code { overflow-wrap: anywhere; }
.recovery-key-panel { display: flex; align-items: center; gap: var(--sp-12); }
.recovery-key-panel .license-code { flex: 1; }
.cloud-restore-list { margin-bottom: var(--sp-12); }
.cloud-backup-footer { display: flex; align-items: center; justify-content: flex-end; flex-wrap: wrap; gap: var(--sp-8); }
.cloud-backup-footer .el-button + .el-button { margin-left: 0; }
.cloud-backup-footer__secondary { display: flex; gap: var(--sp-8); margin-right: auto; }
.cloud-backup-footer__secondary .el-button + .el-button { margin-left: 0; }
</style>
