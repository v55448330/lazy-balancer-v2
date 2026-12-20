<template>
  <!-- 云备份页签内容：计划表单、恢复密钥、历史表（下载 / 还原 / 删除）。
       计划表单与历史表和本地页签是同一份组件（DS-IM-11）：云端只多恢复密钥、节点列与取回；
       页签首次显示才读取云端，动作按钮在弹框页脚，经本组件暴露的方法调用。 -->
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
      <template v-else>
        <DialogSectionHeader :title="t('app.settings.basic.autoBackup.planHeading')" />
        <BackupPlanForm
          v-model:plan="form"
          v-model:sections="formSections"
          :enable-label="t('app.settings.cloudBackup.enableLabel')"
          :enable-hint="t('app.settings.cloudBackup.enableHint')"
          :keep-hint="t('app.settings.cloudBackup.keepHint')"
          :disabled="busy || !loaded"
        />
        <template v-if="recoveryKeyValue">
          <DialogSectionHeader :title="t('app.settings.cloudBackup.recoveryKeyTitle')" />
          <FormNote block tone="warning"><p>{{ t('app.settings.cloudBackup.recoveryKeyHint') }}</p></FormNote>
          <div class="recovery-key-panel">
            <span class="license-code">{{ recoveryKeyValue }}</span>
            <el-button size="small" type="primary" plain @click="copyRecoveryKey">{{ t('app.settings.cloudBackup.copyBtn') }}</el-button>
          </div>
        </template>
        <!-- 历史区标题行给出上次 / 下次备份，表头之下是与本地页签同一份历史表（多一列节点）。 -->
        <section class="cloud-backup-list-section">
          <DialogSectionHeader :title="t('app.settings.basic.autoBackup.history')" :description="cloudHistorySummary" />
          <BackupHistoryTable
            :rows="historyRows"
            show-node
            :loading="historyLoading"
            :busy="busy"
            :disabled="disabled"
            :deleting-id="deletingId"
            :empty-text="emptyText"
            @download="openDownload"
            @restore="openCloudRestore"
            @delete="deleteBackup"
          />
        </section>
      </template>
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
import FormNote from '@/components/common/FormNote.vue'
import InlineErrorState from '@/components/common/InlineErrorState.vue'
import BackupHistoryTable from '@/components/settings/BackupHistoryTable.vue'
import BackupPlanForm from '@/components/settings/BackupPlanForm.vue'
import CloudRestoreDialog from '@/components/settings/CloudRestoreDialog.vue'
import type { APIResponse } from '@/types'
import type { BackupHistoryRow, BackupPlan } from '@/types/backup'
import type { CloudBackupItem, CloudBackupSettingsResponse } from '@/types/license'
import { ApiRequestError, mfaAwareSuccess, request } from '@/utils/api'
import { BACKUP_SECTIONS } from '@/utils/backupSections'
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

// 计划与本地自动备份同一组字段；备份范围至少选一类才能保存。
const form = ref<BackupPlan>({ enabled: false, frequency: 'daily', time: '03:00', day: 1, keep: 14 })
const formSections = ref<string[]>(BACKUP_SECTIONS.map((s) => s.key))
const sectionsValid = computed(() => formSections.value.length > 0)
const status = ref<CloudBackupSettingsResponse | null>(null)
const backups = ref<CloudBackupItem[]>([])
const loaded = ref(false)
const loadFailed = ref(false)
const cloudUnavailable = ref(false)
const loadErrorReason = ref('')
const saving = ref(false)
const running = ref(false)
const deleting = ref(false)
const deletingId = ref<string | null>(null)
const recoveryLoading = ref(false)
const listLoading = ref(false)
const downloading = ref(false)
const recoveryKeyValue = ref('')
let recoveryGeneration = 0
let disposed = false
const busy = computed(() => saving.value || running.value || deleting.value || recoveryLoading.value || listLoading.value || downloading.value)
// 页脚动作的统一禁用态：未读到可用状态（读取失败 / 云端不可用）或已有动作在途时不可再发。
const blocked = computed(() => busy.value || !loaded.value)
// 保存另需备份范围至少选一类（与本地页签同口径）。
const saveDisabled = computed(() => blocked.value || !sectionsValid.value)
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

// 云端备份映射成与本地历史同一形态：云端只保留上传成功的备份，状态恒为成功。
const historyRows = computed<BackupHistoryRow[]>(() => backups.value.map((item) => ({
  id: item.backup_id,
  createdAt: item.created_at,
  appVersion: item.lb_version,
  status: 'success',
  sections: item.sections ?? [],
  sizeBytes: item.size,
  nodeName: item.node_name || item.node_id,
})))
const itemOf = (view: BackupHistoryRow): CloudBackupItem | undefined => backups.value.find((item) => item.backup_id === view.id)

// 只刷新运行态与历史：不回填表单，轮询途中不得覆盖用户尚未保存的编辑。
const applyRunState = (data: CloudBackupSettingsResponse): void => {
  status.value = normalizeCloudBackupStatus(data)
  backups.value = data.backups ?? []
  loaded.value = true
}

const applyState = (data: CloudBackupSettingsResponse): void => {
  form.value = {
    enabled: data.enabled === true,
    frequency: data.frequency || 'daily',
    time: data.time || '03:00',
    day: data.day || 1,
    keep: data.keep || 14,
  }
  formSections.value = data.sections?.length ? [...data.sections] : BACKUP_SECTIONS.map((s) => s.key)
  applyRunState(data)
}

const isCloudBackupSettingsResponse = (data: CloudBackupSettingsResponse | undefined): data is CloudBackupSettingsResponse => {
  if (!data) return false
  return typeof data.enabled === 'boolean'
    && typeof data.frequency === 'string' && typeof data.time === 'string'
    && typeof data.day === 'number' && Number.isFinite(data.day)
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

// 手动备份在任务引擎里异步执行：触发后只读一次状态时任务还在跑，历史不会出现新行，
// 要重开弹框才看得到。触发后轮询到本次运行落定（「上次备份时间」越过触发前的值，
// 成功与失败都会推进它）或超时为止——与本地页签「立即备份后列表立即出新行」一致。
// 轮询不置 listLoading（表格不闪转圈），在途动作由 running 统一禁用。
const RUN_POLL_INTERVAL_MS = 1500
const RUN_POLL_TIMEOUT_MS = 120000
const refreshHistory = async (): Promise<void> => {
  if (!props.licensed || listLoading.value) return
  const res = await request.get<APIResponse<CloudBackupSettingsResponse>>('/settings/cloud-backup', { silent: true })
  if (disposed) return
  if (isCloudBackupSettingsResponse(res.data)) applyRunState(res.data)
}
const pollRunUntilSettled = async (lastRunBefore: string | undefined): Promise<void> => {
  const deadline = Date.now() + RUN_POLL_TIMEOUT_MS
  for (;;) {
    await new Promise((resolve) => setTimeout(resolve, RUN_POLL_INTERVAL_MS))
    if (disposed || props.disabled || props.cloudServicesOff || Date.now() > deadline) return
    // 单轮读取失败不打断轮询：下一轮再试，持续失败由已有的读取态与下次打开兜底。
    try {
      await refreshHistory()
    } catch {
      continue
    }
    const lastRun = status.value?.last_run_at
    if (lastRun && lastRun !== lastRunBefore) return
  }
}

// 页签首次显示才挂载本组件：挂载即读一次云端状态，切走页签即卸载。
onMounted(() => {
  void fetchStatus()
})

const saveSettings = async (): Promise<void> => {
  if (!props.licensed || props.disabled || saving.value || !loaded.value || !sectionsValid.value) return
  saving.value = true
  try {
    await request.put('/settings/cloud-backup', { ...form.value, sections: formSections.value })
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
    const lastRunBefore = status.value?.last_run_at
    await request.post('/settings/cloud-backup/run')
    mfaAwareSuccess(t('app.settings.cloudBackup.runStarted'))
    await pollRunUntilSettled(lastRunBefore)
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
const openCloudRestore = (view: BackupHistoryRow): void => {
  const item = itemOf(view)
  if (!item || !props.licensed || props.disabled || busy.value) return
  restoreBackup.value = item
  restoreVisible.value = true
}

const downloadVisible = ref(false)
const downloadKey = ref('')
const downloadTarget = ref<CloudBackupItem | null>(null)
const openDownload = (view: BackupHistoryRow): void => {
  const item = itemOf(view)
  if (!item || !props.licensed || props.disabled || busy.value) return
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

// 删除与本地历史同一组动作：先确认，再经节点凭据删除本租户的这份云端备份；云端没有它时按稳定键 404。
const deleteBackup = async (view: BackupHistoryRow): Promise<void> => {
  const item = itemOf(view)
  if (!item || !props.licensed || props.disabled || busy.value) return
  try {
    await ElMessageBox.confirm(t('app.settings.cloudBackup.deleteConfirm'), t('app.settings.basic.autoBackup.delete'), {
      type: 'warning',
      confirmButtonText: t('app.settings.basic.autoBackup.delete'),
      cancelButtonText: t('app.settings.basic.actions.cancel'),
    })
  } catch {
    return
  }
  deleting.value = true
  deletingId.value = item.backup_id
  try {
    await request.delete(`/settings/cloud-backup/${encodeURIComponent(item.backup_id)}`)
    mfaAwareSuccess(t('app.settings.cloudBackup.deleted'))
    await fetchStatus()
  } catch {
    // 全局拦截器展示 404 / 502 等稳定消息键。
  } finally {
    deleting.value = false
    deletingId.value = null
  }
}

onUnmounted(() => {
  disposed = true
  recoveryGeneration++
  recoveryKeyValue.value = ''
})

defineExpose({ fetchStatus, saveSettings, runNow, showRecoveryKey, saving, running, recoveryLoading, busy, blocked, saveDisabled })
</script>

<style scoped>
.license-code { overflow-wrap: anywhere; }
.recovery-key-panel { display: flex; align-items: center; gap: var(--sp-12); }
.recovery-key-panel .license-code { flex: 1; }
.cloud-backup-list-section { margin-top: 16px; margin-bottom: var(--sp-12); }
</style>
