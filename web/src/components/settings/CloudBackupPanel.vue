<template>
  <!-- 云备份页签内容：计划表单、恢复密钥、历史表（下载 / 还原 / 删除）。
       计划表单与历史表和本地页签是同一份组件（DS-IM-11）：云端只多恢复密钥与取回；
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
        <el-alert v-if="resetPendingRetained" type="warning" show-icon :closable="false" class="reset-key-recovery-alert">
          <template #title>
            <div class="reset-key-recovery-row">
              <span>{{ resetPendingNoteText }}</span>
              <el-button size="small" type="primary" plain :loading="recoveryLoading" @click="recoverPendingResetKey">{{ resetRetryBtnText }}</el-button>
            </div>
          </template>
        </el-alert>
        <DialogSectionHeader :title="t('app.settings.basic.autoBackup.planHeading')" />
        <BackupPlanForm
          v-model:plan="form"
          v-model:sections="formSections"
          :enable-hint="t('app.settings.cloudBackup.enableHint')"
          :keep-hint="t('app.settings.cloudBackup.keepHint')"
          :keep-max="90"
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
        <!-- 历史区标题行给出上次 / 下次备份，表头之下是与本地页签同一份历史表。 -->
        <section class="cloud-backup-list-section">
          <DialogSectionHeader :title="t('app.settings.basic.autoBackup.history')" :description="cloudHistorySummary" />
          <BackupHistoryTable
            :rows="historyRows"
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

  <!-- 备份恢复密钥保存向导：长期解包密钥只显示一次，复制/下载后勾选离线保存确认方可完成关闭。 -->
  <el-dialog
    v-model="keyWizardVisible"
    width="min(640px, 94vw)"
    class="dlg-form"
    append-to-body
    :show-close="false"
    :close-on-click-modal="false"
    :close-on-press-escape="false"
  >
    <template #header>
      <DialogHeader :icon="Key" :title="t('app.settings.cloudBackup.keyWizardTitle')" />
    </template>
    <FormNote block tone="warning"><p>{{ t('app.settings.cloudBackup.keyWizardNote') }}</p></FormNote>
    <div class="recovery-key-wizard-body">
      <code class="recovery-key-text">{{ recoveryKeyValue }}</code>
      <div class="recovery-key-wizard-actions">
        <el-button size="default" plain @click="copyRecoveryKey">{{ t('app.settings.cloudBackup.copyBtn') }}</el-button>
        <el-button size="default" plain @click="downloadRecoveryKey">{{ t('app.settings.cloudBackup.downloadKeyBtn') }}</el-button>
        <FormNote v-if="downloaded" :text="t('app.settings.cloudBackup.downloadKeyDone')" />
      </div>
      <el-checkbox v-model="keySavedAck">{{ t('app.settings.cloudBackup.keySavedAckLabel') }}</el-checkbox>
    </div>
    <template #footer>
      <el-button size="default" type="primary" :disabled="!keySavedAck" @click="closeKeyWizard">{{ t('app.settings.cloudBackup.keyWizardDoneBtn') }}</el-button>
    </template>
  </el-dialog>

  <!-- 恢复密钥此前已生成：说明只显示一次与恢复解密机制，提供重置入口。 -->
  <el-dialog v-model="keyExistsVisible" width="min(640px, 94vw)" class="dlg-form" append-to-body :close-on-click-modal="false">
    <template #header>
      <DialogHeader :icon="Key" :title="t('app.settings.cloudBackup.keyExistsTitle')" />
    </template>
    <FormNote block><p>{{ t('app.settings.cloudBackup.keyExistsNote') }}</p></FormNote>
    <template #footer>
      <el-button size="default" plain type="danger" :loading="resettingKey" @click="requestResetRecoveryKey">{{ t('app.settings.cloudBackup.resetKeyBtn') }}</el-button>
      <el-button size="default" type="primary" @click="keyExistsVisible = false">{{ t('app.settings.cloudBackup.keyExistsContinueBtn') }}</el-button>
    </template>
  </el-dialog>
</template>

<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { ElMessageBox } from 'element-plus'
import { useI18n } from 'vue-i18n'
import { Download, Key } from '@element-plus/icons-vue'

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
import { cloudBackupRunOutcome, normalizeCloudBackupStatus } from '@/utils/cloudBackupStatus'
import { copyText } from '@/utils/copy'
import { formatDate } from '@/utils/date'
import { saveBlob } from '@/utils/download'
import { toast } from '@/utils/feedback'
import { storedMessageText } from '@/utils/storedMessage'

defineOptions({ name: 'CloudBackupPanel' })

const props = defineProps<{
  licensed: boolean
  disabled: boolean
  /** 本节点关闭了云服务：云备份整体不可用（表单、立即备份、恢复密钥都不渲染）。 */
  cloudServicesOff?: boolean
}>()

const { t, te } = useI18n()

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
const keyWizardVisible = ref(false)
const keySavedAck = ref(false)
const downloaded = ref(false)
const keyExistsVisible = ref(false)
const resettingKey = ref(false)
let recoveryGeneration = 0
let disposed = false
const busy = computed(() => saving.value || running.value || deleting.value || recoveryLoading.value || listLoading.value || downloading.value || resettingKey.value)
// 页脚动作的统一禁用态：未读到可用状态（读取失败 / 云端不可用）或已有动作在途时不可再发。
const blocked = computed(() => busy.value || !loaded.value)
// 保存另需备份范围至少选一类（与本地页签同口径）。
const saveDisabled = computed(() => blocked.value || !sectionsValid.value)
// 转圈只在读取在途或首读未返回时出现：读取失败 / 云端不可用后由空态文字说明，不得压着文字常转。
const historyLoading = computed(
  () => listLoading.value || (!loaded.value && !loadFailed.value && !cloudUnavailable.value)
)

// 上次备份带上结果：失败的那次也是「上次」，不能说成「上次成功」。
// 失败原因按稳定键经 apiMessages 渲染（与响应信封同源）；没有键的旧记录只显示「失败」。
const lastFailureReason = computed(() => {
  const key = status.value?.last_error_key
  return key ? storedMessageText({ message_key: key }) : ''
})
const lastRunText = computed(() => {
  // 没有状态数据（读取失败）是「未知」，不得说成「尚未执行」。
  if (!status.value) return '—'
  const result = status.value.last_result
  const time = status.value.last_run_at ? formatDate(status.value.last_run_at) : ''
  if (!time) return t('app.settings.cloudBackup.lastNever')
  if (result === 'failed' && lastFailureReason.value) {
    return t('app.settings.cloudBackup.lastFailedWithReason', { time, reason: lastFailureReason.value })
  }
  if (result !== 'success' && result !== 'failed') return time
  return t('app.settings.cloudBackup.lastRunWithResult', {
    time,
    result: t(result === 'success' ? 'app.settings.cloudBackup.lastSuccess' : 'app.settings.cloudBackup.lastFailed'),
  })
})
const nextRunLabel = computed(() => status.value?.next_run_at ? formatDate(status.value.next_run_at) : '—')
// 历史区标题行：上次（带结果）/ 下次备份。
const cloudHistorySummary = computed(() =>
  t('app.settings.cloudBackup.historySummary', { last: lastRunText.value, next: nextRunLabel.value }))
const emptyText = computed(() => t(loadFailed.value ? 'app.settings.cloudBackup.restoreLoadFailed' : 'app.settings.cloudBackup.restoreEmpty'))

// 云端备份映射成与本地历史同一形态：云端只保留上传成功的备份，状态恒为成功。
const historyRows = computed<BackupHistoryRow[]>(() => backups.value.map((item) => ({
  id: item.backup_id,
  createdAt: item.created_at,
  appVersion: item.lb_version,
  status: 'success',
  sections: item.sections ?? [],
  sizeBytes: item.size,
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
// 要重开弹框才看得到。触发后轮询到任务不在运行（接口恒下发 running）即为落定——成功与
// 失败都会推进「上次备份时间」；没留运行态的结束方式（未执行、被中止）同样落定，
// 只等「上次备份时间」推进会让转圈一直转到超时。超时前仍在跑则提示仍在进行。
// 轮询不置 listLoading（表格不闪转圈），在途动作由 running 统一禁用。
const RUN_POLL_INTERVAL_MS = 1500
const RUN_POLL_TIMEOUT_MS = 120000
// 返回这一轮是否真的落地了状态：卸载后或在途读取被跳过时没有落地，调用方不得据旧状态下结论。
const refreshHistory = async (): Promise<boolean> => {
  if (!props.licensed || listLoading.value) return false
  const res = await request.get<APIResponse<CloudBackupSettingsResponse>>('/settings/cloud-backup', { silent: true })
  if (disposed) return false
  if (isCloudBackupSettingsResponse(res.data)) {
    applyRunState(res.data)
    return true
  }
  return false
}

type RunSettle = 'settled' | 'timeout' | 'aborted'
const pollRunUntilSettled = async (): Promise<RunSettle> => {
  const deadline = Date.now() + RUN_POLL_TIMEOUT_MS
  for (;;) {
    await new Promise((resolve) => setTimeout(resolve, RUN_POLL_INTERVAL_MS))
    if (disposed || props.disabled || props.cloudServicesOff) return 'aborted'
    if (Date.now() > deadline) return 'timeout'
    // 单轮读取失败不打断轮询：下一轮再试，持续失败由已有的读取态与下次打开兜底。
    let applied = false
    try {
      applied = await refreshHistory()
    } catch {
      continue
    }
    // 请求在途时弹框被关掉 / 转只读：手里还是触发前的旧状态，不得拿它判定落定。
    if (disposed || props.disabled || props.cloudServicesOff) return 'aborted'
    if (applied && status.value?.running === false) return 'settled'
  }
}

// 页签首次显示才挂载本组件：挂载即读一次云端状态，切走页签即卸载。
onMounted(() => {
  void fetchStatus()
})

const saveSettings = async (): Promise<void> => {
  if (!props.licensed || props.disabled || saving.value || !loaded.value || !sectionsValid.value) return
  // 子表单 defineModel 已把开关改动写进 form.value.enabled，服务端已保存初值只能取 status。
  const wasEnabled = status.value?.enabled === true
  const willEnable = form.value.enabled === true
  saving.value = true
  try {
    await request.put('/settings/cloud-backup', { ...form.value, sections: formSections.value })
    mfaAwareSuccess(t('app.settings.cloudBackup.saved'))
    await fetchStatus()
    // 保存前服务端为关、本次提交为开且成功落库：引导离线保存恢复密钥。
    if (!wasEnabled && willEnable) await promptInitialRecoveryKey()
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
    const settle = await pollRunUntilSettled()
    if (settle === 'aborted') return
    if (settle === 'timeout') {
      toast.info(t('app.settings.cloudBackup.runStillRunning'))
      return
    }
    // 落定后按这次运行有没有留痕给结果：失败带原因，没有执行指向任务监控；成功由新行表达。
    const outcome = cloudBackupRunOutcome(status.value, lastRunBefore)
    if (outcome === 'failed') {
      toast.error(t('app.settings.cloudBackup.runFailed', { reason: lastFailureReason.value || t('app.settings.cloudBackup.lastFailed') }))
    } else if (outcome === 'not-run') {
      toast.warning(t('app.settings.cloudBackup.runNotCompleted'))
    }
  } catch {
    // 全局拦截器展示 409/502 等真实失败原因。
  } finally {
    running.value = false
  }
}

const openKeyWizard = (key: string): void => {
  if (!key) return
  resetPendingRetained.value = false
  recoveryKeyValue.value = key
  keySavedAck.value = false
  downloaded.value = false
  keyExistsVisible.value = false
  keyWizardVisible.value = true
}

const isRecoveryKeyShownOnceError = (error: unknown): boolean =>
  error instanceof ApiRequestError && error.status === 409 && error.messageKey === 'cloudbackup.recoveryKeyShownOnce'

const showRecoveryKey = async (): Promise<void> => {
  if (!props.licensed || props.disabled || recoveryLoading.value || !loaded.value) return
  const generation = ++recoveryGeneration
  recoveryLoading.value = true
  try {
    const res = await request.get<APIResponse<{ recovery_key: string }>>('/settings/cloud-backup/recovery-key', { silent: true })
    if (generation !== recoveryGeneration || disposed) return
    const key = res.data?.recovery_key ?? ''
    recoveryKeyValue.value = key
    if (key) openKeyWizard(key)
  } catch (error) {
    if (generation !== recoveryGeneration || disposed) return
    if (isRecoveryKeyShownOnceError(error)) {
      keyExistsVisible.value = true
    } else {
      toast.warning(t('app.settings.cloudBackup.recoveryKeyFetchFailed'))
    }
  } finally {
    if (generation === recoveryGeneration) recoveryLoading.value = false
  }
}

const copyRecoveryKey = async (): Promise<void> => {
  if (await copyText(recoveryKeyValue.value)) mfaAwareSuccess(t('app.settings.cloudBackup.copied'))
}

const promptInitialRecoveryKey = async (): Promise<void> => {
  try {
    const res = await request.get<APIResponse<{ recovery_key: string }>>('/settings/cloud-backup/recovery-key', { silent: true })
    if (disposed) return
    if (res.data?.recovery_key) openKeyWizard(res.data.recovery_key)
  } catch (error) {
    if (disposed) return
    if (isRecoveryKeyShownOnceError(error)) {
      keyExistsVisible.value = true
    } else {
      toast.warning(t('app.settings.cloudBackup.recoveryKeyFetchFailed'))
    }
  }
}

const closeKeyWizard = (): void => {
  if (!keySavedAck.value) return
  keyWizardVisible.value = false
  keySavedAck.value = false
}

const downloadRecoveryKey = (): void => {
  if (!recoveryKeyValue.value) return
  const blob = new Blob([`${recoveryKeyValue.value}\n`], { type: 'text/plain;charset=utf-8' })
  const url = URL.createObjectURL(blob)
  try {
    const link = document.createElement('a')
    link.href = url
    link.download = 'lazy-balancer-backup-recovery-key.txt'
    document.body.appendChild(link)
    link.click()
    link.remove()
  } finally {
    URL.revokeObjectURL(url)
  }
  downloaded.value = true
}

// 重置 502 响应 data.pending_retained=true（或网络中断无法确认服务端结果）时，
// 本地仍持有与云端可能配对的 0600 pending 私钥——常驻横幅给出取回入口。
const resetErrorPendingRetained = (error: unknown): boolean => {
  if (!(error instanceof ApiRequestError)) return true
  if (error.status !== undefined && error.status !== 502 && error.status !== 504) return false
  const inner = (error.data as { data?: { pending_retained?: boolean } } | undefined)?.data
  if (inner && typeof inner.pending_retained === 'boolean') return inner.pending_retained
  return true
}

const resetPendingRetained = ref(false)
const resetPendingNoteText = computed(() => {
  const key = 'app.settings.cloudBackup.resetPendingRetainedNote'
  return te(key) ? t(key) : t('app.settings.cloudBackup.recoveryKeyFetchFailed')
})
const resetRetryBtnText = computed(() => {
  const key = 'app.settings.cloudBackup.resetRetryFetchBtn'
  return te(key) ? t(key) : t('app.settings.basic.actions.retry')
})

const recoverPendingResetKey = async (): Promise<void> => {
  if (recoveryLoading.value) return
  recoveryLoading.value = true
  try {
    const res = await request.get<APIResponse<{ recovery_key: string }>>('/settings/cloud-backup/recovery-key', { silent: true })
    const key = res.data?.recovery_key ?? ''
    if (key) openKeyWizard(key)
  } catch (error) {
    if (isRecoveryKeyShownOnceError(error)) {
      resetPendingRetained.value = false
      keyExistsVisible.value = true
    } else {
      toast.warning(t('app.settings.cloudBackup.recoveryKeyFetchFailed'))
    }
  } finally {
    recoveryLoading.value = false
  }
}

const requestResetRecoveryKey = async (): Promise<void> => {
  if (!props.licensed || resettingKey.value) return
  try {
    await ElMessageBox.confirm(t('app.settings.cloudBackup.resetKeyConfirm'), t('app.settings.cloudBackup.resetKeyBtn'), {
      type: 'warning',
      confirmButtonText: t('app.settings.cloudBackup.resetKeyBtn'),
      cancelButtonText: t('app.settings.basic.actions.cancel'),
    })
  } catch {
    return
  }
  resettingKey.value = true
  resetPendingRetained.value = false
  try {
    const res = await request.post<APIResponse<{ recovery_key: string }>>('/settings/cloud-backup/recovery-key/reset', { confirm: true })
    keyExistsVisible.value = false
    resetPendingRetained.value = false
    openKeyWizard(res.data?.recovery_key ?? '')
    await fetchStatus()
  } catch (error) {
    // 全局拦截器展示 400/409/502 等稳定消息键。结果未知且 pending 私钥已保留时
    // 显示常驻取回横幅（若回读确认云端已提交新公钥，GET recovery-key 直接交付配对密钥）。
    resetPendingRetained.value = resetErrorPendingRetained(error)
  } finally {
    resettingKey.value = false
  }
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
  keyWizardVisible.value = false
  keyExistsVisible.value = false
})

defineExpose({ fetchStatus, saveSettings, runNow, showRecoveryKey, saving, running, recoveryLoading, busy, blocked, saveDisabled })
</script>

<style scoped>
.license-code { overflow-wrap: anywhere; }
.recovery-key-panel { display: flex; align-items: center; gap: var(--sp-12); }
.recovery-key-panel .license-code { flex: 1; }
.cloud-backup-list-section { margin-top: 16px; margin-bottom: var(--sp-12); }
.recovery-key-manage { margin-top: var(--sp-8); }
.recovery-key-wizard-body { display: flex; flex-direction: column; gap: var(--sp-12); margin-top: var(--sp-12); }
.recovery-key-text { font-size: var(--fs-body); overflow-wrap: anywhere; user-select: all; }
.recovery-key-wizard-actions { display: flex; align-items: center; flex-wrap: wrap; gap: var(--sp-8); }
.reset-key-recovery-alert { margin-bottom: var(--sp-12); }
.reset-key-recovery-row { display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: var(--sp-12); }
</style>
