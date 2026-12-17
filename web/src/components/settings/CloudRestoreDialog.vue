<template>
  <RestoreFlowDialog
    :visible="visible"
    :kind="kind"
    :source-type="sourceType"
    :source-name="sourceName"
    :requires-decryption="true"
    :acquired="acquired"
    :preview="preview"
    :sections="sections"
    :selectable-sections="selectableSections"
    :validating="validating"
    :submitting="submitting"
    :disabled="disabled"
    :result="result"
    @update:visible="close"
    @preview="flow.startValidation"
    @toggle-section="flow.toggleSection"
    @confirm="flow.confirm"
    @result-close="onResultClose"
  >
    <template #acquisition>
      <el-form label-position="left" label-width="auto" @submit.prevent="flow.startValidation">
        <el-form-item :label="t('app.restore.recoveryKeyLabel')">
          <el-input
            v-model="recoveryKey"
            type="password"
            show-password
            autocomplete="off"
            style="width: var(--form-control-w-long)"
            :placeholder="t('app.restore.recoveryKeyPlaceholder')"
            :disabled="disabled || validating"
            @keyup.enter="flow.startValidation"
          />
          <FormNote block scope="field" :text="t('app.restore.recoveryKeyHint')" />
        </el-form-item>
      </el-form>
    </template>
  </RestoreFlowDialog>
</template>

<script setup lang="ts">
import { onUnmounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'

import FormNote from '@/components/common/FormNote.vue'
import RestoreFlowDialog from '@/components/settings/RestoreFlowDialog.vue'
import { useBackupRestoreFlow, type RestorePreview, type RestoreResponse } from '@/composables/useBackupRestoreFlow'
import type { APIResponse } from '@/types'
import type { CloudBackupItem } from '@/types/license'
import { request } from '@/utils/api'

const props = defineProps<{
  visible: boolean
  disabled: boolean
  backup: CloudBackupItem | null
  reloadOnResultClose?: boolean
}>()
const emit = defineEmits<{
  (e: 'update:visible', value: boolean): void
  (e: 'success'): void
  (e: 'finished'): void
}>()

const { t } = useI18n()
const recoveryKey = ref('')
const flow = useBackupRestoreFlow({
  disabled: () => props.disabled,
  onSuccess: () => {
    recoveryKey.value = ''
    emit('update:visible', false)
    emit('success')
  },
})
const {
  kind, sourceType, sourceName, acquired, preview, sections, selectableSections,
  validating, submitting, result,
} = flow

const begin = (): void => {
  recoveryKey.value = ''
  if (!props.backup) {
    flow.reset()
    return
  }
  const validate = async (sections: readonly string[], signal: AbortSignal): Promise<RestorePreview> => {
    if (!props.backup) return { valid: false }
    const res = await request.post<APIResponse<RestorePreview>>(
      `/settings/cloud-backup/restore/preview?sections=${encodeURIComponent(sections.join(','))}`,
      {
        backup_id: props.backup.backup_id,
        ...(recoveryKey.value.trim() ? { recovery_key: recoveryKey.value.trim() } : {}),
      },
      { timeout: 0, signal },
    )
    return res.data ?? { valid: false }
  }
  const restore = async (sections: readonly string[]): Promise<RestoreResponse> => {
    if (!props.backup) return {}
    return request.post<RestoreResponse>(
      `/settings/cloud-backup/restore?sections=${encodeURIComponent(sections.join(','))}`,
      {
        backup_id: props.backup.backup_id,
        ...(recoveryKey.value.trim() ? { recovery_key: recoveryKey.value.trim() } : {}),
      },
      { timeout: 0 },
    )
  }
  flow.begin({
    kind: 'cloud',
    sourceType: 'cloud',
    sourceName: props.backup.backup_id,
    fingerprint: `cloud-backup:${props.backup.backup_id}`,
    restrictSectionsToSummary: true,
    validate,
    restore,
  }, false)
}

watch(() => [props.visible, props.backup?.backup_id] as const, ([visible]) => {
  if (visible) begin()
  else {
    recoveryKey.value = ''
    flow.reset()
  }
}, { immediate: true })

const close = (visible: boolean): void => {
  if (!visible && submitting.value) return
  emit('update:visible', visible)
}
const onResultClose = (): void => {
  flow.closeResult()
  recoveryKey.value = ''
  emit('finished')
  if (props.reloadOnResultClose !== false) window.location.reload()
}

onUnmounted(() => {
  recoveryKey.value = ''
  flow.reset()
})
</script>
