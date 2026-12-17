<template>
  <RestoreFlowDialog
    :visible="visible"
    :kind="kind"
    :source-type="sourceType"
    :source-name="sourceName"
    :can-pick-file="sourceType === 'file'"
    :acquired="acquired"
    :preview="preview"
    :sections="sections"
    :selectable-sections="selectableSections"
    :validating="validating"
    :submitting="submitting"
    :disabled="disabled"
    :result="result"
    @update:visible="close"
    @pick-file="chooseFile"
    @toggle-section="flow.toggleSection"
    @confirm="flow.confirm"
    @result-close="onResultClose"
  />
  <input ref="fileInput" type="file" accept="application/json,.json,.bak,.lbbak,application/gzip" class="local-restore-input" @change="handleFile" />
</template>

<script setup lang="ts">
import { onUnmounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'

import RestoreFlowDialog from '@/components/settings/RestoreFlowDialog.vue'
import { useBackupRestoreFlow, type RestoreAdapter, type RestorePreview, type RestoreResponse } from '@/composables/useBackupRestoreFlow'
import type { APIResponse } from '@/types'
import { request } from '@/utils/api'
import { importPreviewFingerprint } from '@/utils/importPreview'

const props = defineProps<{
  visible: boolean
  disabled: boolean
  serverBackup?: { id: number; filename: string } | null
  reloadOnResultClose?: boolean
}>()
const emit = defineEmits<{
  (e: 'update:visible', value: boolean): void
  (e: 'success'): void
  (e: 'finished'): void
}>()

const { t } = useI18n()
const IMPORT_MAX_BYTES = 128 * 1024 * 1024
const fileInput = ref<HTMLInputElement | null>(null)
const fileContent = ref<string | Blob>('')
const fileIsLbbak = ref(false)
let fileReadSeq = 0

const flow = useBackupRestoreFlow({
  disabled: () => props.disabled,
  onSuccess: () => {
    emit('update:visible', false)
    emit('success')
  },
})
const {
  kind, sourceType, sourceName, acquired, preview, sections, selectableSections,
  validating, submitting, result,
} = flow

const serverAdapter = (backup: { id: number; filename: string }): RestoreAdapter => ({
  kind: 'restore',
  sourceType: 'server',
  sourceName: backup.filename,
  fingerprint: `server-backup:${backup.id}:${backup.filename}`,
  restrictSectionsToSummary: true,
  validate: async (sections, signal) => {
    const query = `sections=${encodeURIComponent(sections.join(','))}&backup_id=${backup.id}`
    const res = await request.post<APIResponse<RestorePreview>>(`/config/import/validate?${query}`, undefined, {
      headers: { 'Content-Type': 'application/json' },
      timeout: 0,
      signal,
    })
    return res.data ?? { valid: false }
  },
  restore: (sections) => request.post<RestoreResponse>(
    `/auto-backup/${backup.id}/restore?sections=${encodeURIComponent(sections.join(','))}`,
    undefined,
    { timeout: 0 },
  ),
})

const fileAdapter = (name: string, fingerprint: string): RestoreAdapter => ({
  kind: 'import',
  sourceType: 'file',
  sourceName: name,
  fingerprint,
  restrictSectionsToSummary: false,
  validate: async (sections, signal) => {
    const res = await request.post<APIResponse<RestorePreview>>(
      `/config/import/validate?sections=${encodeURIComponent(sections.join(','))}`,
      fileContent.value,
      {
        headers: { 'Content-Type': fileIsLbbak.value ? 'application/octet-stream' : 'application/json' },
        timeout: 0,
        signal,
      },
    )
    return res.data ?? { valid: false }
  },
  restore: (sections) => {
    const v1 = preview.value?.type === 'v1'
    const endpoint = v1 ? '/config/import/v1' : `/config/import?sections=${encodeURIComponent(sections.join(','))}`
    return request.post<RestoreResponse>(endpoint, fileContent.value, {
      headers: { 'Content-Type': fileIsLbbak.value ? 'application/octet-stream' : 'application/json' },
      timeout: 0,
    })
  },
})

const releaseFile = (): void => {
  fileReadSeq++
  fileContent.value = ''
  fileIsLbbak.value = false
}

const openSource = (): void => {
  releaseFile()
  if (props.serverBackup) flow.begin(serverAdapter(props.serverBackup))
  else flow.begin(fileAdapter('', 'local-file'), false)
}

watch(() => [props.visible, props.serverBackup?.id, props.serverBackup?.filename] as const, ([visible]) => {
  if (visible) openSource()
  else {
    releaseFile()
    flow.reset()
  }
}, { immediate: true })

const close = (visible: boolean): void => {
  if (!visible && submitting.value) return
  emit('update:visible', visible)
}
const chooseFile = (): void => fileInput.value?.click()

const handleFile = async (event: Event): Promise<void> => {
  const input = event.target as HTMLInputElement
  const file = input.files?.[0]
  input.value = ''
  if (!file) return
  const readSeq = ++fileReadSeq
  fileContent.value = ''
  fileIsLbbak.value = false
  flow.begin(fileAdapter(file.name, `pending:${file.name}`), false)
  if (file.size > IMPORT_MAX_BYTES) {
    flow.showError(t('app.settings.basic.import.tooLarge'))
    return
  }
  validating.value = true
  try {
    const bomProbe = new Uint8Array(await file.slice(0, 3).arrayBuffer())
    const bomLen = bomProbe[0] === 0xef && bomProbe[1] === 0xbb && bomProbe[2] === 0xbf ? 3 : 0
    const head = new Uint8Array(await file.slice(bomLen, bomLen + 2).arrayBuffer())
    fileIsLbbak.value = head[0] === 0x1f && head[1] === 0x8b
    fileContent.value = fileIsLbbak.value ? file.slice(bomLen) : await file.slice(bomLen).text()
    const fingerprint = await importPreviewFingerprint(fileContent.value)
    if (readSeq !== fileReadSeq) return
    flow.begin(fileAdapter(file.name, fingerprint), false)
    await flow.startValidation()
  } catch {
    if (readSeq === fileReadSeq) flow.showError(t('app.restore.validateRequestFail'))
  }
}

const onResultClose = (): void => {
  flow.closeResult()
  emit('finished')
  if (props.reloadOnResultClose !== false) window.location.reload()
}

onUnmounted(() => {
  releaseFile()
  flow.reset()
})
</script>

<style scoped>
.local-restore-input { display: none; }
</style>
