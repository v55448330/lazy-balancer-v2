<template>
  <div class="scenario-ip-list-editor">
    <div class="scenario-ip-list-toolbar">
      <el-input v-model="newEntry" class="scenario-ip-list-input" clearable :placeholder="t('app.security.scenarios.settings.trust.entryPh')" :aria-label="t('app.security.scenarios.settings.trust.entryPh')" @keyup.enter="addEntry" />
      <el-button size="small" :loading="saving" :disabled="listId <= 0" @click="addEntry">{{ t('app.security.scenarios.settings.trust.add') }}</el-button>
      <el-button size="small" :loading="saving" :disabled="listId <= 0" @click="importInput?.click()">{{ t('app.security.scenarios.settings.trust.import') }}</el-button>
      <input ref="importInput" type="file" accept=".csv,.txt" class="scenario-ip-list-file" @change="onImportFile" />
      <el-button size="small" :disabled="entries.length === 0" @click="exportEntries">{{ t('app.security.scenarios.settings.trust.export') }}</el-button>
    </div>
    <FormNote v-if="loadError" :text="t('app.security.blockPages.table.loadFailed')" />

    <div v-if="importPreviewVisible" class="scenario-import-preview" data-test="import-preview-panel">
      <FormNote :text="t('app.security.scenarios.settings.listEditor.importPreviewNote')" />
      <div class="scenario-import-stats">
        <span>{{ t('app.security.scenarios.settings.listEditor.importStatAdd') }}: <strong>{{ importPreview.add }}</strong></span>
        <span>{{ t('app.security.scenarios.settings.listEditor.importStatSkip') }}: <strong>{{ importPreview.skip }}</strong></span>
        <span>{{ t('app.security.scenarios.settings.listEditor.importStatInvalid') }}: <strong :class="{ 'scenario-import-errors': importPreview.invalid > 0 }">{{ importPreview.invalid }}</strong></span>
      </div>
      <p v-if="importPreview.invalid > 0" class="scenario-import-errors scenario-import-lines">
        {{ t('app.security.scenarios.settings.listEditor.importInvalidLines', { lines: invalidLinesPreviewText }) }}
      </p>
      <el-checkbox v-if="importPreview.invalid > 0" v-model="importAllowValidOnly" class="scenario-import-checkbox">
        {{ t('app.security.scenarios.settings.listEditor.importOnlyValid') }}
      </el-checkbox>
      <div class="scenario-import-actions">
        <el-button size="small" :disabled="saving" @click="importPreviewVisible = false">{{ t('app.security.scenarios.common.cancel') }}</el-button>
        <el-button size="small" type="primary" :disabled="!canConfirmImport" :loading="saving" data-test="import-preview-confirm" @click="confirmImportBatch">
          {{ t('app.security.scenarios.settings.listEditor.importConfirm') }}
        </el-button>
      </div>
    </div>
    <el-table class="ds-table scenario-ip-list-table" :data="entries" stripe :empty-text="emptyText || t('app.security.scenarios.settings.trust.empty')">
      <el-table-column prop="value" :label="label || t('app.security.scenarios.settings.trust.colAddress')" min-width="200" />
      <el-table-column :label="t('app.security.scenarios.settings.entry.colActions')" width="80">
        <template #default="{ row }">
          <div class="row-actions">
            <el-button size="small" link type="danger" :disabled="saving" @click="removeEntry((row as ListEntry).value)">{{ t('app.security.scenarios.settings.entry.remove') }}</el-button>
          </div>
        </template>
      </el-table-column>
    </el-table>

  </div>
</template>

<script setup lang="ts">
// 固定名单条目编辑器：名单由场景创建不可删除，条目增删 / 导入 / 导出立即生效
// （走既有名单条目接口，不进场景意图 params）。供信任地址、受信代理与威胁情报黑名单共用。
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import FormNote from '@/components/common/FormNote.vue'
import { request } from '@/utils/api'
import { isValidCidr } from '@/utils/ipAddress'
import { formatIpListEntryLine, parseIpListEntryLine } from '@/utils/ipListCsv'
import { computeImportOutcome, IP_LIST_IMPORT_MAX_BYTES } from '@/utils/ipListImport'
import { saveBlob } from '@/utils/download'
import { toast } from '@/utils/feedback'
import type { APIResponse } from '@/types'

interface ListEntry { value: string; remark?: string }

const props = withDefaults(defineProps<{
  listId: number
  emptyText?: string
  label?: string
}>(), { emptyText: '', label: '' })

const { t } = useI18n()
const entries = ref<ListEntry[]>([])
const newEntry = ref('')
const saving = ref(false)
const importInput = ref<HTMLInputElement | null>(null)
const loadError = ref(false)
let reqSeq = 0

const reload = async (): Promise<void> => {
  const targetId = props.listId
  const mySeq = ++reqSeq
  if (targetId <= 0) {
    entries.value = []
    loadError.value = false
    return
  }
  try {
    const res = await request.get<APIResponse<{ entries?: ListEntry[] }>>(`/security/ip-lists/${targetId}`, { silent: true })
    if (mySeq !== reqSeq || targetId !== props.listId) return
    entries.value = res.data?.entries ?? []
    loadError.value = false
  } catch {
    if (mySeq !== reqSeq || targetId !== props.listId) return
    // 回拉失败保留已显示条目，仅提示失败状态；下次成功回拉自动清除。
    loadError.value = true
  }
}

watch(() => props.listId, () => { void reload() }, { immediate: true })
defineExpose({ reload })

const addEntry = async (): Promise<void> => {
  const value = newEntry.value.trim()
  if (value === '' || props.listId <= 0 || saving.value) return
  saving.value = true
  try {
    await request.post(`/security/ip-lists/${props.listId}/ips`, { value })
    newEntry.value = ''
    await reload()
  } catch {
    // 拦截器已按服务端稳定键顶部提示
  } finally {
    saving.value = false
  }
}

const removeEntry = async (value: string): Promise<void> => {
  if (props.listId <= 0 || saving.value) return
  saving.value = true
  try {
    await request.post(`/security/ip-lists/${props.listId}/remove-ip`, { value })
    await reload()
  } catch {
    // 拦截器已按服务端稳定键顶部提示
  } finally {
    saving.value = false
  }
}

const exportEntries = (): void => {
  const rows = entries.value.map((e) => ({ value: (e.value ?? '').trim(), remark: (e.remark ?? '').trim() })).filter((e) => e.value !== '')
  if (rows.length === 0) {
    toast.warning(t('common.app.views.secRules.msgs.nothingToExport'))
    return
  }
  const csv = `\uFEFF${rows.map((e) => formatIpListEntryLine(e.value, e.remark)).join('\r\n')}`
  saveBlob(new Blob([csv], { type: 'text/csv;charset=utf-8' }), 'ip-list.csv')
}

const onImportFile = (event: Event): void => {
  const input = event.target as HTMLInputElement
  const file = input.files?.[0]
  input.value = ''
  if (!file || props.listId <= 0 || saving.value) return
  if (file.size > IP_LIST_IMPORT_MAX_BYTES) {
    toast.error(t('common.app.views.secRules.msgs.importFileTooLarge', { maxMb: Math.round(IP_LIST_IMPORT_MAX_BYTES / (1024 * 1024)) }))
    return
  }
  const reader = new FileReader()
  reader.onload = () => {
    const text = typeof reader.result === 'string' ? reader.result : ''
    const lines = text.split(/\r?\n/).map((l, i) => ({ no: i + 1, text: l.trim() })).filter((l) => l.text !== '')
    const existing = new Set(entries.value.map((e) => e.value.trim()).filter((v) => v !== ''))
    const outcome = computeImportOutcome(existing, lines, (line) => parseIpListEntryLine(line, isValidCidr))
    importPendingValues.value = outcome.newEntries.map((e) => e.value)
    importPreview.value = {
      add: outcome.newEntries.length,
      skip: outcome.duplicates.length,
      invalid: outcome.invalidLines.length,
      invalidLines: outcome.invalidLines,
    }
    // 默认阻止含非法行的直接导入：需用户显式勾选「仅导入合法项」才放行确认按钮
    importAllowValidOnly.value = false
    importPreviewVisible.value = true
  }
  reader.readAsText(file)
}

interface ImportPreviewState { add: number; skip: number; invalid: number; invalidLines: number[] }

const importPreviewVisible = ref(false)
const importPendingValues = ref<string[]>([])
const importAllowValidOnly = ref(false)
const importPreview = ref<ImportPreviewState>({ add: 0, skip: 0, invalid: 0, invalidLines: [] })

const invalidLinesPreviewText = computed(() => {
  const lines = importPreview.value.invalidLines
  const head = lines.slice(0, 20).join(', ')
  return lines.length > 20 ? `${head}…` : head
})
const canConfirmImport = computed(() =>
  importPreview.value.add > 0 && (importPreview.value.invalid === 0 || importAllowValidOnly.value),
)

const confirmImportBatch = async (): Promise<void> => {
  if (!canConfirmImport.value || props.listId <= 0 || saving.value) return
  saving.value = true
  let added = 0
  try {
    // 预览确认后一次性原子批量提交：服务端单事务写入，失败整批回滚。
    if (importPendingValues.value.length > 0) {
      const res = await request.post<APIResponse<{ added?: number; skipped?: number }>>(`/security/ip-lists/${props.listId}/ips/batch`, {
        values: importPendingValues.value,
      }, { silent: true })
      added = res.data?.added ?? importPendingValues.value.length
    }
    await reload()
    importPreviewVisible.value = false
    if (added > 0) {
      toast.success(t('app.security.scenarios.settings.trust.importDone', { count: added }))
    } else {
      toast.warning(t('app.security.scenarios.settings.listEditor.importStatSkip'))
    }
  } catch {
    toast.error(t('app.security.scenarios.settings.listEditor.batchFailed'))
    await reload()
  } finally {
    saving.value = false
  }
}
</script>

<style scoped>
.scenario-ip-list-editor {
  width: 100%;
  min-width: 0;
  padding: var(--sp-8);
  border: 1px solid var(--el-border-color-lighter, var(--el-border-color));
  background: var(--el-fill-color-extra-light, var(--el-bg-color));
}
.scenario-ip-list-editor :deep(.form-note) { margin-bottom: var(--sp-8); }
.scenario-ip-list-toolbar { display: flex; flex-wrap: wrap; align-items: center; gap: var(--sp-8); margin-bottom: var(--sp-8); }
.scenario-ip-list-toolbar :deep(.el-button + .el-button) { margin-left: 0; }
.scenario-ip-list-input { width: var(--form-control-w-mid); max-width: 100%; }
.scenario-ip-list-file { display: none; }
.scenario-ip-list-table { width: 100%; }
.scenario-import-preview { border: 1px solid var(--el-border-color-lighter); padding: var(--sp-8); margin-bottom: var(--sp-8); }
.scenario-import-stats { display: flex; flex-wrap: wrap; gap: var(--sp-16); margin-bottom: var(--sp-4); }
.scenario-import-errors { color: var(--el-color-danger); }
.scenario-import-lines { margin: 0 0 var(--sp-8); }
.scenario-import-checkbox { margin-bottom: var(--sp-8); }
.scenario-import-actions { display: flex; justify-content: flex-end; gap: var(--sp-8); }
.scenario-import-actions :deep(.el-button + .el-button) { margin-left: 0; }
</style>
