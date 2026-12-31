<template>
  <div class="scenario-ip-list-editor">
    <FormNote :text="t('app.security.scenarios.settings.listEditor.note')" />
    <div class="scenario-ip-list-toolbar">
      <el-input v-model="newEntry" class="scenario-ip-list-input" clearable :placeholder="t('app.security.scenarios.settings.trust.entryPh')" :aria-label="t('app.security.scenarios.settings.trust.entryPh')" @keyup.enter="addEntry" />
      <el-button size="small" :loading="saving" :disabled="listId <= 0" @click="addEntry">{{ t('app.security.scenarios.settings.trust.add') }}</el-button>
      <el-button size="small" :loading="saving" :disabled="listId <= 0" @click="importInput?.click()">{{ t('app.security.scenarios.settings.trust.import') }}</el-button>
      <input ref="importInput" type="file" accept=".csv,.txt" class="scenario-ip-list-file" @change="onImportFile" />
      <el-button size="small" :disabled="entries.length === 0" @click="exportEntries">{{ t('app.security.scenarios.settings.trust.export') }}</el-button>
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
import { ref, watch } from 'vue'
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

const reload = async (): Promise<void> => {
  if (props.listId <= 0) {
    entries.value = []
    return
  }
  try {
    const res = await request.get<APIResponse<{ entries?: ListEntry[] }>>(`/security/ip-lists/${props.listId}`, { silent: true })
    entries.value = res.data?.entries ?? []
  } catch {
    entries.value = []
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
  reader.onload = async () => {
    const text = typeof reader.result === 'string' ? reader.result : ''
    const lines = text.split(/\r?\n/).map((l, i) => ({ no: i + 1, text: l.trim() })).filter((l) => l.text !== '')
    const existing = new Set(entries.value.map((e) => e.value.trim()).filter((v) => v !== ''))
    const outcome = computeImportOutcome(existing, lines, (line) => parseIpListEntryLine(line, isValidCidr))
    saving.value = true
    let added = 0
    try {
      // 合法条目一次原子批量提交：服务端单事务写入，失败整批回滚，不再循环单条 POST 留下半批。
      if (outcome.newEntries.length > 0) {
        const res = await request.post<APIResponse<{ added?: number; skipped?: number }>>(`/security/ip-lists/${props.listId}/ips/batch`, {
          values: outcome.newEntries.map((e) => e.value),
        }, { silent: true })
        added = res.data?.added ?? outcome.newEntries.length
      }
      await reload()
      if (added > 0) {
        toast.success(t('app.security.scenarios.settings.trust.importDone', { count: added }))
      }
      if (outcome.invalidLines.length > 0) {
        toast.warning(t('common.app.views.secRules.msgs.importDoneWithInvalid', {
          count: added, invalid: outcome.invalidLines.length,
          lines: outcome.invalidLines.slice(0, 10).join('、') + (outcome.invalidLines.length > 10 ? t('common.app.views.secRules.msgs.etcSuffix') : ''),
        }))
      }
    } catch {
      // 整批已原子回滚，名单未发生半截变更；提示稳定键文案
      toast.error(t('app.security.scenarios.settings.listEditor.batchFailed'))
      await reload()
    } finally {
      saving.value = false
    }
  }
  reader.readAsText(file)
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
</style>
