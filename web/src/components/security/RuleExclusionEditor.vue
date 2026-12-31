<template>
  <div class="exclusion-body">
    <div v-if="rows.length === 0" class="exclusion-empty">
      <el-button size="small" type="primary" plain :disabled="disabled" @click="addRow">{{ t('app.security.policies.waf.addExclusion') }}</el-button>
      <span class="exclusion-empty-tip">{{ t('app.security.policies.waf.exclusionEmptyTip') }}</span>
    </div>
    <template v-else>
      <el-table :data="rows" size="small" class="ds-table exclusion-table" :max-height="240">
        <el-table-column :label="t('app.security.policies.waf.exclusionColTarget')" min-width="560">
          <template #default="{ row }">
            <div class="exclusion-row-cell">
              <slot name="target" :row="row" />
              <span v-if="row.scope === 'host'" class="exclusion-scope-all">{{ t('app.security.policies.waf.scopeHost') }}: {{ row.hosts }}</span>
              <template v-else>
                <el-radio-group v-model="row.scope" size="small" class="exclusion-scope-radios" :disabled="disabled" @change="onScopeChange(row as CrsExcludedRow)">
                  <el-radio value="all">{{ t('app.security.policies.waf.scopeAll') }}</el-radio>
                  <el-radio value="ip">{{ t('app.security.policies.waf.scopeIp') }}</el-radio>
                  <el-radio value="list">{{ t('app.security.policies.waf.scopeList') }}</el-radio>
                  <el-radio value="path">{{ t('app.security.policies.waf.scopePath') }}</el-radio>
                  <el-radio v-if="combinedScopes" value="path_ip">{{ t('app.security.policies.waf.scopePath') }} + {{ t('app.security.policies.waf.scopeIp') }}</el-radio>
                  <el-radio v-if="combinedScopes" value="path_list">{{ t('app.security.policies.waf.scopePath') }} + {{ t('app.security.policies.waf.scopeList') }}</el-radio>
                </el-radio-group>
              </template>
              <el-input
                v-if="row.scope === 'path' || row.scope === 'path_ip' || row.scope === 'path_list'"
                v-model="row.path"
                size="small"
                :disabled="disabled"
                maxlength="256"
                :placeholder="t('app.security.policies.waf.pathPlaceholder')"
                class="exclusion-scope-control-path"
              />
              <el-select
                v-if="row.scope === 'ip' || row.scope === 'path_ip'"
                v-model="row.ips"
                size="small"
                multiple
                filterable
                allow-create
                default-first-option
                :disabled="disabled"
                :placeholder="t('app.security.policies.common.ipEntryPlaceholder')"
                class="exclusion-scope-control-ip"
                @change="(value: string[]) => onIpsChange(row as CrsExcludedRow, value)"
              />
              <el-select
                v-if="row.scope === 'list' || row.scope === 'path_list'"
                v-model="row.listRefs"
                size="small"
                multiple
                filterable
                :disabled="disabled"
                :placeholder="t('app.security.policies.waf.ipListSelectPlaceholder')"
                class="exclusion-scope-control-list"
              >
                <el-option
                  v-for="list in ipLists"
                  :key="list.id"
                  :label="t('app.security.policies.common.listWithNameCount', { name: listLabel(list), count: list.entry_count })"
                  :value="list.id"
                />
              </el-select>
              <span v-if="row.scope === 'all'" class="exclusion-scope-all">{{ t('app.security.policies.waf.scopeAllHint') }}</span>
            </div>
          </template>
        </el-table-column>
        <el-table-column label="" width="84">
          <template #default="{ $index }">
            <div class="row-actions">
              <el-button link type="danger" size="small" :disabled="disabled" @click="removeRow($index)">{{ t('app.security.policies.common.delete') }}</el-button>
            </div>
          </template>
        </el-table-column>
      </el-table>
      <div class="exclusion-toolbar">
        <el-button size="small" type="primary" plain :disabled="disabled || rows.length >= maxRows" @click="addRow">{{ t('app.security.policies.waf.addExclusion') }}</el-button>
        <StatusTag tone="info" class="exclusion-count">{{ rows.length }}/{{ maxRows }}</StatusTag>
      </div>
    </template>
  </div>
</template>

<script setup lang="ts">
import { useI18n } from 'vue-i18n'
import StatusTag from '@/components/common/StatusTag.vue'
import { CRS_EXCLUDED_MAX_ROWS, type CrsExcludedRow } from '@/composables/useCrsRuleIndex'
import { defaultPresetRowLabel } from '@/utils/defaultPresets'
import { toast } from '@/utils/feedback'
import { isValidCidr } from '@/utils/ipAddress'

interface IPListOption {
  id: number
  name: string
  name_key?: string
  entry_count: number
}

const props = withDefaults(defineProps<{
  rows?: CrsExcludedRow[]
  ipLists: IPListOption[]
  disabled?: boolean
  maxRows?: number
  combinedScopes?: boolean
}>(), {
  rows: () => [],
  disabled: false,
  maxRows: CRS_EXCLUDED_MAX_ROWS,
  combinedScopes: false,
})

const emit = defineEmits<{
  (e: 'update:rows', rows: CrsExcludedRow[]): void
}>()

const { t } = useI18n()

const listLabel = (list: IPListOption): string => defaultPresetRowLabel(list, 'name', t)

const addRow = (): void => {
  if (props.disabled || props.rows.length >= props.maxRows) return
  emit('update:rows', [...props.rows, { target: '', scope: 'all', ips: [], listRefs: [], path: '' }])
}

const removeRow = (index: number): void => {
  if (props.disabled) return
  emit('update:rows', props.rows.filter((_, rowIndex) => rowIndex !== index))
}

const onScopeChange = (row: CrsExcludedRow): void => {
  if (row.scope === 'all') { row.ips = []; row.listRefs = []; row.path = '' }
  else if (row.scope === 'ip') { row.listRefs = []; row.path = '' }
  else if (row.scope === 'list') { row.ips = []; row.path = '' }
  else if (row.scope === 'path') { row.ips = []; row.listRefs = [] }
  else if (row.scope === 'path_ip') { row.listRefs = [] }
  else if (row.scope === 'path_list') { row.ips = [] }
}

const onIpsChange = (row: CrsExcludedRow, value: string[]): void => {
  const invalid = value.find((entry) => !isValidCidr(entry))
  if (invalid !== undefined) {
    toast.error(t('app.security.policies.msg.invalidCidr', { items: invalid }))
    row.ips = value.filter((entry) => isValidCidr(entry))
    return
  }
  row.ips = value
}
</script>

<style scoped>
.exclusion-body { width: 100%; min-width: 0; }
.exclusion-empty { display: flex; flex-direction: column; align-items: flex-start; gap: 6px; width: 100%; }
.exclusion-empty > .el-button { margin-top: 4px; }
.exclusion-empty-tip { flex: 1; min-width: 0; font-size: var(--fs-note); color: var(--text-muted); line-height: 1.5; }
.exclusion-table { flex: 1 1 auto; min-width: 0; }
.exclusion-table :deep(td.el-table__cell) { vertical-align: top; }
.exclusion-row-cell { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; min-height: 28px; }
.exclusion-row-cell :deep(.exclusion-target-select) { flex: 2 1 240px; min-width: 200px; max-width: 100%; }
.exclusion-row-cell :deep(.exclusion-target-ghost) { flex: 0 1 auto; min-width: 0; margin-top: 0; }
.exclusion-row-cell :deep(.exclusion-target-ghost .el-tag__content) { max-width: 180px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.exclusion-row-cell :deep(.exclusion-conflict-icon) { flex: 0 0 auto; font-size: var(--fs-heading); color: var(--warning); cursor: help; vertical-align: middle; }
.exclusion-row-cell :deep(.exclusion-scope-radios) { flex: 0 0 auto; }
.exclusion-row-cell :deep(.exclusion-scope-radios .el-radio) { margin-right: 8px; }
.exclusion-row-cell :deep(.exclusion-scope-radios .el-radio:last-child) { margin-right: 0; }
.exclusion-row-cell :deep(.exclusion-scope-control-ip) { flex: 1 1 200px; min-width: 160px; max-width: 300px; }
.exclusion-row-cell :deep(.exclusion-scope-control-list) { flex: 1 1 200px; min-width: 160px; max-width: 240px; }
.exclusion-row-cell :deep(.exclusion-scope-control-path) { flex: 1 1 200px; min-width: 160px; max-width: 300px; }
.exclusion-row-cell :deep(.exclusion-scope-all) { flex: 1 1 200px; min-width: 160px; max-width: 240px; font-size: var(--fs-note); color: var(--text-muted); white-space: nowrap; }
.exclusion-toolbar { display: flex; align-items: center; justify-content: flex-start; gap: 8px; margin-top: 8px; }
.exclusion-count { margin-left: auto; }
</style>
