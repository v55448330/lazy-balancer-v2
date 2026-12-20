<template>
  <!-- 备份历史表：「备份与还原」的本地与云端两个页签共用这一份（DS-IM-11）。
       列序固定：备份时间 /（节点，仅云端）/ 版本号 / 状态 / 内容 / 大小 / 操作；
       动作同为下载 / 还原 / 删除，只发事件，请求归宿主。 -->
  <div class="dialog-panel dialog-panel--flush backup-history-panel">
    <el-table class="ds-table" v-loading="loading" :data="rows" size="small" :max-height="360">
      <!-- 行参数来自 el-table 插槽（类型为 any）：经 asRow 收敛成视图模型再读字段。 -->
      <el-table-column class-name="is-time" :label="t('app.settings.basic.autoBackup.time')" width="176">
        <template #default="{ row }">{{ formatDate(asRow(row).createdAt) }}</template>
      </el-table-column>
      <el-table-column v-if="showNode" :label="t('app.settings.cloudBackup.colNode')" min-width="120" show-overflow-tooltip>
        <template #default="{ row }">{{ asRow(row).nodeName || '—' }}</template>
      </el-table-column>
      <el-table-column :label="t('app.settings.basic.autoBackup.colVersion')" width="120">
        <template #default="{ row }">{{ asRow(row).appVersion || '—' }}</template>
      </el-table-column>
      <el-table-column :label="t('app.settings.basic.autoBackup.colStatus')" width="84">
        <template #default="{ row }">
          <StatusTag :tone="successOrDangerTone(asRow(row).status === 'success')" effect="light">
            {{ asRow(row).status === 'success' ? t('app.settings.basic.autoBackup.success') : t('app.settings.basic.autoBackup.failure') }}
          </StatusTag>
        </template>
      </el-table-column>
      <!-- 内容列只显备份范围；各表行数明细（本地历史）在 hover。列宽用 min-width 吸收表格剩余宽度（DS-TB-20）。 -->
      <el-table-column :label="t('app.settings.basic.autoBackup.colContent')" min-width="230" class-name="backup-history-scope-cell">
        <template #default="{ row }">
          <el-tooltip v-if="asRow(row).detailTip" :content="asRow(row).detailTip" placement="top" :show-after="200">
            <span class="backup-history-scope-text" :class="{ 'is-warning': asRow(row).sectionsError }">{{ scopeText(asRow(row)) }}</span>
          </el-tooltip>
          <span v-else class="backup-history-scope-text" :class="{ 'is-warning': asRow(row).sectionsError }">{{ scopeText(asRow(row)) }}</span>
        </template>
      </el-table-column>
      <el-table-column :label="t('app.settings.basic.autoBackup.colSize')" width="90">
        <template #default="{ row }">{{ formatSize(asRow(row).sizeBytes) }}</template>
      </el-table-column>
      <el-table-column :label="t('app.settings.basic.autoBackup.colActions')" width="205">
        <template #default="{ row }">
          <div class="row-actions">
            <el-button v-if="asRow(row).status === 'success'" link type="primary" size="small" :disabled="busy" @click="emit('download', asRow(row))">{{ t('app.settings.basic.autoBackup.download') }}</el-button>
            <el-button v-if="asRow(row).status === 'success'" link type="warning" size="small" :loading="restoringId === asRow(row).id" :disabled="busy || disabled" @click="emit('restore', asRow(row))">{{ t('app.settings.basic.autoBackup.restore') }}</el-button>
            <el-button link type="danger" size="small" :loading="deletingId === asRow(row).id" :disabled="busy || disabled" @click="emit('delete', asRow(row))">{{ t('app.settings.basic.autoBackup.delete') }}</el-button>
          </div>
        </template>
      </el-table-column>
      <template #empty><EmptyState :description="emptyText" :image-size="70" /></template>
    </el-table>
  </div>
</template>

<script setup lang="ts">
import { useI18n } from 'vue-i18n'

import EmptyState from '@/components/common/EmptyState.vue'
import StatusTag from '@/components/common/StatusTag.vue'
import type { BackupHistoryRow } from '@/types/backup'
import { formatDate } from '@/utils/date'
import { formatBytes } from '@/utils/formatBytes'
import { successOrDangerTone } from '@/utils/statusTone'
import { backupSectionLabels } from '@/utils/backupSections'

defineOptions({ name: 'BackupHistoryTable' })

withDefaults(defineProps<{
  rows: BackupHistoryRow[]
  loading?: boolean
  /** 任一动作在途：整表动作禁用，避免并发改同一份备份。 */
  busy?: boolean
  /** 还原与删除的整体禁用态（从节点 / 只读）。 */
  disabled?: boolean
  /** 正在还原 / 删除的行：对应按钮转圈。 */
  restoringId?: number | string | null
  deletingId?: number | string | null
  /** 云端历史多一列「节点」。 */
  showNode?: boolean
  emptyText: string
}>(), {
  loading: false,
  busy: false,
  disabled: false,
  restoringId: null,
  deletingId: null,
  showNode: false,
})

const emit = defineEmits<{
  (e: 'download', row: BackupHistoryRow): void
  (e: 'restore', row: BackupHistoryRow): void
  (e: 'delete', row: BackupHistoryRow): void
}>()

const { t, locale } = useI18n()

const asRow = (row: unknown): BackupHistoryRow => row as BackupHistoryRow

// 范围损坏 ≠ 范围为空：本地历史的行内 sections 列解析失败时显示「范围未知」，
// 不能被读成「不含任何分类的备份」而放弃一次内容完整的还原（还原按包内 sections 走）。
const scopeText = (row: BackupHistoryRow): string => {
  if (row.sectionsError) return t('app.settings.basic.autoBackup.scopeBroken')
  const labels = backupSectionLabels(row.sections)
  return labels.length > 0 ? labels.join(locale.value === 'en' ? ', ' : '、') : '-'
}

const formatSize = (bytes: number): string => (!bytes || bytes <= 0 ? '-' : formatBytes(bytes))
</script>

<style scoped>
.backup-history-panel { min-height: 80px; }
/* 内容列只显范围标签，单行不换行（明细在 hover tooltip，2026-09-21 用户裁定） */
.backup-history-scope-text { white-space: nowrap; }
.backup-history-scope-text.is-warning { color: var(--el-color-warning); }
</style>
