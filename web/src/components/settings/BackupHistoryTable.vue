<template>
  <!-- 备份历史表：「备份与还原」的本地与云端两个页签共用这一份（DS-IM-11），列与列宽完全相同。
       列序固定：备份时间 / 版本号 / 状态 / 内容 / 大小 / 操作；动作同为下载 / 还原 / 删除，
       只发事件，请求归宿主。云端不设节点列：云备份任务只在主节点执行，一个集群的云端备份
       都来自同一台主节点，与本地历史一致。 -->
  <div class="dialog-panel dialog-panel--flush backup-history-panel">
    <el-table class="ds-table" v-loading="loading" :data="rows" size="small" :max-height="360">
      <!-- 行参数来自 el-table 插槽（类型为 any）：经 asRow 收敛成视图模型再读字段。 -->
      <el-table-column class-name="is-time" :label="t('app.settings.basic.autoBackup.time')" width="176">
        <template #default="{ row }">{{ formatDate(asRow(row).createdAt) }}</template>
      </el-table-column>
      <el-table-column :label="t('app.settings.basic.autoBackup.colVersion')" width="112">
        <template #default="{ row }">{{ asRow(row).appVersion || '—' }}</template>
      </el-table-column>
      <el-table-column :label="t('app.settings.basic.autoBackup.colStatus')" width="84">
        <template #default="{ row }">
          <StatusTag :tone="successOrDangerTone(asRow(row).status === 'success')" effect="light">
            {{ asRow(row).status === 'success' ? t('app.settings.basic.autoBackup.success') : t('app.settings.basic.autoBackup.failure') }}
          </StatusTag>
        </template>
      </el-table-column>
      <!-- 内容列只显备份范围，悬停给出明细：本地历史是各表行数，云端历史是完整范围（放不下时被裁掉的部分）。
           列宽用 min-width 吸收表格剩余宽度（DS-TB-20）。悬停提示只有这一个（列内自带 el-tooltip 触发器），
           不再叠列级 show-overflow-tooltip——两者同悬一个单元格会弹出两个提示。 -->
      <el-table-column :label="t('app.settings.basic.autoBackup.colContent')" :min-width="colW.content" class-name="backup-history-scope-cell">
        <template #default="{ row }">
          <el-tooltip :content="asRow(row).detailTip || scopeText(asRow(row))" placement="top" :show-after="200">
            <span class="backup-history-scope-text" :class="{ 'is-warning': asRow(row).sectionsError }">{{ scopeText(asRow(row)) }}</span>
          </el-tooltip>
        </template>
      </el-table-column>
      <el-table-column :label="t('app.settings.basic.autoBackup.colSize')" width="88">
        <template #default="{ row }">{{ formatSize(asRow(row).sizeBytes) }}</template>
      </el-table-column>
      <el-table-column :label="t('app.settings.basic.autoBackup.colActions')" :width="colW.actions">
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
import { computed } from 'vue'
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
  emptyText: string
}>(), {
  loading: false,
  busy: false,
  disabled: false,
  restoringId: null,
  deletingId: null,
})

const emit = defineEmits<{
  (e: 'download', row: BackupHistoryRow): void
  (e: 'restore', row: BackupHistoryRow): void
  (e: 'delete', row: BackupHistoryRow): void
}>()

const { t, locale } = useI18n()

const asRow = (row: unknown): BackupHistoryRow => row as BackupHistoryRow

// 列宽预算（DS-TB-19 / DS-TB-21）：短列按语言取内容预算，内容列用 min-width 吸收剩余宽度，
// 静态合计两语言恒为 884（弹框内容区 886）——表格不得横向滚动，操作列整列可见。
// 操作列 = 按钮总宽 + 4×8 间隙 + 2×16 单元格内边距（中文 90+64、英文 148+64，含转圈态余量）。
const colW = computed(() => (locale.value === 'en'
  ? { content: 212, actions: 212 }
  : { content: 270, actions: 154 }))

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
