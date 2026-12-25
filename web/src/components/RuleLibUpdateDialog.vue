<template>
  <el-dialog
    :model-value="visible"
    width="min(960px, 94vw)"
    destroy-on-close
    class="dlg-form rule-lib-update-dialog"
    @update:model-value="emit('update:visible', $event)"
    @opened="emit('opened')"
    @closed="emit('closed')"
  >
    <template #header>
      <DialogHeader :icon="icon" :title="title" :subtitle="subtitle" :tone-class="toneClass" />
    </template>

    <template v-if="sourcesTitle">
      <DialogSectionHeader :title="sourcesTitle" />
      <slot name="sources-note" />
      <div class="dialog-panel dialog-panel--flush library-sources-panel">
        <el-table :data="rows" size="small" class="ds-table threat-source-table">
          <el-table-column :label="t('common.app.views.secRules.updateDialogs.colSource')" min-width="260">
            <template #default="{ row }">
              <div class="lib-name-text">
                <div class="lib-name-main">{{ row.name }}</div>
                <div v-if="row.sub" class="lib-name-sub" :title="row.sub">{{ row.sub }}</div>
              </div>
            </template>
          </el-table-column>
          <el-table-column class-name="is-num" :label="t('common.app.views.secRules.lib.colCountSize')" width="110">
            <template #default="{ row }"><span class="lib-count" :title="row.countTitle">{{ row.count || '—' }}</span></template>
          </el-table-column>
          <el-table-column :label="t('common.app.views.secRules.lib.colVersion')" width="130">
            <template #default="{ row }">
              <span class="lib-version" :title="row.versionTitle">{{ row.version || t('common.app.views.secRules.lib.notUpdated') }}</span>
            </template>
          </el-table-column>
          <el-table-column :label="t('common.app.views.secRules.common.status')" width="110">
            <template #default="{ row }">
              <StatusTag v-if="row.status" :tone="librarySourceTone(row as RuleLibSourceRow)" :title="row.statusTitle">
                {{ row.statusLabel ?? libraryStatusLabel(row.status) }}
              </StatusTag>
              <span v-else class="text-secondary">—</span>
            </template>
          </el-table-column>
          <el-table-column :label="t('common.app.views.secRules.lib.colAutoUpdate')" width="110">
            <template #default="{ row }">
              <span v-if="row.autoUpdateKnown === false" class="text-secondary" :title="t('common.app.views.secRules.lib.autoUpdateUnknownTip')">—</span>
              <el-switch
                v-else
                :model-value="row.autoUpdate === true"
                :loading="row.autoUpdateLoading === true"
                :disabled="row.autoUpdateDisabled === true"
                :aria-label="row.autoUpdateAria"
                @change="(value: string | number | boolean) => emit('toggle-auto-update', row as RuleLibSourceRow, value === true)"
              />
            </template>
          </el-table-column>
        </el-table>
      </div>
    </template>

    <slot name="extra" />

    <RuleLibScheduleEditor
      :days="days"
      :time="time"
      :disabled="scheduleDisabled"
      :unavailable-hint="scheduleUnavailableHint"
      :saving="scheduleSaving"
      :tz="tz"
      @save="emit('save-schedule', $event)"
    />

    <DialogSectionHeader :title="t('common.app.views.secRules.updateDialogs.updateLog')" />
    <div class="log-toolbar">
      <el-switch
        :model-value="autoRefresh"
        :active-text="t('common.app.views.secRules.updateDialogs.autoRefresh')"
        @update:model-value="emit('update:auto-refresh', $event === true)"
      />
      <LogToolbarActions :text="logs" :paused="!autoRefresh" @update:paused="emit('update:auto-refresh', !$event)" />
      <el-text v-if="logsError" type="danger" size="small">{{ t('common.app.views.secRules.lib.managedLogLoadFailed') }}</el-text>
    </div>
    <div class="dialog-panel dialog-panel--flush">
      <div :ref="(el) => emit('log-container', (el as HTMLDivElement | null) ?? null)" class="update-log-container">
        <pre v-if="logs" class="update-log-content">{{ logs }}</pre>
        <EmptyState v-else-if="!logsError" :description="t('common.app.views.secRules.updateDialogs.emptyUpdateLog')" :image-size="60" />
      </div>
    </div>

    <template #footer>
      <div class="rule-lib-update-dialog__footer">
        <LogStorageBar :log-key="logKey" :label="logLabel" class="rule-lib-update-dialog__storage" />
        <el-button size="default" @click="emit('update:visible', false)">{{ t('common.app.views.secRules.common.close') }}</el-button>
        <el-button v-if="!running" size="default" type="primary" :disabled="updateDisabled" :loading="updating" @click="emit('update')">
          {{ t('common.app.views.secRules.updateDialogs.updateNow') }}
        </el-button>
      </div>
    </template>
  </el-dialog>
</template>

<script setup lang="ts">
// 规则库「更新详情」弹框的唯一实现（DS-LIB-5）：来源表 → 定时更新 → 更新日志 → 页脚。
import type { Component } from 'vue'
// CRS / IP 地理库 / 威胁情报库 / 爬虫地址库 / Lazy 威胁库全部经本组件渲染，分区顺序、列宽、
// 间距、占位与日志区高度只有这一份；各库差异只经 props / 插槽进入（有无来源表、来源表上方
// 的加载或失败说明、来源表与排程之间的附加说明）。
import { useI18n } from 'vue-i18n'

import DialogHeader from '@/components/DialogHeader.vue'
import DialogSectionHeader from '@/components/DialogSectionHeader.vue'
import EmptyState from '@/components/common/EmptyState.vue'
import LogToolbarActions from '@/components/common/LogToolbarActions.vue'
import LogStorageBar from '@/components/LogStorageBar.vue'
import RuleLibScheduleEditor from '@/components/RuleLibScheduleEditor.vue'
import StatusTag from '@/components/common/StatusTag.vue'
import type { RuleLibSourceRow } from '@/types/ruleLibrary'
import { libraryStatusLabel } from '@/utils/securityLibraries'
import { librarySourceTone } from '@/utils/statusTone'

withDefaults(defineProps<{
  visible: boolean
  icon: Component
  title: string
  subtitle: string
  toneClass?: string
  /** 来源分区标题；不传则不渲染来源区（只有排程与日志的库，如 CRS）。 */
  sourcesTitle?: string
  rows?: RuleLibSourceRow[]
  days: number[]
  time: string
  scheduleDisabled?: boolean
  scheduleUnavailableHint?: string
  scheduleSaving?: boolean
  tz?: string
  logs: string
  /** 最近一次日志读取失败：工具条内显示错误文本，不得用空态冒充。 */
  logsError?: boolean
  autoRefresh: boolean
  logKey: string
  logLabel?: string
  /** 更新任务进行中：隐藏「立即更新」。 */
  running: boolean
  updateDisabled?: boolean
  updating?: boolean
}>(), {
  toneClass: '', sourcesTitle: '', rows: () => [], scheduleDisabled: false, scheduleUnavailableHint: '', scheduleSaving: false,
  tz: '', logsError: false, logLabel: '', updateDisabled: false, updating: false,
})

const emit = defineEmits<{
  'update:visible': [value: boolean]
  'update:auto-refresh': [value: boolean]
  'opened': []
  'closed': []
  'save-schedule': [payload: { days: number[]; time: string }]
  'toggle-auto-update': [row: RuleLibSourceRow, value: boolean]
  'update': []
  /** 日志滚动容器挂载/卸载：消费方把它交给 useLibUpdateDialog 做日志滚底。 */
  'log-container': [el: HTMLDivElement | null]
}>()

const { t } = useI18n()
</script>

<style scoped>
/* 各库图标底色（原分散在页面里，随弹框一并收进来）。 */
:deep(.dh-icon.lib-icon--crs) { background: var(--primary-bg); color: var(--primary); }
:deep(.dh-icon.lib-icon--ip) { background: var(--success-bg); color: var(--el-color-success-dark-2); }
:deep(.dh-icon.lib-icon--threat) { background: var(--danger-bg); color: var(--danger); }
:deep(.dh-icon.lib-icon--crawler) { background: var(--warning-bg); color: var(--el-color-warning-dark-2); }
/* 来源表与排程卡之间留一个标准间距（原先各库各写一份，Lazy 弹框漏写成了贴边）。 */
.library-sources-panel { margin-bottom: 12px; }
.threat-source-table { margin-bottom: 0; }
.lib-name-text { min-width: 0; }
.lib-name-main { font-weight: 600; color: var(--el-text-color-primary); }
/* 次行（更新地址 / 说明）恒单行：超宽省略并在 title 里给全文，行高不随地址长短变化。 */
.lib-name-sub { color: var(--text-secondary); font-size: var(--fs-note); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.lib-version { font-family: 'SF Mono', 'Monaco', 'Menlo', monospace; font-size: var(--fs-note); white-space: nowrap; }
/* 表头恒单行：英文「Auto-update」「Count / Size」不得折成两行把表头撑高。 */
:deep(.el-table__header .cell) { white-space: nowrap; }
.lib-count { font-variant-numeric: tabular-nums; }
/* 日志区高度五个库同一档（原先 CRS / IP 地理库比其余三个高出一截）。 */
.update-log-container { min-height: 200px; max-height: 240px; overflow: auto; background: var(--surface-code-soft); padding: 12px; }
.update-log-content { margin: 0; color: var(--border); font-family: 'SF Mono', 'Monaco', 'Menlo', 'Consolas', monospace; font-size: var(--fs-note); line-height: 1.7; white-space: pre-wrap; word-break: break-all; }
.rule-lib-update-dialog__footer { display: flex; align-items: center; }
.rule-lib-update-dialog__storage { margin-right: auto; }
.rule-lib-update-dialog__footer .el-button + .el-button { margin-left: 8px; }
</style>
