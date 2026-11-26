<template>
  <div class="page">
    <PageHeader :title="t('common.app.views.audit.title')" :desc="t('common.app.views.audit.subtitle')">
      <template #icon><el-icon><Document /></el-icon></template>
    </PageHeader>

    <!-- 家族口径——列表失败必须显性化（「暂无操作日志」不得
         同时代表空库与故障），并给重试入口。 -->
    <el-alert v-if="loadError" type="error" :closable="false" show-icon class="polling-error-alert error-banner">
      <template #title>
        <div class="polling-error-title">
          <span>{{ t('common.app.views.audit.loadFailedBanner') }}</span>
          <el-button size="default" link type="danger" @click="fetchLogs">{{ t('common.app.views.audit.retryNow') }}</el-button>
        </div>
      </template>
    </el-alert>

    <!-- 深翻页上限（后端 page>500 显式 400）：独立状态，不当成加载失败——
         表格保留上一页行是「停在上限」而不是故障，给出可行动的筛选指引。 -->
    <el-alert v-if="deepPageExceeded" type="warning" :closable="false" show-icon class="error-banner">
      <template #title>
        <span>{{ t('common.app.views.audit.deepPageExceeded', { limit: AUDIT_LOG_DEEP_PAGE_LIMIT }) }}</span>
      </template>
    </el-alert>

    <el-card class="ds-card">
      <div class="filter-bar">
        <el-date-picker
          v-model="filters.timeRange"
          name="audit-time-range"
          type="datetimerange"
          :range-separator="t('common.app.views.audit.rangeSeparator')"
          :start-placeholder="t('common.app.views.audit.rangeStartPlaceholder')"
          :end-placeholder="t('common.app.views.audit.rangeEndPlaceholder')"
          format="YYYY-MM-DD HH:mm:ss"
          value-format="YYYY-MM-DD HH:mm:ss"
          :default-time="[new Date(2000, 0, 1, 0, 0, 0), new Date(2000, 0, 1, 23, 59, 59)]"
          class="audit-filter-date-range"
        />
        <el-select v-model="filters.username" :placeholder="optionsIncomplete ? t('common.app.views.audit.operatorOptionsFailed') : t('common.app.views.audit.operator')" clearable filterable style="width: var(--filter-w)">
          <el-option v-for="o in usernameOptions" :key="o" :label="o" :value="o" />
        </el-select>
        <el-select v-model="filters.action" :placeholder="optionsIncomplete ? t('common.app.views.audit.actionOptionsFailed') : t('common.app.views.audit.action')" clearable filterable style="width: var(--filter-w)">
          <el-option v-for="o in actionOptions" :key="o" :label="auditActionLabel(o)" :value="o" />
        </el-select>
        <el-select v-model="filters.resource" :placeholder="optionsIncomplete ? t('common.app.views.audit.resourceOptionsFailed') : t('common.app.views.audit.resource')" clearable filterable allow-create style="width: var(--filter-w)">
          <el-option v-for="o in resourceOptions" :key="o" :label="auditResourceLabel(o)" :value="o" />
        </el-select>
        <el-input v-model="filters.ip" placeholder="IP" clearable style="width: var(--filter-w)" @keyup.enter="applyFilters" />
        <el-input v-model="filters.keyword" :placeholder="t('common.app.views.audit.keywordPlaceholder')" clearable style="width: var(--filter-w)" @keyup.enter="applyFilters" />
        <!-- 检索降级披露（方案 C 第 2/3 步）：键化行按段键名与参数原文命中，
             历史行按 detail 原文命中——两类行都能被搜到，但历史行不参与键渲染。 -->
        <el-text type="info" size="small" class="keyword-hint">{{ t('common.app.views.audit.keywordHistoricalHint') }}</el-text>
        <div class="filter-actions">
          <el-button size="default" type="primary" @click="applyFilters">{{ t('common.app.views.audit.filter') }}</el-button>
          <el-button size="default" @click="resetFilters">{{ t('common.app.views.audit.reset') }}</el-button>
        </div>
        <!-- 消费后端 partial=true（部分下拉）与整体失败——下拉缺项必须可见，
             且不得与「真空库」混淆。 -->
        <el-text v-if="optionsIncomplete" type="warning" size="small">
          {{ t('common.app.views.audit.optionsIncomplete') }}
          <el-button link type="warning" size="small" @click="fetchOptions">{{ t('common.app.views.audit.retry') }}</el-button>
        </el-text>
      </div>
      <el-table class="ds-table" :data="logs" v-loading="loading" stripe :tooltip-options="{ popperClass: 'log-overflow-popper' }">
        <template #empty>
          <EmptyState :description="deepPageExceeded ? t('common.app.views.audit.deepPageExceeded', { limit: AUDIT_LOG_DEEP_PAGE_LIMIT }) : (loadError ? t('common.app.views.audit.listLoadFailed') : t('common.app.views.audit.emptyLogs'))" :image-size="60" />
        </template>
        <el-table-column prop="created_at" :label="t('common.app.views.audit.colTime')" width="190" sortable :sort-orders="['descending', 'ascending']" :formatter="(row: AuditLogEntry) => formatDate(row.created_at)" />
        <el-table-column :label="t('common.app.views.audit.operator')" width="200">
          <template #default="{ row }">
            <el-tooltip :show-after="200" v-if="row.display_name && row.display_name !== row.username" :content="t('common.app.views.audit.operatorWithUsername', { name: row.display_name, username: row.username })" placement="top">
              <span class="operator-cell">{{ row.display_name }}<span class="operator-email">{{ t('common.app.views.audit.usernameSuffix', { username: row.username }) }}</span></span>
            </el-tooltip>
            <span v-else class="operator-cell">{{ row.username || '-' }}</span>
          </template>
        </el-table-column>
        <el-table-column prop="action" :label="t('common.app.views.audit.action')" :width="isEn ? 170 : 90">
          <template #default="{ row }">
            <StatusTag :tone="auditTone(row.action)">{{ auditActionLabel(row.action) }}</StatusTag>
          </template>
        </el-table-column>
        <!-- 对象枚举词条化（en 翻译/zh 原样）；en 最长 'Certificate fingerprint' 需 190 -->
        <el-table-column prop="resource" :label="t('common.app.views.audit.resource')" :width="isEn ? 190 : 160">
          <template #default="{ row }">{{ auditResourceLabel(row.resource) }}</template>
        </el-table-column>
        <!-- 明细按键渲染（方案 C 第 2/3 步）：键化行按段键取当前语言词条，
             历史行回落 detail 原文；未知键 fail-visible 显示键本身并告警。 -->
        <el-table-column :label="t('common.app.views.audit.colDetail')" show-overflow-tooltip>
          <template #default="{ row }">{{ auditDetailText(row, isEn ? 'en' : 'zh-CN') }}</template>
        </el-table-column>
        <el-table-column prop="ip_address" :label="t('common.app.views.keys.colSourceIp')" width="160" show-overflow-tooltip />
      </el-table>

      <div style="margin-top: var(--sp-16); display: flex; align-items: center; flex-wrap: wrap; row-gap: 8px;">
        <LogStorageBar log-key="audit" style="margin-right: auto" />
        <!-- 后端 total 走 5 秒进程内缓存并以 total_stale 披露来源——陈旧计数
             必须可见，避免列表条数与总数短暂不一致时无任何提示。 -->
        <el-text v-if="totalStale" type="info" size="small" style="margin-right: 12px">
          {{ t('common.app.views.audit.totalStaleHint') }}
        </el-text>
        <!-- 页码按深翻页上限截断（后端 page>500 400）：总页数仍不足真实结果数时
             常显「请缩小筛选范围」，否则末尾页看起来就是全部结果。 -->
        <el-text v-if="deepPageCapped" type="warning" size="small" style="margin-right: 12px">
          {{ t('common.app.views.audit.deepPageCapped', { limit: AUDIT_LOG_DEEP_PAGE_LIMIT }) }}
        </el-text>
        <TablePager
          v-model:current-page="page"
          v-model:page-size="pageSize"
          :total="paginationTotal"
          @size-change="onPageSizeChange"
          @current-change="onCurrentPageChange"
        />
      </div>
    </el-card>
  </div>
</template>

<script setup lang="ts">
import TablePager from '@/components/common/TablePager.vue'
import EmptyState from '@/components/common/EmptyState.vue'
import { computed, ref, onMounted } from 'vue'
import { useI18n } from 'vue-i18n'
import { request } from '@/utils/api'
import { formatDate } from '@/utils/date'
import { Document } from '@element-plus/icons-vue'
import LogStorageBar from '@/components/LogStorageBar.vue'

import { buildAuditLogParams } from '@/utils/auditLogFilters'
import { auditDetailText } from '@/utils/auditDetail'
import { AUDIT_LOG_DEEP_PAGE_LIMIT, auditLogDeepPageExceeded, auditLogPaginationTotal, isAuditLogDeepPageError } from '@/utils/auditLogPaging'
// 动作/对象枚举词条（audit-i18n 方案 C 第 1 步）：en 词条渲染、zh 原样；
// 表外值回落库值原文。枚举钉 tests/auditVocabularyPairs.spec.ts。
import { auditActionLabel, auditResourceLabel } from '@/utils/auditVocabulary'
import PageHeader from '@/components/common/PageHeader.vue'
import StatusTag from '@/components/common/StatusTag.vue'
import { auditTone } from '@/utils/statusTone'

// 页面文案走 i18n（批次 D audit 域，common.app.views.audit.*）。
const { t, locale } = useI18n()
// 列宽语言策略（zh 固定设计宽/en 加宽防断词，同 Rules 表 isEn 口径）：
// 动作标签 zh ≤4 字 90 足够；en 最长 'Startup migration'/'Compensation failed' 需 170。
const isEn = computed(() => locale.value === 'en')

interface AuditLogEntry {
  id: number
  username?: string | null
  display_name?: string | null
  action: string
  resource: string
  detail: string
  detail_key?: string | null
  detail_params?: unknown
  ip_address: string
  created_at: string
}

const logs = ref<AuditLogEntry[]>([])
const loading = ref(false)
const page = ref(1)
const pageSize = ref(20)
const total = ref(0)
// 后端 total 5 秒缓存命中时下发 total_stale=true——列表条数与总数短暂不一致
// 必须有可见提示（不静默）。
const totalStale = ref(false)
// 深翻页上限：后端对 page>500 显式 400（消息键见 utils/auditLogPaging）。该状态
// 与「加载失败」分开——停在上限不是故障，空态文案不得写成日志加载失败。
const deepPageExceeded = ref(false)
// 分页器总数按上限截断（页码不越界）；真实结果数仍超上限时常显缩小筛选提示。
const paginationTotal = computed(() => auditLogPaginationTotal(total.value, pageSize.value))
const deepPageCapped = computed(() => auditLogDeepPageExceeded(total.value, pageSize.value))
let requestSeq = 0
let lastLogsRequestKey = ''

const filters = ref({
  timeRange: null as [string, string] | null,
  username: '',
  action: '',
  resource: '',
  ip: '',
  keyword: '',
})

const usernameOptions = ref<string[]>([])
const actionOptions = ref<string[]>([])
const resourceOptions = ref<string[]>([])
// 列表请求失败与「确实没有日志」必须可区分。
const loadError = ref(false)
// 后端在任一 option 查询失败时下发 partial=true（auditlog.go）——原实现
// 只映射三列、把「部分下拉」渲染成「下拉为空」。optionsError 覆盖请求整体失败。
const optionsPartial = ref(false)
const optionsError = ref(false)
const optionsIncomplete = computed(() => optionsPartial.value || optionsError.value)

const fetchOptions = async () => {
  try {
    const res = await request.get<{ data?: { partial?: boolean; usernames?: { value: string }[]; actions?: { value: string }[]; resources?: { value: string }[] } }>('/audit-logs/options')
    const d = res.data
    usernameOptions.value = (d?.usernames || []).map((o) => o.value)
    actionOptions.value = (d?.actions || []).map((o) => o.value)
    resourceOptions.value = (d?.resources || []).map((o) => o.value)
    optionsPartial.value = d?.partial === true
    optionsError.value = false
  } catch (e) {
    console.error('Failed to fetch audit log options:', e)
    optionsError.value = true
  }
}

const buildParams = () => buildAuditLogParams(filters.value, page.value, pageSize.value)

const applyFilters = () => {
  page.value = 1
  fetchLogs()
}

// EP 的页大小变化在页码越界时会自行写入一次页码并发 current-change；
// 同参请求键去重，保证页大小切换只发一条 GET。
const logsRequestKey = (): string => `${page.value}\u0000${pageSize.value}`

const onPageSizeChange = (): void => {
  page.value = 1
  if (logsRequestKey() === lastLogsRequestKey) return
  fetchLogs()
}

const onCurrentPageChange = (): void => {
  if (logsRequestKey() === lastLogsRequestKey) return
  fetchLogs()
}

const resetFilters = () => {
  filters.value = { timeRange: null, username: '', action: '', resource: '', ip: '', keyword: '' }
  page.value = 1
  fetchLogs()
}

// 动作词色调 = 例外表 + 关键词派生 + 未命中告警（单源 utils/auditActionTone）。
// 原全表约 150 条字面量——后端词表新增动作静默落灰色 info，漂移无信号。
// fetchLogs 等其余逻辑不感知色调细节。
const fetchLogs = async () => {
  const targetPage = page.value
  const targetPageSize = pageSize.value
  lastLogsRequestKey = logsRequestKey()
  const currentRequestSeq = ++requestSeq
  loading.value = true
  try {
    const res = await request.get<{ data?: { list?: AuditLogEntry[]; total?: number; total_stale?: boolean } }>('/audit-logs', { params: buildParams() })
    if (currentRequestSeq !== requestSeq || page.value !== targetPage || pageSize.value !== targetPageSize) return
    // 总数收缩（保留期清理/他处删改）后夹紧当前页：否则停留在越界页会
    // 看到「暂无操作日志」而分页器页码超界，必须手动回退。
    const nextTotal = res.data?.total || 0
    const maxPage = Math.max(1, Math.ceil(nextTotal / targetPageSize))
    if (targetPage > maxPage) {
      // 夹紧后显式重取：el-pagination 只在其内部写入页码时发 current-change
      //（外部 v-model 赋值不触发），故不会产生同参数的第二条请求。
      page.value = maxPage
      void fetchLogs()
      return
    }
    logs.value = res.data?.list || []
    total.value = nextTotal
    totalStale.value = res.data?.total_stale === true
    loadError.value = false
    deepPageExceeded.value = false
  } catch (e) {
    console.error('Failed to fetch audit logs:', e)
    // 仅最新请求可置错误态（陈旧请求的失败不得覆盖新结果）。
    // 深翻页上限 400 ≠ 加载失败：表格保留上一页行、空态与横幅说明「已到上限，
    // 请缩小筛选」，不得报「日志加载失败」（原实现把两者混成一条错误）。
    if (currentRequestSeq === requestSeq && isAuditLogDeepPageError(e)) {
      deepPageExceeded.value = true
      loadError.value = false
    } else if (currentRequestSeq === requestSeq) loadError.value = true
  } finally {
    if (currentRequestSeq === requestSeq) loading.value = false
  }
}

onMounted(() => {
  fetchLogs()
  fetchOptions()
})
</script>

<style scoped>
.operator-cell {
  display: inline-block;
  max-width: 100%;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  vertical-align: bottom;
}
.operator-email { font-size: 11.5px; color: var(--el-text-color-secondary); }

.keyword-hint { white-space: nowrap; }
/* .filter-bar / .filter-actions 已收敛 main.css（DS-FT 单源，组件禁写 flex/gap）。 */
/* .polling-error-alert 已收敛 main.css（三处 scoped 逐字重复删除） */

/* 日期范围选择器宽度：类名落在子组件根元素上，scoped 的 data-v 会随
   inheritAttrs 一并落到根节点，故仍用 :global 以免依赖该细节。
   类名保持按页前缀（两页同名非 scoped 全局块会互相覆盖），宽度取 DS-FT 令牌。 */
:global(.audit-filter-date-range.el-date-editor) {
  --el-date-editor-width: var(--filter-datetime-w);
  width: var(--filter-datetime-w);
  flex: 0 0 auto;
}

/* tooltip 弹层被 teleport 到 body，scoped 选择器无法命中 */
:global(.log-overflow-popper) { max-width: 420px; word-break: break-all; }
:global(.log-overflow-popper .el-tooltip__popper) { max-width: 420px; }
</style>
