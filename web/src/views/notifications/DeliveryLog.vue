<template>
  <SectionCard :title="t('app.notification.rules.deliveriesTab')">
    <template #icon><el-icon><List /></el-icon></template>
    <template #actions>
        <el-select v-model="statusFilter" size="small" class="status-select" :placeholder="t('app.notification.deliveries.statusLabel')">
          <el-option value="" :label="t('app.notification.deliveries.statusAll')" />
          <el-option v-for="st in STATUSES" :key="st" :value="st" :label="statusLabel(st)" />
        </el-select>
        <el-button size="small" :loading="loading" @click="fetchDeliveries">
          {{ t('app.notification.deliveries.refresh') }}
        </el-button>
    </template>

    <el-alert v-if="loadError" type="error" :closable="false" show-icon class="polling-error-alert error-banner">
      <template #title>
        <div class="polling-error-title">
          <span>{{ t('app.notification.deliveries.loadFailed') }}</span>
          <el-button size="default" link type="danger" @click="fetchDeliveries">{{ t('common.app.views.audit.retryNow') }}</el-button>
        </div>
      </template>
    </el-alert>

    <el-table class="ds-table"
      v-loading="loading"
      :data="deliveries"
      stripe
      :empty-text="t('app.notification.deliveries.emptyText')"
>
      <!-- 展开行：分通道投递结果（失败原因与通道一一对应，替代仅 tooltip 的弱关联）；
           主行原因在「没有分通道结果」或「已终止（dead）」时显示——dead 的主行原因都是
           终止性失败（含重发后再次终止），不会与分通道错误重复；failed / partial 的主行
           error 是分通道错误的拼接，不重复显示 -->
      <el-table-column type="expand" width="36">
        <template #default="scope">
          <div class="ch-expand">
            <div v-for="ch in scope.row.channels" :key="ch.channel_id" class="ch-expand-row">
              <StatusTag tone="info" class="ch-expand-type">{{ channelTypeLabel(t, ch.channel_type) }}</StatusTag>

              <span class="ch-expand-name" :title="ch.channel_name">{{ ch.channel_name }}</span>
              <StatusTag :tone="channelStatusTone(ch.status)">{{ channelStatusLabel(ch.status) }}</StatusTag>
              <span class="ch-expand-error" :class="{ 'ch-expand-error-failed': ch.status !== 'sent' }">{{ channelErrorText(ch) }}</span>
              <span class="ch-expand-dur">{{ ch.duration_ms ? ch.duration_ms + ' ms' : '—' }}</span>
            </div>
            <span v-if="(!scope.row.channels?.length || scope.row.status === 'dead') && scope.row.error" class="ch-expand-error ch-expand-error-failed">{{ deliveryErrorText(scope.row) }}</span>
            <span v-else-if="!scope.row.channels?.length" class="ev-more">{{ t('app.notification.deliveries.expandEmpty') }}</span>
          </div>
        </template>
      </el-table-column>
      <el-table-column :label="t('app.notification.deliveries.colReqTime')" class-name="is-time" width="176">
        <template #default="scope">
          {{ formatDate(scope.row.created_at) || '-' }}
        </template>
      </el-table-column>
      <el-table-column :label="t('app.notification.deliveries.colSentTime')" class-name="is-time" width="176">
        <template #default="scope">
          {{ formatDate(scope.row.sent_at) || '—' }}
        </template>
      </el-table-column>
      <el-table-column :label="t('app.notification.deliveries.colUser')" width="130" show-overflow-tooltip>
        <template #default="scope">{{ scope.row.username || ('#' + scope.row.user_id) }}</template>
      </el-table-column>
      <el-table-column :label="t('app.notification.deliveries.colEvent')" min-width="240" show-overflow-tooltip>
        <template #default="scope">{{ notificationEventTitle(tm, scope.row.event_type, scope.row.event_title || scope.row.title) }}</template>
      </el-table-column>
      <el-table-column :label="t('app.notification.deliveries.colResult')" width="110">
        <template #default="scope">
          <span v-if="scope.row.channels?.length" class="ch-result">
            <span class="ch-ok">{{ channelCount(scope.row, true) }}</span><span class="ch-sep">/</span><span class="ch-fail">{{ channelCount(scope.row, false) }}</span>
          </span>
          <span v-else class="ev-more">—</span>
        </template>
      </el-table-column>
      <el-table-column :label="t('app.notification.deliveries.colLevel')" width="100">
        <template #default="scope">
          <StatusTag :tone="deliveryLevelTone(scope.row.level)">
            {{ t(`app.notification.subs.levels.${scope.row.level}`) }}
          </StatusTag>
        </template>
      </el-table-column>
      <el-table-column :label="t('app.notification.deliveries.colStatus')" width="110">
        <template #default="scope">
          <StatusTag :tone="deliveryStatusTone(scope.row.status)">{{ statusLabel(scope.row.status) }}</StatusTag>
        </template>
      </el-table-column>
      <el-table-column :label="t('app.notification.deliveries.colAttempts')" width="70">
        <template #default="scope">{{ scope.row.attempts }}</template>
      </el-table-column>
      <el-table-column :label="t('app.notification.deliveries.colNote')" width="100">
        <template #default="scope">
          <StatusTag v-if="scope.row.is_test" tone="info">{{ t('app.notification.deliveries.noteTest') }}</StatusTag>
          <span v-else class="ev-more">—</span>
        </template>
      </el-table-column>
      <el-table-column :label="t('app.notification.deliveries.colAction')" width="110">
        <template #default="scope">
          <div class="row-actions">
          <el-button
            v-if="isResendable(scope.row as NotificationDelivery)"
            size="small"
            link
            type="primary"
            :loading="resendingId === scope.row.id"
            @click="resend(scope.row as NotificationDelivery)"
>
            {{ t('app.notification.deliveries.resend') }}
          </el-button>
          </div>
        </template>
      </el-table-column>
    </el-table>

    <div class="deliveries-footer">
      <TablePager
        v-model:current-page="page"
        v-model:page-size="pageSize"
        :total="total"
        @size-change="handleSizeChange"
        @current-change="fetchDeliveries"
      />
    </div>
  </SectionCard>
</template>

<script setup lang="ts">
import TablePager from '@/components/common/TablePager.vue'
import { ref, watch, onMounted } from 'vue'
import { useI18n } from 'vue-i18n'
import { List } from '@element-plus/icons-vue'
import { ElMessageBox } from 'element-plus'
import { request, mfaAwareSuccess } from '@/utils/api'
import { formatDate } from '@/utils/date'
// 事件标题多语言（词条映射→后端 event_title/title→事件键）。日报标题同此渲染。
import { notificationEventTitle } from '@/utils/notificationEventTitle'
import { latestChannelResults, channelErrorKind, channelStatusMessageKey } from '@/utils/deliveryLog'
import { storedMessageText } from '@/utils/storedMessage'
import SectionCard from '@/components/common/SectionCard.vue'
import type {
  DeliveryStatus,
  NotificationDeliveriesResponse,
  NotificationDelivery,
} from '@/types/notifications.ts'
import StatusTag from '@/components/common/StatusTag.vue'
import { channelStatusTone, deliveryLevelTone, deliveryStatusTone } from '@/utils/statusTone'
import { channelTypeLabel } from '@/utils/channelType'

const { t, tm } = useI18n()

// 契约：page_size 默认 50 上限 200；?status= 过滤；恒全量（投递记录不区分用户视角）。
const DELIVERY_PAGE_SIZE = 50
const STATUSES: readonly DeliveryStatus[] = ['pending', 'sent', 'partial', 'failed', 'dead']
/** 失败态（failed / dead）重发全部通道；partial 仅重发失败通道（failed_only）。
 *  pending 由投递任务接管、sent 无需重发。 */
const RESENDABLE: readonly DeliveryStatus[] = ['failed', 'dead']

const deliveries = ref<NotificationDelivery[]>([])
const total = ref(0)
const page = ref(1)
const pageSize = ref(DELIVERY_PAGE_SIZE)
const loading = ref(false)
const loadError = ref(false)
const statusFilter = ref<DeliveryStatus | ''>('')
const resendingId = ref<number | null>(null)
let deliveriesRequestSeq = 0

const statusLabel = (status: DeliveryStatus): string => {
  switch (status) {
    case 'pending': return t('app.notification.deliveries.statusPending')
    case 'sent': return t('app.notification.deliveries.statusSent')
    case 'partial': return t('app.notification.deliveries.statusPartial')
    case 'failed': return t('app.notification.deliveries.statusFailed')
    case 'dead': return t('app.notification.deliveries.statusDead')
  }
}

// 分通道状态标签（行内通道 status 为 string）：已知状态走词条，未知状态原样
// 回显（不得伪装成「失败」——见 utils/deliveryLog 契约）。
const channelStatusLabel = (status: string): string => {
  const key = channelStatusMessageKey(status)
  return key ? t(`app.notification.deliveries.${key}`) : status
}

// 展开行错误文案：失败但无错误时不得显示「无错误」（与红色失败标签自相矛盾）。
// 后端带稳定键时按界面语言渲染（目前只有跨属主占位带键）；发送器原文无键，回落原文。
const channelErrorText = (ch: { status: string; error?: string | null; error_key?: string | null }): string => {
  switch (channelErrorKind(ch)) {
    case 'error': return storedMessageText({ message: (ch.error ?? '').trim(), message_key: ch.error_key, message_params: undefined })
    case 'missing': return t('app.notification.deliveries.expandErrorMissing')
    default: return t('app.notification.deliveries.expandNoError')
  }
}

// 主行原因：发送前终止原因后端已键化（error_key / error_params），按界面语言渲染；
// 无键（发送器原文、键化前的历史行）回落后端 error 原文。
const deliveryErrorText = (row: { error?: string | null; error_key?: string | null; error_params?: string[] | null }): string =>
  storedMessageText({ message: row.error, message_key: row.error_key, message_params: row.error_params })

// channelCount 通道结果计数（success=sent 数；否则=非 sent 数）。表格「成功/失败」列。
const channelCount = (row: { channels?: { status: string }[] }, success: boolean): number => {
  const chs = row.channels ?? []
  return chs.filter(ch => (ch.status === 'sent') === success).length
}

// 通道测试留痕行是一次性连通性回执，不支持经事件投递管线重发（避免误播到全部通道）。
const isResendable = (row: NotificationDelivery): boolean =>
  row.event_type !== 'channel.test' && (RESENDABLE.includes(row.status) || row.status === 'partial')

const fetchDeliveries = async (): Promise<void> => {
  const seq = ++deliveriesRequestSeq
  loading.value = true
  try {
    const params = new URLSearchParams()
    params.set('page', String(page.value))
    params.set('page_size', String(pageSize.value))
    if (statusFilter.value) params.set('status', statusFilter.value)
    const res = await request.get<NotificationDeliveriesResponse>(`/notification/deliveries?${params.toString()}`)
    if (seq === deliveriesRequestSeq) {
      // 同通道重试会追加多行结果（每次尝试一行）：装载即收敛为最新行，
      // 否则展开列表重复、成功/失败计数被历史重试放大。
      deliveries.value = (res.data?.deliveries ?? []).map(d => ({
        ...d,
        channels: latestChannelResults(d.channels ?? []),
      }))
      total.value = res.data?.total ?? 0
      loadError.value = false
    }
  } catch (error: unknown) {
    console.error('Failed to fetch notification deliveries:', error)
    if (seq === deliveriesRequestSeq) loadError.value = true
  } finally {
    if (seq === deliveriesRequestSeq) loading.value = false
  }
}

const resend = async (row: NotificationDelivery): Promise<void> => {
  if (resendingId.value !== null) return
  // 重发为写操作需确认；partial 仅重发失败通道（failed_only），其余重发全部。
  const partial = row.status === 'partial'
  try {
    await ElMessageBox.confirm(
      partial ? t('app.notification.deliveries.resendPartialConfirm') : t('app.notification.deliveries.resendConfirm'),
      t('app.notification.deliveries.confirmTitle'), { type: 'warning' })
  } catch { return }
  resendingId.value = row.id
  try {
    if (partial) await request.post(`/notification/deliveries/${row.id}/resend`, { failed_only: true })
    else await request.post(`/notification/deliveries/${row.id}/resend`)
    mfaAwareSuccess(t('app.notification.deliveries.resendSuccess'))
    await fetchDeliveries()
  } catch (error: unknown) {
    console.error('Failed to resend notification delivery:', error)
  } finally {
    resendingId.value = null
  }
}

// 过滤条件变化立即重查并回到首页（状态过滤是廉价 GET）
watch(statusFilter, () => {
  page.value = 1
  void fetchDeliveries()
})

// 页容量变化回到首页（避免越界空页）
const handleSizeChange = (): void => {
  page.value = 1
  void fetchDeliveries()
}

onMounted(() => {
  void fetchDeliveries()
})

defineExpose({ fetchDeliveries })
</script>

<style scoped>
.el-card { --el-card-border-color: var(--border); }
.status-select { width: 130px; }
.deliveries-footer { margin-top: 16px; display: flex; align-items: center; justify-content: flex-end; gap: 16px; flex-wrap: nowrap; }
.ch-result { font-size: var(--fs-body); font-weight: 600; }
.ch-result .ch-ok { color: var(--success); }
.ch-result .ch-sep { color: var(--text-muted); margin: 0 2px; }
.ch-result .ch-fail { color: var(--danger); }
.ev-more { font-size: var(--fs-caption); color: var(--text-secondary); }
/* 展开行：分通道投递结果（通道-状态-错误一一对应） */
.ch-expand { padding: 4px 12px 8px 32px; display: flex; flex-direction: column; gap: 6px; }
.ch-expand-row { display: flex; align-items: center; gap: 8px; min-height: 24px; }
.ch-expand-type { flex: none; }
.ch-expand-name { flex: none; max-width: 220px; font-size: var(--fs-body); font-weight: 600; color: var(--text-primary); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }

.ch-expand-dur { flex: none; color: var(--text-secondary); font-size: var(--fs-note); font-variant-numeric: tabular-nums; }
.ch-expand-error { font-size: var(--fs-note); line-height: 1.5; color: var(--text-secondary); font-family: ui-monospace, SFMono-Regular, Menlo, monospace; word-break: break-all; }
.ch-expand-error-failed { color: var(--el-color-danger-dark-2); }
</style>
