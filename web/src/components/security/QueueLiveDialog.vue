<template>
  <el-dialog :model-value="modelValue" width="min(960px, 94vw)" append-to-body class="dlg-form scenario-runtime-dialog queue-live-dialog" :close-on-click-modal="false" @update:model-value="emit('update:modelValue', $event)">
    <template #header>
      <DialogHeader :icon="List" :title="t('app.security.scenarios.runtime.queueTitle')" tone="primary" />
    </template>
    <div class="runtime-stat-row">
      <div class="runtime-stat"><span class="runtime-stat-label">{{ t('app.security.scenarios.runtime.queueWaiting') }}</span><span class="runtime-stat-value">{{ liveLoaded ? stats.waiting : '—' }}</span></div>
      <div class="runtime-stat"><span class="runtime-stat-label">{{ t('app.security.scenarios.runtime.queueAdmitted') }}</span><span class="runtime-stat-value">{{ statsLoaded ? stats.admitted : '—' }}</span></div>
      <div class="runtime-stat"><span class="runtime-stat-label">{{ t('app.security.scenarios.runtime.queueRejected') }}</span><span class="runtime-stat-value">{{ statsLoaded ? stats.rejected : '—' }}</span></div>
      <FormNote :text="t('app.security.scenarios.runtime.processTotalNote')" />
    </div>
    <div class="runtime-toolbar">
      <el-input v-model="query" size="small" clearable :placeholder="t('app.security.scenarios.runtime.searchIpOrSite')" :aria-label="t('app.security.scenarios.runtime.searchIpOrSite')" class="runtime-search" />
      <el-button size="small" :loading="loading" @click="load">{{ t('app.security.scenarios.runtime.refresh') }}</el-button>
    </div>
    <el-alert v-if="loadFailed" type="error" show-icon :closable="false" class="runtime-error-banner" :title="t(liveLoaded || statsLoaded ? 'app.security.scenarios.runtime.refreshFailedStale' : 'app.security.scenarios.runtime.loadFailedRetry')" />
    <el-table class="ds-table" :data="pagedItems" max-height="360" :empty-text="loadFailed && !liveLoaded ? t('app.security.scenarios.runtime.loadFailedRetry') : t('app.security.scenarios.runtime.queueEmpty')">
      <el-table-column :label="t('app.security.scenarios.card.colSite')" min-width="200" show-overflow-tooltip>
        <template #default="{ row }">{{ siteLabel(row.rule_id) }}</template>
      </el-table-column>
      <el-table-column :label="t('app.security.scenarios.card.colPosition')" width="96" class-name="is-num">
        <template #default="{ row }">{{ row.position }}</template>
      </el-table-column>
      <el-table-column prop="client_ip" :label="t('app.security.scenarios.card.colClientIp')" min-width="160" show-overflow-tooltip />
      <el-table-column :label="t('app.security.scenarios.runtime.colWaited')" width="150">
        <template #default="{ row }">{{ waitedText(row.entered_at_ms) }}</template>
      </el-table-column>
    </el-table>
    <TablePager v-model:current-page="currentPage" v-model:page-size="pageSize" :total="filteredItems.length" small />
    <template #footer>
      <el-button size="default" @click="emit('update:modelValue', false)">{{ t('app.security.scenarios.common.close') }}</el-button>
    </template>
  </el-dialog>
</template>

<script setup lang="ts">
// 排队等待室运行明细共享弹框：场景卡片与安全总览共用同一实现，打开期间 15s 刷新。
import { computed, onUnmounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { List } from '@element-plus/icons-vue'
import DialogHeader from '@/components/DialogHeader.vue'
import FormNote from '@/components/common/FormNote.vue'
import TablePager from '@/components/common/TablePager.vue'
import { request } from '@/utils/api'
import type { APIResponse } from '@/types'
import { useClampedPagination } from '@/composables/useClampedPagination'

interface QueueLiveItem {
  position: number
  entered_at_ms?: number
  client_ip: string
  rule_id: string
}

const QUEUE_POLL_MS = 15000

const props = defineProps<{ modelValue: boolean }>()
const emit = defineEmits<{ 'update:modelValue': [value: boolean] }>()
const { t } = useI18n()

const loading = ref(false)
const loadFailed = ref(false)
const liveLoaded = ref(false)
const statsLoaded = ref(false)
const query = ref('')
const items = ref<QueueLiveItem[]>([])
const stats = ref({ waiting: 0, admitted: 0, rejected: 0 })
const nowMs = ref(0)
const siteMap = ref<Record<string, string>>({})
const currentPage = ref(1)
const pageSize = ref(20)
let timer: ReturnType<typeof setInterval> | null = null

// DS-LV-5：live 与 stats 各自独立保留上次成功值；任一失败显示错误条，不把失败写成 0 或空队列。
const load = async (): Promise<void> => {
  loading.value = true
  try {
    const [liveRes, statsRes] = await Promise.all([
      request.get<APIResponse<{ now_ms?: number; queue?: { waiting?: number; items?: QueueLiveItem[] } }>>('/security/human/live', { params: { scope: 'active' }, silent: true }).catch(() => null),
      request.get<APIResponse<{ queue_admitted_total?: number; queue_rejected_total?: number }>>('/security/human/stats', { silent: true }).catch(() => null),
    ])
    const live = liveRes?.data
    if (live) {
      const q = live.queue
      const rawItems = Array.isArray(q?.items) ? q.items : []
      nowMs.value = Number(live.now_ms) || Date.now()
      items.value = rawItems.map((it) => ({
        position: Number(it.position) || 0,
        entered_at_ms: Number(it.entered_at_ms) || 0,
        client_ip: String(it.client_ip || ''),
        rule_id: String(it.rule_id || ''),
      }))
      stats.value.waiting = Number(q?.waiting ?? rawItems.length) || 0
      liveLoaded.value = true
    }
    if (statsRes?.data) {
      stats.value.admitted = Number(statsRes.data.queue_admitted_total) || 0
      stats.value.rejected = Number(statsRes.data.queue_rejected_total) || 0
      statsLoaded.value = true
    }
    loadFailed.value = !live || !statsRes?.data
    if (liveLoaded.value && Object.keys(siteMap.value).length === 0) {
      const scRes = await request.get<APIResponse<{ sites?: Array<{ caddy_id: string; name?: string; domain?: string }> }>>('/security/scenarios', { silent: true }).catch(() => null)
      const map: Record<string, string> = {}
      for (const s of scRes?.data?.sites ?? []) map[s.caddy_id] = s.domain || s.name || s.caddy_id
      siteMap.value = map
    }
  } finally {
    loading.value = false
  }
}

const siteLabel = (ruleId: string): string => siteMap.value[ruleId] || ruleId || '—'

const waitedText = (enteredAtMs?: number): string => {
  if (!enteredAtMs) return '—'
  const base = nowMs.value || Date.now()
  const sec = Math.max(0, Math.floor((base - enteredAtMs) / 1000))
  if (sec < 60) return t('app.security.scenarios.runtime.waitSec', { s: sec })
  return t('app.security.scenarios.runtime.waitMinSec', { m: Math.floor(sec / 60), s: sec % 60 })
}

const filteredItems = computed(() => {
  const q = query.value.trim().toLowerCase()
  const list = items.value
    .map((it, idx) => ({ ...it, _idx: idx }))
    .sort((a, b) => {
      const sa = siteLabel(a.rule_id)
      const sb = siteLabel(b.rule_id)
      if (sa !== sb) return sa.localeCompare(sb, 'zh-CN')
      if (a.position !== b.position) return a.position - b.position
      return a._idx - b._idx
    })
  if (q === '') return list
  return list.filter((it) => it.client_ip.toLowerCase().includes(q) || siteLabel(it.rule_id).toLowerCase().includes(q))
})
const { pagedItems } = useClampedPagination(filteredItems, currentPage, pageSize)
watch(query, () => { currentPage.value = 1 })

const stopTimer = (): void => {
  if (timer !== null) { clearInterval(timer); timer = null }
}
watch(() => props.modelValue, (open) => {
  stopTimer()
  if (!open) return
  void load()
  timer = setInterval(() => { void load() }, QUEUE_POLL_MS)
})
onUnmounted(stopTimer)
</script>

<style scoped>
.runtime-stat-row { display: flex; align-items: center; flex-wrap: wrap; gap: var(--sp-16); margin-bottom: var(--sp-12); }
.runtime-stat { display: inline-flex; align-items: baseline; gap: var(--sp-8); }
.runtime-stat-label { font-size: var(--fs-note); color: var(--text-secondary); }
.runtime-stat-value { font-size: var(--fs-title, 16px); font-weight: 600; color: var(--text-primary); font-variant-numeric: tabular-nums; }
.runtime-toolbar { display: flex; align-items: center; gap: var(--sp-8); margin-bottom: var(--sp-8); }
.runtime-error-banner { margin-bottom: var(--sp-8, 8px); }
.runtime-search { width: var(--form-control-w-mid); }
</style>
