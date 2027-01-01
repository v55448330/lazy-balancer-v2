<template>
  <el-dialog :model-value="modelValue" width="min(960px, 94vw)" append-to-body class="dlg-form scenario-runtime-dialog autoban-bans-dialog" :close-on-click-modal="false" @update:model-value="emit('update:modelValue', $event)">
    <template #header>
      <DialogHeader :icon="Lock" :title="t('app.security.scenarios.runtime.banTitle')" tone="primary" />
    </template>
    <div class="runtime-stat-row">
      <div class="runtime-stat"><span class="runtime-stat-label">{{ t('app.security.scenarios.runtime.banActive') }}</span><span class="runtime-stat-value">{{ hasLoaded ? stats.active : '—' }}</span></div>
      <div class="runtime-stat"><span class="runtime-stat-label">{{ t('app.security.scenarios.runtime.banToday') }}</span><span class="runtime-stat-value">{{ hasLoaded ? stats.today : '—' }}</span></div>
      <div class="runtime-stat"><span class="runtime-stat-label">{{ t('app.security.scenarios.runtime.banEscalated') }}</span><span class="runtime-stat-value">{{ hasLoaded ? stats.escalated : '—' }}</span></div>
    </div>
    <div class="runtime-toolbar">
      <el-input v-model="query" size="small" clearable :placeholder="t('app.security.scenarios.runtime.searchIp')" :aria-label="t('app.security.scenarios.runtime.searchIp')" class="runtime-search" />
      <el-button size="small" :loading="loading" @click="load">{{ t('app.security.scenarios.runtime.refresh') }}</el-button>
    </div>
    <el-alert v-if="loadFailed" type="error" show-icon :closable="false" class="runtime-error-banner" :title="t(hasLoaded ? 'app.security.scenarios.runtime.refreshFailedStale' : 'app.security.scenarios.runtime.loadFailedRetry')" />
    <el-table class="ds-table" :data="pagedItems" max-height="360" :empty-text="loadFailed && !hasLoaded ? t('app.security.scenarios.runtime.loadFailedRetry') : t('app.security.scenarios.runtime.banEmpty')">
      <el-table-column prop="value" :label="t('app.security.scenarios.card.colIp')" min-width="170" show-overflow-tooltip />
      <el-table-column :label="t('app.security.scenarios.runtime.colSource')" width="110">
        <template #default="{ row }">
          <StatusTag tone="info" disable-transitions>{{ row.automatic ? t('app.security.scenarios.runtime.banSourceAuto') : t('app.security.scenarios.runtime.banSourceManual') }}</StatusTag>
        </template>
      </el-table-column>
      <el-table-column prop="remark" :label="t('app.security.scenarios.card.colNote')" min-width="200" show-overflow-tooltip />
      <el-table-column :label="t('app.security.scenarios.runtime.colExpire')" min-width="170" show-overflow-tooltip>
        <template #default="{ row }">{{ row.expires_at || t('app.security.scenarios.runtime.banPermanent') }}</template>
      </el-table-column>
    </el-table>
    <TablePager v-model:current-page="currentPage" v-model:page-size="pageSize" :total="filteredItems.length" small />
    <template #footer>
      <el-button size="default" @click="emit('update:modelValue', false)">{{ t('app.security.scenarios.common.close') }}</el-button>
    </template>
  </el-dialog>
</template>

<script setup lang="ts">
// 自动封禁当前封禁列表共享弹框：场景卡片与安全总览共用，打开期间 15s 刷新。
import { computed, onUnmounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { Lock } from '@element-plus/icons-vue'
import DialogHeader from '@/components/DialogHeader.vue'
import StatusTag from '@/components/common/StatusTag.vue'
import TablePager from '@/components/common/TablePager.vue'
import { request } from '@/utils/api'
import type { APIResponse } from '@/types'
import { useClampedPagination } from '@/composables/useClampedPagination'

interface BanListEntry {
  value: string
  remark?: string
  automatic?: boolean
  expires_at?: string
}

const BAN_POLL_MS = 15000

const props = defineProps<{ modelValue: boolean }>()
const emit = defineEmits<{ 'update:modelValue': [value: boolean] }>()
const { t } = useI18n()

const loading = ref(false)
const loadFailed = ref(false)
const hasLoaded = ref(false)
const query = ref('')
const items = ref<BanListEntry[]>([])
const stats = ref({ active: 0, today: 0, escalated: 0 })
const currentPage = ref(1)
const pageSize = ref(20)
let timer: ReturnType<typeof setInterval> | null = null

// DS-LV-5：任一接口失败保留上次成功的列表与统计并显式报错；从未成功过则显示错误态而非空态/0。
const load = async (): Promise<void> => {
  loading.value = true
  try {
    const st = await request.get<APIResponse<{ list_id?: number; list_entries?: number; banned_today?: number; escalated_count?: number }>>('/security/autoban/status', { silent: true }).catch(() => null)
    const d = st?.data
    if (!d) {
      loadFailed.value = true
      return
    }
    const listId = Number(d.list_id) || 0
    if (listId > 0) {
      const detail = await request.get<APIResponse<{ entries?: BanListEntry[] }>>(`/security/ip-lists/${listId}`, { silent: true }).catch(() => null)
      const raw = detail?.data?.entries
      if (!Array.isArray(raw)) {
        loadFailed.value = true
        return
      }
      items.value = raw.map((e) => ({
        value: String(typeof e === 'string' ? e : e?.value || ''),
        remark: typeof e === 'string' ? '' : (e?.remark ?? ''),
        automatic: typeof e === 'string' ? false : e?.automatic === true,
        expires_at: typeof e === 'string' ? '' : (e?.expires_at ?? ''),
      })).filter((e) => e.value !== '')
    } else {
      items.value = []
    }
    stats.value = {
      active: Number(d.list_entries) || 0,
      today: Number(d.banned_today) || 0,
      escalated: Number(d.escalated_count) || 0,
    }
    hasLoaded.value = true
    loadFailed.value = false
  } finally {
    loading.value = false
  }
}

const filteredItems = computed(() => {
  const q = query.value.trim().toLowerCase()
  if (q === '') return items.value
  return items.value.filter((it) => it.value.toLowerCase().includes(q) || (it.remark ?? '').toLowerCase().includes(q))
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
  timer = setInterval(() => { void load() }, BAN_POLL_MS)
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
