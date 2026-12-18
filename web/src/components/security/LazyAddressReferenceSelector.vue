<template>
  <div v-if="mode === 'deny'" class="lazy-address-selector" data-testid="lazy-address-reference-selector">
    <DialogSectionHeader :title="t('app.security.policies.lazyAddressRefs.title')" />
    <StatusTag v-if="availabilityText" tone="info">{{ availabilityText }}</StatusTag>
    <div class="dialog-panel dialog-panel--flush">
      <el-table :data="lists" size="small" class="ds-table">
        <el-table-column :label="t('app.security.policies.common.refListLabel')" min-width="220">
          <template #default="{ row }">
            <el-checkbox
              :model-value="props.modelValue.includes(row.list_id)"
              :disabled="selectorDisabled"
              @change="(selected: string | number | boolean) => updateReference(row as LazyBuiltinThreatList, selected === true)"
            >{{ lazyTierName(row as LazyBuiltinThreatList) }}</el-checkbox>
          </template>
        </el-table-column>
        <el-table-column class-name="is-num" :label="t('common.app.views.secRules.lib.colCountSize')" width="120">
          <template #default="{ row }">{{ formatInt((row as LazyBuiltinThreatList).entry_count) }}</template>
        </el-table-column>
        <el-table-column :label="t('common.app.views.secRules.lib.colVersion')" min-width="160">
          <template #default="{ row }">
            <span class="lib-version" :title="(row as LazyBuiltinThreatList).version">{{ (row as LazyBuiltinThreatList).version || '—' }}</span>
          </template>
        </el-table-column>
      </el-table>
    </div>
    <FormNote block><p>{{ t('app.security.policies.lazyAddressRefs.scopeNote') }}</p></FormNote>
    <FormNote v-if="loadFailed" block tone="error">
      <p>{{ t('app.security.policies.lazyAddressRefs.loadFailed') }} <AccessibleLink type="primary" size="small" @click="loadLists">{{ t('app.security.policies.lazyAddressRefs.retry') }}</AccessibleLink></p>
    </FormNote>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'

import DialogSectionHeader from '@/components/DialogSectionHeader.vue'
import AccessibleLink from '@/components/common/AccessibleLink.vue'
import FormNote from '@/components/common/FormNote.vue'
import StatusTag from '@/components/common/StatusTag.vue'
import type { APIResponse } from '@/types'
import { request } from '@/utils/api'
import { formatInt } from '@/utils/formatInt'

interface LazyBuiltinThreatList {
  name: 'lazysoft-cloud-tier1' | 'lazysoft-cloud-tier2'
  list_id: number
  entry_count: number
  version: string
  generated_at: string
  synced_at: string
}

interface LazyBuiltinThreatListsResponse {
  professional: boolean
  licensed: boolean
  installed: boolean
  lists: LazyBuiltinThreatList[]
}

const props = defineProps<{
  modelValue: readonly number[]
  mode: string
  readOnly?: boolean
}>()
const emit = defineEmits<{
  'update:modelValue': [refs: number[]]
}>()
const { t } = useI18n()

const lists = ref<LazyBuiltinThreatList[]>([])
const loading = ref(true)
const loadFailed = ref(false)
const professional = ref(false)
const licensed = ref(false)
const installed = ref(false)
const selectorDisabled = computed(() =>
  props.readOnly === true || loading.value || loadFailed.value || !professional.value || !licensed.value || !installed.value)

const availabilityText = computed(() => {
  if (loading.value) return t('app.security.policies.lazyAddressRefs.loading')
  if (loadFailed.value) return ''
  if (!professional.value || !licensed.value) return t('app.security.policies.lazyAddressRefs.unlicensed')
  if (!installed.value) return t('app.security.policies.lazyAddressRefs.notInstalled')
  return ''
})

const lazyTierName = (list: LazyBuiltinThreatList): string =>
  t(`app.security.policies.lazyAddressRefs.${list.name === 'lazysoft-cloud-tier1' ? 'tier1' : 'tier2'}`)

const updateReference = (list: LazyBuiltinThreatList, selected: boolean): void => {
  if (selectorDisabled.value || list.list_id <= 0) return
  if (selected) {
    if (props.modelValue.includes(list.list_id)) return
    const next = [...props.modelValue, list.list_id]
    emit('update:modelValue', next)
    return
  }
  const next = props.modelValue.filter((id) => id !== list.list_id)
  emit('update:modelValue', next)
}

const loadLists = async (): Promise<void> => {
  loading.value = true
  try {
    const res = await request.get<APIResponse<LazyBuiltinThreatListsResponse>>('/security/threat-lists/builtin')
    const response = res.data
    if (!response || !Array.isArray(response.lists)) throw new TypeError('missing Lazy builtin lists')
    professional.value = response.professional
    licensed.value = response.licensed
    installed.value = response.installed
    lists.value = response.lists
    loadFailed.value = false
  } catch {
    loadFailed.value = true
  } finally {
    loading.value = false
  }
}

onMounted(loadLists)
</script>
