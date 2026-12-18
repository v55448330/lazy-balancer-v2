<template>
  <DialogSectionHeader :title="t('app.security.policies.lazyIpFeed.title')" />
  <div class="dialog-panel" data-testid="managed-ip-feed-status">
    <FormRow :label="t('app.security.policies.lazyIpFeed.statusLabel')">
      <StatusTag v-if="configLoadFailed" tone="warning">{{ statusText }}</StatusTag>
      <StatusTag v-else-if="licensed && configEnabled && feedInstalled(currentFeed)" tone="success">{{ statusText }}</StatusTag>
      <StatusTag v-else tone="info">{{ statusText }}</StatusTag>
    </FormRow>
    <FormRow :label="t('app.security.policies.common.cloudFeedVersionLabel')" width="full">
      <span>{{ feedVersionLine }}</span>
    </FormRow>
    <FormRow
      :label="t('app.security.policies.lazyIpFeed.enableLabel')"
      width="full"
      :hint="localErrorText"
      :hint-tone="localError ? 'error' : undefined"
    >
      <el-switch
        data-testid="lazy-ip-feed-enabled"
        :model-value="configEnabled"
        :disabled="switchDisabled"
        :loading="saving"
        :aria-label="t('app.security.policies.lazyIpFeed.enableLabel')"
        @change="onToggle"
      />
    </FormRow>
    <FormNote block>
      <p>{{ t('app.security.policies.lazyIpFeed.scopeNote') }}</p>
      <p v-if="!licensed">{{ t('app.security.policies.lazyIpFeed.unlicensedNote') }}</p>
      <p v-else-if="!feedInstalled(currentFeed)">{{ t('app.security.policies.lazyIpFeed.installNote') }}</p>
    </FormNote>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'

import DialogSectionHeader from '@/components/DialogSectionHeader.vue'
import FormNote from '@/components/common/FormNote.vue'
import FormRow from '@/components/common/FormRow.vue'
import StatusTag from '@/components/common/StatusTag.vue'
import type { APIResponse, GlobalConfigData } from '@/types'
import type { LicenseOverview } from '@/types/license'
import { request } from '@/utils/api'
import { formatInt } from '@/utils/formatInt'
import { showSaveResult } from '@/utils/saveResult'

type IPFeedState = LicenseOverview['ip_feed']
type LocalError = '' | 'load' | 'syncRefresh' | 'syncUnconfirmed' | 'save' | 'reloadAfterSave'

const props = defineProps<{
  licensed: boolean
  feed: IPFeedState | null
  readOnly: boolean
}>()
const emit = defineEmits<{
  saved: []
  'feed-refreshed': [feed: IPFeedState | null]
}>()
const { t } = useI18n()

const currentFeed = ref<IPFeedState | null>(props.feed)
watch(() => props.feed, (feed) => { currentFeed.value = feed })

const configEnabled = ref(false)
const configLoading = ref(true)
const configLoadFailed = ref(false)
const saving = ref(false)
const localError = ref<LocalError>('')

const feedInstalled = (feed: IPFeedState | null): feed is IPFeedState => Boolean(feed?.version && feed?.synced_at)
const switchDisabled = computed(() =>
  props.readOnly || saving.value || configLoading.value || configLoadFailed.value || !props.licensed)

const loadConfig = async (): Promise<boolean> => {
  configLoading.value = true
  try {
    const res = await request.get<APIResponse<GlobalConfigData>>('/config')
    const value = res.data?.lazy_ip_feed_enabled
    configEnabled.value = typeof value === 'boolean' ? value : false
    configLoadFailed.value = false
    return true
  } catch {
    configLoadFailed.value = true
    return false
  } finally {
    configLoading.value = false
  }
}

onMounted(async () => {
  if (!(await loadConfig())) localError.value = 'load'
})

const onToggle = async (value: string | number | boolean): Promise<void> => {
  const desired = value === true
  if (switchDisabled.value || desired === configEnabled.value) return
  saving.value = true
  localError.value = ''
  try {
    if (desired && !feedInstalled(currentFeed.value)) {
      try {
        await request.post('/license/sync')
      } catch {
        // 同步可能只完成其中一类内容；全局拦截器已提示，仍以重取的真实 feed 判定。
      }
      let refreshedFeed: IPFeedState | null
      try {
        const res = await request.get<APIResponse<LicenseOverview>>('/license')
        refreshedFeed = res.data?.ip_feed ?? null
      } catch {
        localError.value = 'syncRefresh'
        return
      }
      currentFeed.value = refreshedFeed
      emit('feed-refreshed', refreshedFeed)
      if (!feedInstalled(refreshedFeed)) {
        localError.value = 'syncUnconfirmed'
        return
      }
    }
    const saved = await request.put('/config', { lazy_ip_feed_enabled: desired })
    const reloaded = await loadConfig()
    emit('saved')
    if (!reloaded) {
      localError.value = 'reloadAfterSave'
      return
    }
    showSaveResult(saved, t(desired ? 'app.security.policies.lazyIpFeed.enabledToast' : 'app.security.policies.lazyIpFeed.disabledToast'))
  } catch {
    localError.value = 'save'
    await loadConfig()
  } finally {
    saving.value = false
  }
}

const localErrorText = computed(() => localError.value ? t(`app.security.policies.lazyIpFeed.${localError.value}`) : '')
const statusText = computed(() => {
  if (!props.licensed) return t('app.security.policies.lazyIpFeed.unlicensed')
  if (configLoadFailed.value) return t('app.security.policies.lazyIpFeed.unknown')
  if (configLoading.value) return t('app.security.policies.lazyIpFeed.loading')
  if (!feedInstalled(currentFeed.value)) return t('app.security.policies.lazyIpFeed.notInstalled')
  return t(configEnabled.value ? 'app.security.policies.lazyIpFeed.enabled' : 'app.security.policies.lazyIpFeed.disabled')
})
const feedVersionLine = computed(() => {
  const feed = currentFeed.value
  if (!feedInstalled(feed)) return t('app.security.policies.lazyIpFeed.noVersion')
  return t('app.security.policies.common.cloudFeedLine', {
    version: feed.version,
    tier1: formatInt(feed.tier1_count),
    tier2: formatInt(feed.tier2_count),
  })
})
</script>
