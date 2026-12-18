<template>
  <SectionCard v-loading="loading" :title="t('app.settings.appUpgrade.title')">
    <template #icon><el-icon><Download /></el-icon></template>
    <template #actions>
      <el-button size="small" :loading="preflighting" :disabled="disabled || active || starting" @click="runPreflight">
        {{ t('app.settings.appUpgrade.preflightBtn') }}
      </el-button>
      <slot name="actions" />
    </template>

    <InlineErrorState
      v-if="loadFailed"
      :message="t('app.settings.appUpgrade.loadFailed')"
      :retry-label="t('app.settings.basic.actions.retry')"
      :retrying="loading"
      @retry="load()"
    />
    <InlineErrorState
      v-if="preflightErrorKey"
      class="upgrade-inline-error"
      :message="t('app.settings.appUpgrade.preflightFailed')"
      :reason="localizedKey(preflightErrorKey)"
      :retry-label="t('app.settings.basic.actions.retry')"
      :retrying="preflighting"
      @retry="runPreflight"
    />
    <InlineErrorState
      v-if="startErrorKey"
      class="upgrade-inline-error"
      :message="t('app.settings.appUpgrade.startFailed')"
      :reason="localizedKey(startErrorKey)"
      :retry-label="t('app.settings.basic.actions.retry')"
      :retrying="starting"
      @retry="start"
    />

    <div class="upgrade-summary" aria-live="polite">
      <FormRow :label="t('app.settings.appUpgrade.currentVersion')">
        <div class="upgrade-current">
          <StatusTag tone="info">{{ currentVersion || overview.release.current_version || status.current_version || '—' }}</StatusTag>
          <StatusTag v-if="editionLabel" :tone="licenseEditionTone(edition, editionActive)">{{ editionLabel }}</StatusTag>
          <AccessibleLink v-if="updateAvailable" type="warning" size="small" @click="emit('open-update')">{{ t('app.settings.basic.update.badgeHint', { title: t('app.settings.basic.update.title'), version: updateBadgeVersion }) }}</AccessibleLink>
        </div>
      </FormRow>
      <FormRow :label="t('app.settings.appUpgrade.targetVersion')">
        <span>{{ status.target_version || overview.release.latest_version || '—' }}</span>
      </FormRow>
      <FormRow :label="t('app.settings.appUpgrade.stage')">
        <StatusTag :tone="stateTone(status.state)">{{ localizedKey(displayKey) }}</StatusTag>
      </FormRow>
      <FormRow :label="t('app.settings.appUpgrade.updatedAt')">
        <span>{{ status.updated_at ? formatDate(status.updated_at) : '—' }}</span>
      </FormRow>
    </div>

    <FormNote v-if="status.helper_required" block>
      <p>{{ t('app.settings.appUpgrade.hostHelperRequired') }}</p>
      <p><code>{{ t('app.settings.appUpgrade.helperCommand') }}</code></p>
    </FormNote>

    <div v-if="preflight" class="upgrade-preflight">
      <DialogSectionHeader :title="t('app.settings.appUpgrade.preflightTitle')" />
      <FormRow :label="t('app.settings.appUpgrade.signedDigest')">
        <code class="upgrade-digest">{{ preflight.image_digest }}</code>
      </FormRow>
      <div class="upgrade-checks">
          <FormNote v-for="check in preflight.checks" :key="check.key" block>
          <p>{{ localizedKey(check.key) }}</p>
        </FormNote>
      </div>
      <el-alert type="warning" :closable="false" show-icon :title="t('app.settings.appUpgrade.downtimeNotice')" />
      <div class="upgrade-actions">
        <el-button size="small" :disabled="starting" @click="cancelPreflight">{{ t('app.settings.appUpgrade.cancel') }}</el-button>
        <el-button size="small" type="primary" :loading="starting" :disabled="disabled || !preflight.ready || active" @click="start">
          {{ t('app.settings.appUpgrade.startBtn') }}
        </el-button>
      </div>
    </div>
    <slot />
  </SectionCard>
</template>

<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { Download } from '@element-plus/icons-vue'
import DialogSectionHeader from '@/components/DialogSectionHeader.vue'
import FormNote from '@/components/common/FormNote.vue'
import FormRow from '@/components/common/FormRow.vue'
import InlineErrorState from '@/components/common/InlineErrorState.vue'
import AccessibleLink from '@/components/common/AccessibleLink.vue'
import SectionCard from '@/components/common/SectionCard.vue'
import StatusTag from '@/components/common/StatusTag.vue'
import { createVisibilityIntervals } from '@/composables/useVisibilityIntervals'
import {
  appUpgradeErrorKey, emptyAppUpgradeStatus, getAppUpgrade, preflightAppUpgrade, startAppUpgrade,
  type AppUpgradeOverview, type AppUpgradePreflight, type AppUpgradeStatus,
} from '@/api/appUpgrade'
import { formatDate } from '@/utils/date'
import { mfaAwareSuccess } from '@/utils/api'
import { licenseEditionTone, stateTone } from '@/utils/statusTone'

defineOptions({ name: 'AppUpgradePanel' })
const props = withDefaults(defineProps<{
  disabled?: boolean
  currentVersion?: string
  updateAvailable?: boolean
  updateBadgeVersion?: string
  editionLabel?: string
  edition?: string | null
  editionActive?: boolean
}>(), { disabled: false, currentVersion: '', updateAvailable: false, updateBadgeVersion: '', editionLabel: '', edition: null, editionActive: false })
const emit = defineEmits<{ (e: 'open-update'): void }>()
const disabled = computed(() => props.disabled)

const { t, te } = useI18n()
const status = ref<AppUpgradeStatus>(emptyAppUpgradeStatus())
const overview = ref<AppUpgradeOverview>({
  release: { channel: '', current_version: '', update_available: false, signature_verified: false },
  status: status.value, task_id: 'app-upgrade', downtime_notice_key: 'upgrade.downtimeNotice',
})
const preflight = ref<AppUpgradePreflight | null>(null)
const loading = ref(false)
const preflighting = ref(false)
const starting = ref(false)
const loadFailed = ref(false)
const preflightErrorKey = ref('')
const startErrorKey = ref('')
const active = computed(() => status.value.state === 'queued' || status.value.state === 'running')
const displayKey = computed(() => {
  if (status.value.state === 'running' && status.value.stage === 'rolling_back') return 'rolling_back'
  return status.value.error_key || status.value.stage || status.value.state
})

const localizedKey = (value: string): string => {
  const normalized = value || 'idle'
  const key = `app.settings.appUpgrade.stages.${normalized}`
  return te(key) ? t(key) : normalized
}

const load = async (background = false): Promise<void> => {
  if (!background) {
    loading.value = true
    loadFailed.value = false
  }
  try {
    const result = await getAppUpgrade()
    overview.value = result
    status.value = result.status
    loadFailed.value = false
  } catch {
    // 手动/首次读取失败显性化；活动升级的可见性轮询保持安静，沿用最后成功状态。
    if (!background) loadFailed.value = true
  } finally {
    loading.value = false
  }
}

const runPreflight = async (): Promise<void> => {
  preflighting.value = true
  preflightErrorKey.value = ''
  startErrorKey.value = ''
  preflight.value = null
  try {
    preflight.value = await preflightAppUpgrade()
  } catch (error) {
    preflightErrorKey.value = appUpgradeErrorKey(error)
  } finally {
    preflighting.value = false
  }
}

const start = async (): Promise<void> => {
  const reviewed = preflight.value
  if (!reviewed?.ready || disabled.value || active.value || starting.value) return
  starting.value = true
  startErrorKey.value = ''
  try {
    const result = await startAppUpgrade(reviewed.preflight_token)
    status.value = result.status
    preflight.value = null
    mfaAwareSuccess(t('app.settings.appUpgrade.handoffStarted'))
    await load(true)
  } catch (error) {
    // 保留已审阅的 preflight，让启动失败的重试仍调用 start，而非误退到预检。
    startErrorKey.value = appUpgradeErrorKey(error)
  } finally {
    starting.value = false
  }
}

const cancelPreflight = (): void => {
  preflight.value = null
  startErrorKey.value = ''
}

const polling = createVisibilityIntervals({ intervals: [{ tick: () => { if (active.value) void load(true) }, ms: 5000 }] })
onMounted(() => { void load(); polling.start() })
onUnmounted(() => polling.stop())
</script>

<style scoped>
.upgrade-summary { display: grid; grid-template-columns: minmax(0, 1fr); padding: 4px 0; }
.upgrade-current { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; }
.upgrade-inline-error { margin-top: var(--sp-8); }
.upgrade-preflight { margin-top: 16px; padding-top: 4px; border-top: 1px solid var(--border-subtle); }
.upgrade-digest { overflow-wrap: anywhere; }
.upgrade-checks { margin: 8px 0 16px; }
.upgrade-actions { display: flex; justify-content: flex-end; gap: 8px; margin-top: 16px; }
.upgrade-actions .el-button + .el-button { margin-left: 0; }
</style>
