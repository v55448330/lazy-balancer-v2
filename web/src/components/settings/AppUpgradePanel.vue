<template>
  <SectionCard v-loading="loading" :title="t('app.settings.appUpgrade.title')">
    <template #icon><el-icon><Download /></el-icon></template>
    <template #actions>
      <el-button size="small" :loading="preflighting" :disabled="disabled || active || starting" @click="runPreflight">
        {{ t('app.settings.appUpgrade.preflightBtn') }}
      </el-button>
    </template>

    <el-alert v-if="loadFailed" type="error" :closable="false" show-icon :title="t('app.settings.appUpgrade.loadFailed')" />
    <el-alert v-if="actionErrorKey" type="error" :closable="false" show-icon :title="localizedKey(actionErrorKey)" class="upgrade-alert" />

    <div class="upgrade-summary" aria-live="polite">
      <FormRow class="upgrade-current-row" :label="t('app.settings.appUpgrade.currentVersion')">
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
        <el-button size="small" :disabled="starting" @click="preflight = null">{{ t('app.settings.appUpgrade.cancel') }}</el-button>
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
const actionErrorKey = ref('')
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
  if (!background) loading.value = true
  try {
    const result = await getAppUpgrade()
    overview.value = result
    status.value = result.status
    loadFailed.value = false
  } catch {
    loadFailed.value = true
  } finally {
    loading.value = false
  }
}

const runPreflight = async (): Promise<void> => {
  preflighting.value = true
  actionErrorKey.value = ''
  preflight.value = null
  try {
    preflight.value = await preflightAppUpgrade()
  } catch (error) {
    actionErrorKey.value = appUpgradeErrorKey(error)
  } finally {
    preflighting.value = false
  }
}

const start = async (): Promise<void> => {
  const reviewed = preflight.value
  if (!reviewed?.ready || disabled.value || active.value) return
  starting.value = true
  actionErrorKey.value = ''
  try {
    const result = await startAppUpgrade(reviewed.preflight_token)
    status.value = result.status
    preflight.value = null
    mfaAwareSuccess(t('app.settings.appUpgrade.handoffStarted'))
    await load(true)
  } catch (error) {
    actionErrorKey.value = appUpgradeErrorKey(error)
  } finally {
    starting.value = false
  }
}

const polling = createVisibilityIntervals({ intervals: [{ tick: () => { if (active.value) void load(true) }, ms: 5000 }] })
onMounted(() => { void load(); polling.start() })
onUnmounted(() => polling.stop())
</script>

<style scoped>
.upgrade-summary { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 0 16px; padding: 4px 0; }
.upgrade-current-row { grid-column: 1 / -1; }
.upgrade-current { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; }
.upgrade-alert { margin-top: 12px; }
.upgrade-preflight { margin-top: 16px; padding-top: 4px; border-top: 1px solid var(--border-subtle); }
.upgrade-digest { overflow-wrap: anywhere; }
.upgrade-checks { margin: 8px 0 16px; }
.upgrade-actions { display: flex; justify-content: flex-end; gap: 8px; margin-top: 16px; }
.upgrade-actions .el-button + .el-button { margin-left: 0; }
@media (max-width: 640px) { .upgrade-summary { grid-template-columns: minmax(0, 1fr); } }
</style>
