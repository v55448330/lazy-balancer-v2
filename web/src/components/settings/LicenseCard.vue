<template>
  <SectionCard :title="t('app.settings.license.title')">
    <template #icon><el-icon><Key /></el-icon></template>
    <template #actions>
      <el-button
        v-if="!isProLicense && !activationOpen"
        size="small"
        type="primary"
        :disabled="busy || !snapshotConfirmed"
        @click="activationOpen = true"
      >{{ t('app.settings.license.activateEntry') }}</el-button>
      <el-button
        v-else-if="isProLicense && !activationOpen"
        size="small"
        :disabled="busy || !snapshotConfirmed"
        @click="activationOpen = true"
      >{{ t('app.settings.license.updateLicense') }}</el-button>
      <el-button v-else size="small" :disabled="busy" @click="activationOpen = false">
        {{ t('app.settings.license.hideActivation') }}
      </el-button>
    </template>

    <el-alert v-if="loadFailed" type="error" :closable="false" show-icon class="error-banner" :title="t('app.settings.license.loadFailed')">
      <el-button size="default" link type="danger" @click="emit('reload')">{{ t('app.settings.license.reload') }}</el-button>
    </el-alert>
    <el-alert v-if="status.update_service_expired === true" type="warning" :closable="false" show-icon class="mb12" :title="t('app.settings.license.updateServiceExpiredNotice')" />
    <FormNote v-if="snapshotConfirmed && !isProLicense" block>
      <p>{{ t('app.settings.license.communityIntro') }}</p>
    </FormNote>

    <div class="license-summary">
      <FormRow :label="t('app.settings.license.edition')">
        <div class="license-inline">
          <StatusTag :tone="licenseEditionTone(licenseEditionForTone, status.active)">{{ licenseEditionLabel }}</StatusTag>
          <span class="license-secondary">{{ stateNote }}</span>
          <div v-if="isProLicense" class="license-inline-actions">
            <el-button size="small" plain type="danger" :loading="deactivating" :disabled="busy" @click="emit('deactivate')">
              {{ t('app.settings.license.deactivateBtn') }}
            </el-button>
          </div>
        </div>
      </FormRow>
      <FormRow v-if="isProLicense && status.customer" :label="t('app.settings.license.customer')">
        <span>{{ status.customer }}</span>
      </FormRow>
      <FormRow v-if="isProLicense && status.license_key" :label="t('app.settings.license.licenseKey')">
        <span class="license-code">{{ status.license_key }}</span>
      </FormRow>
      <FormRow v-if="isProLicense" :label="t('app.settings.license.termType')">
        <StatusTag tone="info">{{ termLabel }}</StatusTag>
      </FormRow>
      <FormRow v-if="isProLicense" :label="t('app.settings.license.expiresAt')">
        <span>{{ expiryLabel }}</span>
      </FormRow>
      <FormRow v-if="isProLicense && status.update_service_until" :label="t('app.settings.license.updateServiceUntil')">
        <span>{{ formatDate(status.update_service_until) }}</span>
      </FormRow>
    </div>

    <div v-if="isProLicense" class="license-cloud">
      <FormRow :label="t('app.settings.license.cloudOptInLabel')">
        <div class="license-inline">
          <el-switch
            :model-value="overview.cloud_opt_in"
            :loading="cloudOptInSaving"
            :disabled="busy"
            :aria-label="t('app.settings.license.cloudOptInLabel')"
            @change="emit('cloud-opt-in', $event === true)"
          />
          <el-button size="small" :loading="syncing" :disabled="busy" @click="emit('sync')">
            {{ t('app.settings.license.connTestBtn') }}
          </el-button>
        </div>
      </FormRow>
      <FormRow :label="t('app.settings.license.connLabel')">
        <StatusTag :tone="cloudConnectionTone(cloudConnection.state)">{{ cloudConnectionLabel }}</StatusTag>
      </FormRow>
      <FormRow :label="t('app.settings.license.lastHeartbeat')">
        <span>{{ cloudConnection.last_heartbeat_at ? formatDate(cloudConnection.last_heartbeat_at) : '—' }}</span>
      </FormRow>
    </div>

    <div v-if="activationOpen" class="license-activation">
      <DialogSectionHeader :title="t('app.settings.license.activationTitle')" />
      <el-form label-position="left" label-width="auto" @submit.prevent>
        <el-form-item :label="t('app.settings.license.activateKeyLabel')">
          <el-input
            :model-value="licenseKey"
            style="width: var(--form-control-w-long)"
            :placeholder="t('app.settings.license.activateKeyPlaceholder')"
            :disabled="busy || !status.activation_supported"
            clearable
            @update:model-value="emit('update:licenseKey', $event)"
            @keyup.enter="emit('activate')"
          />
          <FormNote block scope="field"><p>{{ t('app.settings.license.offlineHint') }}</p></FormNote>
          <FormNote v-if="snapshotConfirmed && !status.activation_supported" block scope="field">
            <p>{{ t('app.settings.license.activationUnsupported') }}</p>
          </FormNote>
          <div class="license-activation-actions">
            <el-button size="small" :loading="importing" :disabled="busy || !status.activation_supported" @click="offlineInput?.click()">
              {{ t('app.settings.license.offlineBtn') }}
            </el-button>
            <el-button size="small" type="primary" :loading="activating" :disabled="busy || !status.activation_supported || !licenseKey.trim()" @click="emit('activate')">
              {{ t('app.settings.license.activateBtn') }}
            </el-button>
          </div>
        </el-form-item>
      </el-form>
    </div>

    <div class="license-catalog">
      <div class="license-catalog-head">
        <DialogSectionHeader :title="isProLicense ? t('app.settings.license.activeEntitlements') : t('app.settings.license.capabilityTitle')" />
        <el-button v-if="!isProLicense" size="small" link type="primary" :aria-expanded="catalogPreviewOpen" @click="catalogPreviewOpen = !catalogPreviewOpen">
          {{ catalogPreviewOpen ? t('app.settings.license.hideFeatures') : t('app.settings.license.previewFeatures') }}
        </el-button>
      </div>
      <div v-if="isProLicense || catalogPreviewOpen" class="license-features">
        <div v-for="feature in featureCatalog" :key="feature.key" class="license-feature">
          <div class="license-feature-text">
            <span>{{ featureLabel(feature.key) }}</span>
            <span class="license-feature-scope">{{ t(feature.scope === 'cloud' ? 'app.settings.license.scopeCloud' : 'app.settings.license.scopeNode') }}</span>
          </div>
          <StatusTag v-if="!snapshotConfirmed" tone="info">{{ featureStateLabel(feature) }}</StatusTag>
          <StatusTag v-else-if="!isProLicense" tone="primary">{{ featureStateLabel(feature) }}</StatusTag>
          <StatusTag v-else :tone="boolTone(feature.enabled)">{{ featureStateLabel(feature) }}</StatusTag>
        </div>
      </div>
    </div>

    <input ref="offlineInput" type="file" accept=".lboffline,.json,application/json" class="license-file-input" @change="onOfflineFile" />
  </SectionCard>
</template>

<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { Key } from '@element-plus/icons-vue'
import DialogSectionHeader from '@/components/DialogSectionHeader.vue'
import FormNote from '@/components/common/FormNote.vue'
import FormRow from '@/components/common/FormRow.vue'
import SectionCard from '@/components/common/SectionCard.vue'
import StatusTag from '@/components/common/StatusTag.vue'
import type { CloudConnectionState, CloudConnectionStatus, LicenseFeature, LicenseFeatureCatalogEntry, LicenseOverview } from '@/types/license'
import { formatDate } from '@/utils/date'
import { boolTone, cloudConnectionTone, licenseEditionTone } from '@/utils/statusTone'

defineOptions({ name: 'LicenseCard' })

const props = withDefaults(defineProps<{
  overview: LicenseOverview
  snapshotConfirmed: boolean
  loadFailed?: boolean
  busy?: boolean
  activating?: boolean
  importing?: boolean
  syncing?: boolean
  deactivating?: boolean
  cloudOptInSaving?: boolean
  licenseKey: string
}>(), {
  loadFailed: false,
  busy: false,
  activating: false,
  importing: false,
  syncing: false,
  deactivating: false,
  cloudOptInSaving: false,
})

const emit = defineEmits<{
  (e: 'update:licenseKey', value: string): void
  (e: 'reload'): void
  (e: 'activate'): void
  (e: 'offline', file: File): void
  (e: 'sync'): void
  (e: 'deactivate'): void
  (e: 'cloud-opt-in', enabled: boolean): void
}>()

const { t, tm } = useI18n()
const offlineInput = ref<HTMLInputElement | null>(null)
const activationOpen = ref(false)
const catalogPreviewOpen = ref(false)
const status = computed(() => props.overview.status)
const isProLicense = computed(() => status.value.edition === 'pro' && status.value.active === true)

watch(isProLicense, (enabled) => {
  if (enabled) activationOpen.value = false
})

const licenseEditionLabel = computed(() => !props.snapshotConfirmed ? t('app.settings.license.editionUnknown') : isProLicense.value ? t('app.settings.license.editionPro') : t('app.settings.license.editionCommunity'))
const stateNote = computed(() => {
  if (!props.snapshotConfirmed) return t('app.settings.license.stateUnknown')
  if (!isProLicense.value) return t('app.settings.license.stateInactive')
  return status.value.in_grace ? t('app.settings.license.stateGrace') : t('app.settings.license.stateActive')
})
const termLabel = computed(() => status.value.term_type === 'perpetual' ? t('app.settings.license.termPerpetual') : t('app.settings.license.termAnnual'))
const expiryLabel = computed(() => status.value.expires_at ? formatDate(status.value.expires_at) : t('app.settings.license.noExpiry'))
const licenseEditionForTone = computed(() => props.snapshotConfirmed ? status.value.edition : null)

const PRO_FEATURE_SCOPES: Record<LicenseFeature, 'node' | 'cloud'> = {
  unlimited_nodes: 'node', oidc: 'node', commercial_waf: 'node', commercial_ip: 'node',
  cloud_mgmt: 'cloud', security_audit: 'node', auto_update: 'node', crowd_telemetry: 'cloud',
}
const featureCatalog = computed<LicenseFeatureCatalogEntry[]>(() => {
  const licensed = new Set(status.value.features)
  return (Object.keys(PRO_FEATURE_SCOPES) as LicenseFeature[]).map((key) => {
    const item = status.value.feature_catalog?.find((entry) => entry.key === key)
    return {
      key,
      scope: item?.scope ?? PRO_FEATURE_SCOPES[key],
      enabled: isProLicense.value && (item?.enabled ?? licensed.has(key)),
    }
  })
})

// 社区版只预览商业能力；未知快照不得被误画成未授权，专业版才显示实际授权项。
const featureStateLabel = (feature: LicenseFeatureCatalogEntry): string => {
  if (!props.snapshotConfirmed) return t('app.settings.license.featureUnknown')
  if (!isProLicense.value) return t('app.settings.license.featurePreview')
  return feature.enabled ? t('app.settings.license.featureEnabled') : t('app.settings.license.featureDisabled')
}
const featureLabel = (feature: LicenseFeature): string => {
  const names = tm('app.settings.license.featureNames') as Record<string, string>
  return Object.prototype.hasOwnProperty.call(names, feature) ? names[feature] : feature
}

const cloudConnection = computed<CloudConnectionStatus>(() => {
  if (!props.snapshotConfirmed) return {
    state: 'not_configured' as CloudConnectionState, connected: false, last_heartbeat_at: '', last_error_key: '',
  }
  return props.overview.cloud_connection ?? {
    state: 'disabled' as CloudConnectionState, connected: false, last_heartbeat_at: '', last_error_key: '',
  }
})
const cloudConnectionLabel = computed(() => {
  const names = tm('app.settings.license.cloudStates') as Record<string, string>
  const state = cloudConnection.value.state
  return Object.prototype.hasOwnProperty.call(names, state) ? names[state] : state
})

const onOfflineFile = (event: Event): void => {
  const input = event.target as HTMLInputElement
  const file = input.files?.[0]
  input.value = ''
  if (file) emit('offline', file)
}
</script>

<style scoped>
.license-summary, .license-cloud { padding: 4px 0; }
.license-cloud { border-top: 1px solid var(--border-subtle); }
.license-inline { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; min-width: 0; }
.license-inline-actions { display: flex; align-items: center; gap: 8px; margin-left: auto; }
.license-inline-actions .el-button + .el-button { margin-left: 0; }
.license-secondary { color: var(--text-muted); font-size: 12px; }
.license-code { overflow-wrap: anywhere; }
.license-activation { margin-top: 16px; padding-top: 4px; border-top: 1px solid var(--border-subtle); }
.license-activation-actions { display: flex; flex-basis: 100%; flex-wrap: wrap; gap: 8px; margin-top: 8px; }
.license-activation-actions .el-button + .el-button { margin-left: 0; }
.license-catalog { margin-top: 20px; padding-top: 4px; border-top: 1px solid var(--border-subtle); }
.license-catalog-head { display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 8px; }
.license-features { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px 24px; margin-top: 12px; }
.license-feature { display: flex; align-items: center; justify-content: space-between; gap: 12px; min-height: 32px; padding: 8px 0; border-bottom: 1px solid var(--border-subtle); }
.license-feature-text { display: flex; flex-direction: column; gap: 4px; min-width: 0; font-size: 13px; }
.license-feature-scope { color: var(--text-muted); font-size: 12px; }
.license-file-input { display: none; }

@media (max-width: 768px) {
  .license-features { grid-template-columns: minmax(0, 1fr); }
  .license-inline-actions { margin-left: 0; }
}
</style>
