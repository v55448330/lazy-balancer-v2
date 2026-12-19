<template>
  <div class="license-entry-panel">
    <div v-if="loadFailed || (snapshotConfirmed && !isProLicense)" class="license-entry-status">
      <el-alert v-if="loadFailed" type="error" :closable="false" show-icon class="error-banner" :title="t('app.settings.license.loadFailed')">
        <el-button size="default" link type="danger" @click="emit('reload')">{{ t('app.settings.license.reload') }}</el-button>
      </el-alert>
      <FormNote v-if="snapshotConfirmed && !isProLicense" block>
        <p>{{ t('app.settings.license.communityIntro') }}</p>
      </FormNote>
    </div>

    <el-dialog
      v-model="licenseDialogVisible"
      width="min(1200px, 94vw)"
      class="dlg-form"
      destroy-on-close
      :close-on-click-modal="false"
    >
      <template #header>
        <DialogHeader :icon="Key" :title="t('app.settings.license.dialogTitle')" :subtitle="t('app.settings.license.dialogSubtitle')" />
      </template>

      <el-alert v-if="status.update_service_expired === true" type="warning" :closable="false" show-icon class="mb12" :title="t('app.settings.license.updateServiceExpiredNotice')" />
      <div class="license-dialog-layout">
        <div class="license-controls">
          <section class="license-summary">
            <DialogSectionHeader :title="t('app.settings.license.statusTitle')" />
            <FormRow :label="t('app.settings.license.edition')">
              <div class="license-inline">
                <StatusTag :tone="licenseEditionTone(licenseEditionForTone, status.active)">{{ licenseEditionLabel }}</StatusTag>
                <span class="license-secondary">{{ stateNote }}</span>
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
          </section>

          <section class="license-activation">
            <DialogSectionHeader :title="t('app.settings.license.activationTitle')" />
            <FormRow v-if="status.fingerprint" :label="t('app.settings.license.machineFingerprint')">
              <div class="license-inline">
                <span class="license-code license-fingerprint">{{ status.fingerprint }}</span>
                <el-button size="small" link type="primary" :icon="CopyDocument" :disabled="busy" :aria-label="t('app.settings.license.copyFingerprint')" :title="t('app.settings.license.copyFingerprint')" @click="copyFingerprint" />
              </div>
              <template #below>
                <FormNote block scope="field"><p>{{ t('app.settings.license.machineFingerprintHint') }}</p></FormNote>
              </template>
            </FormRow>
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
          </section>
        </div>

        <section class="license-catalog">
          <section v-if="nodeFeatures.length" class="license-feature-group">
            <DialogSectionHeader :title="t('app.settings.license.nodeGroup')" />
            <div class="license-features">
              <div v-for="feature in nodeFeatures" :key="feature.key" class="license-feature">
                <div class="license-feature-text">
                  <span class="license-feature-name">{{ featureLabel(feature.key) }}</span>
                  <span class="license-feature-description">{{ featureDescription(feature.key) }}</span>
                </div>
                <StatusTag v-if="!snapshotConfirmed" tone="info">{{ featureStateLabel(feature) }}</StatusTag>
                <StatusTag v-else-if="!isProLicense" tone="primary">{{ featureStateLabel(feature) }}</StatusTag>
                <StatusTag v-else :tone="boolTone(feature.enabled)">{{ featureStateLabel(feature) }}</StatusTag>
              </div>
            </div>
          </section>
          <section v-if="cloudFeatures.length" class="license-feature-group">
            <DialogSectionHeader :title="t('app.settings.license.cloudGroup')" />
            <div class="license-features">
              <div v-for="feature in cloudFeatures" :key="feature.key" class="license-feature">
                <div class="license-feature-text">
                  <span class="license-feature-name">{{ featureLabel(feature.key) }}</span>
                  <span class="license-feature-description">{{ featureDescription(feature.key) }}</span>
                  <span v-if="feature.key === 'cloud_mgmt'" class="license-feature-includes">
                    <span v-for="capability in cloudMgmtCapabilities" :key="capability">{{ capabilityLabel(capability) }}</span>
                  </span>
                </div>
                <StatusTag v-if="!snapshotConfirmed" tone="info">{{ featureStateLabel(feature) }}</StatusTag>
                <StatusTag v-else-if="!isProLicense" tone="primary">{{ featureStateLabel(feature) }}</StatusTag>
                <StatusTag v-else :tone="boolTone(feature.enabled)">{{ featureStateLabel(feature) }}</StatusTag>
              </div>
            </div>
          </section>
        </section>
      </div>

      <template #footer>
        <div class="license-dialog-footer">
          <el-button v-if="isProLicense" size="default" plain type="danger" :loading="deactivating" :disabled="busy" @click="emit('deactivate')">
            {{ t('app.settings.license.deactivateBtn') }}
          </el-button>
          <el-button size="default" class="license-dialog-close" @click="licenseDialogVisible = false">{{ t('app.settings.basic.actions.close') }}</el-button>
        </div>
      </template>
    </el-dialog>

    <el-dialog
      v-model="cloudDialogVisible"
      width="min(760px, 94vw)"
      class="dlg-form"
      destroy-on-close
      :close-on-click-modal="false"
    >
      <template #header>
        <DialogHeader :icon="Connection" :title="t('app.settings.license.cloudOptInLabel')" :subtitle="t('app.settings.license.cloudDialogSubtitle')" />
      </template>

      <FormNote v-if="!isProLicense" block><p>{{ t('app.settings.license.cloudOptInUnavailable') }}</p></FormNote>
      <div v-if="isProLicense" class="license-cloud">
        <DialogSectionHeader :title="t('app.settings.license.cloudOptInLabel')" />
        <FormRow :label="t('app.settings.license.cloudOptInLabel')">
          <div class="license-inline">
            <el-switch
              :model-value="overview.cloud_opt_in"
              :loading="cloudOptInSaving"
              :disabled="busy || !cloudManagementLicensed"
              :aria-label="t('app.settings.license.cloudOptInLabel')"
              @change="emit('cloud-opt-in', $event === true)"
            />
            <FormNote v-if="!cloudManagementLicensed" :text="t('app.settings.license.cloudOptInUnavailable')" />
          </div>
        </FormRow>
        <FormRow :label="t('app.settings.license.connLabel')">
          <StatusTag :tone="cloudConnectionTone(cloudConnection.state)">{{ cloudConnectionLabel }}</StatusTag>
          <template #below>
            <FormNote v-if="cloudConnection.state === 'rejected'" block scope="field"><p>{{ t('app.settings.license.cloudRejectedHint') }}</p></FormNote>
          </template>
        </FormRow>
        <FormRow :label="t('app.settings.license.lastHeartbeat')">
          <span>{{ cloudConnection.last_heartbeat_at ? formatDate(cloudConnection.last_heartbeat_at) : '—' }}</span>
        </FormRow>
      </div>

      <div v-if="isProLicense" class="managed-defense">
        <div class="license-section-head">
          <DialogSectionHeader :title="t('app.settings.license.managedDefense.title')" />
          <el-button size="small" :loading="syncing" :disabled="busy || !managedDefenseLicensed || status.update_service_expired || cloudServicesOff" @click="emit('sync')">
            {{ t('app.settings.license.managedDefense.syncNow') }}
          </el-button>
        </div>
        <FormRow :label="t('app.settings.license.managedDefense.policyVersion')">
          <span class="license-code">{{ overview.managed_defense?.policy_version || '—' }}</span>
        </FormRow>
        <FormRow v-for="content in managedContentRows" :key="content.key" :label="content.label">
          <div class="managed-content">
            <span>{{ content.value.version || '—' }}</span>
            <span class="license-secondary">{{ t('app.settings.license.managedDefense.lastKnownGood') }}: {{ content.value.last_known_good_version || '—' }}</span>
            <StatusTag v-if="content.value.error_code" tone="danger">{{ managedDefenseErrorLabel(content.value.error_code) }}</StatusTag>
          </div>
        </FormRow>
        <FormNote v-if="cloudServicesOff || !managedDefenseLicensed" block>
          <p>{{ t(cloudServicesOff ? 'app.settings.license.cloudServicesOffNote' : 'app.settings.license.managedDefenseUnavailable') }}</p>
        </FormNote>
      </div>

      <div v-if="isProLicense" class="license-privacy">
        <DialogSectionHeader :title="t('app.settings.license.privacyTitle')" />
        <FormRow :label="t('app.settings.license.crowdDataLabel')" width="full">
          <div class="license-inline">
            <el-switch
              :model-value="overview.crowd_telemetry.opt_in"
              :loading="crowdSaving"
              :disabled="busy || crowdSaving || !overview.crowd_telemetry.eligible"
              :aria-label="t('app.settings.license.crowdDataLabel')"
              @change="emit('crowd-opt-in', $event === true)"
            />
            <el-button size="small" link type="primary" @click="emit('crowd-view-consent')">
              {{ t('app.settings.license.viewConsent') }}
            </el-button>
          </div>
          <template #below>
            <FormNote block scope="field">
              <p>{{ t('app.settings.license.privacyHint') }}</p>
              <p>{{ crowdHint }}</p>
              <!-- 同意时间缺失（存量记录）时不得留空成「已于 同意」，退化为不带时间的表述。 -->
              <p v-if="crowdConsentRecord && crowdConsentRecord.consented_at">{{ t('app.settings.basic.security.crowdConsentedAt', { time: formatDate(crowdConsentRecord.consented_at), version: crowdConsentRecord.version }) }}</p>
              <p v-else-if="crowdConsentRecord">{{ t('app.settings.basic.security.crowdConsented', { version: crowdConsentRecord.version }) }}</p>
            </FormNote>
          </template>
        </FormRow>
      </div>

      <template #footer>
        <el-button size="default" @click="cloudDialogVisible = false">{{ t('app.settings.basic.actions.close') }}</el-button>
      </template>
    </el-dialog>

    <input ref="offlineInput" type="file" accept=".lboffline,.json,application/json" class="license-file-input" @change="onOfflineFile" />
  </div>
</template>

<script setup lang="ts">
import { computed, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { Connection, CopyDocument, Key } from '@element-plus/icons-vue'
import DialogHeader from '@/components/DialogHeader.vue'
import DialogSectionHeader from '@/components/DialogSectionHeader.vue'
import FormNote from '@/components/common/FormNote.vue'
import FormRow from '@/components/common/FormRow.vue'
import StatusTag from '@/components/common/StatusTag.vue'
import type { CloudConnectionState, CloudConnectionStatus, LicenseFeature, LicenseFeatureCatalogEntry, LicenseOverview, ManagedDefenseContentStatus } from '@/types/license'
import { copyText } from '@/utils/copy'
import { formatDate } from '@/utils/date'
import { toast } from '@/utils/feedback'
import { featureCatalogEntries, licenseFeatureEnabled } from '@/utils/licenseCapabilities'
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
  crowdSaving?: boolean
  licenseKey: string
}>(), {
  loadFailed: false,
  busy: false,
  activating: false,
  importing: false,
  syncing: false,
  deactivating: false,
  cloudOptInSaving: false,
  crowdSaving: false,
})

const emit = defineEmits<{
  (e: 'update:licenseKey', value: string): void
  (e: 'reload'): void
  (e: 'activate'): void
  (e: 'offline', file: File): void
  (e: 'sync'): void
  (e: 'deactivate'): void
  (e: 'cloud-opt-in', enabled: boolean): void
  (e: 'crowd-opt-in', enabled: boolean): void
  (e: 'crowd-view-consent'): void
}>()

const { t, tm } = useI18n()
const offlineInput = ref<HTMLInputElement | null>(null)
const licenseDialogVisible = ref(false)
const cloudDialogVisible = ref(false)
const status = computed(() => props.overview.status)
const isProLicense = computed(() => status.value.edition === 'pro' && status.value.active === true)
const cloudManagementLicensed = computed(() => isProLicense.value && licenseFeatureEnabled(props.overview, 'cloud_mgmt'))
const managedDefenseLicensed = computed(() => isProLicense.value && (licenseFeatureEnabled(props.overview, 'commercial_waf') || licenseFeatureEnabled(props.overview, 'commercial_ip')))
// 云服务是云端功能的统一前置门：被开关关住时同步、共享等入口置灰并说明原因。
const cloudServicesOff = computed(() => props.snapshotConfirmed && props.overview.cloud_services_usable === false)
const crowdHint = computed(() => {
  if (cloudServicesOff.value) return t('app.settings.license.crowdCloudOffHint')
  return props.overview.crowd_telemetry.eligible ? t('app.settings.license.crowdDataHint') : t('app.settings.license.crowdUnavailable')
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
const featureCatalog = computed<LicenseFeatureCatalogEntry[]>(() => featureCatalogEntries(props.overview).filter((entry) => entry.key !== 'crowd_telemetry'))
const nodeFeatures = computed(() => featureCatalog.value.filter((entry) => entry.scope === 'node'))
const cloudFeatures = computed(() => featureCatalog.value.filter((entry) => entry.scope === 'cloud'))

const featureStateLabel = (feature: LicenseFeatureCatalogEntry): string => {
  if (!props.snapshotConfirmed) return t('app.settings.license.featureUnknown')
  if (!isProLicense.value) return t('app.settings.license.featurePreview')
  return feature.enabled ? t('app.settings.license.featureEnabled') : t('app.settings.license.featureDisabled')
}
const featureLabel = (feature: LicenseFeature): string => {
  const names = tm('app.settings.license.featureNames') as Record<string, string>
  return Object.prototype.hasOwnProperty.call(names, feature) ? names[feature] : feature
}

const featureDescription = (feature: LicenseFeature): string => {
  const descriptions = tm('app.settings.license.featureDescriptions') as Record<string, string>
  return Object.prototype.hasOwnProperty.call(descriptions, feature) ? descriptions[feature] : ''
}

const cloudMgmtCapabilities = ['cloud_backup', 'managed_nodes', 'cloud_connection'] as const
const capabilityLabel = (capability: typeof cloudMgmtCapabilities[number]): string => {
  const names = tm('app.settings.license.capabilityNames') as Record<string, string>
  return Object.prototype.hasOwnProperty.call(names, capability) ? names[capability] : capability
}

const managedContentRows = computed<Array<{ key: string; label: string; value: ManagedDefenseContentStatus }>>(() => [
  { key: 'rule_packs', label: t('app.settings.license.managedDefense.rulePacks'), value: props.overview.managed_defense?.rule_packs ?? { version: '', last_known_good_version: '', auto_update: false, auto_update_known: false } },
  { key: 'ip_feed', label: t('app.settings.license.managedDefense.ipFeed'), value: props.overview.managed_defense?.ip_feed ?? { version: '', last_known_good_version: '', auto_update: false, auto_update_known: false } },
])
const managedDefenseErrorLabel = (code: string): string => {
  const names = tm('app.settings.license.managedDefense.errors') as Record<string, string>
  return Object.prototype.hasOwnProperty.call(names, code) ? names[code] : code
}
const crowdConsentRecord = computed(() => props.overview.crowd_telemetry.consent ?? null)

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

// 复制机器指纹属查看类动作：不触发 MFA step-up，成功提示直接走普通 toast。
const copyFingerprint = async (): Promise<void> => {
  if (await copyText(status.value.fingerprint)) toast.success(t('app.settings.license.fingerprintCopied'))
}
const openLicenseDialog = (): void => { licenseDialogVisible.value = true }
const openCloudDialog = (): void => { cloudDialogVisible.value = true }
defineExpose({ openLicenseDialog, openCloudDialog })

const onOfflineFile = (event: Event): void => {
  const input = event.target as HTMLInputElement
  const file = input.files?.[0]
  input.value = ''
  if (file) emit('offline', file)
}
</script>

<style scoped>
.license-entry-status { padding-top: 16px; border-top: 1px solid var(--border-subtle); }
.license-dialog-layout { display: grid; grid-template-columns: minmax(280px, .85fr) minmax(0, 1.15fr); gap: 24px; align-items: start; }
.license-controls { min-width: 0; padding-right: 24px; border-right: 1px solid var(--border-subtle); }
.license-summary, .license-cloud, .license-privacy, .managed-defense { padding: 4px 0; }
.license-cloud, .license-privacy, .managed-defense { margin-top: 16px; padding-top: 4px; border-top: 1px solid var(--border-subtle); }
.license-catalog { min-width: 0; padding: 4px 0; }
.license-inline { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; min-width: 0; }
.license-secondary { color: var(--text-muted); font-size: 12px; }
.license-code { overflow-wrap: anywhere; }
.license-fingerprint { font-family: 'SF Mono', 'Monaco', 'Menlo', monospace; font-size: 12px; white-space: nowrap; }
.license-activation { margin-top: 16px; padding-top: 4px; border-top: 1px solid var(--border-subtle); }
.license-activation-actions { display: flex; flex-basis: 100%; flex-wrap: wrap; gap: 8px; margin-top: 8px; }
.license-activation-actions .el-button + .el-button { margin-left: 0; }
.license-section-head { display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 8px; }
.license-feature-group { margin-top: 20px; }
.license-features { display: grid; grid-template-columns: minmax(0, 1fr); gap: 8px; margin-top: 12px; }
.license-feature { display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; min-height: 48px; padding: 12px 0; border-bottom: 1px solid var(--border-subtle); }
.license-feature-text { display: flex; flex-direction: column; gap: 4px; min-width: 0; font-size: 13px; }
.license-feature-name { color: var(--text-regular); font-weight: 600; }
.license-feature-description, .license-feature-includes { color: var(--text-secondary); font-size: 12px; line-height: 1.55; }
.license-feature-includes { display: flex; flex-wrap: wrap; gap: 4px 8px; }
.managed-content { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; }
.license-dialog-footer { display: flex; justify-content: space-between; flex-wrap: wrap; gap: 8px; }
.license-dialog-footer .el-button + .el-button { margin-left: 0; }
.license-dialog-footer .el-button.license-dialog-close { margin-left: auto; }
.license-file-input { display: none; }

@media (max-width: 900px) {
  .license-dialog-layout { grid-template-columns: minmax(0, 1fr); }
  .license-controls { padding-right: 0; padding-bottom: 16px; border-right: 0; border-bottom: 1px solid var(--border-subtle); }
}
</style>
