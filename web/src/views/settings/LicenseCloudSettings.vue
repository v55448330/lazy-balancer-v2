<template>
  <!-- 系统设置分页子页：Settings.vue 已提供唯一 .page 根，这里只做 .page-stack（§27.32.6）。
       页面只读展示来自 GET /license 与 GET /system/info 的真实状态；写操作逐项反馈，
       失败由响应拦截器按稳定键提示。 -->
  <div class="page-stack">
    <el-alert v-if="loadFailed" type="error" :closable="false" show-icon class="error-banner" :title="t('app.settings.license.loadFailed')">
      <el-button size="default" link type="danger" @click="load">{{ t('app.settings.license.reload') }}</el-button>
    </el-alert>

    <SectionCard :title="t('app.settings.license.statusCard')">
      <el-form label-position="left" label-width="auto" class="page-form" @submit.prevent>
        <el-form-item :label="t('app.settings.license.edition')">
          <StatusTag :tone="licenseEditionTone(status.edition, status.active)">{{ isPro ? t('app.settings.license.editionPro') : t('app.settings.license.editionCommunity') }}</StatusTag>
          <FormNote :text="stateNote" />
        </el-form-item>
        <el-form-item v-if="isPro && status.customer" :label="t('app.settings.license.customer')">
          <span>{{ status.customer }}</span>
        </el-form-item>
        <el-form-item v-if="isPro && status.license_key" :label="t('app.settings.license.licenseKey')">
          <span class="license-code">{{ status.license_key }}</span>
        </el-form-item>
        <el-form-item v-if="isPro" :label="t('app.settings.license.expiresAt')">
          <span>{{ expiryLabel }}</span>
        </el-form-item>
        <el-form-item :label="t('app.settings.license.nodeLimit')">
          <span>{{ nodeLimitLabel }}</span>
        </el-form-item>
        <el-form-item v-if="isPro" :label="t('app.settings.license.features')">
          <div class="license-tags">
            <StatusTag v-for="feature in status.features" :key="feature" tone="info">{{ featureLabel(feature) }}</StatusTag>
          </div>
        </el-form-item>
      </el-form>
      <FormNote v-if="loaded && !status.activation_supported" block>
        <p>{{ t('app.settings.license.activationUnsupported') }}</p>
      </FormNote>
    </SectionCard>

    <SectionCard :title="t('app.settings.license.activateCard')">
      <el-form label-position="left" label-width="auto" class="page-form" @submit.prevent>
        <el-form-item :label="t('app.settings.license.activateKeyLabel')">
          <el-input
            v-model="licenseKey"
            style="width: var(--form-control-w-long)"
            :placeholder="t('app.settings.license.activateKeyPlaceholder')"
            :disabled="busy"
            clearable
            @keyup.enter="activate"
          />
          <el-button size="small" type="primary" :loading="activating" :disabled="busy || !licenseKey.trim()" @click="activate">
            {{ t('app.settings.license.activateBtn') }}
          </el-button>
        </el-form-item>
        <el-form-item :label="t('app.settings.license.offlineLabel')">
          <input ref="offlineInput" type="file" accept=".lboffline,.json,application/json" class="license-file-input" @change="onOfflineFile" />
          <el-button size="default" :loading="importing" :disabled="busy" @click="offlineInput?.click()">
            {{ t('app.settings.license.offlineBtn') }}
          </el-button>
          <FormNote :text="t('app.settings.license.offlineHint')" />
        </el-form-item>
      </el-form>
      <template v-if="isPro" #actions>
        <el-button size="small" plain type="danger" :loading="deactivating" :disabled="busy" @click="deactivate">
          {{ t('app.settings.license.deactivateBtn') }}
        </el-button>
      </template>
    </SectionCard>

    <SectionCard :title="t('app.settings.license.cloudCard')">
      <template v-if="isPro" #actions>
        <el-button size="small" :loading="syncing" :disabled="busy" @click="sync">{{ t('app.settings.license.syncBtn') }}</el-button>
      </template>
      <el-form label-position="left" label-width="auto" class="page-form" @submit.prevent>
        <el-form-item :label="t('app.settings.license.cloudUrl')">
          <span class="license-code">{{ overview.cloud_url || '—' }}</span>
        </el-form-item>
        <el-form-item :label="t('app.settings.license.manifestKey')">
          <StatusTag :tone="manifestKeyTone(overview.manifest_key_configured)">
            {{ overview.manifest_key_configured ? t('app.settings.license.manifestKeyConfigured') : t('app.settings.license.manifestKeyMissing') }}
          </StatusTag>
        </el-form-item>
        <el-form-item :label="t('app.settings.license.ipFeed')">
          <span>{{ ipFeedLabel }}</span>
        </el-form-item>
        <el-form-item :label="t('app.settings.license.rulePacks')">
          <ul v-if="overview.rule_packs.length > 0" class="license-list">
            <li v-for="pack in overview.rule_packs" :key="pack.pack_id">
              <span>{{ packName(pack) }}</span>
              <span class="license-muted">{{ t('app.settings.license.rulePackSummary', { count: pack.rule_count, date: formatDate(pack.updated_at) }) }}</span>
            </li>
          </ul>
          <span v-else>{{ t('app.settings.license.rulePacksEmpty') }}</span>
        </el-form-item>
      </el-form>
      <FormNote v-if="loaded && !overview.manifest_key_configured" block>
        <p>{{ t('app.settings.license.manifestKeyHint') }}</p>
      </FormNote>
    </SectionCard>

    <SectionCard :title="t('app.settings.license.crowdTelemetry')">
      <el-form label-position="left" label-width="auto" class="page-form" @submit.prevent>
        <el-form-item :label="t('app.settings.license.crowdTelemetry')">
          <el-switch v-model="crowdOptIn" :disabled="busy || !overview.crowd_telemetry.eligible" :loading="crowdSaving" @change="setCrowdOptIn" />
          <FormNote :text="crowdHint" />
        </el-form-item>
        <el-form-item
          v-if="overview.crowd_telemetry.last_report_at"
          :label="t('app.settings.license.crowdTelemetryLast', { time: formatDate(overview.crowd_telemetry.last_report_at), accepted: overview.crowd_telemetry.last_accepted })"
        />
      </el-form>
    </SectionCard>

    <SectionCard :title="t('app.settings.license.releaseCard')">
      <el-form label-position="left" label-width="auto" class="page-form" @submit.prevent>
        <el-form-item :label="t('app.settings.basic.system.version')">
          <StatusTag tone="info">{{ currentVersion || '—' }}</StatusTag>
          <FormNote :text="releaseNote" />
        </el-form-item>
        <template v-if="releaseAvailable">
          <el-form-item :label="t('app.settings.license.releaseLatestLabel')">
            <StatusTag tone="warning">{{ releaseLatestVersion }}</StatusTag>
            <FormNote :text="t('app.settings.license.releasePublishedAt', { date: formatDate(releasePublishedAt) })" />
          </el-form-item>
          <el-form-item :label="t('app.settings.license.releaseNotesLabel')">
            <ul class="license-list">
              <li v-for="note in releaseNotes" :key="note">{{ note }}</li>
            </ul>
          </el-form-item>
        </template>
      </el-form>
    </SectionCard>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { ElMessageBox } from 'element-plus'

import SectionCard from '@/components/common/SectionCard.vue'
import FormNote from '@/components/common/FormNote.vue'
import StatusTag from '@/components/common/StatusTag.vue'
import { mfaAwareSuccess, request } from '@/utils/api'
import { formatDate } from '@/utils/date'
import { apiMessageText } from '@/utils/apiMessage'
import { licenseEditionTone, manifestKeyTone } from '@/utils/statusTone'
import type { APIResponse, SystemInfo, SystemUpdateInfo } from '@/types'
import type { LicenseFeature, LicenseOverview, RulePackInfo } from '@/types/license'

defineOptions({ name: 'LicenseCloudSettings' })

const { t, tm, locale } = useI18n()

const emptyOverview = (): LicenseOverview => ({
  status: {
    edition: 'community', active: false, in_grace: false, activation_supported: false,
    features: [], max_slave_nodes: 1, fingerprint: '',
  },
  crowd_telemetry: { opt_in: false, licensed: false, eligible: false, last_report_at: '', last_accepted: 0, last_skipped: 0 },
  ip_feed: { version: '', generated_at: '', sha256: '', tier1_count: 0, tier2_count: 0, synced_at: '' },
  rule_packs: [],
  manifest_key_configured: false,
  cloud_url: '',
})

const overview = ref<LicenseOverview>(emptyOverview())
const loaded = ref(false)
const loadFailed = ref(false)
const status = computed(() => overview.value.status)
const isPro = computed(() => status.value.edition === 'pro' && status.value.active)

const activating = ref(false)
const importing = ref(false)
const syncing = ref(false)
const deactivating = ref(false)
const crowdSaving = ref(false)
const busy = computed(() => activating.value || importing.value || syncing.value || deactivating.value || crowdSaving.value)

const licenseKey = ref('')
const offlineInput = ref<HTMLInputElement | null>(null)
const crowdOptIn = ref(false)

const release = ref<SystemUpdateInfo | null>(null)
const currentVersion = ref('')

const load = async (): Promise<void> => {
  loadFailed.value = false
  try {
    const res = await request.get<APIResponse<LicenseOverview>>('/license')
    overview.value = { ...emptyOverview(), ...(res.data ?? {}) }
    crowdOptIn.value = overview.value.crowd_telemetry.opt_in
    loaded.value = true
  } catch {
    loadFailed.value = true
  }
  try {
    const info = await request.get<APIResponse<SystemInfo>>('/system/info')
    currentVersion.value = info.data?.version ?? ''
    release.value = info.data?.update ?? null
  } catch {
    release.value = null
  }
}

const activate = async (): Promise<void> => {
  const key = licenseKey.value.trim()
  if (!key || busy.value) return
  activating.value = true
  try {
    await request.post('/license/activate', { license_key: key })
    mfaAwareSuccess(t('app.settings.license.activated'))
    licenseKey.value = ''
    await load()
  } catch {
    /* 拦截器已按键提示 */
  } finally {
    activating.value = false
  }
}

const onOfflineFile = async (event: Event): Promise<void> => {
  const input = event.target as HTMLInputElement
  const file = input.files?.[0]
  input.value = ''
  if (!file) return
  importing.value = true
  try {
    const body = await file.text()
    await request.post('/license/offline', body, { headers: { 'Content-Type': 'application/json' } })
    mfaAwareSuccess(t('app.settings.license.offlineImported'))
    await load()
  } catch {
    /* 拦截器已按键提示 */
  } finally {
    importing.value = false
  }
}

const sync = async (): Promise<void> => {
  if (busy.value) return
  syncing.value = true
  try {
    await request.post('/license/sync')
    mfaAwareSuccess(t('app.settings.license.syncDone'))
    await load()
  } catch {
    /* 拦截器已按键提示 */
  } finally {
    syncing.value = false
  }
}

const deactivate = async (): Promise<void> => {
  try {
    await ElMessageBox.confirm(t('app.settings.license.deactivateConfirm'), t('app.settings.license.deactivateTitle'), {
      type: 'warning',
      confirmButtonText: t('app.settings.license.deactivateBtn'),
      cancelButtonText: t('app.settings.oidc.actions.cancel'),
    })
  } catch {
    return
  }
  deactivating.value = true
  try {
    await request.post('/license/deactivate')
    mfaAwareSuccess(t('app.settings.license.deactivated'))
    await load()
  } catch {
    /* 拦截器已按键提示 */
  } finally {
    deactivating.value = false
  }
}

const setCrowdOptIn = async (value: string | number | boolean): Promise<void> => {
  const optIn = value === true
  crowdSaving.value = true
  try {
    await request.put('/license/crowd-telemetry', { opt_in: optIn })
    overview.value.crowd_telemetry.opt_in = optIn
  } catch {
    crowdOptIn.value = overview.value.crowd_telemetry.opt_in
  } finally {
    crowdSaving.value = false
  }
}

const stateNote = computed(() => {
  if (!isPro.value) return t('app.settings.license.stateInactive')
  return status.value.in_grace ? t('app.settings.license.stateGrace') : t('app.settings.license.stateActive')
})

const expiryLabel = computed(() => (status.value.expires_at ? formatDate(status.value.expires_at) : t('app.settings.license.noExpiry')))

const nodeLimitLabel = computed(() => {
  const limit = status.value.max_slave_nodes
  return limit === 0 ? t('app.settings.license.nodeLimitUnlimited') : t('app.settings.license.nodeLimitCount', { n: limit })
})

// 特性名是词表：后端只给稳定码，未知码原样显示（不臆测文案）。tm 取原始词表对象
// （t 只能返回字符串），读取过 hasOwn。
const featureLabel = (feature: LicenseFeature): string => {
  const names = tm('app.settings.license.featureNames') as Record<string, string>
  return Object.prototype.hasOwnProperty.call(names, feature) ? names[feature] : feature
}

const packName = (pack: RulePackInfo): string => (locale.value.startsWith('zh') ? pack.name_zh : pack.name_en) || pack.name_zh || pack.name_en || pack.slug || pack.pack_id

const ipFeedLabel = computed(() => {
  const feed = overview.value.ip_feed
  if (!feed.synced_at) return t('app.settings.license.ipFeedEmpty')
  return t('app.settings.license.ipFeedSummary', { version: feed.version, tier1: feed.tier1_count, tier2: feed.tier2_count })
})

const crowdHint = computed(() => {
  if (!overview.value.crowd_telemetry.eligible) return t('app.settings.license.crowdTelemetryUnavailable')
  return t('app.settings.license.crowdTelemetryHint')
})

const releaseAvailable = computed(() => release.value?.signature_verified === true && release.value.update_available === true && !!release.value.latest_version)
const releaseLatestVersion = computed(() => release.value?.latest_version ?? '')
const releasePublishedAt = computed(() => release.value?.published_at ?? '')
const releaseNotes = computed<string[]>(() => {
  const info = release.value
  if (!info) return []
  const zh = locale.value.startsWith('zh')
  const primary = zh ? info.release_notes_zh : info.release_notes_en
  const secondary = zh ? info.release_notes_en : info.release_notes_zh
  return ((primary && primary.trim()) || secondary || '').split(/\r?\n/).map((line) => line.trim()).filter(Boolean)
})
const releaseNote = computed(() => {
  const info = release.value
  if (!info?.checked_at) return ''
  if (info.check_error_key) {
    return apiMessageText({ message_key: info.check_error_key }, locale.value.startsWith('zh') ? 'zh-CN' : 'en') ?? t('app.settings.license.releaseCheckFailed')
  }
  if (releaseAvailable.value) return t('app.settings.license.releaseAvailable', { version: info.latest_version })
  return `${t('app.settings.license.releaseLatest')} · ${t('app.settings.license.releaseCheckedAt', { time: formatDate(info.checked_at) })}`
})

onMounted(() => {
  void load()
})
</script>

<style scoped>
.license-code {
  word-break: break-all;
}
.license-tags {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}
.license-list {
  margin: 0;
  padding: 0;
  list-style: none;
  display: flex;
  flex-direction: column;
  gap: 4px;
}
.license-muted {
  color: var(--text-secondary);
  margin-left: 8px;
}
.license-file-input {
  display: none;
}
</style>
