<template>
  <!-- 系统设置分页子页：Settings.vue 已提供唯一 .page 根，这里只做 .page-stack（§27.32.6）。
       页面只读展示来自 GET /license 的真实状态；写操作逐项反馈，失败由响应拦截器按稳定键提示。
       「一个概念一个入口」（§27.45 DS-P-10）：版本更新在基础设置，众包开关在基础设置 › 安全防护，
       规则包/情报库版本在安全 › 策略编辑器——本页只剩授权状态、激活与云端连接。 -->
  <div class="page-stack">
    <el-alert v-if="loadFailed" type="error" :closable="false" show-icon class="error-banner" :title="t('app.settings.license.loadFailed')">
      <el-button size="default" link type="danger" @click="load">{{ t('app.settings.license.reload') }}</el-button>
    </el-alert>

    <SectionCard :title="t('app.settings.license.statusCard')">
      <el-alert v-if="status.update_service_expired === true" type="warning" :closable="false" show-icon class="mb12" :title="t('app.settings.license.updateServiceExpiredNotice')" />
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
        <el-form-item v-if="isPro" :label="t('app.settings.license.termType')">
          <StatusTag tone="info">{{ termLabel }}</StatusTag>
        </el-form-item>
        <el-form-item v-if="isPro" :label="t('app.settings.license.expiresAt')">
          <span>{{ expiryLabel }}</span>
        </el-form-item>
        <el-form-item v-if="isPro && status.update_service_until" :label="t('app.settings.license.updateServiceUntil')">
          <span>{{ formatDate(status.update_service_until) }}</span>
        </el-form-item>
        <el-form-item :label="t('app.settings.license.nodeLimit')">
          <span>{{ nodeLimitLabel }}</span>
        </el-form-item>
        <el-form-item v-if="isPro" :label="t('app.settings.license.features')">
          <div class="license-tags">
            <StatusTag v-for="feature in status.features" :key="feature" tone="info">{{ featureLabel(feature) }}</StatusTag>
          </div>
        </el-form-item>
        <el-form-item :label="t('app.settings.license.connLabel')">
          <span class="license-code license-conn-url">{{ overview.cloud_url || '—' }}</span>
          <StatusTag :tone="manifestKeyTone(overview.manifest_key_configured)">
            {{ overview.manifest_key_configured ? t('app.settings.license.manifestKeyConfigured') : t('app.settings.license.manifestKeyMissing') }}
          </StatusTag>
          <el-button size="small" :loading="syncing" :disabled="busy" @click="sync">{{ t('app.settings.license.connTestBtn') }}</el-button>
          <FormNote :text="t('app.settings.license.manifestKeyHint')" />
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
import { licenseEditionTone, manifestKeyTone } from '@/utils/statusTone'
import type { APIResponse } from '@/types'
import type { LicenseFeature, LicenseOverview } from '@/types/license'

defineOptions({ name: 'LicenseCloudSettings' })

const { t, tm } = useI18n()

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
const busy = computed(() => activating.value || importing.value || syncing.value || deactivating.value)

const licenseKey = ref('')
const offlineInput = ref<HTMLInputElement | null>(null)

const load = async (): Promise<void> => {
  loadFailed.value = false
  try {
    const res = await request.get<APIResponse<LicenseOverview>>('/license')
    overview.value = { ...emptyOverview(), ...(res.data ?? {}) }
    loaded.value = true
  } catch {
    loadFailed.value = true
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

// 云端连接检测：调既有同步端点一次（同步即最真实的连通性验证），结果 toast。
const sync = async (): Promise<void> => {
  if (busy.value) return
  syncing.value = true
  try {
    await request.post('/license/sync')
    mfaAwareSuccess(t('app.settings.license.connTestDone'))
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

const stateNote = computed(() => {
  if (!isPro.value) return t('app.settings.license.stateInactive')
  return status.value.in_grace ? t('app.settings.license.stateGrace') : t('app.settings.license.stateActive')
})

// 期限类型：后端缺省（旧授权）按 annual 展示（C1：缺省 = annual）。
const termLabel = computed(() => (status.value.term_type === 'perpetual' ? t('app.settings.license.termPerpetual') : t('app.settings.license.termAnnual')))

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
.license-conn-url {
  max-width: 320px;
  margin-right: 8px;
}
.license-file-input {
  display: none;
}
</style>
