<template>
  <div class="page-stack">
    <el-alert v-if="loadError" type="error" :closable="false" show-icon class="polling-error-alert error-banner">
      <template #title>
        <div class="polling-error-title">
          <span>{{ t('app.settings.freeCerts.loadFailBanner') }}</span>
          <el-button size="default" link type="danger" @click="retryLoad">{{ t('app.settings.freeCerts.actions.retryNow') }}</el-button>
        </div>
      </template>
    </el-alert>

    <SectionCard :title="t('app.settings.freeCerts.acme.title')">
      <template #icon><el-icon><Setting /></el-icon></template>
      <!-- 英文标签最长 19 字符 → 144 档（§26-6） -->
      <!-- 页级设置卡内容栅格（§27.29.6）：1300 宽卡片按内容分两列，字段不再单列堆叠，
           说明回到控件右侧同一行（不再逐项下置 + 虚线分隔）。 -->
      <el-form label-position="left" label-width="auto" :model="global" class="settings-grid settings-grid--notes" :disabled="isReadOnly || savingGlobal">
        <el-form-item :label="t('app.settings.freeCerts.acme.email')" required>
          <el-input v-model="global.acme_email" placeholder="your@email.com" style="width: 320px;" />
          <FormNote :text="t('app.settings.freeCerts.acme.emailHint')" />
        </el-form-item>
        <el-form-item :label="t('app.settings.freeCerts.acme.expiryWarnDays')">
          <el-input-number v-model="global.cert_expiry_days" :min="1" :max="365" controls-position="right" />
          <FormNote :text="t('app.settings.freeCerts.acme.expiryWarnHint')" />
        </el-form-item>
        <el-form-item :label="t('app.settings.freeCerts.acme.renewalTime')">
          <el-input-number v-model="global.cert_renewal_days" :min="1" :max="CERT_RENEWAL_DAYS_MAX" controls-position="right" />
          <FormNote :text="t('app.settings.freeCerts.acme.renewalTimeHint', { max: CERT_RENEWAL_DAYS_MAX })" />
        </el-form-item>
        <el-form-item :label="t('app.settings.freeCerts.acme.renewalAttempts')">
          <el-input-number v-model="global.cert_renewal_attempts" :min="1" :max="10" controls-position="right" />
          <FormNote :text="t('app.settings.freeCerts.acme.renewalAttemptsHint')" />
        </el-form-item>
        <el-form-item :label="t('app.settings.freeCerts.acme.caProvider')" required>
          <el-select v-model="global.default_ca_provider_id" style="width: 320px;" :placeholder="t('app.settings.freeCerts.acme.caProviderPlaceholder')">
            <!-- 选项=启用 ∪ 当前值（已禁用项仅回显、置 disabled 不可新选——
                 原口径下存量指向已禁用 CA 时显示裸数字 id 但校验照过，自相矛盾） -->
            <el-option v-for="p in defaultCAProviderOptions" :key="p.id" :label="referencedOptionLabel(p)" :value="p.id" :disabled="!p.enabled" />
          </el-select>
          <FormNote :text="t('app.settings.freeCerts.acme.caProviderHint')" />
        </el-form-item>
          <el-form-item class="settings-save-row">
            <el-button size="default" type="primary" :loading="savingGlobal" :disabled="isReadOnly || !props.configLoaded" @click="handleSave">
              <el-icon><Check /></el-icon>
              <span class="btn-text">{{ t('app.settings.freeCerts.actions.save') }}</span>
            </el-button>
          </el-form-item>
      </el-form>
    </SectionCard>

    <SectionCard :title="t('app.settings.freeCerts.acme.caProvider')">
      <template #icon><el-icon><OfficeBuilding /></el-icon></template>
      <el-table class="ds-table" v-if="caProviders.length > 0" :data="caProviders" size="small" v-loading="loadingCAProviders">
        <el-table-column prop="name" :label="t('app.settings.freeCerts.ca.colName')" width="180" show-overflow-tooltip />
        <el-table-column prop="provider" :label="t('app.settings.freeCerts.ca.colProvider')" width="136">
          <template #default="{ row }">
            <StatusTag tone="primary">{{ caProviderBrand(row.provider) }}</StatusTag>
          </template>
        </el-table-column>
        <el-table-column prop="directory_url" label="Directory URL" min-width="320" show-overflow-tooltip />
        <el-table-column prop="max_concurrent" :label="t('app.settings.freeCerts.ca.colMaxConcurrent')" width="90" />
        <el-table-column prop="min_interval_ms" :label="t('app.settings.freeCerts.ca.colMinInterval')" width="120" />
        <el-table-column prop="enabled" :label="t('app.settings.freeCerts.ca.colStatus')" width="80">
          <template #default="{ row }">
            <StatusTag :tone="boolTone(row.enabled)">{{ row.enabled ? t('app.settings.freeCerts.ca.enabled') : t('app.settings.freeCerts.ca.disabled') }}</StatusTag>
          </template>
        </el-table-column>
        <el-table-column :label="t('app.settings.freeCerts.ca.colUpdated')" class-name="is-time" width="176">
          <template #default="{ row }">{{ formatDate(row.updated_at) || '—' }}</template>
        </el-table-column>
        <el-table-column :label="t('app.settings.freeCerts.ca.colUpdater')" width="140" show-overflow-tooltip>
          <template #default="{ row }">{{ updaterLabel(row as CAProvider) }}</template>
        </el-table-column>
        <el-table-column :label="t('app.settings.freeCerts.ca.colActions')" width="140">
          <template #default="{ row }">
            <div class="row-actions">
            <el-button link type="primary" size="small" :loading="testingCAId === row.id" :disabled="isReadOnly || isTesting" @click="testCAProvider(row as CAProvider)">{{ t('app.settings.freeCerts.ca.testBtn') }}</el-button>
            <el-button link type="primary" size="small" :disabled="isReadOnly || savingCA" @click="openCAProviderDialog(row as CAProvider)">{{ t('app.settings.freeCerts.ca.editBtn') }}</el-button>
            </div>
          </template>
        </el-table-column>
      </el-table>
      <EmptyState v-else :description="t('app.settings.freeCerts.ca.empty')" :image-size="60" />
    </SectionCard>

    <SectionCard :title="t('app.settings.freeCerts.dns.title')">
      <template #icon><el-icon><Connection /></el-icon></template>
      <template #actions>
        <el-button type="primary" size="small" :disabled="isReadOnly || savingConfig" @click="openConfigDialog()">
              <el-icon><Plus /></el-icon>
              <span class="btn-text">{{ t('app.settings.freeCerts.dns.addBtn') }}</span>
            </el-button>
      </template>
      <el-table class="ds-table" v-if="configs.length > 0" :data="configs" size="small">
        <el-table-column prop="name" :label="t('app.settings.freeCerts.ca.colName')" min-width="180" />
        <el-table-column prop="dns_provider" :label="t('app.settings.freeCerts.dns.colProvider')" width="136">
          <template #default="{ row }">
            <StatusTag tone="primary">{{ dnsProviderName(row.dns_provider) }}</StatusTag>
          </template>
        </el-table-column>
        <el-table-column prop="enabled" :label="t('app.settings.freeCerts.ca.colStatus')" width="80">
          <template #default="{ row }">
            <StatusTag :tone="boolTone(row.enabled)">{{ row.enabled ? t('app.settings.freeCerts.ca.enabled') : t('app.settings.freeCerts.ca.disabled') }}</StatusTag>
          </template>
        </el-table-column>
        <el-table-column :label="t('app.settings.freeCerts.ca.colUpdated')" class-name="is-time" width="176">
          <template #default="{ row }">{{ formatDate(row.updated_at) || '—' }}</template>
        </el-table-column>
        <el-table-column :label="t('app.settings.freeCerts.ca.colUpdater')" width="140" show-overflow-tooltip>
          <template #default="{ row }">{{ updaterLabel(row as CertConfig) }}</template>
        </el-table-column>
        <el-table-column :label="t('app.settings.freeCerts.ca.colActions')" width="180">
          <template #default="{ row }">
            <div class="row-actions">
            <el-button link type="primary" size="small" :loading="testingId === row.id" :disabled="isReadOnly || isTesting" @click="testConfig(row as CertConfig)">{{ t('app.settings.freeCerts.ca.testBtn') }}</el-button>
            <el-button link type="primary" size="small" :disabled="isReadOnly || savingConfig" @click="openConfigDialog(row as CertConfig)">{{ t('app.settings.freeCerts.ca.editBtn') }}</el-button>
            <el-button link type="danger" size="small" :loading="deletingId === row.id" :disabled="isReadOnly || deletingId !== null" @click="deleteConfig(row as CertConfig)">{{ t('app.settings.freeCerts.dns.deleteBtn') }}</el-button>
            </div>
          </template>
        </el-table-column>
      </el-table>
      <EmptyState v-else :description="t('app.settings.freeCerts.dns.empty')" :image-size="60" />
    </SectionCard>

    <SectionCard :title="t('app.settings.freeCerts.jobs.title')">
      <template #icon><el-icon><Document /></el-icon></template>
      <CertJobs />
    </SectionCard>

    <el-dialog
      v-model="dialogVisible"
      width="min(760px, 94vw)"
      :close-on-click-modal="false"
      :before-close="beforeConfigDialogClose"
      class="dns-config-dialog dlg-form"
>
      <template #header>
        <DialogHeader :icon="Connection" :title="editingId ? t('app.settings.freeCerts.dns.editTitle') : t('app.settings.freeCerts.dns.addTitle')" tone="success"
          :subtitle="t('app.settings.freeCerts.dns.formHint')" />
      </template>
      <!-- 标签宽 144 档：最长的官方字段名「AccessKey Secret」16 字符，单行不折行（§26-6） -->
      <el-form label-position="left" label-width="auto" :model="form" class="lb-form settings-grid settings-grid--notes" :disabled="savingConfig">
        <el-form-item :label="t('app.settings.freeCerts.dns.name')" required>
          <el-input v-model="form.name" :placeholder="t('app.settings.freeCerts.dns.namePlaceholder')" maxlength="100" style="width: 320px" />
        </el-form-item>
        <el-form-item :label="t('app.settings.freeCerts.dns.provider')" required>
          <el-select v-model="form.dns_provider" style="width: 320px" @change="onProviderChange">
            <el-option v-for="p in providers" :key="p.code" :label="p.name" :value="p.code" />
          </el-select>
          <FormNote block scope="field"><p>{{ t('app.settings.freeCerts.dns.providerHint') }}</p></FormNote>
        </el-form-item>
        <template v-if="selectedProvider">
          <DialogSectionHeader :title="t('app.settings.freeCerts.dns.credentials')" />
          <template v-for="field in selectedProvider.credential_fields" :key="field.name">
            <el-form-item :label="field.label" v-if="shouldShowField(field)">
              <el-select
                v-if="field.type === 'select'"
                v-model="form.dns_credentials[field.name]"
                style="width: 100%"
                @change="onCredentialFieldChange"
>
                <el-option
                  v-for="opt in field.options"
                  :key="opt"
                  :label="credentialOptionLabel(field, opt)"
                  :value="opt"
                />
              </el-select>
              <el-input
                v-else
                v-model="form.dns_credentials[field.name]"
                :type="field.type === 'password' ? 'password' : 'text'"
                :show-password="field.type === 'password'"
                :placeholder="field.placeholder || ''"
              />
              <FormNote v-if="field.description" :text="field.description" hint-layout="below" />
            </el-form-item>
          </template>
        </template>
        <DialogSectionHeader :title="t('app.settings.freeCerts.ca.colStatus')" />
        <el-form-item :label="t('app.settings.freeCerts.ca.enabled')">
          <el-switch v-model="form.enabled" />
          <FormNote :text="t('app.settings.freeCerts.dns.disableNote')" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button size="default" :disabled="savingConfig" @click="closeConfigDialog">{{ t('app.settings.freeCerts.actions.cancel') }}</el-button>
        <el-button size="default" type="primary" :loading="savingConfig" :disabled="savingConfig" @click="saveConfig">{{ t('app.settings.freeCerts.actions.save') }}</el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="caDialogVisible" width="min(760px, 94vw)" :close-on-click-modal="false" :before-close="beforeCADialogClose" class="ca-config-dialog dlg-form">
      <template #header>
        <DialogHeader :icon="Postcard" :title="t('app.settings.freeCerts.ca.editTitle')" :subtitle="t('app.settings.freeCerts.ca.editSubtitle')" tone="warning" />
      </template>
      <el-form label-position="left" label-width="auto" :model="caForm" :disabled="savingCA" class="lb-form">
        <el-form-item :label="t('app.settings.freeCerts.ca.colName')">
          <el-input v-model="caForm.name" disabled />
        </el-form-item>
        <el-form-item :label="t('app.settings.freeCerts.ca.colProvider')">
          <el-input :model-value="caProviderBrand(caForm.provider)" disabled />
        </el-form-item>
        <el-form-item label="Directory URL">
          <el-input v-model="caForm.directory_url" disabled />
          <FormNote :text="t('app.settings.freeCerts.ca.acmeUrlFixed')" hint-layout="below" />
        </el-form-item>
        <DialogSectionHeader :title="t('app.settings.freeCerts.ca.rateTitle')" />
        <el-form-item :label="t('app.settings.freeCerts.ca.colMaxConcurrent')">
          <el-input-number v-model="caForm.max_concurrent" :min="1" :max="100" controls-position="right" />
          <FormNote :text="t('app.settings.freeCerts.ca.rateConcurrentHint')" />
        </el-form-item>
        <el-form-item :label="t('app.settings.freeCerts.ca.minInterval')">
          <el-input-number v-model="caForm.min_interval_ms" :min="1" :max="60000" :step="1000" controls-position="right" />
          <FormNote :text="t('app.settings.freeCerts.ca.minIntervalHint')" />
        </el-form-item>
        <template v-if="caForm.provider === 'zerossl'">
          <DialogSectionHeader :title="t('app.settings.freeCerts.ca.eabTitle')" />
          <el-form-item label="EAB KID">
            <el-input v-model="caCreds.eab_kid" :placeholder="t('app.settings.freeCerts.ca.eabPlaceholder')" />
            <FormNote block scope="field">
  <p>{{ t('app.settings.freeCerts.ca.eabHelpPrefix') }}
              <el-link type="primary" href="https://app.zerossl.com/developer" target="_blank" rel="noopener noreferrer">ZeroSSL Developer</el-link>
              {{ t('app.settings.freeCerts.ca.eabHelpSuffix') }}</p>
</FormNote>
          </el-form-item>
          <el-form-item label="EAB HMAC Key">
            <el-input v-model="caCreds.eab_hmac_key" type="password" :placeholder="t('app.settings.freeCerts.ca.eabPlaceholder')" show-password />
          </el-form-item>
        </template>
        <DialogSectionHeader :title="t('app.settings.freeCerts.ca.colStatus')" />
        <el-form-item :label="t('app.settings.freeCerts.ca.enabled')">
          <el-switch v-model="caForm.enabled" />
          <FormNote :text="t('app.settings.freeCerts.ca.disabledNote')" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button size="default" :disabled="savingCA" @click="closeCADialog">{{ t('app.settings.freeCerts.actions.cancel') }}</el-button>
        <el-button size="default" type="primary" :loading="savingCA" :disabled="savingCA" @click="saveCAProvider">{{ t('app.settings.freeCerts.actions.save') }}</el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="dnsVerifyVisible" width="min(480px, 94vw)" class="dlg-form" :close-on-click-modal="false" @closed="onDnsVerifyClosed">
      <template #header>
        <DialogHeader :icon="Connection" :title="t('app.settings.freeCerts.dns.verifyCredentialsBtn')" :subtitle="dnsVerifySubtitle" tone="warning" />
      </template>
      <el-form label-position="left" label-width="auto" @submit.prevent="confirmDnsVerify">
        <el-form-item :label="t('app.settings.freeCerts.dns.manageDomainsBtn')" :error="dnsVerifyError">
          <el-input v-model="dnsVerifyDomain" placeholder="example.com" autofocus clearable @keyup.enter="confirmDnsVerify" />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button size="default" @click="dnsVerifyVisible = false">{{ t('app.settings.freeCerts.actions.cancel') }}</el-button>
        <el-button size="default" type="primary" @click="confirmDnsVerify">{{ dnsVerifyIsSave ? t('app.settings.freeCerts.dns.verifyAndSaveBtn') : t('app.settings.freeCerts.dns.verifyBtn') }}</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import EmptyState from '@/components/common/EmptyState.vue'
import { ref, onMounted, computed, reactive, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { request, mfaAwareSuccess } from '@/utils/api'
import FormNote from '@/components/common/FormNote.vue'
import { isConfigUnchanged } from '@/utils/saveResult'
import { useSettingsFormTracker } from '@/composables/useSettingsDraft'
import { useAuthStore } from '@/stores/auth'
import { ElMessageBox } from 'element-plus'
import { Check, Connection, Document, OfficeBuilding, Plus, Postcard, Setting } from '@element-plus/icons-vue'
import CertJobs from './CertJobs.vue'
import DialogHeader from '@/components/DialogHeader.vue'
import DialogSectionHeader from '@/components/DialogSectionHeader.vue'
import SectionCard from '@/components/common/SectionCard.vue'
import { applyCredentialFieldChange, credentialFieldVisible, credentialOptionLabel, defaultCredentialsFor, type CredentialFieldMeta } from '@/utils/dnsProviderFields'
import { dnsConfigNeedsChallenge, type DnsConfigBaseline } from '@/utils/dnsConfigChallenge'
import { selectableReferencedOptions, referencedOptionLabel, caProviderBrand } from '@/utils/caProviderOptions'
import { acmeGlobalWritePayload, CERT_RENEWAL_DAYS_MAX } from '@/utils/configValues'
import type { APIResponse } from '@/types'
import StatusTag from '@/components/common/StatusTag.vue'
import { boolTone } from '@/utils/statusTone'
import { toast } from '@/utils/feedback'
import { formatDate } from '@/utils/date'

const { t } = useI18n()

// 字段可见性/选项文案由后端元数据驱动（visible_when/option_labels），
// 不再按 dnspod 的两种认证模式在前端硬编码字段名。
type CredentialField = CredentialFieldMeta

interface DNSProvider {
  code: string
  name: string
  credential_fields: CredentialField[]
}

interface CertConfig {
  id?: number
  name: string
  dns_provider: string
  dns_credentials?: Record<string, string> | string
  enabled: boolean
  updated_at?: string | null
  updated_by?: number
  updated_by_username?: string
  updated_by_display_name?: string
}

interface CAProvider {
  id: number
  name: string
  provider: string
  directory_url: string
  credentials: string
  max_concurrent: number
  min_interval_ms: number
  enabled: boolean
  updated_at?: string | null
  updated_by?: number
  updated_by_username?: string
  updated_by_display_name?: string
}

// 更新者列：后端已解析显示名/用户名；内置预置与历史行（updated_by=0）显示“系统”。
const updaterLabel = (row: CAProvider | CertConfig): string =>
  row.updated_by_display_name || row.updated_by_username || t('app.settings.freeCerts.ca.updaterSystem')

interface CAProviderCredentials {
  eab_kid: string
  eab_hmac_key: string
}

interface GlobalCertificateConfig {
  acme_email: string
  cert_expiry_days: number
  cert_renewal_days: number
  cert_renewal_attempts: number
  default_ca_provider_id: number
}

interface ConfigPreviewResponse {
  data?: {
    changed: boolean
    section: string
    changes: string[]
  }
}

const authStore = useAuthStore()
const isReadOnly = computed(() => authStore.readOnlyReason !== null)

const global = defineModel<GlobalCertificateConfig>('global', { required: true })
// 父级 /config 加载完成前禁止保存——表单此刻仍是默认值，补填
// 邮箱后保存会把 30/30/5/dnspod 等默认续签参数静默覆盖已定制值。
// 与 BasicSettings/CaddyGlobalSettings 同一 configLoaded 契约。
const props = defineProps<{
  configLoaded: boolean
  /** 父级在保存成功后回填 /config；必须 await 完成再解冻表单。 */
  onSave: () => void | Promise<void>
  /** 父级每成功回填一次本卡字段即自增：用于刷新「已保存」基线快照。 */
  revision?: number
}>()

// 两个独立表单的保存态：原共用一个 saving——任一保存
// 期间另一表单的按钮/弹框被连带禁用。CA 提供商历来独立（savingCA）。
const savingGlobal = ref(false)
const savingConfig = ref(false)
const configs = ref<CertConfig[]>([])
const providers = ref<DNSProvider[]>([])
/** DNS 提供商显示名：取能力接口返回的 name（DNSPod / 阿里云 / Cloudflare…），未加载到时回落代码。 */
const dnsProviderName = (code: string): string => providers.value.find((p) => p.code === code)?.name ?? code

// 证书配置/DNS 提供商/CA 提供商加载失败显性化（原仅 console，
// 空列表与真实无数据不可区分）——聚合为单条横幅 + 重试。
const configsError = ref(false)
const providersError = ref(false)
const caProvidersError = ref(false)
const loadError = computed(() => configsError.value || providersError.value || caProvidersError.value)
const dialogVisible = ref(false)
const editingId = ref<number | null>(null)
// 存量遗留配置的凭据列为空（NULL/''，导入保留的「尚未配置」形态）。
// 这类配置在用户未编辑任何凭证字段时，保存载荷省略 dns_credentials——否则
// 后端会把表单形态的空对象当作新提交的凭证校验，改名/禁用被旧空值阻断。
const legacyEmptyCredentials = ref(false)
// 打开弹框时的库内快照：保存前的真实 DNS 挑战只对「需要重新验证」的变更执行
// （新建/提供商变更/凭证变更/禁用→启用）。仅改名或仅禁用不得再向 DNS 账户写
// 临时记录——凭证已失效时那一步会变成永远保存不了的死路。
const configBaseline = ref<DnsConfigBaseline | null>(null)
const testingId = ref<number | null>(null)
const deletingId = ref<number | null>(null)
const form = ref<{
  name: string
  dns_provider: string
  dns_credentials: Record<string, string>
  enabled: boolean
}>({
  name: '',
  dns_provider: 'dnspod',
  dns_credentials: {},
  enabled: true,
})

const caProviders = ref<CAProvider[]>([])
const loadingCAProviders = ref(false)
const testingCAId = ref<number | null>(null)
const isTesting = computed(() => testingId.value !== null || testingCAId.value !== null)
const caDialogVisible = ref(false)
const savingCA = ref(false)
const editingCAProvider = ref<CAProvider | null>(null)
// 表单副本不再携带 credentials——凭证经 caCreds（EAB 键对）单独编辑，
// 保存载荷按 provider 计算；原 `credentials: '{}'` 全文件零读取，误导读者以为
// 表单凭证来源。（CAProvider.credentials 仍用于列表行解析，保留。）
// id 同属死字段（Object.assign 不含、保存走 editingCAProvider.id）——一并剔除。
const caForm = reactive<Omit<CAProvider, 'credentials' | 'id'>>({
  name: '',
  provider: 'zerossl',
  directory_url: '',
  max_concurrent: 1,
  min_interval_ms: 10000,
  enabled: true,
})
const caCreds = reactive<CAProviderCredentials>({
  eab_kid: '',
  eab_hmac_key: '',
})

const defaultCAProviderOptions = computed(() => selectableReferencedOptions(caProviders.value, global.value.default_ca_provider_id))

const selectedProvider = computed(() => providers.value.find(p => p.code === form.value.dns_provider))

// 可见性完全由后端元数据（visible_when）决定——新增 provider 的字段
// 不会被隐藏，也不再依赖 dnspod 的字段名。
const shouldShowField = (field: CredentialField) => credentialFieldVisible(field, form.value.dns_credentials)

const onProviderChange = () => {
  form.value.dns_credentials = defaultCredentialsFor(selectedProvider.value?.credential_fields ?? [])
}

// 选择类字段变更后只清理被 visible_when 隐藏的键（不同模式的字段集互斥，隐藏值
// 保留会以不可见字段的形式随保存载荷提交），其它 select 与文本字段的值保留。
const onCredentialFieldChange = () => {
  form.value.dns_credentials = applyCredentialFieldChange(
    selectedProvider.value?.credential_fields ?? [],
    form.value.dns_credentials,
  )
}

const fetchConfigs = async () => {
  try {
    const res = await request.get<APIResponse<CertConfig[]>>('/certificate-configs')
    configs.value = res.data || []
    configsError.value = false
  } catch (error) {
    console.error('Failed to fetch cert configs:', error)
    configsError.value = true
  }
}

const fetchProviders = async () => {
  try {
    const res = await request.get<APIResponse<DNSProvider[]>>('/dns-providers')
    providers.value = res.data || []
    providersError.value = false
  } catch (error) {
    console.error('Failed to fetch DNS providers:', error)
    providersError.value = true
  }
}

const parseCACredentials = (raw: string): CAProviderCredentials => {
  if (!raw) return { eab_kid: '', eab_hmac_key: '' }
  try {
    const parsed = JSON.parse(raw)
    return {
      eab_kid: parsed.eab_kid || '',
      eab_hmac_key: parsed.eab_hmac_key || '',
    }
  } catch {
    return { eab_kid: '', eab_hmac_key: '' }
  }
}

const stringifyCACredentials = (creds: CAProviderCredentials): string => {
  return JSON.stringify({
    eab_kid: creds.eab_kid,
    eab_hmac_key: creds.eab_hmac_key,
  })
}

const fetchCAProviders = async () => {
  loadingCAProviders.value = true
  try {
    const res = await request.get<APIResponse<CAProvider[]>>('/ca-providers')
    caProviders.value = res.data || []
    caProvidersError.value = false
  } catch (caught: unknown) {
    // Error toast is already shown by the global axios interceptor.
    console.error('Failed to fetch CA providers:', caught)
    caProvidersError.value = true
  } finally {
    loadingCAProviders.value = false
  }
}

// 重试所有失败来源（成功来源重复拉取无副作用）
const retryLoad = (): void => {
  if (configsError.value) void fetchConfigs()
  if (providersError.value) void fetchProviders()
  if (caProvidersError.value) void fetchCAProviders()
}

const openCAProviderDialog = (p: CAProvider) => {
  if (isReadOnly.value || savingCA.value) return
  editingCAProvider.value = p
  Object.assign(caForm, {
    name: p.name,
    provider: p.provider,
    directory_url: p.directory_url,
    enabled: p.enabled,
    max_concurrent: p.max_concurrent,
    min_interval_ms: p.min_interval_ms,
  })
  const parsed = parseCACredentials(typeof p.credentials === 'string' ? p.credentials : JSON.stringify(p.credentials || {}))
  caCreds.eab_kid = parsed.eab_kid
  caCreds.eab_hmac_key = parsed.eab_hmac_key
  caDialogVisible.value = true
}

const beforeCADialogClose = (done: () => void): void => {
  if (!savingCA.value) done()
}

const closeCADialog = (): void => {
  if (!savingCA.value) caDialogVisible.value = false
}

// CA 提供商凭证能力（后端 caproviders.go 的两种 provider）：letsencrypt
// 不接受凭证（非空即 400）、zerossl 用 EAB。新增/导入出未知 provider 时
// 返回 null 由保存侧报错，绝不静默写 '{}' 清空凭证。
const caProviderCredentialsPayload = (provider: string): string | null => {
  if (provider === 'zerossl') return stringifyCACredentials(caCreds)
  if (provider === 'letsencrypt') return '{}'
  return null
}

const saveCAProvider = async () => {
  // 写动作函数级守卫（弹框打开期间角色/节点模式可能变化）
  if (isReadOnly.value || savingCA.value) return
  const credentials = caProviderCredentialsPayload(caForm.provider)
  if (credentials === null) {
    toast.error(t('app.settings.freeCerts.ca.unknownProvider', { provider: caForm.provider }))
    return
  }

  try {
    await ElMessageBox.confirm(t('app.settings.freeCerts.ca.saveConfirm', { name: caForm.name }), t('app.settings.freeCerts.actions.confirmSave'), {
      type: 'warning', confirmButtonText: t('app.settings.freeCerts.actions.confirmSave'), cancelButtonText: t('app.settings.freeCerts.actions.cancel'),
    })
  } catch { return }
  savingCA.value = true
  try {
    const payload: Partial<CAProvider> & { credentials: string } = {
      name: caForm.name,
      provider: caForm.provider,
      directory_url: caForm.directory_url.trim(),
      enabled: caForm.enabled,
      max_concurrent: caForm.max_concurrent,
      min_interval_ms: caForm.min_interval_ms,
      credentials,
    }
    const provider = editingCAProvider.value
    if (!provider) return
    await request.put(`/ca-providers/${provider.id}`, payload)
    mfaAwareSuccess(t('app.settings.freeCerts.ca.updated'))
    caDialogVisible.value = false
    fetchCAProviders()
  } catch (caught: unknown) {
    // Error toast is already shown by the global axios interceptor.
    console.error('Failed to save CA provider:', caught)
  } finally {
    savingCA.value = false
  }
}

const testCAProvider = async (p: CAProvider) => {
  // 测试会真实申请 EAB（写 ca_providers.credentials），属写操作；先明确确认再发起。
  if (isReadOnly.value || isTesting.value) return
  const eabNote = p.provider === 'zerossl' ? t('app.settings.freeCerts.ca.eabNote') : ''
  try {
    await ElMessageBox.confirm(t('app.settings.freeCerts.ca.testConfirm', { name: p.name, note: eabNote }), t('app.settings.freeCerts.ca.testTitle'), {
      type: 'warning', confirmButtonText: t('app.settings.freeCerts.ca.testStartBtn'), cancelButtonText: t('app.settings.freeCerts.actions.cancel'),
    })
  } catch { return }
  testingCAId.value = p.id
  try {
    const res = await request.post<APIResponse>(`/ca-providers/${p.id}/test`)
    mfaAwareSuccess(res.message || t('app.settings.freeCerts.ca.testPassed'))
    // 测试可能写入测试前不存在的 ZeroSSL EAB：列表必须刷新，否则随后用陈旧
    // 表单保存会把刚申请到的 EAB 覆盖回空值（后端凭证列虽已按语义比较跳过
    // 未变更的写入，这里仍以最新凭证为编辑基线）。
    await fetchCAProviders()
  } catch (error: unknown) {
    // Error toast is already shown by the global axios interceptor.
    console.error('Failed to test CA provider:', error)
  } finally {
    testingCAId.value = null
  }
}

const openConfigDialog = (config?: CertConfig) => {
  if (isReadOnly.value || savingConfig.value) return
  // 依赖未就绪不得进表单：/dns-providers 失败或为空时凭证字段无法派生，
  // 用户填完点保存只会拿到 400（等同让用户白填一屏）。
  if (providersError.value || providers.value.length === 0) {
    toast.warning(providersError.value
      ? t('app.settings.freeCerts.dns.listLoadFail')
      : t('app.settings.freeCerts.dns.noneAvailable'))
    return
  }
  if (config) {
    editingId.value = config.id || null
    const rawCreds = config.dns_credentials || {}
    let parsedCreds: Record<string, string> = {}
    if (typeof rawCreds === 'string') {
      try {
        parsedCreds = JSON.parse(rawCreds) || {}
      } catch {
        parsedCreds = {}
      }
    } else {
      parsedCreds = { ...rawCreds }
    }
    // 库值原样回填，不按 provider 名或凭证形态推断认证方式：「原始凭证 → 规范
    // 凭证」的唯一实现是后端 dnsprovider.CanonicalCredentials（保存前验证与签发
    // 链共用），缺失 auth_mode 的存量形态由它归一；前端复刻该推断会给新增
    // provider 注入无关键并随保存原样落库。
    // 遗留空凭据（NULL/''）：保存时省略凭证，交由后端按「未提交」处理。
    legacyEmptyCredentials.value = Object.keys(parsedCreds).length === 0
    // 回填后与写路径同跑一次隐藏键清理：历史切换过认证方式的配置可能同时留有
    // 两套互斥凭证，隐藏的一半否则会以不可见字段随保存原样落库并随备份传播。
    // 仅当全部 select 字段都有值时清理——缺 auth_mode 的存量凭证由后端
    // CanonicalCredentials 归一，前端无法判断归属，按空值清理会误删另一套凭证。
    const providerFields = providers.value.find((p) => p.code === config.dns_provider)?.credential_fields ?? []
    const selects = providerFields.filter((f) => f.type === 'select' && (f.options?.length ?? 0) > 0)
    const canPruneHidden = selects.length > 0 && selects.every((f) => (parsedCreds[f.name] ?? '') !== '')
    // 表单初值与挑战基线必须同源：基线用未裁剪的库值、表单用裁剪后的凭证时，
    // 只要库里存在被当前元数据判为隐藏的键（导入/带外写/旧版本遗留，或后端
    // 未来调整 visible_when），键集必然不同 → 仅改名/仅停用也被判「凭证变更」
    // 而强制真实 DNS 挑战。
    const initialCredentials = canPruneHidden ? applyCredentialFieldChange(providerFields, parsedCreds) : { ...parsedCreds }
    form.value = {
      name: config.name,
      dns_provider: config.dns_provider,
      dns_credentials: initialCredentials,
      enabled: config.enabled,
    }
    // 挑战判定基线＝打开弹框时的库值（凭证快照按与表单同一份归一结果取拷贝，
    // 未填过即 null）——与保存时的表单自比会恒等，改名/禁用就再也判不出
    // 「无需验证」；直接快照原样库值则会把不可见的隐藏键算进差异。
    configBaseline.value = {
      dnsProvider: config.dns_provider,
      dnsCredentials: legacyEmptyCredentials.value ? null : { ...initialCredentials },
      enabled: config.enabled,
    }
  } else {
    editingId.value = null
    legacyEmptyCredentials.value = false
    configBaseline.value = null
    // 新建默认选腾讯云（dnspod 族）：providers 按 Code 排序后 aliyun 会排
    // 首位，不能再用首位兜底；找不到首选时才回落注册表第一项。
    const defaultCode = providers.value.find(p => p.code === 'dnspod')?.code || providers.value[0]?.code || 'dnspod'
    const defaultFields = providers.value.find(p => p.code === defaultCode)?.credential_fields ?? []
    form.value = {
      name: '',
      dns_provider: defaultCode,
      // 默认凭证由 provider 的 select 字段首个选项派生（不再写死 auth_mode）
      dns_credentials: defaultCredentialsFor(defaultFields),
      enabled: true,
    }
  }
  dialogVisible.value = true
}

const beforeConfigDialogClose = (done: () => void): void => {
  if (!savingConfig.value) done()
}

const closeConfigDialog = (): void => {
  if (!savingConfig.value) dialogVisible.value = false
}

const saveConfig = async () => {
  // 写动作函数级守卫
  if (isReadOnly.value || savingConfig.value) return
  const targetId = editingId.value
  // 遗留空凭据且用户未填任何凭证值 → 视为「未提交凭证」：载荷省略该字段，
  // 保存前测试也无需执行（没有凭证可测）。后端对省略形态按非凭证更新放行。
  const credentialsUnsubmitted = legacyEmptyCredentials.value
    && !Object.values(form.value.dns_credentials).some(value => String(value ?? '').trim() !== '')
  const payload: {
    name: string
    dns_provider: string
    enabled: boolean
    dns_credentials?: Record<string, string>
  } = {
    name: form.value.name,
    dns_provider: form.value.dns_provider,
    enabled: form.value.enabled,
  }
  if (!credentialsUnsubmitted) {
    payload.dns_credentials = { ...form.value.dns_credentials }
  }
  if (!payload.name || !payload.dns_provider) {
    toast.warning(t('app.settings.freeCerts.dns.nameAndProviderRequired'))
    return
  }
  try {
    await ElMessageBox.confirm(t('app.settings.freeCerts.dns.saveConfirm', { action: targetId ? t('app.settings.freeCerts.dns.updateBtn') : t('app.settings.freeCerts.dns.createBtn'), name: payload.name }), t('app.settings.freeCerts.actions.confirmSave'), {
      type: 'warning', confirmButtonText: t('app.settings.freeCerts.actions.confirmSave'), cancelButtonText: t('app.settings.freeCerts.actions.cancel'),
    })
  } catch { return }
  savingConfig.value = true

  // 真实 DNS 挑战只在凭证需要重新验证时执行：新建、提供商变更、凭证变更、
  // 禁用→启用。仅改名/仅禁用/未触碰敏感项直接保存——编辑既有配置的降级操作
  // 不该要求用户再提供一个可管理的域名。
  const needsChallenge = dnsConfigNeedsChallenge(configBaseline.value, {
    dnsProvider: form.value.dns_provider,
    dnsCredentials: form.value.dns_credentials,
    enabled: form.value.enabled,
  })
  if (needsChallenge) {
    const domain = await promptTestDomain(true)
    if (domain === null) {
      savingConfig.value = false
      return
    }

    try {
      // 编辑保存前测试：表单凭证含全掩码 ***（非 admin GET 回显、用户未改）时仍测
      // DB 存量（:id/test）；用户实际改过凭证（无 ***）则内联新凭证走无 id 的 /test
      // 当前面板恒 admin JWT（GET 回显明文）且只读用户打不开本弹框，
      // 掩码回传分支在 UI 内不可达——保留作为非 UI 客户端（API Key/只读通道拿到
      // 掩码值直接回传）的防御路径；该分支只验证库中原值，不验证表单改动。
      const hasMaskedCred = Object.values(payload.dns_credentials ?? {}).some(v => v === '***')
      const url = targetId && hasMaskedCred
        ? `/certificate-configs/${targetId}/test`
        : '/certificate-configs/test'
      await request.post(url, { ...payload, domain })
    } catch (caught: unknown) {
      // Error toast is already shown by the global axios interceptor.
      console.error('Failed to verify DNS credentials:', caught)
      savingConfig.value = false
      return
    }
  }

  try {
    if (targetId) {
      await request.put(`/certificate-configs/${targetId}`, payload)
      mfaAwareSuccess(t('app.settings.freeCerts.dns.updated'))
    } else {
      await request.post('/certificate-configs', payload)
      mfaAwareSuccess(t('app.settings.freeCerts.dns.created'))
    }
    dialogVisible.value = false
    fetchConfigs()
  } catch (caught: unknown) {
    // Error toast is already shown by the global axios interceptor.
    console.error('Failed to save cert config:', caught)
  } finally {
    savingConfig.value = false
  }
}

const deleteConfig = async (config: CertConfig) => {
  // savingConfig 在途时不得删除（保存 = test → PUT 两步，删除会让第二步
  // 打向已不存在的 id）；deletingId 防重入照旧。
  if (isReadOnly.value || savingConfig.value || deletingId.value !== null) return
  const configId = config.id
  if (configId === undefined) return
  // 确认框弹出前即占位（与 useTrustAssociation/SecurityBlockPages 同款范式）：
  // 双击不再叠两个确认框→两次 DELETE（第二次 404 误报失败）。取消/失败/完成
  // 都在 finally 复位，按钮不会永久灰死。
  deletingId.value = configId
  try {
    try {
      await ElMessageBox.confirm(t('app.settings.freeCerts.dns.deleteConfirm', { name: config.name }), t('app.settings.freeCerts.dns.deleteConfirmTitle'), { type: 'warning' })
    } catch (error: unknown) {
      if (error === 'cancel' || error === 'close') return
      console.error('Failed to confirm cert config deletion:', error)
      return
    }
    await request.delete(`/certificate-configs/${configId}`)
    mfaAwareSuccess(t('app.settings.freeCerts.dns.deleted'))
    fetchConfigs()
  } catch (error: unknown) {
    console.error('Failed to delete cert config:', error)
  } finally {
    if (deletingId.value === configId) deletingId.value = null
  }
}

const dnsVerifyVisible = ref(false)
const dnsVerifyDomain = ref('')
const dnsVerifyError = ref('')
const dnsVerifyIsSave = ref(false)
// 与后端签发门同口径（internal/services/certissuer.go isValidACMEIssuanceDomain：
// ≥2 个 LDH 标签、标签不以连字符开头/结尾、后端归一化时已 lower+trim）。旧正则
// 要求末标签纯字母，punycode 顶级域（如 example.xn--fiqs8s）在 DNS 挑战弹框
// 未发请求前就被误报格式错误——后端实际接受。
const isValidIssuanceDomainShape = (domain: string): boolean => {
  const labels = domain.split('.')
  if (labels.length < 2) return false
  return labels.every((label) => /^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?$/.test(label))
}

let dnsVerifyResolver: ((domain: string | null) => void) | null = null

const dnsVerifySubtitle = computed(() => form.value.dns_provider === 'cloudflare'
  ? t('app.settings.freeCerts.dns.cloudflareVerifyHelp')
  : dnsVerifyIsSave.value
    ? t('app.settings.freeCerts.dns.verifyDnsHelp')
    : t('app.settings.freeCerts.dns.manageDomainsHelp'))

const resolveDnsVerify = (domain: string | null): void => {
  const resolve = dnsVerifyResolver
  dnsVerifyResolver = null
  resolve?.(domain)
}

const onDnsVerifyClosed = (): void => resolveDnsVerify(null)

const confirmDnsVerify = (): void => {
  const domain = dnsVerifyDomain.value.trim()
  if (!domain) {
    // Cloudflare 验证只走 VerifyToken，不依赖测试域名；用空串区别于取消的 null
    if (form.value.dns_provider === 'cloudflare') {
      dnsVerifyError.value = ''
      dnsVerifyVisible.value = false
      resolveDnsVerify('')
      return
    }
    dnsVerifyError.value = t('app.settings.freeCerts.dns.domainPlaceholder')
    return
  }
  if (!isValidIssuanceDomainShape(domain)) {
    dnsVerifyError.value = t('app.settings.freeCerts.dns.domainInvalid')
    return
  }
  dnsVerifyError.value = ''
  dnsVerifyVisible.value = false
  resolveDnsVerify(domain)
}

const promptTestDomain = (isSave = false): Promise<string | null> => new Promise((resolve) => {
  resolveDnsVerify(null)
  dnsVerifyIsSave.value = isSave
  dnsVerifyDomain.value = ''
  dnsVerifyError.value = ''
  dnsVerifyResolver = resolve
  dnsVerifyVisible.value = true
})

const testConfig = async (config: CertConfig) => {
  // 测试会真实 Present+CleanUp DNS TXT（后端已移出只读豁免），属写操作
  if (isReadOnly.value || isTesting.value || !config.id) return
  testingId.value = config.id
  try {
    const domain = await promptTestDomain(false)
    if (domain === null) return
    const res = await request.post(`/certificate-configs/${config.id}/test`, { domain })
    mfaAwareSuccess(res.message || t('app.settings.freeCerts.dns.credentialsValid'))
  } catch (caught: unknown) {
    // Error toast is already shown by the global axios interceptor.
    console.error('Failed to test cert config:', caught)
  } finally {
    testingId.value = null
  }
}

const handleSave = async () => {
  if (!props.configLoaded) {
    toast.warning(t('app.settings.freeCerts.messages.configNotLoaded'))
    return
  }
  if (isReadOnly.value) return
  if (savingGlobal.value) return
  if (!global.value.acme_email || !global.value.acme_email.trim()) {
    toast.warning(t('app.settings.freeCerts.messages.acmeEmailRequired'))
    return
  }
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(global.value.acme_email.trim())) {
    toast.warning(t('app.settings.freeCerts.messages.acmeEmailInvalid'))
    return
  }
  if (!global.value.default_ca_provider_id) {
    toast.warning(t('app.settings.freeCerts.acme.caProviderPlaceholder'))
    return
  }
  // CA 提供商列表未就绪时不能把「加载失败/加载中」误报成「不存在」：前者
  // 下拉本就没有选项，用户「重新选择」无从下手，且整卡保存被无故阻断。
  // 前置门按「加载态 → 失败态 → 真不存在」排序。
  if (loadingCAProviders.value) {
    toast.warning(t('app.settings.freeCerts.messages.caListLoading'))
    return
  }
  if (caProvidersError.value) {
    toast.warning(t('app.settings.freeCerts.messages.caListLoadFail'))
    return
  }
  // 默认 CA 被禁用/删除后，整卡任何保存都会被写侧门拒绝（英文 400）——
  // 前置为可定位的中文提示，避免只改其它字段也无法保存。
  const defaultCA = caProviders.value.find((p) => p.id === global.value.default_ca_provider_id)
  if (!defaultCA) {
    toast.warning(t('app.settings.freeCerts.messages.defaultCaMissing'))
    return
  }
  if (!defaultCA.enabled) {
    toast.warning(t('app.settings.freeCerts.messages.defaultCaDisabled'))
    return
  }
  savingGlobal.value = true
  try {
    const payload = acmeGlobalWritePayload({
      email: global.value.acme_email,
      expiryDays: global.value.cert_expiry_days,
      renewalDays: global.value.cert_renewal_days,
      renewalAttempts: global.value.cert_renewal_attempts,
      defaultCAProviderId: global.value.default_ca_provider_id,
    })
    const preview = await request.post<ConfigPreviewResponse>('/config/preview', payload)
    if (preview.data?.changed) {
      const changes = preview.data.changes.length > 0 ? preview.data.changes.join('；') : t('app.settings.freeCerts.messages.configChanged')
      await ElMessageBox.confirm(changes, t('app.settings.freeCerts.messages.confirmSaveSection', { section: preview.data.section || t('app.settings.freeCerts.messages.acmeSettingsTitle') }), {
        confirmButtonText: t('app.settings.freeCerts.actions.confirm'),
        cancelButtonText: t('app.settings.freeCerts.actions.cancel'),
        type: 'warning',
      })
    }
    const saveResp = await request.put('/config', payload)
    // 无变化判定走语言无关 messageKey（caddy.configUnchanged）：原 zh 字面量 includes 在 en
    // 下恒失配 → 无变化被谎报为「保存成功」。
    if (isConfigUnchanged(saveResp as unknown as { message?: string; messageKey?: string })) {
      toast.info((saveResp as unknown as { message?: string }).message || t('app.settings.freeCerts.messages.noChanges'))
    } else {
      mfaAwareSuccess(t('app.settings.freeCerts.messages.saved'))
    }
    // 等待父级回填后再由 finally 解冻，避免迟到的 /config 覆盖在途编辑；
    // onSave 为必填回调（Settings.vue 三卡统一接线）。
    await props.onSave()
  } catch (error) {
    if (error !== 'cancel' && error !== 'close') {
      console.error('Failed to save certificate settings:', error)
    }
  } finally {
    savingGlobal.value = false
  }
}

// —— 未保存改动判定（离开设置页的确认与 beforeunload 守卫共读）——
// 表单键全部直绑父级共享 global；基线=最近一次服务端确认值，由父级回填版本
// （revision）驱动刷新：重挂载时 initSaved 只在无基线时初始化，不会把未保存
// 编辑当成已保存基线。
const CERT_FORM_KEYS = [
  'acme_email',
  'cert_expiry_days',
  'cert_renewal_days',
  'cert_renewal_attempts',
  'default_ca_provider_id',
] as const satisfies readonly (keyof GlobalCertificateConfig)[]
const formTracker = useSettingsFormTracker('certificates')
const formSnapshot = (): string => JSON.stringify(CERT_FORM_KEYS.map((key) => global.value[key]))
const dirty = computed(() => formTracker.isDirty(formSnapshot()))
watch(dirty, (value) => formTracker.setDirty(value), { immediate: true })
watch(() => props.revision, () => formTracker.markSaved(formSnapshot()))

onMounted(() => {
  if (props.configLoaded) formTracker.initSaved(formSnapshot())
  fetchConfigs()
  fetchProviders()
  fetchCAProviders()
})
</script>

<style scoped>
.lb-form :deep(.el-form-item) { margin-bottom: 16px; }
.btn-text { margin-left: 4px; }
</style>
