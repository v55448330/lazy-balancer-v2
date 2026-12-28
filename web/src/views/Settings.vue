<template>
  <!-- API 接入页自带 .page 根与 PageHeader：此处直接渲染，禁止再包一层 .page
       （双层 .page 会叠两份 gap/max-width，页头与其它一级页间距不一致；§27.28 DS-P-8）。 -->
  <APIKeys v-if="activeTab === 'apikeys'" />

  <div class="page" v-else>
    <PageHeader :title="pageTitle" :desc="pageDesc">
      <template #icon><el-icon><Setting /></el-icon></template>
    </PageHeader>

    <!-- 首屏 /config 失败显性化 + 重试——原仅 console，保存门永久禁用
         只能整页刷新 -->
    <el-alert v-if="configBannerVisible" type="error" :closable="false" show-icon class="error-banner">
      <template #title>
        {{ t('app.settings.page.configLoadFailBanner') }}<el-button size="default" link type="danger" @click="fetchSettings">{{ t('app.settings.page.retry') }}</el-button>
      </template>
    </el-alert>

    <div v-if="activeTab === 'tasks'" class="task-monitor-wrap">
      <TaskMonitor />
    </div>

    <div v-if="activeTab === 'basic'" class="basic-settings-grid">
      <BasicSettings
        v-model:settings="settings"
        :config-loaded="configLoaded"
        :on-save="handleSaveBasic"
        :saved-threat-screen-mode="savedThreatScreenMode"
        :saved-threat-traffic-sample-n="savedThreatTrafficSampleN"
        :revision="basicRevision"
      >
        <template #caddy>
          <CaddyGlobalSettings
            class="basic-settings-caddy-card"
            v-model:settings="settings"
            :config-loaded="configLoaded"
            :on-save="handleSaveCaddy"
            :revision="caddyRevision"
          />
        </template>
      </BasicSettings>
      <SectionCard class="panel-tls-basic-card" :title="t('app.settings.basic.tls.cardTitle')">
        <template #icon><el-icon><Lock /></el-icon></template>
        <template #actions>
          <el-button type="primary" size="default" :disabled="!configLoaded" @click="savePanelTls">{{ t('app.settings.caddy.actions.save') }}</el-button>
        </template>
        <el-form label-position="left" label-width="auto" class="panel-tls-basic-form">
          <PanelTlsSettings ref="panelTlsRef" />
        </el-form>
      </SectionCard>
    </div>
    <ClusterSettings
      v-else-if="activeTab === 'cluster'"
    />
    <FreeCertificates
      v-else-if="activeTab === 'certificates'"
      v-model:global="global"
      :config-loaded="configLoaded"
      :on-save="handleSaveCertificates"
      :revision="certRevision"
    />
  </div>
</template>

<script setup lang="ts">
import { ref, onMounted, onUnmounted, computed, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { hasDirtySettingsForm, registerSettingsModelRevert, resetSettingsDraft, syncSettingsDraftIdentity } from '@/composables/useSettingsDraft'
import { request } from '@/utils/api'
import { normalizeTrafficSampleN } from '@/utils/threatFlowRules'
import { displaySecurityEventsRetentionDays, displaySecurityEventsRowCap, displayThreatScreenMode } from '@/utils/configValues'
import { settingsTabConsumesConfig, settingsTabDesc, settingsTabOfPage, settingsTabTitle, type SettingsTabId } from '@/utils/settingsPages'
import { useAuthStore } from '@/stores/auth'
import { Setting, Lock } from '@element-plus/icons-vue'
import SectionCard from '@/components/common/SectionCard.vue'
import PanelTlsSettings from '@/components/security/PanelTlsSettings.vue'
import BasicSettings from './settings/BasicSettings.vue'
import CaddyGlobalSettings from './settings/CaddyGlobalSettings.vue'
import ClusterSettings from './settings/ClusterSettings.vue'
import FreeCertificates from './settings/FreeCertificates.vue'
import APIKeys from '@/views/Keys.vue'
import TaskMonitor from './settings/TaskMonitor.vue'

const { t } = useI18n()

const authStore = useAuthStore()

// 初值即按当前页键派生（setup 期 authStore 已就绪）——原恒 'basic' 等
// onMounted 才纠正，从侧栏进 cluster/certificates/tasks/apikeys 时首帧错挂
// BasicSettings+CaddyGlobalSettings（闪烁 + 发出 /system/info、/config、
// /admin-tls、/security/ip-lists 等请求后随即卸载）。
const activeTab = ref<SettingsTabId>(settingsTabOfPage(authStore.currentPage) ?? 'basic')

// 面板 HTTPS 是平台运行配置，独立于场景开关在系统设置里显式保存。
const panelTlsRef = ref<InstanceType<typeof PanelTlsSettings> | null>(null)
const savePanelTls = async (): Promise<void> => {
  await panelTlsRef.value?.saveIfDirty()
}

// /config 契约单一事实源迁至 types/index.ts（GlobalConfigData）——
// 两块设置卡各持互斥子集，这里按卡片分组做派生别名，不再复制字段清单。
import type { GlobalConfigData } from '@/types'
import PageHeader from '@/components/common/PageHeader.vue'

type CertificateConfig = Pick<GlobalConfigData,
  | 'acme_email'
  | 'cert_expiry_days'
  | 'cert_renewal_days'
  | 'cert_renewal_attempts'
  | 'default_ca_provider_id'
>
// 设置页不渲染/不上送 audit_log_size_mb（安全事件审计文件是 IPC 兜底缓存，
// 轮转阈值用库默认值，页面不再暴露该项）——从共享模型类型里排除，避免为
// 一个不渲染的字段维护默认值与回填。受信代理五键与 Server Tokens 键同理：
// 管理已并入安全场景，页面不渲染、不回填、不上送。
type SettingsConfig = Omit<GlobalConfigData, keyof CertificateConfig | 'audit_log_size_mb' | 'server_tokens_hidden' | 'trusted_proxy_enabled' | 'trusted_proxy_ranges' | 'trusted_proxy_range_refs' | 'trusted_proxy_headers' | 'trusted_proxy_strict'>

const settings = ref<SettingsConfig>({
  log_level: 'info',
  caddy_log_level: 'info',
  caddy_log_size_mb: 100,
  request_body_max_size_mb: 0,
  http_read_timeout: 60,
  http_write_timeout: 60,
  http_idle_timeout: 120,
  upstream_keepalive_timeout: 0,
  proxy_dial_timeout: 0,
  proxy_response_header_timeout: 0,
  proxy_read_timeout: 0,
  proxy_write_timeout: 0,
  proxy_stream_timeout: 0,
  proxy_flush_interval: 0,
  proxy_stream_close_delay: 0,
  task_log_size_mb: 10,
  runtime_log_size_mb: 100,
  access_log_json: false,
  access_log_format: '',
  server_map_lat: 0,
  server_map_lon: 0,
  threat_screen_mode: 'map',
  security_events_retention_days: 90,
  threat_traffic_sample_n: -1,
  security_events_row_cap: 1_000_000,
  audit_retention_months: 3,
  notification_delivery_retention_days: 30,
  jwt_expire_minutes: 20,
  timezone: 'Asia/Shanghai',
  mfa_write_guard: false,
  mfa_lockout_enabled: false,
})

const global = ref<CertificateConfig>({
  acme_email: '',
  cert_expiry_days: 30,
  cert_renewal_days: 30,
  cert_renewal_attempts: 5,
  default_ca_provider_id: 0,
})

// 标题/描述/页键映射单源见 utils/settingsPages（AppLayout 面包屑共用同一份）
const pageTitle = computed(() => settingsTabTitle(activeTab.value))
const pageDesc = computed(() => settingsTabDesc(activeTab.value))
// 服务端最近一次确认的大屏展示字段：基础卡据此判断用户是否真的编辑过，
// 并在切页重挂后仍能识别未保存编辑（本地 ref 会随卸载丢失）。
const savedThreatScreenMode = ref<'map' | 'globe'>('map')
const savedThreatTrafficSampleN = ref(-1)

type ConfigSection = 'basic' | 'caddy' | 'cert'
// 三张设置卡各持独立请求序号：快速连续保存两张卡时，前一张卡保存后的 /config
// 回填不得被后一张卡的新序号作废——共享序号会让前卡的修订号不自增、「已保存」
// 基线停在保存前（脏态指示灯说谎，直到下一次成功回填才自愈）。整页回填
//（首屏 / 确认放弃未保存改动重拉）推进全部三档，作废所有在途分区回填。
const settingsSectionSeqs: Record<ConfigSection, number> = { basic: 0, caddy: 0, cert: 0 }
const nextSectionSeq = (section: ConfigSection): number => ++settingsSectionSeqs[section]
const bumpAllSectionSeqs = (): Record<ConfigSection, number> => ({
  basic: ++settingsSectionSeqs.basic,
  caddy: ++settingsSectionSeqs.caddy,
  cert: ++settingsSectionSeqs.cert,
})
const allSectionsCurrent = (seqs: Record<ConfigSection, number>): boolean =>
  seqs.basic === settingsSectionSeqs.basic && seqs.caddy === settingsSectionSeqs.caddy && seqs.cert === settingsSectionSeqs.cert

// Each card owns a subset of the shared `settings`/`global` objects. Apply
// helpers merge only the saved card's keys back from the server so sibling
// cards keep whatever the user typed that has not been saved yet.
type ConfigPayload = SettingsConfig & CertificateConfig

const applyBasicKeys = (data: ConfigPayload) => {
  settings.value.log_level = data.log_level || 'info'
  settings.value.task_log_size_mb = data.task_log_size_mb ?? 10
  settings.value.runtime_log_size_mb = data.runtime_log_size_mb ?? 100
  settings.value.audit_retention_months = data.audit_retention_months ?? 3
  settings.value.notification_delivery_retention_days = data.notification_delivery_retention_days ?? 30
  settings.value.jwt_expire_minutes = data.jwt_expire_minutes ?? 20
  settings.value.timezone = data.timezone || 'Asia/Shanghai'
  settings.value.mfa_write_guard = data.mfa_write_guard ?? false
  settings.value.mfa_lockout_enabled = data.mfa_lockout_enabled ?? false
  // 基础卡自有字段：此前只在 Caddy 卡的合并函数里回写，基础卡保存后
  // 父模型停留旧值——切页重挂后用旧值覆盖本地 ref，再次保存即把旧值写回库。
  // 大屏本站坐标/视觉模式/安全事件保留/行数上限/流量采样均归基础卡所有。
  settings.value.server_map_lat = data.server_map_lat ?? 0
  settings.value.server_map_lon = data.server_map_lon ?? 0
  const threatMode = displayThreatScreenMode(data.threat_screen_mode)
  settings.value.threat_screen_mode = threatMode
  savedThreatScreenMode.value = threatMode
  settings.value.security_events_retention_days = displaySecurityEventsRetentionDays(data.security_events_retention_days)
  const sampleN = normalizeTrafficSampleN(data.threat_traffic_sample_n)
  settings.value.threat_traffic_sample_n = sampleN
  savedThreatTrafficSampleN.value = sampleN
  settings.value.security_events_row_cap = displaySecurityEventsRowCap(data.security_events_row_cap)
  // GitHub 下载代理与令牌状态随整包回填（基础设置卡不再自拉第二份 /config）：
  // 空值留给卡片的展示兜底（未配置→默认代理），令牌状态按未配置展示。
  settings.value.github_proxy_url = data.github_proxy_url ?? ''
  settings.value.has_github_token = data.has_github_token ?? false
}

const applyCaddyKeys = (data: ConfigPayload) => {
  settings.value.caddy_log_level = data.caddy_log_level || 'info'
  settings.value.caddy_log_size_mb = data.caddy_log_size_mb ?? 100
  settings.value.request_body_max_size_mb = data.request_body_max_size_mb ?? 0
  settings.value.http_read_timeout = data.http_read_timeout ?? 60
  settings.value.http_write_timeout = data.http_write_timeout ?? 60
  settings.value.http_idle_timeout = data.http_idle_timeout ?? 120
  settings.value.upstream_keepalive_timeout = data.upstream_keepalive_timeout ?? 0
  settings.value.proxy_dial_timeout = data.proxy_dial_timeout ?? 0
  settings.value.proxy_response_header_timeout = data.proxy_response_header_timeout ?? 0
  settings.value.proxy_read_timeout = data.proxy_read_timeout ?? 0
  settings.value.proxy_write_timeout = data.proxy_write_timeout ?? 0
  settings.value.proxy_stream_timeout = data.proxy_stream_timeout ?? 0
  settings.value.proxy_flush_interval = data.proxy_flush_interval ?? 0
  settings.value.proxy_stream_close_delay = data.proxy_stream_close_delay ?? 0
  settings.value.access_log_json = data.access_log_json ?? false
  // 空格式需双向一致：DB 为空时 UI 同步清空，避免旧模板被下次保存写回 DB
  settings.value.access_log_format = data.access_log_format ?? ''
  // 大屏本站坐标/视觉模式/安全事件保留/流量采样归基础卡（见 applyBasicKeys）——
  // Caddy 卡保存不得回写这些字段，否则覆盖基础卡未保存的编辑。
}

const applyCertKeys = (data: ConfigPayload) => {
  // M31：回显侧同 trim——存量配置中已带入的空白不再随表单回写扩散
  global.value.acme_email = (data.acme_email || '').trim()
  global.value.cert_expiry_days = data.cert_expiry_days ?? 30
  global.value.cert_renewal_days = data.cert_renewal_days ?? 30
  global.value.cert_renewal_attempts = data.cert_renewal_attempts ?? 5
  global.value.default_ca_provider_id = data.default_ca_provider_id ?? 0
}

const configLoaded = ref(false)
// 首屏失败显性化（模板重试入口）；任一成功 /config 读取都恢复保存门
const configLoadFailed = ref(false)
// 「已保存」基线版本：每成功回填一次对应卡片字段即自增，卡片据此刷新脏态快照
// （基础卡、Caddy 卡、证书卡各取自己的键，互不吞掉对方的未保存编辑）。
const basicRevision = ref(0)
const caddyRevision = ref(0)
const certRevision = ref(0)
// 横幅只在消费 /config 的分页成立（集群/任务监控不读它，文案会误导）
const configBannerVisible = computed(() => configLoadFailed.value && settingsTabConsumesConfig(activeTab.value))
const fetchSettings = async () => {
  const seqs = bumpAllSectionSeqs()
  configLoaded.value = false
  try {
    const res = await request.get('/config')
    if (allSectionsCurrent(seqs) && res.data) {
      applyBasicKeys(res.data)
      applyCaddyKeys(res.data)
      applyCertKeys(res.data)
      configLoaded.value = true
      configLoadFailed.value = false
      basicRevision.value++
      caddyRevision.value++
      certRevision.value++
    }
  } catch (error) {
    console.error('Failed to fetch settings:', error)
    if (allSectionsCurrent(seqs)) configLoadFailed.value = true
  }
}

const refreshConfigSection = async (section: ConfigSection, apply: (data: ConfigPayload) => void, revision?: { value: number }) => {
  const requestSeq = nextSectionSeq(section)
  try {
    const res = await request.get('/config')
    if (requestSeq === settingsSectionSeqs[section] && res.data) {
      apply(res.data)
      // 任一成功读取即恢复保存门——首屏瞬时失败后经卡片保存后刷新
      // 成功的路径不再让 Basic/Caddy 保存永久禁用（原只有 fetchSettings 置 true）。
      configLoaded.value = true
      configLoadFailed.value = false
      if (revision) revision.value++
    }
  } catch (error) {
    console.error('Failed to fetch settings:', error)
    if (requestSeq === settingsSectionSeqs[section]) configLoadFailed.value = true
  }
}

const handleSaveBasic = async () => {
  await refreshConfigSection('basic', applyBasicKeys, basicRevision)
}

const handleSaveCaddy = async () => {
  await refreshConfigSection('caddy', applyCaddyKeys, caddyRevision)
}

const handleSaveCertificates = async () => {
  await refreshConfigSection('cert', applyCertKeys, certRevision)
}

const syncActiveTabFromPage = () => {
  activeTab.value = settingsTabOfPage(authStore.currentPage) ?? 'basic'
}

// 仅消费 settings/global 的分页才拉整包 /config（apikeys/tasks/cluster 不接
// props，白拉 60+ 字段整包后丢弃）；切回 basic/certificates 且未加载时补拉。
// 判据单源在 utils/settingsPages（横幅与拉取门必须同源：各自枚举会在调整
// 「消费 /config」分页时静默分叉）。

watch(() => authStore.currentPage, () => {
  syncActiveTabFromPage()
  if (settingsTabConsumesConfig(activeTab.value) && !configLoaded.value) void fetchSettings()
})

// 同一标签页通过登录票据换号不会卸载设置页：身份变化必须清空上一位用户的
// 一次性令牌、证书暂存与 dirty 标记，避免跨账号残留。
watch(() => authStore.user?.id, (userId) => {
  syncSettingsDraftIdentity(userId ?? null)
})

// 未保存改动在刷新/关闭页面时同样会静默丢失（侧栏切页的确认在 AppLayout，
// 全站非路由驱动），原生 beforeunload 是浏览器留给页面的唯一拦截点。
const handleBeforeUnload = (event: BeforeUnloadEvent): void => {
  if (!hasDirtySettingsForm()) return
  event.preventDefault()
  // 部分浏览器仍需 returnValue 才显示原生确认框
  event.returnValue = ''
}

onMounted(() => {
  syncSettingsDraftIdentity(authStore.user?.id ?? null)
  window.addEventListener('beforeunload', handleBeforeUnload)
  // 确认放弃未保存改动时整包回填三张卡并刷新脏态基线（页内切分页不卸载本组件，
  // 共享模型里的编辑值要靠这次回填回到服务端值）。
  registerSettingsModelRevert(() => { void fetchSettings() })
  if (settingsTabConsumesConfig(activeTab.value)) void fetchSettings()
})

// 设置草稿（令牌输入/安全事件 dirty/管理面板证书暂存）随「设置」逻辑页面
// 存活：页内切换分页不重置（否则基础设置卡的暂存内容静默丢失），确认放弃
// 未保存改动或离开系统设置（本组件卸载）才复位。
onUnmounted(() => {
  window.removeEventListener('beforeunload', handleBeforeUnload)
  registerSettingsModelRevert(null)
  resetSettingsDraft()
})
</script>

<style scoped>
.basic-settings-grid {
  display: grid;
  /* 双栏等宽（2026-12-20 约定：左窄右宽的 5fr : 7fr 改为等宽）。 */
  grid-template-columns: minmax(0, 1fr) minmax(0, 1fr);
  gap: var(--page-gap);
  align-items: start;
}
.basic-settings-grid > * { min-width: 0; }
.basic-settings-caddy-card { min-width: 0; }
.panel-tls-basic-card { grid-column: 1 / -1; min-width: 0; }
@media (max-width: 1280px) {
  .basic-settings-grid {
    grid-template-columns: minmax(0, 1fr);
    grid-template-areas: "basic" "caddy" "upgrade" "maintenance";
  }
  .basic-settings-caddy-card { grid-area: caddy; }
}
</style>
