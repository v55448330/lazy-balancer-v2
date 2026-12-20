<template>
  <SectionCard v-loading="loading" :title="t('app.settings.appUpgrade.title')">
    <template #icon><el-icon><Download /></el-icon></template>
    <template #actions>
      <el-tooltip :disabled="autoUpgradeAllowed" :content="shapeHint" placement="top" :show-after="200">
        <span class="upgrade-preflight-wrap">
          <el-button size="small" :loading="preflighting" :disabled="disabled || active || starting || !autoUpgradeAllowed" @click="runPreflight">
            {{ t('app.settings.appUpgrade.preflightBtn') }}
          </el-button>
        </span>
      </el-tooltip>
      <slot name="actions" />
    </template>

    <InlineErrorState
      v-if="loadFailed"
      :message="t('app.settings.appUpgrade.loadFailed')"
      :retry-label="t('app.settings.basic.actions.retry')"
      :retrying="loading"
      @retry="load()"
    />

    <div class="upgrade-summary" aria-live="polite">
      <FormRow :label="t('app.settings.appUpgrade.currentVersion')">
        <div class="upgrade-current">
          <StatusTag tone="info">{{ currentVersion || overview.release.current_version || status.current_version || '—' }}</StatusTag>
          <StatusTag v-if="editionLabel" :tone="licenseEditionTone(edition, editionActive)">{{ editionLabel }}</StatusTag>
          <AccessibleLink v-if="updateAvailable" type="warning" size="small" @click="emit('open-update')">{{ t('app.settings.basic.update.badgeHint', { title: t('app.settings.basic.update.title'), version: updateBadgeVersion }) }}</AccessibleLink>
        </div>
      </FormRow>
      <!-- 升级状态只在有事可说时出现：任务在途或已有结果、云端清单提示有新版本；
           从未升级且没有新版本时不占行（三行「— / 空闲 / —」没有信息量）。 -->
      <FormRow v-if="upgradeActivityVisible" :label="t('app.settings.appUpgrade.stateRow')">
        <div class="upgrade-state">
          <StatusTag :tone="upgradeActivityTone(cloudUpdateAvailable, status.state)">{{ upgradeStateLabel }}</StatusTag>
          <span v-if="upgradeTargetVersion">{{ t('app.settings.appUpgrade.targetVersion') }} {{ upgradeTargetVersion }}</span>
          <span v-if="upgradeStateTime">{{ upgradeStateTime }}</span>
        </div>
      </FormRow>
    </div>

    <!-- 非 compose 形态：说明当前部署方式不支持自动升级（unknown 用「无法判定」措辞）。 -->
    <FormNote v-if="runtimeShapeKnown && !autoUpgradeAllowed" block>
      <p>{{ shapeHint }}</p>
    </FormNote>

    <!-- 手工更新器命令只属于没有守护容器的形态；compose 形态由守护容器自动接手。 -->
    <FormNote v-if="status.helper_required && !autoUpgradeAllowed" block>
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
import { toast } from '@/utils/feedback'
import { mfaAwareSuccess } from '@/utils/api'
import { licenseEditionTone, upgradeActivityTone } from '@/utils/statusTone'
import { fetchRemoteVersions, isNewer, parseVersion, pickLatestChannel } from '@/utils/versionCheck'

defineOptions({ name: 'AppUpgradePanel' })
const props = withDefaults(defineProps<{
  disabled?: boolean
  currentVersion?: string
  updateAvailable?: boolean
  updateBadgeVersion?: string
  editionLabel?: string
  edition?: string | null
  editionActive?: boolean
  /** 本节点关闭了云服务：在线升级不可用，检查升级只看官网目录。 */
  cloudServicesOff?: boolean
}>(), { disabled: false, currentVersion: '', updateAvailable: false, updateBadgeVersion: '', editionLabel: '', edition: null, editionActive: false, cloudServicesOff: false })
const emit = defineEmits<{ (e: 'open-update'): void }>()
const disabled = computed(() => props.disabled)

const { t, te } = useI18n()
const status = ref<AppUpgradeStatus>(emptyAppUpgradeStatus())
const overview = ref<AppUpgradeOverview>({
  release: { channel: '', current_version: '', update_available: false, signature_verified: false },
  status: status.value, task_id: 'app-upgrade', downtime_notice_key: 'upgrade.downtimeNotice',
  runtime_shape: 'unknown', auto_upgrade_allowed: false,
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

// 运行形态分叉（DS-UP-2）：在线升级只在 compose 形态（有守护容器接手）下可用；
// 单容器只提示、不排队。只按后端的稳定标识映射，不读文案、不猜状态码。
const runtimeShape = computed(() => overview.value.runtime_shape)
const autoUpgradeAllowed = computed(() => overview.value.auto_upgrade_allowed)
const runtimeShapeKnown = computed(() => runtimeShape.value !== 'unknown')
const shapeHint = computed(() => t(`app.settings.appUpgrade.shape.${runtimeShape.value}`))
const hasUpgradeActivity = computed(() => status.value.state !== 'idle' || Boolean(status.value.target_version) || Boolean(status.value.error_key))
// 没有升级任务记录、但云端已验证的版本清单提示有新版本：同样算有事可说。
const cloudUpdateAvailable = computed(() => !hasUpgradeActivity.value && overview.value.release.update_available === true)
const upgradeActivityVisible = computed(() => hasUpgradeActivity.value || cloudUpdateAvailable.value)
const upgradeTargetVersion = computed(() => status.value.target_version || (cloudUpdateAvailable.value ? overview.value.release.latest_version : ''))
const upgradeStateTime = computed(() => {
  if (status.value.updated_at) return formatDate(status.value.updated_at)
  return cloudUpdateAvailable.value && overview.value.release.checked_at ? formatDate(overview.value.release.checked_at) : ''
})
const upgradeStateLabel = computed(() => (cloudUpdateAvailable.value ? t('app.settings.appUpgrade.updateAvailableTag') : localizedKey(displayKey.value)))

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
    // 旧版后端不带形态字段：按最保守处理（无法判定、不可自动升级）。
    overview.value = {
      ...result,
      runtime_shape: result.runtime_shape || 'unknown',
      auto_upgrade_allowed: result.auto_upgrade_allowed === true && result.runtime_shape === 'compose',
    }
    // 从未升级过的节点，后端状态与阶段都是空串：归一成 idle，升级状态行才有稳定的「无事可说」判据。
    status.value = { ...result.status, state: result.status.state || 'idle', stage: result.status.stage || 'idle' }
    loadFailed.value = false
  } catch {
    // 手动/首次读取失败显性化；活动升级的可见性轮询保持安静，沿用最后成功状态。
    if (!background) loadFailed.value = true
  } finally {
    loading.value = false
  }
}

// 当前版本与更新通道：以卡片已加载的概览为准（面板 prop 其次，最后回退任务状态）。
const resolvedCurrentVersion = computed(() => props.currentVersion || overview.value.release.current_version || status.value.current_version || '')
const resolvedChannel = computed<'stable' | 'beta'>(() => (overview.value.release.channel === 'beta' ? 'beta' : 'stable'))

const runPreflight = async (): Promise<void> => {
  preflighting.value = true
  preflightErrorKey.value = ''
  startErrorKey.value = ''
  preflight.value = null
  // 第一步与「检查更新」徽标同源：先读官网版本目录判断有没有新版本。没有更新
  // 就到此为止，不打扰云端；确有更新才进入签名预检——官网目录既不含镜像
  // digest 也不签名，在线升级必须以云端签名清单为准。
  const versions = await fetchRemoteVersions()
  // 目录读不到（超时、网络失败）不是「没有更新」：后面无论云端给出什么结论，提示里都要说清这一点。
  const catalogReachable = versions !== null
  const latest = versions ? pickLatestChannel(versions, resolvedChannel.value) : null
  const currentParsed = parseVersion(resolvedCurrentVersion.value) !== null
  // 官网目录里该通道有比当前新的版本（目录取不到时无从判断，按「没有」处理）。
  const catalogHasNewer = Boolean(versions && latest && currentParsed && isNewer(latest.version, resolvedCurrentVersion.value))
  // 只有「取到目录、当前版本可解析、且目录里没有比当前新的版本」才下「已是最新」的
  // 结论——该通道在目录里暂无条目也算：没有更新的 beta 可升就是已最新。两种情况不等于
  // 没有更新，回退云端签名预检：目录取不到；当前版本号解析不了（开发构建 / 版本位
  // 注入失败）——isNewer 对不可解析的当前版本恒返回 false。
  if (versions && currentParsed && !catalogHasNewer) {
    mfaAwareSuccess(t('app.settings.appUpgrade.upToDate'))
    preflighting.value = false
    return
  }
  // 在线升级属于云服务：云服务关闭时不做签名预检，直接说明原因（镜像部署在宿主机更新）。
  if (props.cloudServicesOff) {
    toast.warning(t('app.settings.appUpgrade.cloudServicesOff'))
    preflighting.value = false
    return
  }
  try {
    preflight.value = await preflightAppUpgrade()
  } catch (error) {
    // 失败走顶部动态提示框（2026-12-19 用户裁定），不在页面卡片里报错。
    const key = appUpgradeErrorKey(error)
    preflightErrorKey.value = key
    if (key === 'upgrade.noNewerVersion') {
      // 云端签名清单里没有比当前更新的版本。官网目录读不到时这不是「已是最新」，而是无从判断；
      // 官网目录已有新版本时是云端签名清单尚未跟上。两种都不按检查失败报。
      if (!catalogReachable) {
        toast.warning(t('app.settings.appUpgrade.catalogUnreachableCloudNoRelease'))
      } else if (catalogHasNewer) {
        toast.warning(t('app.settings.appUpgrade.catalogNewerCloudPending', { version: latest?.version ?? '' }))
      } else {
        toast.warning(t('app.settings.appUpgrade.cloudNoNewRelease'))
      }
      return
    }
    toast.error(`${t('app.settings.appUpgrade.preflightFailed')}：${catalogReachable ? '' : t('app.settings.appUpgrade.catalogUnreachablePrefix')}${localizedKey(key)}`)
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
    toast.error(`${t('app.settings.appUpgrade.startFailed')}：${localizedKey(startErrorKey.value)}`)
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
.upgrade-state { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; min-width: 0; }
.upgrade-inline-error { margin-top: var(--sp-8); }
.upgrade-preflight { margin-top: 16px; padding-top: 4px; border-top: 1px solid var(--border-subtle); }
.upgrade-digest { overflow-wrap: anywhere; }
.upgrade-checks { margin: 8px 0 16px; }
.upgrade-actions { display: flex; justify-content: flex-end; gap: 8px; margin-top: 16px; }
.upgrade-actions .el-button + .el-button { margin-left: 0; }
</style>
