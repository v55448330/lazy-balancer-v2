<template>
  <SectionCard v-loading="loading" :title="t('app.settings.appUpgrade.title')">
    <template #icon><el-icon><Download /></el-icon></template>
    <template #actions>
      <el-button size="small" :loading="checking" :disabled="disabled || active || starting" @click="runCheck">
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

    <div class="upgrade-summary" aria-live="polite">
      <FormRow :label="t('app.settings.appUpgrade.currentVersion')">
        <div class="upgrade-current">
          <StatusTag tone="info">{{ currentVersion || status.current_version || '—' }}</StatusTag>
          <StatusTag v-if="editionLabel" :tone="licenseEditionTone(edition, editionActive)">{{ editionLabel }}</StatusTag>
        </div>
      </FormRow>
      <!-- 版本检查行：结论来自用户上次点检查时的持久记录；没有记录也占行（「尚未检查」）。
           记录里的版本之后可能已被升级追平：只有仍高于当前运行版本的才算「发现新版本」。 -->
      <FormRow :label="t('app.settings.appUpgrade.check.row')">
        <div class="upgrade-state">
          <StatusTag :tone="upgradeCheckTone(lastCheckState)">{{ t(lastCheckLabelKey) }}</StatusTag>
          <span v-if="lastCheckText" class="upgrade-state-text">{{ lastCheckText }}</span>
        </div>
      </FormRow>
      <!-- 升级状态只在有事可说时出现：任务在途或失败/回滚等有结局可报；从未升级与稳态（已是
           目标版本）都不占行——稳态下检查行的「已是最新版本 · 检查于」已表达结论与时间。
           卡片不携带任何版本结论——有无可升级版本只来自用户点「检查升级」（DS-UP-3）。 -->
      <FormRow v-if="upgradeActivityVisible" :label="t('app.settings.appUpgrade.stateRow')">
        <div class="upgrade-state">
          <StatusTag :tone="upgradeActivityTone(status.state)">{{ upgradeStateLabel }}</StatusTag>
          <span v-if="upgradeStateText" class="upgrade-state-text">{{ upgradeStateText }}</span>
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

    <UpgradeOptionsDialog
      v-model="dialogVisible"
      :options="options"
      :disabled="disabled"
      :active="active"
      :starting="starting"
      @start="start"
    />
    <slot />
  </SectionCard>
</template>

<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { Download } from '@element-plus/icons-vue'
import FormNote from '@/components/common/FormNote.vue'
import FormRow from '@/components/common/FormRow.vue'
import InlineErrorState from '@/components/common/InlineErrorState.vue'
import SectionCard from '@/components/common/SectionCard.vue'
import StatusTag from '@/components/common/StatusTag.vue'
import UpgradeOptionsDialog from '@/components/settings/UpgradeOptionsDialog.vue'
import { createVisibilityIntervals } from '@/composables/useVisibilityIntervals'
import {
  appUpgradeErrorKey, checkAppUpgrade, emptyAppUpgradeStatus, getAppUpgrade, startAppUpgrade,
  type AppUpgradeOverview, type AppUpgradeReleaseOption, type AppUpgradeStatus,
} from '@/api/appUpgrade'
import { appUpgradeStageLabel, lastCheckNewerVersions, reachedUpgradeTarget, upgradeStateTimeKey } from '@/utils/appUpgradeStageLabel'
import { formatDate } from '@/utils/date'
import { toast } from '@/utils/feedback'
import { mfaAwareSuccess } from '@/utils/api'
import { licenseEditionTone, upgradeActivityTone, upgradeCheckTone } from '@/utils/statusTone'

defineOptions({ name: 'AppUpgradePanel' })
const props = withDefaults(defineProps<{
  disabled?: boolean
  currentVersion?: string
  editionLabel?: string
  edition?: string | null
  editionActive?: boolean
}>(), { disabled: false, currentVersion: '', editionLabel: '', edition: null, editionActive: false })
const disabled = computed(() => props.disabled)

const { t, te } = useI18n()
const localizedKey = (value: string): string => appUpgradeStageLabel(value, t, te)
const status = ref<AppUpgradeStatus>(emptyAppUpgradeStatus())
const overview = ref<AppUpgradeOverview>({
  status: status.value, task_id: 'app-upgrade', downtime_notice_key: 'upgrade.downtimeNotice',
  runtime_shape: 'unknown', auto_upgrade_allowed: false, last_check: null,
})
// 一次「检查升级」的可选版本；只在弹框打开期间有意义，启动或关闭后清空。
const options = ref<AppUpgradeReleaseOption[]>([])
const dialogVisible = ref(false)
const loading = ref(false)
const checking = ref(false)
const starting = ref(false)
const loadFailed = ref(false)
const active = computed(() => status.value.state === 'queued' || status.value.state === 'running')
// 升级完成后的稳态（DS-UP-1，2026-12-26 约定）：运行版本已是目标版本 → 标签「已是最新版本」、
// 文字只留时间；运行版本反而低于目标版本（升级没留住）时不冒充「已是最新」，维持「升级完成 · 目标版本」。
const settledOnTarget = computed(() =>
  status.value.stage === 'completed' && reachedUpgradeTarget(props.currentVersion, status.value.target_version || ''),
)
const displayKey = computed(() => {
  if (status.value.state === 'running' && status.value.stage === 'rolling_back') return 'rolling_back'
  if (settledOnTarget.value) return 'latest'
  return status.value.error_key || status.value.stage || status.value.state
})

// 运行形态分叉（DS-UP-2）：在线升级只在 compose 形态（有守护容器接手）下可用；
// 单容器只提示、不排队。只按后端的稳定标识映射，不读文案、不猜状态码。
const runtimeShape = computed(() => overview.value.runtime_shape)
const autoUpgradeAllowed = computed(() => overview.value.auto_upgrade_allowed)
const runtimeShapeKnown = computed(() => runtimeShape.value !== 'unknown')
const shapeHint = computed(() => t(`app.settings.appUpgrade.shape.${runtimeShape.value}`))
const hasUpgradeActivity = computed(() => status.value.state !== 'idle' || Boolean(status.value.target_version) || Boolean(status.value.error_key))
const upgradeActivityVisible = computed(() => hasUpgradeActivity.value && !settledOnTarget.value)
const upgradeTargetVersion = computed(() => status.value.target_version || '')
const upgradeStateTime = computed(() => (status.value.updated_at ? formatDate(status.value.updated_at) : ''))

// 状态行时间加限定语：完成/失败/回滚点名结局，其余（在途等）一律「更新于」；键由 utils 单源映射。
const upgradeStateTimeText = computed(() =>
  upgradeStateTime.value
    ? t(`app.settings.appUpgrade.stateTime.${upgradeStateTimeKey(status.value.state)}`, { time: upgradeStateTime.value })
    : '',
)

// 状态行文字按 DS-UP-1：「目标版本 x · <限定语> 时间」合成一段正文；缺哪段就不出现哪段及其分隔点。
// 已是目标版本的稳态下只剩限定语与时间。
const upgradeStateText = computed(() =>
  settledOnTarget.value
    ? upgradeStateTimeText.value
    : [upgradeTargetVersion.value ? `${t('app.settings.appUpgrade.targetVersion')} ${upgradeTargetVersion.value}` : '', upgradeStateTimeText.value].filter(Boolean).join(' · '),
)

// 版本检查行的四种显示：尚未检查（没有记录）；已是最新版本；发现新版本（记录里有仍高于
// 当前运行版本的版本）；检查后已经升级过（记录版本都不高于当前）按已是最新显示。
const lastCheck = computed(() => overview.value.last_check ?? null)
const lastCheckNewer = computed(() => {
  const record = lastCheck.value
  return record ? lastCheckNewerVersions(props.currentVersion, record.stable_version, record.beta_version) : []
})
const lastCheckState = computed<'none' | 'latest' | 'available'>(() => {
  const record = lastCheck.value
  if (!record) return 'none'
  return record.result === 'available' && lastCheckNewer.value.length > 0 ? 'available' : 'latest'
})
const lastCheckLabelKey = computed(() => `app.settings.appUpgrade.check.${lastCheckState.value}`)
const lastCheckText = computed(() => {
  const record = lastCheck.value
  if (!record?.checked_at) return ''
  const checkedAt = t('app.settings.appUpgrade.check.checkedAt', { time: formatDate(record.checked_at) })
  if (lastCheckState.value !== 'available') return checkedAt
  return [lastCheckNewer.value.join(t('app.settings.appUpgrade.check.versionSeparator')), checkedAt].filter(Boolean).join(' · ')
})
const upgradeStateLabel = computed(() => localizedKey(displayKey.value))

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

// 「检查升级」是唯一的版本来源（DS-UP-3）：节点自己取官网签名版本目录并列出可升级版本。
// 已是最新不按失败报；检查失败走顶部动态提示（2026-12-19 约定），不在卡片或弹框里报错。
const runCheck = async (): Promise<void> => {
  checking.value = true
  try {
    const result = await checkAppUpgrade()
    options.value = result.options
    dialogVisible.value = true
  } catch (error) {
    const key = appUpgradeErrorKey(error)
    if (key === 'upgrade.noNewerVersion') {
      mfaAwareSuccess(t('app.settings.appUpgrade.upToDate'))
      return
    }
    toast.error(`${t('app.settings.appUpgrade.preflightFailed')}：${localizedKey(key)}`)
  } finally {
    checking.value = false
    // 检查结束（成功与失败都）刷新卡片：结论已落盘，「版本检查」行随后端为准。
    await load(true)
  }
}

const start = async (option: AppUpgradeReleaseOption): Promise<void> => {
  if (!option?.preflight?.ready || disabled.value || active.value || starting.value) return
  starting.value = true
  try {
    const result = await startAppUpgrade(option.preflight.preflight_token)
    status.value = result.status
    dialogVisible.value = false
    options.value = []
    mfaAwareSuccess(t('app.settings.appUpgrade.handoffStarted'))
    await load(true)
  } catch (error) {
    // 启动失败时弹框留着：令牌过期等情形下用户重新点「检查升级」即可换新令牌。
    toast.error(`${t('app.settings.appUpgrade.startFailed')}：${localizedKey(appUpgradeErrorKey(error))}`)
  } finally {
    starting.value = false
  }
}

const polling = createVisibilityIntervals({ intervals: [{ tick: () => { if (active.value) void load(true) }, ms: 5000 }] })
onMounted(() => { void load(); polling.start() })
onUnmounted(() => polling.stop())
</script>

<style scoped>
.upgrade-summary { display: grid; grid-template-columns: minmax(0, 1fr); padding: 4px 0; }
.upgrade-current { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; }
.upgrade-state { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; min-width: 0; }
</style>
