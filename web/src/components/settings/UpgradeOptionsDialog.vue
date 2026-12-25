<template>
  <el-dialog
    :model-value="modelValue"
    class="dlg-form upgrade-options-dialog"
    width="min(960px, 94vw)"
    @update:model-value="emit('update:modelValue', $event)"
  >
    <template #header>
      <DialogHeader :icon="RefreshRight" :title="t('app.settings.basic.update.title')" :subtitle="headerSubtitle" />
    </template>
    <!-- 正式版在前、测试版在后，各至多一条（后端已按「比当前版本新」筛过）。
         说明文字一律插值渲染（textContent，禁 v-html）。 -->
    <el-tabs v-model="activeTab">
      <el-tab-pane
        v-for="option in orderedOptions"
        :key="option.channel"
        :name="option.channel"
        :label="t('app.settings.basic.update.' + (option.channel === 'beta' ? 'beta' : 'stable'))"
      >
        <div class="dialog-panel release-panel">
          <div class="release-version-row">
            <span class="release-version">{{ option.version }}</span>
            <StatusTag :tone="releaseChannelTone(option.channel)">
              {{ t('app.settings.basic.update.' + (option.channel === 'beta' ? 'beta' : 'stable')) }}
            </StatusTag>
          </div>
          <p v-if="option.theme" class="release-theme">{{ option.theme }}</p>
          <ul v-if="option.notes?.length" class="release-notes">
            <li v-for="note in option.notes" :key="note">{{ note }}</li>
          </ul>

          <!-- 在线升级结论：可升级 → 停机提示 + 「升级到此版本」；否则说明原因，官网更新日志始终是手工路径。 -->
          <div v-if="option.preflight.ready" class="release-upgrade">
            <DialogSectionHeader :title="t('app.settings.appUpgrade.preflightTitle')" />
            <FormRow :label="t('app.settings.appUpgrade.signedDigest')">
              <code class="upgrade-digest">{{ option.preflight.image_digest }}</code>
            </FormRow>
            <el-alert type="warning" :closable="false" show-icon :title="t('app.settings.appUpgrade.downtimeNotice')" />
            <div class="upgrade-actions">
              <el-button size="default" type="primary" :loading="starting" :disabled="disabled || active" @click="confirmStart(option)">
                {{ t('app.settings.appUpgrade.startBtn') }}
              </el-button>
            </div>
          </div>
          <template v-else>
            <div class="release-unavailable">
              <FormNote block>
                <p>{{ unavailableReason(option) }}</p>
              </FormNote>
            </div>
          </template>
        </div>
      </el-tab-pane>
    </el-tabs>
    <template #footer>
      <div class="release-footer">
        <el-link type="primary" href="https://www.lazybalancer.org/docs.html#changelog" target="_blank" rel="noopener">{{ t('app.settings.basic.update.changelogLink') }}</el-link>
        <el-button size="default" @click="emit('update:modelValue', false)">{{ t('app.settings.basic.actions.close') }}</el-button>
      </div>
    </template>
  </el-dialog>
</template>

<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { ElMessageBox } from 'element-plus'
import { RefreshRight } from '@element-plus/icons-vue'
import DialogHeader from '@/components/DialogHeader.vue'
import DialogSectionHeader from '@/components/DialogSectionHeader.vue'
import FormNote from '@/components/common/FormNote.vue'
import FormRow from '@/components/common/FormRow.vue'
import StatusTag from '@/components/common/StatusTag.vue'
import type { AppUpgradeReleaseOption } from '@/api/appUpgrade'
import { appUpgradeStageLabel } from '@/utils/appUpgradeStageLabel'
import { releaseChannelTone } from '@/utils/statusTone'

// 检查升级的结果弹框（DS-UP-3）：只展示后端给出的可选版本与各自的升级结论，
// 自己不发任何请求。宿主（升级面板，以及之后的从节点升级入口）负责检查、启动与状态。
defineOptions({ name: 'UpgradeOptionsDialog' })
const props = withDefaults(defineProps<{
  modelValue: boolean
  options: AppUpgradeReleaseOption[]
  disabled?: boolean
  /** 目标节点有升级在途：升级按钮禁用。 */
  active?: boolean
  starting?: boolean
  /** 弹框说的对象（主节点替某个从节点升级时是「节点名 · 访问地址」）；节点自身升级不带。 */
  subject?: string
}>(), { disabled: false, active: false, starting: false, subject: '' })
const emit = defineEmits<{
  (e: 'update:modelValue', value: boolean): void
  (e: 'start', option: AppUpgradeReleaseOption): void
}>()

const { t, te } = useI18n()

// 「升级到此版本」会停机并替换容器，是不可逆动作：先经警告确认，确认后才把所选选项
// 交给宿主启动（2026-12-26 用户裁定）。主节点与从节点两条升级路径都经过这里。
const confirmStart = async (option: AppUpgradeReleaseOption): Promise<void> => {
  try {
    await ElMessageBox.confirm(
      t('app.settings.appUpgrade.downtimeNotice'),
      t('app.settings.appUpgrade.startConfirmTitle', { version: option.version }),
      {
        confirmButtonText: t('app.settings.appUpgrade.startBtn'),
        cancelButtonText: t('app.settings.basic.actions.cancel'),
        type: 'warning',
      },
    )
  } catch {
    return
  }
  emit('start', option)
}
const activeTab = ref('stable')
const subtitle = t('app.settings.basic.update.subtitle')
const headerSubtitle = computed(() => props.subject ? `${props.subject} · ${subtitle}` : subtitle)

// 正式版在前、测试版在后（后端已按此顺序返回；这里不依赖对方的顺序）。
const orderedOptions = computed(() => [...props.options].sort((a, b) => (a.channel === b.channel ? 0 : a.channel === 'stable' ? -1 : 1)))

// 打开时落在第一个可选版本上；弹框关闭后再打开也重新落位。
watch(() => props.modelValue, (open) => {
  if (open && orderedOptions.value.length) activeTab.value = orderedOptions.value[0].channel
}, { immediate: true })

// 不可在线升级的原因只按后端的稳定标识映射：运行形态用形态文案，其余按未通过的检查项说明。
const unavailableReason = (option: AppUpgradeReleaseOption): string => {
  const failed = option.preflight.checks.find((check) => check.status !== 'passed')
  if (failed?.key === 'upgrade.checkRuntimeShape') {
    return t(`app.settings.appUpgrade.shape.${option.preflight.runtime_shape || 'unknown'}`)
  }
  if (failed?.key === 'upgrade.checkSignedManifest') {
    return t('app.settings.appUpgrade.unverifiedManifest')
  }
  return t('app.settings.appUpgrade.notUpgradable', { reason: failed ? appUpgradeStageLabel(failed.key, t, te) : t('app.settings.appUpgrade.stages.idle') })
}
</script>

<style scoped>
.release-version-row { display: flex; align-items: center; gap: 8px; }
.release-version { font-size: var(--fs-stat); font-weight: 600; color: var(--el-text-color-primary); }
.release-theme { margin: 6px 0 0; font-size: var(--fs-note); color: var(--el-text-color-secondary); line-height: 1.6; }
.release-notes { margin: 12px 0 0; padding: 0; list-style: none; max-height: 300px; overflow-y: auto; }
.release-notes li { padding: 8px 0; font-size: var(--fs-note); color: var(--el-text-color-regular); line-height: 1.65; border-bottom: 1px dashed var(--el-border-color-lighter, var(--border)); }
.release-notes li:last-child { border-bottom: none; }
.release-upgrade { margin-top: 16px; padding-top: 4px; border-top: 1px solid var(--border-subtle); }
/* 不可升级的原因与可升级分区落在同一位置：同样的分隔线，读起来是结论而不是更新说明的续行。 */
.release-unavailable { margin-top: 16px; padding-top: 12px; border-top: 1px solid var(--border-subtle); }
.upgrade-digest { overflow-wrap: anywhere; }
.upgrade-actions { display: flex; justify-content: flex-end; gap: 8px; margin-top: 16px; }
.release-footer { display: flex; align-items: center; justify-content: space-between; }
</style>
