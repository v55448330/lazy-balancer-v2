<template>
  <el-dialog :model-value="visible" class="dlg-form scenario-site-config-dialog" width="min(760px, 94vw)" :close-on-click-modal="false" @update:model-value="emit('update:visible', $event)">
    <template #header>
      <DialogHeader :icon="Setting" :title="t('app.security.scenarios.sites.configTitle', { site: siteName })" :subtitle="t('app.security.scenarios.sites.configSubtitle')" tone="primary" />
    </template>

    <!-- 每个该站点支持的场景一行：场景名 + 三态单选（跟随全局 / 开 / 关）+ 实际生效。
         行集合由纯函数按站点协议过滤（TCP 不列内容防护类）。不放参数控件。 -->
    <el-table class="ds-table scenario-site-config-table" :data="rows" stripe :show-header="true">
      <el-table-column :label="t('app.security.scenarios.sites.colScenario')" min-width="200">
        <template #default="{ row }">
          <span class="site-config-scenario">{{ (row as ConfigRowView).label }}</span>
        </template>
      </el-table-column>
      <el-table-column :label="t('app.security.scenarios.sites.overrideColumn')" width="300">
        <template #default="{ row }">
          <el-radio-group v-model="(row as ConfigRowView).choice" size="small" :disabled="!canWrite" :aria-label="t('app.security.scenarios.sites.overrideColumn')" @update:model-value="setChoice(row as ConfigRowView, $event as ScenarioSiteOverrideChoice)">
            <el-radio-button value="follow">{{ t('app.security.scenarios.sites.override.followGlobal') }}</el-radio-button>
            <el-radio-button value="on">{{ t('app.security.scenarios.sites.override.forceOn') }}</el-radio-button>
            <el-radio-button value="off">{{ t('app.security.scenarios.sites.override.forceOff') }}</el-radio-button>
          </el-radio-group>
        </template>
      </el-table-column>
      <el-table-column :label="t('app.security.scenarios.sites.overrideStateColumn')" width="120">
        <template #default="{ row }">
          <StatusTag :tone="boolTone(effectiveOf((row as ConfigRowView).key))" disable-transitions>
            {{ effectiveOf((row as ConfigRowView).key) ? t('app.security.scenarios.card.statusEnabled') : t('app.security.scenarios.card.statusDisabled') }}
          </StatusTag>
        </template>
      </el-table-column>
    </el-table>
    <FormNote block :text="t('app.security.scenarios.sites.configNote')" />

    <template #footer>
      <el-button size="default" @click="emit('update:visible', false)">{{ t('app.security.scenarios.common.cancel') }}</el-button>
      <el-button size="default" type="primary" :disabled="!canWrite" @click="confirmConfig">{{ t('app.security.scenarios.common.confirm') }}</el-button>
    </template>
  </el-dialog>
</template>

<script setup lang="ts">
// 站点级配置弹框（DS-SN-13）：继承全局、可覆盖开关。编辑在本地工作副本上进行，「确定」才
// emit 给页面写意图（DS-SN-3：不调写接口）。enabled 只记与全局不同的项。
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { Setting } from '@element-plus/icons-vue'
import DialogHeader from '@/components/DialogHeader.vue'
import FormNote from '@/components/common/FormNote.vue'
import StatusTag from '@/components/common/StatusTag.vue'
import { boolTone } from '@/utils/statusTone'
import {
  SCENARIO_CATALOG_PROPS,
  scenarioNameLabel,
  scenarioSiteConfigRows,
  scenarioSiteOverrideState,
  setScenarioSiteOverride,
  type ScenarioSiteIntent,
  type ScenarioSiteOverrideChoice,
} from './scenarioVocabulary.ts'

interface ConfigRowView {
  key: string
  label: string
  choice: ScenarioSiteOverrideChoice
}

const props = defineProps<{
  visible: boolean
  siteName: string
  siteProtocol: string
  /** 该站点的意图条目（intent.sites[站点]）。 */
  siteIntent: ScenarioSiteIntent
  /** 全局开关（intent.enabled），用于「实际生效」。 */
  globalEnabled: Record<string, boolean>
  canWrite: boolean
}>()

const emit = defineEmits<{
  'update:visible': [value: boolean]
  'save-config': [siteIntent: ScenarioSiteIntent]
}>()

const { t } = useI18n()

// 工作副本：打开时从 props 复制，取消丢弃。
const work = ref<ScenarioSiteIntent>({})

const rows = computed<ConfigRowView[]>(() =>
  scenarioSiteConfigRows(SCENARIO_CATALOG_PROPS, { protocol: props.siteProtocol }, work.value).map((row) => ({
    ...row,
    label: scenarioNameLabel(row.key),
  })),
)

// 实际生效 = 全局开关叠上该站点覆盖。
const effectiveOf = (key: string): boolean => {
  const state = scenarioSiteOverrideState(work.value, key)
  if (state === 'follow') return props.globalEnabled[key] === true
  return state === 'on'
}

watch(
  () => props.visible,
  (open) => {
    if (!open) return
    work.value = { ...props.siteIntent, enabled: props.siteIntent.enabled ? { ...props.siteIntent.enabled } : undefined }
    if (work.value.enabled && Object.keys(work.value.enabled).length === 0) delete work.value.enabled
  },
  { immediate: true },
)

const setChoice = (row: ConfigRowView, choice: ScenarioSiteOverrideChoice): void => {
  work.value = setScenarioSiteOverride(work.value, row.key, choice)
}

const confirmConfig = (): void => {
  emit('save-config', { ...work.value, enabled: work.value.enabled ? { ...work.value.enabled } : undefined })
  emit('update:visible', false)
}
</script>

<style scoped>
.site-config-scenario { font-size: var(--fs-body); color: var(--text-primary); }
</style>
