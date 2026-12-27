<template>
  <el-card class="ds-card scenario-card" shadow="always">
    <div class="scenario-card-head">
      <!-- 主开关只改本地意图（DS-SN-3：拨动不直接生效）；只读节点禁用。 -->
      <el-switch :model-value="enabled" :disabled="busy || !canWrite" :aria-label="name" @update:model-value="onToggle" />
      <span class="scenario-card-name">{{ name }}</span>
      <!-- 状态标签只读后端按绑定事实推导的 scenarios[]（DS-SN-2/3）；
           已自定义（warning）叠加在启用态标签上。 -->
      <span class="scenario-card-tags">
        <StatusTag :tone="boolTone(state?.enabled)" disable-transitions>{{ state?.enabled ? t('app.security.scenarios.card.statusEnabled') : t('app.security.scenarios.card.statusDisabled') }}</StatusTag>
        <StatusTag v-if="state?.customized" tone="warning" disable-transitions>{{ t('app.security.scenarios.card.statusCustomized') }}</StatusTag>
      </span>
    </div>
    <p class="scenario-card-desc">{{ desc }}</p>
    <!-- 规则摘要行（DS-SN-10）：仅使用内置规则库的场景；数字由页面按当前选择实时计算。 -->
    <div v-if="SCENARIO_RULE_LIBRARY_SCENARIOS.includes(entry.key)" class="scenario-card-rules-summary">
      <span class="scenario-card-rules-text">{{ t('app.security.scenarios.rules.summary', { groups: ruleSummary.groups, rules: ruleSummary.rules }) }}</span>
      <el-button size="small" link type="primary" :disabled="busy" @click="emit('open-rules')">{{ t('app.security.scenarios.rules.entry') }}</el-button>
    </div>
    <!-- 虚拟补丁（DS-SN-15）：管理全部已安装的规则库。摘要「规则 N 条」按已安装库实时计算；
         没有安装任何库（社区版）时显示「需要专业版」、入口禁用，开关照常可拨动但不产生动作。 -->
    <div v-else-if="entry.key === SCENARIO_RULE_PACK_SCENARIO" class="scenario-card-rules-summary" :class="{ 'is-required': rulePackRequired }">
      <span class="scenario-card-rules-text">
        {{ rulePackRequired ? t('app.security.scenarios.rulePacks.requiresPro') : t('app.security.scenarios.rulePacks.summary', { enabled: rulePackSummary?.enabled ?? 0, total: rulePackSummary?.total ?? 0 }) }}
      </span>
      <el-button size="small" link type="primary" :disabled="busy || rulePackRequired" @click="emit('open-rules')">{{ t('app.security.scenarios.rules.entry') }}</el-button>
    </div>
    <div class="scenario-card-foot">
      <!-- 「允许自定义」是复选框，每张卡恒在（DS-SN-2）；只改本地意图。 -->
      <el-checkbox :model-value="customizeAllowed" :disabled="busy || !canWrite" @change="emit('toggle-customize')">
        {{ t('app.security.scenarios.card.allowCustomize') }}
      </el-checkbox>
      <div class="scenario-card-foot-actions">
        <!-- 「设置」只在该场景有设置项时出现（DS-SN-2：不渲染占位按钮）。 -->
        <el-button v-if="entry.settings.length > 0" size="small" :disabled="busy || !canWrite" @click="emit('open-settings')">
          {{ t('app.security.scenarios.card.settings') }}
        </el-button>
        <!-- 「恢复标准」是按钮，仅在该场景已自定义时出现（DS-SN-2）。 -->
        <el-button v-if="state?.customized" size="small" :disabled="busy || !canWrite" @click="emit('reset')">
          {{ t('app.security.scenarios.card.restoreStandard') }}
        </el-button>
      </div>
    </div>
  </el-card>
</template>

<script setup lang="ts">
// 场景卡（DS-SN-2）：开关 + 场景名 + 一句说明 + 状态标签 + 操作。卡上不出现
// 阈值、规则条数等强度信息；所有动作只 emit 给页面（写 intent / 调恢复标准接口）。
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import StatusTag from '@/components/common/StatusTag.vue'
import { boolTone } from '@/utils/statusTone'
import { SCENARIO_RULE_LIBRARY_SCENARIOS, SCENARIO_RULE_PACK_SCENARIO, scenarioNameLabel } from './scenarioVocabulary.ts'
import type { SecurityScenarioCatalogEntry, SecurityScenarioState } from '@/api/securityScenarios'

const props = defineProps<{
  entry: SecurityScenarioCatalogEntry
  state?: SecurityScenarioState
  enabled: boolean
  customizeAllowed: boolean
  busy: boolean
  canWrite: boolean
  /** 规则摘要（DS-SN-10）：{组数, 条数}；仅规则库类场景使用。 */
  ruleSummary: { groups: number; rules: number }
  /** 规则库摘要（DS-SN-15）：{总数, 启用数}；null = 没有安装任何规则库（社区版，显示需要专业版）。 */
  rulePackSummary?: { total: number; enabled: number } | null
}>()

const rulePackRequired = computed(() => props.rulePackSummary === null || props.rulePackSummary === undefined)

const emit = defineEmits<{
  toggle: [on: boolean]
  'open-settings': []
  'open-rules': []
  'toggle-customize': []
  reset: []
}>()

const { t } = useI18n()

const name = computed(() => scenarioNameLabel(props.entry.key))

const desc = computed(() => {
  const key = `app.security.scenarios.desc.${props.entry.key}`
  const text = t(key)
  // 词条未覆盖的场景键（后端新增而词条未跟上）不渲染裸键，留空说明行。
  return text === key ? '' : text
})

const onToggle = (on: string | number | boolean): void => {
  emit('toggle', on === true)
}
</script>

<style scoped>
/* 卡内布局：头行（开关+名+状态）、说明、底部操作；同排卡片等高（DS-C-6）
   由页面栅格 stretch + 本卡 height:100% + 操作行置底实现。 */
.scenario-card { height: 100%; }
.scenario-card :deep(.el-card__body) {
  display: flex;
  flex-direction: column;
  gap: var(--sp-8);
  height: 100%;
}
.scenario-card-head { display: flex; align-items: center; gap: var(--sp-8); min-width: 0; }
.scenario-card-name { font-size: var(--fs-body); font-weight: 600; color: var(--text-primary); min-width: 0; }
.scenario-card-tags { display: inline-flex; gap: var(--sp-4); margin-left: auto; flex: none; }
.scenario-card-desc { margin: 0; font-size: var(--fs-body); line-height: var(--lh-snug); color: var(--text-secondary); }
.scenario-card-rules-summary { display: flex; align-items: center; gap: var(--sp-8); min-width: 0; }
.scenario-card-rules-text { font-size: var(--fs-note); color: var(--text-secondary); }
/* 底部操作行：「允许自定义」复选框靠左，按钮靠右。 */
.scenario-card-foot { margin-top: auto; display: flex; justify-content: space-between; align-items: center; gap: var(--sp-8); }
.scenario-card-foot-actions { display: flex; align-items: center; gap: var(--sp-8); }
</style>
