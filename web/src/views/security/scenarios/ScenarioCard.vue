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
        <!-- 已自定义（warning）叠加：托管策略被自定义 或 params 与默认模板不同（契约 params_customized）。 -->
        <StatusTag v-if="state?.customized || paramsCustomized" tone="warning" disable-transitions>{{ t('app.security.scenarios.card.statusCustomized') }}</StatusTag>
      </span>
    </div>
    <p class="scenario-card-desc">{{ desc }}</p>
    <!-- 配置摘要行（DS-SN-2 修订）：词汇层纯函数从 params+强度档生成；无段不渲染。 -->
    <p v-if="configSummary !== ''" class="scenario-card-config-summary">{{ configSummary }}</p>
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
    <!-- 档位行：模式两段选择独占一行（1920 卡栅格下与底行元素互不挤压；1920 实测缺陷）。 -->
    <div class="scenario-card-mode-row">
      <!-- 档位标签（契约 2026-12-28）：档位选择在各场景设置弹框；卡上只显示生效档。 -->
      <span v-if="showLevel" class="scenario-card-level">{{ strengthLevelLabel(level) }}</span>
      <el-radio-group
        :model-value="mode"
        size="small"
        :disabled="busy || !canWrite"
        :aria-label="t('app.security.scenarios.page.modeLabel')"
        @update:model-value="emit('set-mode', String($event))"
      >
        <el-radio-button v-for="modeOption in SCENARIO_MODES" :key="modeOption" :value="modeOption">{{ scenarioModeLabel(modeOption) }}</el-radio-button>
      </el-radio-group>
    </div>
    <div class="scenario-card-foot">
      <div class="scenario-card-foot-actions">
        <!-- 「站点」按钮打开该场景的绑定弹框（DS-SN-17）。 -->
        <el-button size="small" :disabled="busy || !canWrite" @click="emit('open-sites')">
          {{ t('app.security.scenarios.card.sites') }}
        </el-button>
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
import { SCENARIO_LEVEL_SCENARIOS, SCENARIO_MODES, SCENARIO_RULE_LIBRARY_SCENARIOS, SCENARIO_RULE_PACK_SCENARIO, scenarioModeLabel, scenarioNameLabel, strengthLevelLabel } from './scenarioVocabulary.ts'
import type { SecurityScenarioCatalogEntry, SecurityScenarioState } from '@/api/securityScenarios'

const props = defineProps<{
  entry: SecurityScenarioCatalogEntry
  state?: SecurityScenarioState
  enabled: boolean
  busy: boolean
  /** 生效强度档（覆盖 ?? 全局；仅 SCENARIO_LEVEL_SCENARIOS 显示）。 */
  level: string
  canWrite: boolean
  /** 规则摘要（DS-SN-10）：{组数, 条数}；仅规则库类场景使用。 */
  ruleSummary: { groups: number; rules: number }
  /** 规则库摘要（DS-SN-15）：{总数, 启用数}；null = 没有安装任何规则库（社区版，显示需要专业版）。 */
  rulePackSummary?: { total: number; enabled: number } | null
  /** 生效档位 = 覆盖 ?? 全局（DS-SN-2 修订）。 */
  mode: string
  /** params 与默认模板不同（契约 params_customized，与 customized 一起点亮「自定义」）。 */
  paramsCustomized: boolean
  /** 配置摘要整行（词汇层纯函数产出）；空串不渲染该行。 */
  configSummary: string
}>()

const rulePackRequired = computed(() => props.rulePackSummary === null || props.rulePackSummary === undefined)

const emit = defineEmits<{
  toggle: [on: boolean]
  'open-settings': []
  'open-rules': []
  'set-mode': [mode: string]
  'open-sites': []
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

const showLevel = computed(() => SCENARIO_LEVEL_SCENARIOS.includes(props.entry.key))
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
.scenario-card-config-summary { margin: 0; font-size: var(--fs-note); line-height: var(--lh-snug); color: var(--text-secondary); }
.scenario-card-rules-summary { display: flex; align-items: center; gap: var(--sp-8); min-width: 0; }
.scenario-card-rules-text { font-size: var(--fs-note); color: var(--text-secondary); }
/* 档位行：模式选择独占一行，不与底行元素争宽。 */
.scenario-card-mode-row { display: flex; align-items: center; }
/* 底部操作行：站点/设置/恢复标准靠右。 */
.scenario-card-foot { margin-top: auto; display: flex; justify-content: flex-end; align-items: center; gap: var(--sp-8); }
.scenario-card-foot-actions { display: flex; align-items: center; gap: var(--sp-8); }
.scenario-card-level { font-size: var(--fs-body); color: var(--text-secondary); }
</style>
