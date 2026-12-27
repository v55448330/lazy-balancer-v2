<template>
  <el-card class="ds-card scenario-card">
    <!-- 一行式紧凑卡（DS-SN-2 三轮裁定 2026-12-28「全部执行」）：头行 = 开关 + 名 +
         说明提示 + 档位 + 状态标签 + ⋯菜单；次行 = 模式段 + 配置摘要（含规则摘要）。
         动作（站点/设置/规则/恢复标准）收进 ⋯ 菜单；说明收进 tooltip。 -->
    <div class="scenario-card-row scenario-card-head">
      <!-- 主开关只改本地意图（DS-SN-3：拨动不直接生效）；只读节点禁用。 -->
      <el-switch :model-value="enabled" :disabled="busy || !canWrite" :aria-label="name" @update:model-value="onToggle" />
      <span class="scenario-card-name">{{ name }}</span>
      <el-tooltip :content="desc" :disabled="desc === ''" :show-after="200" placement="top">
        <el-icon class="scenario-card-info" aria-hidden="true"><InfoFilled /></el-icon>
      </el-tooltip>
      <!-- 档位徽标（DS-SN-4）：档位选择在各场景设置弹框；卡上只显示生效档。 -->
      <span v-if="showLevel" class="scenario-card-level">{{ strengthLevelLabel(level) }}</span>
      <span class="scenario-card-tags">
        <!-- 状态标签只读后端按绑定事实推导的 scenarios[]（DS-SN-2/3）；
             已自定义（warning）叠加在启用态标签上。 -->
        <StatusTag :tone="boolTone(state?.enabled)" disable-transitions>{{ state?.enabled ? t('app.security.scenarios.card.statusEnabled') : t('app.security.scenarios.card.statusDisabled') }}</StatusTag>
        <StatusTag v-if="state?.customized || paramsCustomized" tone="warning" disable-transitions>{{ t('app.security.scenarios.card.statusCustomized') }}</StatusTag>
      </span>
      <el-dropdown trigger="click" @command="onMenuCommand">
        <el-button size="small" link class="scenario-card-more" :aria-label="t('app.security.scenarios.card.menu')" :disabled="busy">
          <el-icon><MoreFilled /></el-icon>
        </el-button>
        <template #dropdown>
          <el-dropdown-menu>
            <el-dropdown-item command="sites">{{ t('app.security.scenarios.card.sites') }}</el-dropdown-item>
            <el-dropdown-item v-if="entry.settings.length > 0" command="settings">{{ t('app.security.scenarios.card.settings') }}</el-dropdown-item>
            <el-dropdown-item v-if="hasRulesEntry" command="rules" :disabled="rulesDisabled">{{ t('app.security.scenarios.rules.entry') }}</el-dropdown-item>
            <el-dropdown-item v-if="state?.customized" command="reset" divided>{{ t('app.security.scenarios.card.restoreStandard') }}</el-dropdown-item>
          </el-dropdown-menu>
        </template>
      </el-dropdown>
    </div>
    <div class="scenario-card-row scenario-card-detail">
      <el-radio-group
        :model-value="mode"
        size="small"
        :disabled="busy || !canWrite"
        :aria-label="t('app.security.scenarios.page.modeLabel')"
        @update:model-value="emit('set-mode', String($event))"
      >
        <el-radio-button v-for="modeOption in SCENARIO_MODES" :key="modeOption" :value="modeOption">{{ scenarioModeLabel(modeOption) }}</el-radio-button>
      </el-radio-group>
      <!-- 配置摘要 + 规则摘要同源合并（DS-SN-2/10/15）；无内容不渲染。 -->
      <span v-if="summaryText !== ''" class="scenario-card-summary">{{ summaryText }}</span>
    </div>
  </el-card>
</template>

<script setup lang="ts">
// 场景卡（DS-SN-2）：一行式紧凑卡。卡上不出现阈值数字；所有动作只 emit 给页面
// （写 intent / 调恢复标准接口），入口收进 ⋯ 菜单。
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { InfoFilled, MoreFilled } from '@element-plus/icons-vue'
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

const isRuleLibrary = computed(() => SCENARIO_RULE_LIBRARY_SCENARIOS.includes(props.entry.key))
const isRulePacks = computed(() => props.entry.key === SCENARIO_RULE_PACK_SCENARIO)

const hasRulesEntry = computed(() => isRuleLibrary.value || isRulePacks.value)
const rulesDisabled = computed(() => isRulePacks.value && rulePackRequired.value)

// 规则摘要短语（DS-SN-10/15）；与配置摘要合并为一行截断展示。
const rulesText = computed(() => {
  if (isRuleLibrary.value) return t('app.security.scenarios.rules.summary', { groups: props.ruleSummary.groups, rules: props.ruleSummary.rules })
  if (isRulePacks.value) {
    return rulePackRequired.value
      ? t('app.security.scenarios.rulePacks.requiresPro')
      : t('app.security.scenarios.rulePacks.summary', { enabled: props.rulePackSummary?.enabled ?? 0, total: props.rulePackSummary?.total ?? 0 })
  }
  return ''
})

const summaryText = computed(() => [props.configSummary, rulesText.value].filter((part) => part !== '').join(' · '))

const onMenuCommand = (command: string): void => {
  if (command === 'sites') emit('open-sites')
  else if (command === 'settings') emit('open-settings')
  else if (command === 'rules') emit('open-rules')
  else if (command === 'reset') emit('reset')
}
</script>

<style scoped>
/* 一行式紧凑卡：两行结构（头行 / 模式+摘要），卡高约为旧版一半（DS-SN-2 三轮）。
   静默卡 + hover 提亮边框（DS-C：页面卡片基线）。 */
.scenario-card :deep(.el-card__body) {
  display: flex;
  flex-direction: column;
  gap: var(--sp-8);
  height: 100%;
}
.scenario-card {
  height: 100%;
  transition: border-color 0.15s ease;
}
.scenario-card:hover {
  border-color: var(--border-strong);
}
.scenario-card-row { display: flex; align-items: center; gap: var(--sp-8); min-width: 0; }
.scenario-card-name {
  font-size: var(--fs-body);
  font-weight: 600;
  color: var(--text-primary);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  min-width: 0;
}
.scenario-card-info { color: var(--text-muted); flex: none; cursor: help; }
.scenario-card-level {
  font-size: var(--fs-note);
  color: var(--text-muted);
  border: 1px solid var(--border-subtle);
  padding: 0 var(--sp-4);
  flex: none;
}
.scenario-card-tags { display: inline-flex; gap: var(--sp-4); margin-left: auto; flex: none; }
.scenario-card-more { flex: none; }
.scenario-card-detail { justify-content: flex-start; }
.scenario-card-detail .el-radio-group { flex: none; }
.scenario-card-summary {
  flex: 1;
  min-width: 0;
  font-size: var(--fs-note);
  color: var(--text-muted);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  text-align: right;
}
</style>
