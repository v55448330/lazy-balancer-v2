<template>
  <el-card class="ds-card scenario-card">
    <!-- 五层固定骨架（DS-SN-29）：① 开关+名称+状态/档位徽标；② 配置摘要；③ 处置与拦截；
         ④ 运行统计或生效范围；⑤ 操作行。所有卡槽位固定，无数据按槽位给事实或 —。 -->
    <div class="scenario-card-row scenario-card-head">
      <el-switch :model-value="enabled" :disabled="busy || !canWrite || proLocked" :aria-label="name" @update:model-value="onToggle" />
      <el-tooltip :content="desc" :disabled="desc === ''" :show-after="200" placement="top">
        <span class="scenario-card-name">{{ name }}<el-icon class="scenario-card-info" aria-hidden="true"><InfoFilled /></el-icon></span>
      </el-tooltip>
      <span class="scenario-card-tags">
        <StatusTag :tone="boolTone(enabled)" disable-transitions>{{ enabled ? t('app.security.scenarios.card.statusEnabled') : t('app.security.scenarios.card.statusDisabled') }}</StatusTag>
        <StatusTag v-if="cardTag.kind !== 'none'" :tone="cardTag.tone" disable-transitions>{{ cardTag.text }}</StatusTag>
      </span>
    </div>

    <div class="scenario-card-summary">
      <template v-if="summaryText !== ''">{{ summaryText }}</template>
      <span v-else class="scenario-card-muted">—</span>
    </div>

    <div class="scenario-card-action-line">
      <span class="scenario-card-line-text">{{ actionLineText }}</span>
    </div>

    <div class="scenario-card-runtime">
      <template v-if="entry.key === 'waitingRoom' && queueRuntime">
        <el-button size="small" link type="primary" @click="queueDialogVisible = true">
          {{ t('app.security.scenarios.card.queueStatsLine', { waiting: queueRuntime.waiting, admitted: queueRuntime.admitted ?? 0, rejected: queueRuntime.rejected ?? 0 }) }}
        </el-button>
      </template>
      <template v-else-if="entry.key === 'autoban' && autobanRuntime">
        <el-button size="small" link type="primary" @click="autobanDialogVisible = true">
          {{ t('app.security.scenarios.card.autobanSummary', { active: autobanRuntime.active, today: autobanRuntime.today }) }}
        </el-button>
        <el-button size="small" link type="primary" @click="recidivismDialogVisible = true">
          {{ t('app.security.scenarios.card.recidivismEntry', { n: autobanRuntime.escalated ?? 0 }) }}
        </el-button>
      </template>
      <template v-else>
        <span class="scenario-card-line-text">{{ scopeSummary !== '' ? scopeSummary : scopeFallback }}</span>
      </template>
    </div>

    <div v-if="proLocked" class="scenario-card-pro-hint">{{ t('app.security.scenarios.settings.proLockedNote') }}</div>

    <div class="scenario-card-actions">
      <span v-if="globalScope" class="scenario-card-global-label">{{ t('app.security.scenarios.card.globalEffective') }}</span>
      <el-button v-else size="small" link type="primary" :disabled="busy" @click="emit('open-sites')">{{ t('app.security.scenarios.card.sitesWithCount', { n: effectiveCount ?? state?.site_count ?? 0 }) }}</el-button>
      <el-button size="small" link type="primary" :disabled="busy || !canWrite || proLocked" @click="emit('open-settings')">{{ t('app.security.scenarios.card.settings') }}</el-button>
      <el-button v-if="hasRulesEntry" size="small" link type="primary" :disabled="busy || rulesDisabled || proLocked" @click="emit('open-rules')">{{ t('app.security.scenarios.rules.entry') }}</el-button>
    </div>

    <!-- 运行明细只读弹框：仅对应场景挂载，打开时由组件自取数据，无 el-form-item。 -->
    <QueueLiveDialog v-if="entry.key === 'waitingRoom'" v-model="queueDialogVisible" />
    <template v-if="entry.key === 'autoban'">
      <AutobanBansDialog v-model="autobanDialogVisible" />
      <RecidivismDialog v-model="recidivismDialogVisible" :writable="false" :blocked-reason="''" :duration="''" @reset="noop" />
    </template>
  </el-card>
</template>

<script setup lang="ts">
// 场景卡（五层固定骨架）：状态面板 + 摘要 + 处置拦截 + 运行/范围 + 入口；所有动作只 emit 给页面。
import { computed, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { InfoFilled } from '@element-plus/icons-vue'
import StatusTag from '@/components/common/StatusTag.vue'
import QueueLiveDialog from '@/components/security/QueueLiveDialog.vue'
import AutobanBansDialog from '@/components/security/AutobanBansDialog.vue'
import RecidivismDialog from '@/components/security/RecidivismDialog.vue'
import { boolTone } from '@/utils/statusTone'
import { SCENARIO_RULE_LIBRARY_SCENARIOS, SCENARIO_RULE_PACK_SCENARIO, scenarioModeLabel, scenarioNameLabel, scenarioNextCardTag } from './scenarioVocabulary.ts'
import type { SecurityScenarioCatalogEntry, SecurityScenarioState } from '@/api/securityScenarios'

const props = withDefaults(defineProps<{
  entry: SecurityScenarioCatalogEntry
  state?: SecurityScenarioState
  enabled: boolean
  busy: boolean
  level: string
  canWrite: boolean
  ruleSummary: { groups: number; rules: number }
  rulePackSummary?: { total: number; enabled: number } | null
  licensePro: boolean
  mode: string
  configSummary: string
  /** 处置与拦截行文本（由页面统一按本地意图参数计算，如「拦截 · 自动 · 默认拦截页面」）。 */
  actionSummary?: string
  /** 非运行态场景的范围/状态摘要（如「生效 12 站」）。 */
  scopeSummary?: string
  effectiveCount?: number
  /** 纯全局配置场景：操作行显示「全局生效」而不显示误导的「生效站点 0」。 */
  globalScope?: boolean
  queueRuntime?: { waiting: number; admitted?: number; rejected?: number; items?: Array<{ position: number; clientIp: string; site: string }> } | null
  autobanRuntime?: { active: number; today: number; escalated?: number; items?: Array<{ ip: string; note: string }> } | null
}>(), { queueRuntime: null, autobanRuntime: null, actionSummary: '', scopeSummary: '', globalScope: false })

const queueDialogVisible = ref(false)
const autobanDialogVisible = ref(false)
const recidivismDialogVisible = ref(false)
const noop = (): void => {}

const rulePackRequired = computed(() => props.rulePackSummary === null || props.rulePackSummary === undefined)

const emit = defineEmits<{
  toggle: [on: boolean]
  'open-settings': []
  'open-rules': []
  'open-sites': []
}>()

const { t } = useI18n()

const name = computed(() => scenarioNameLabel(props.entry.key))

const desc = computed(() => {
  const key = `app.security.scenarios.desc.${props.entry.key}`
  const text = t(key)
  return text === key ? '' : text
})

const onToggle = (on: string | number | boolean): void => {
  emit('toggle', on === true)
}

const isRuleLibrary = computed(() => SCENARIO_RULE_LIBRARY_SCENARIOS.includes(props.entry.key))
const isRulePacks = computed(() => props.entry.key === SCENARIO_RULE_PACK_SCENARIO)

const hasRulesEntry = computed(() => isRuleLibrary.value || isRulePacks.value)
const rulesDisabled = computed(() => isRulePacks.value && rulePackRequired.value)
const proLocked = computed(() => props.state?.available === false || (isRulePacks.value && !props.licensePro))
const cardTag = computed(() => scenarioNextCardTag(props.state, props.entry.has_strength, props.level))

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
const actionLineText = computed(() => props.actionSummary !== '' ? props.actionSummary : (props.entry.has_mode ? scenarioModeLabel(props.mode) : '—'))
const scopeFallback = computed(() => (props.globalScope ? t('app.security.scenarios.card.globalEffective') : t('app.security.scenarios.card.defaultScopeNote')))
</script>

<style scoped>
.scenario-card {
  height: 100%;
  transition: border-color 0.15s ease;
}
.scenario-card:hover {
  border-color: var(--border-strong);
}
.scenario-card :deep(.el-card__body) {
  display: flex;
  flex-direction: column;
  gap: var(--sp-8);
  height: 100%;
}
.scenario-card-row { display: flex; align-items: center; gap: var(--sp-8); min-width: 0; }
.scenario-card-head { align-items: flex-start; min-height: 24px; }
.scenario-card-head .el-switch { flex: none; margin-top: 2px; }
.scenario-card-name {
  flex: 1;
  min-width: 0;
  font-size: var(--fs-body);
  font-weight: 600;
  line-height: 22px;
  color: var(--text-primary);
  overflow-wrap: anywhere;
}
.scenario-card-info { color: var(--text-muted); margin-left: var(--sp-4); vertical-align: -2px; cursor: help; }
.scenario-card-tags { display: inline-flex; gap: var(--sp-4); flex: none; flex-wrap: wrap; justify-content: flex-end; }
.scenario-card-summary {
  min-height: 40px;
  font-size: var(--fs-note);
  color: var(--text-muted);
  line-height: 20px;
  display: -webkit-box;
  -webkit-line-clamp: 2;
  -webkit-box-orient: vertical;
  overflow: hidden;
  overflow-wrap: anywhere;
}
.scenario-card-action-line { min-height: 20px; display: flex; align-items: center; }
.scenario-card-line-text {
  font-size: var(--fs-note);
  color: var(--text-secondary);
  line-height: 20px;
  overflow-wrap: anywhere;
}
.scenario-card-muted { color: var(--text-muted); }
.scenario-card-runtime { display: flex; align-items: center; flex-wrap: wrap; gap: var(--sp-4) var(--sp-12); min-height: var(--control-h); }
.scenario-card-runtime .el-button { margin-left: 0; padding-left: 0; font-variant-numeric: tabular-nums; }
.scenario-card-actions {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: var(--sp-4) var(--sp-12);
  margin-top: auto;
  padding-top: var(--sp-8);
  border-top: 1px solid var(--border-subtle);
}
.scenario-card-actions .el-button + .el-button { margin-left: 0; }
.scenario-card-global-label { font-size: var(--fs-note); color: var(--text-secondary); }
.scenario-card-pro-hint { font-size: var(--fs-note); color: var(--text-secondary); }
</style>
