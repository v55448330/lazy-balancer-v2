<template>
  <el-card class="ds-card scenario-card">
    <!-- 五层固定骨架（DS-SN-29）保留，视觉精修为 iconGridActions：图标徽标+名称+开关/标签 →
         2 列摘要网格 → 处置与拦截横条 → 运行/范围元信息 → 顶线分隔操作行。 -->
    <div class="scenario-card-head">
      <span class="scenario-card-icon-tile" aria-hidden="true"><el-icon><component :is="cardIcon" /></el-icon></span>
      <div class="scenario-card-title-box">
        <div class="scenario-card-title-row">
          <el-tooltip :content="desc" :disabled="desc === ''" :show-after="200" placement="top">
            <span class="scenario-card-name">{{ name }}<el-icon class="scenario-card-info" aria-hidden="true"><InfoFilled /></el-icon></span>
          </el-tooltip>
          <el-switch :model-value="enabled" :disabled="busy || !canWrite || proLocked" :aria-label="name" @update:model-value="onToggle" />
        </div>
        <div class="scenario-card-tags">
          <StatusTag :tone="boolTone(enabled)" disable-transitions>{{ enabled ? t('app.security.scenarios.card.statusEnabled') : t('app.security.scenarios.card.statusDisabled') }}</StatusTag>
          <StatusTag v-if="cardTag.kind !== 'none'" :tone="cardTag.tone" disable-transitions>{{ cardTag.text }}</StatusTag>
        </div>
      </div>
    </div>

    <div class="scenario-card-summary">
      <div v-if="summaryCells.length > 0" class="scenario-card-grid">
        <div v-for="(item, index) in summaryCells" :key="index" class="scenario-card-cell">
          <span v-if="item.label" class="scenario-card-cell-label">{{ item.label }}</span>
          <span class="scenario-card-cell-text" :title="item.text">{{ item.text }}</span>
        </div>
      </div>
      <span v-else class="scenario-card-muted">—</span>
    </div>

    <div class="scenario-card-action-line">
      <div class="scenario-card-action-strip">
        <div class="scenario-card-strip-tags">
          <StatusTag
            v-for="(part, i) in actionParts"
            :key="`${i}-${part}`"
            tone="info"
            class="scenario-strip-tag"
            disable-transitions
          >{{ part }}</StatusTag>
        </div>
      </div>
    </div>

    <div class="scenario-card-runtime">
      <template v-if="entry.key === 'waitingRoom' && queueRuntime">
        <el-icon class="scenario-card-meta-icon" aria-hidden="true"><Stopwatch /></el-icon>
        <el-button size="small" link type="primary" @click="queueDialogVisible = true">
          {{ t('app.security.scenarios.card.queueStatsLine', { waiting: queueRuntime.waiting, admitted: queueRuntime.admitted ?? 0, rejected: queueRuntime.rejected ?? 0 }) }}
        </el-button>
      </template>
      <template v-else-if="entry.key === 'autoban' && autobanRuntime">
        <el-icon class="scenario-card-meta-icon" aria-hidden="true"><Lightning /></el-icon>
        <el-button size="small" link type="primary" @click="autobanDialogVisible = true">
          {{ t('app.security.scenarios.card.autobanSummary', { active: autobanRuntime.active, today: autobanRuntime.today }) }}
        </el-button>
        <el-button size="small" link type="primary" @click="recidivismDialogVisible = true">
          {{ t('app.security.scenarios.card.recidivismEntry', { n: autobanRuntime.escalated ?? 0 }) }}
        </el-button>
      </template>
      <template v-else>
        <el-icon class="scenario-card-meta-icon" aria-hidden="true"><MapLocation /></el-icon>
        <span class="scenario-card-line-text">{{ scopeSummary !== '' ? scopeSummary : scopeFallback }}</span>
      </template>
    </div>

    <div v-if="proLocked" class="scenario-card-pro-hint">{{ t('app.security.scenarios.settings.proLockedNote') }}</div>

    <div class="scenario-card-actions">
      <span v-if="globalScope" class="scenario-card-global-label">{{ t('app.security.scenarios.card.globalEffective') }}</span>
      <el-button v-else size="small" link type="primary" :disabled="busy" @click="emit('open-sites')">{{ t('app.security.scenarios.card.sitesWithCount', { n: effectiveCount ?? state?.site_count ?? 0 }) }}</el-button>
      <div class="scenario-card-btn-group">
        <el-button size="small" type="primary" plain :disabled="busy || !canWrite || proLocked" @click="emit('open-settings')">{{ t('app.security.scenarios.card.settings') }}</el-button>
        <el-button v-if="hasRulesEntry" size="small" :disabled="busy || rulesDisabled || proLocked" @click="emit('open-rules')">{{ t('app.security.scenarios.rules.entry') }}</el-button>
      </div>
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
import { computed, ref, type Component } from 'vue'
import { hasOwn } from '@/utils/hasOwn'
import { useI18n } from 'vue-i18n'
import {
  Aim, CircleCheck, Collection, Connection, Files, Filter, FolderOpened,
  InfoFilled, Key, Lightning, Link, Lock, MapLocation, Monitor, Odometer, Operation,
  SetUp, Stopwatch, Timer, Tools, UserFilled, Warning,
} from '@element-plus/icons-vue'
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
  /** 可选结构化摘要项（label 可选）；不传时按 ' · ' 拆分 configSummary 并附规则摘要。 */
  configItems?: Array<{ label?: string; text: string }>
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

// 卡面语义图标按稳定场景键映射（DS-SN-9），未登记的新场景按分类回落，不报错。
const SCENARIO_ICONS: Record<string, Component> = {
  webAttack: Lock,
  dataLeak: Files,
  responseHeaders: Operation,
  sensitiveFiles: FolderOpened,
  hotlink: Link,
  csrf: Key,
  falsePositive: Filter,
  cc: Odometer,
  pathRateLimit: Timer,
  loginProtect: UserFilled,
  errorRateLimit: Warning,
  waitingRoom: Stopwatch,
  autoban: Lightning,
  threatIntel: Aim,
  geo: MapLocation,
  trustSources: CircleCheck,
  trustedProxy: Connection,
  adminProtect: Monitor,
  listLinkage: Collection,
  virtualPatch: Tools,
}
const SCENARIO_TAB_ICONS: Record<string, Component> = {
  protect: Lock,
  traffic: Odometer,
  access: Key,
}

const summaryText = computed(() => [props.configSummary, rulesText.value].filter((part) => part !== '').join(' · '))
const summaryCells = computed<Array<{ label?: string; text: string }>>(() => {
  if (props.configItems !== undefined) return props.configItems.slice(0, 4)
  if (summaryText.value === '') return []
  const parts = props.configSummary.split(' · ').map((part) => part.trim()).filter((part) => part !== '').map((text) => ({ text }))
  if (rulesText.value !== '') parts.push({ text: rulesText.value })
  return parts.slice(0, 4)
})
const cardIcon = computed<Component>(() => (hasOwn(SCENARIO_ICONS, props.entry.key) ? SCENARIO_ICONS[props.entry.key] : undefined) ?? (hasOwn(SCENARIO_TAB_ICONS, props.entry.tab) ? SCENARIO_TAB_ICONS[props.entry.tab] : undefined) ?? SetUp)
const actionLineText = computed(() => props.actionSummary !== '' ? props.actionSummary : (props.entry.has_mode ? scenarioModeLabel(props.mode) : '—'))
const actionParts = computed(() => actionLineText.value.split(' · ').map((part) => part.trim()).filter((part) => part !== ''))
const scopeFallback = computed(() => (props.globalScope ? t('app.security.scenarios.card.globalEffective') : t('app.security.scenarios.card.defaultScopeNote')))
</script>

<style scoped>
.scenario-card {
  height: 100%;
  min-height: 264px;
  transition: border-color 0.15s ease;
}
.scenario-card:hover {
  border-color: var(--border-strong);
}
.scenario-card :deep(.el-card__body) {
  display: flex;
  flex-direction: column;
  gap: var(--sp-12);
  height: 100%;
}
.scenario-card-head {
  display: flex;
  align-items: flex-start;
  gap: var(--sp-12);
  min-width: 0;
}
.scenario-card-icon-tile {
  width: var(--sp-32);
  height: var(--sp-32);
  flex: none;
  display: flex;
  align-items: center;
  justify-content: center;
  font-size: var(--icon-md);
  border-radius: 0;
  background: var(--el-color-primary-light-9, var(--primary-bg));
  color: var(--primary);
}
.scenario-card-title-box {
  flex: 1;
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: var(--sp-6);
}
.scenario-card-title-row { display: flex; align-items: flex-start; gap: var(--sp-8); min-width: 0; }
.scenario-card-title-row .el-switch { flex: none; margin-top: 2px; }
.scenario-card-name {
  flex: 1;
  min-width: 0;
  font-size: var(--fs-base);
  font-weight: 600;
  line-height: var(--lh-snug);
  color: var(--text-primary);
  overflow-wrap: anywhere;
}
.scenario-card-info { color: var(--text-muted); font-size: var(--icon-xs); margin-left: var(--sp-4); vertical-align: -1px; cursor: help; }
.scenario-card-tags { display: flex; flex-wrap: wrap; gap: var(--sp-4); min-height: var(--tag-h); }
.scenario-card-summary { min-height: 64px; flex: 1; min-width: 0; padding: var(--sp-4) 0; }
.scenario-card-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: var(--sp-8) var(--sp-12);
  align-content: start;
}
.scenario-card-cell {
  display: flex;
  align-items: center;
  justify-content: flex-start;
  gap: var(--sp-6);
  padding: var(--sp-4) 0 var(--sp-4) var(--sp-8);
  border-left: 2px solid var(--primary);
  min-width: 0;
  min-height: 28px;
}
.scenario-card-cell-label { font-size: var(--fs-note); line-height: var(--lh-tight); color: var(--text-muted); overflow-wrap: anywhere; }
.scenario-card-cell-text {
  font-size: var(--fs-body);
  font-weight: 500;
  color: var(--text-primary);
  line-height: var(--lh-base);
  overflow: hidden;
  display: -webkit-box;
  -webkit-line-clamp: 2;
  -webkit-box-orient: vertical;
}
.scenario-card-action-line { min-height: var(--control-h); display: flex; align-items: stretch; }
.scenario-card-action-strip {
  flex: 1;
  display: flex;
  align-items: center;
  gap: var(--sp-6);
  min-width: 0;
  padding: var(--sp-6) var(--sp-8);
  background: var(--el-fill-color-lighter, var(--surface-stripe));
  border: 1px solid var(--border-subtle);
  border-left: 2px solid var(--primary);
}
.scenario-card-strip-icon { flex: none; font-size: var(--icon-sm); color: var(--primary); }
.scenario-card-line-text {
  font-size: var(--fs-note);
  color: var(--text-regular);
  line-height: var(--lh-base);
  overflow-wrap: anywhere;
}
.scenario-card-muted { font-size: var(--fs-note); color: var(--text-muted); }
.scenario-card-runtime { display: flex; align-items: center; flex-wrap: wrap; gap: var(--sp-4) var(--sp-8); min-height: var(--control-h); }
.scenario-card-meta-icon { flex: none; font-size: var(--icon-sm); color: var(--text-muted); }
.scenario-card-runtime .el-button { margin-left: 0; padding-left: 0; font-variant-numeric: tabular-nums; }
.scenario-card-actions {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: var(--sp-4) var(--sp-8);
  border-top: 1px solid var(--border-subtle);
  margin-top: auto;
  padding-top: var(--sp-8);
}
.scenario-card-btn-group { display: flex; align-items: center; gap: var(--sp-8); margin-left: auto; }
.scenario-card-actions .el-button + .el-button { margin-left: 0; }
.scenario-card-global-label { font-size: var(--fs-note); color: var(--text-secondary); }
.scenario-card-pro-hint { font-size: var(--fs-note); color: var(--text-secondary); }

.scenario-card-strip-tags { display: flex; flex-wrap: wrap; align-items: center; gap: var(--sp-4); min-width: 0; width: 100%; }
.scenario-strip-tag { max-width: 100%; flex: 0 1 auto; }
.scenario-strip-tag:first-child { font-weight: 600; }
</style>
