<template>
  <el-card class="ds-card scenario-card" :class="{ 'is-off': !enabled }">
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
      <div class="scenario-card-hero">
        <div class="scenario-hero-main">
          <div class="scenario-hero-numline"><span class="scenario-hero-num">{{ model.hero.num }}</span><span class="scenario-hero-unit">{{ model.hero.unit }}</span></div>
          <div class="scenario-hero-cap" :title="model.hero.caption">{{ model.hero.caption }}</div>
        </div>
        <div class="scenario-hero-side">
          <div class="scenario-hero-side-v" :title="model.hero.sideValue">{{ model.hero.sideValue }}</div>
          <div class="scenario-hero-side-l">{{ model.hero.sideLabel }}</div>
        </div>
      </div>
      <div class="scenario-card-kv-rows">
        <div v-for="(row, i) in model.rows.slice(0, 4)" :key="i" class="scenario-kv-row">
          <span class="scenario-kv-label">{{ row.label }}</span>
          <span class="scenario-kv-value" :title="row.value">{{ row.value }}</span>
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
      <div v-else class="scenario-card-act-note" :class="{ 'is-off': !enabled }" :title="actionSummary">
        <span class="scenario-act-dot" aria-hidden="true" />
        <span class="scenario-act-text">{{ enabled ? actionLineText : t('app.security.scenarios.card.hk.activatePrefix', { text: actionLineText }) }}</span>
      </div>
    </div>

    <div class="scenario-card-actions">
      <span v-if="globalScope" class="scenario-card-global-label">{{ t('app.security.scenarios.card.globalEffective') }}</span>
      <el-button v-else size="small" link type="primary" class="scenario-card-scope-btn" :disabled="busy" @click="emit('open-sites')">{{ scopeButtonText }}</el-button>
      <div class="scenario-card-btn-group">
        <el-button v-if="entry.key === 'waitingRoom'" size="small" data-test="card-queue-detail-btn" @click="queueDialogVisible = true">{{ queueRuntime ? t('app.security.scenarios.card.queueDetailCount', { n: queueRuntime.waiting }) : t('app.security.scenarios.card.queueDetail') }}</el-button>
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
// 场景卡原型 B：图标标题行 → 核心指标横幅 → 固定3行键值清单 → 处置/实时行 → 唯一范围入口与设置按钮。
import { computed, ref, type Component } from 'vue'
import { hasOwn } from '@/utils/hasOwn'
import { useI18n } from 'vue-i18n'
import {
  Aim, CircleCheck, Collection, Connection, Files, Filter, FolderOpened,
  InfoFilled, Key, Lightning, Link, Lock, MapLocation, Monitor, Odometer,
  Operation, SetUp, Stopwatch, Timer, Tools, UserFilled, Warning,
} from '@element-plus/icons-vue'
import StatusTag from '@/components/common/StatusTag.vue'
import QueueLiveDialog from '@/components/security/QueueLiveDialog.vue'
import AutobanBansDialog from '@/components/security/AutobanBansDialog.vue'
import RecidivismDialog from '@/components/security/RecidivismDialog.vue'
import { boolTone } from '@/utils/statusTone'
import { SCENARIO_RULE_LIBRARY_SCENARIOS, SCENARIO_RULE_PACK_SCENARIO, scenarioHeroKvSummary, scenarioModeLabel, scenarioNameLabel, scenarioNextCardTag, type ScenarioCardSummaryModel } from './scenarioVocabulary.ts'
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
  configSummary?: string
  summaryModel?: ScenarioCardSummaryModel
  actionSummary?: string
  scopeSummary?: string
  effectiveCount?: number
  siteTargetCount?: number
  globalScope?: boolean
  queueRuntime?: { waiting: number; admitted?: number; rejected?: number; items?: Array<{ position: number; clientIp: string; site: string }> } | null
  autobanRuntime?: { active: number; today: number; escalated?: number; items?: Array<{ ip: string; note: string }> } | null
}>(), { queueRuntime: null, autobanRuntime: null, actionSummary: '', scopeSummary: '', globalScope: false, siteTargetCount: undefined, summaryModel: undefined })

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
const onToggle = (on: string | number | boolean): void => { emit('toggle', on === true) }
const isRuleLibrary = computed(() => SCENARIO_RULE_LIBRARY_SCENARIOS.includes(props.entry.key))
const isRulePacks = computed(() => props.entry.key === SCENARIO_RULE_PACK_SCENARIO)
const hasRulesEntry = computed(() => isRuleLibrary.value || isRulePacks.value)
const rulesDisabled = computed(() => isRulePacks.value && rulePackRequired.value)
const proLocked = computed(() => props.state?.available === false || (isRulePacks.value && !props.licensePro))
const cardTag = computed(() => scenarioNextCardTag(props.state, props.entry.has_strength, props.level))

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

const model = computed<ScenarioCardSummaryModel>(() => props.summaryModel ?? scenarioHeroKvSummary(props.entry.key, {}, undefined, { enabled: props.enabled }))
const cardIcon = computed<Component>(() => (hasOwn(SCENARIO_ICONS, props.entry.key) ? SCENARIO_ICONS[props.entry.key] : undefined) ?? (hasOwn(SCENARIO_TAB_ICONS, props.entry.tab) ? SCENARIO_TAB_ICONS[props.entry.tab] : undefined) ?? SetUp)
const actionLineText = computed(() => props.actionSummary !== '' ? props.actionSummary : (props.entry.has_mode ? scenarioModeLabel(props.mode) : '—'))
const scopeButtonText = computed(() => props.enabled
  ? t('app.security.scenarios.card.hk.scopeTargetBtn', { n: props.siteTargetCount ?? 0 })
  : t('app.security.scenarios.card.hk.scopeOnEnableBtn', { n: props.siteTargetCount ?? 0 }))
</script>

<style scoped>
.scenario-card {
  height: 100%;
  min-height: 264px;
  transition: border-color 0.15s ease;
}
.scenario-card:hover { border-color: var(--border-strong); }
.scenario-card.is-off { background: var(--el-fill-color-extra-light, var(--el-bg-color)); }
.scenario-card :deep(.el-card__body) {
  display: flex;
  flex-direction: column;
  gap: var(--sp-6, var(--sp-8));
  padding: var(--sp-20);
  height: 100%;
}
.scenario-card-head { display: flex; align-items: flex-start; gap: var(--sp-12); min-width: 0; min-height: 56px; flex: none; }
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
.scenario-card-title-box { flex: 1; min-width: 0; display: flex; flex-direction: column; gap: var(--sp-6); }
.scenario-card-title-row { display: flex; align-items: flex-start; justify-content: space-between; gap: var(--sp-8); min-width: 0; }
.scenario-card-title-row .el-switch { flex: none; margin-top: 2px; }
.scenario-card-name { flex: 1; min-width: 0; font-size: var(--fs-base); font-weight: 600; line-height: var(--lh-snug); color: var(--text-primary); overflow-wrap: anywhere; }
.scenario-card-info { color: var(--text-muted); font-size: var(--icon-xs); margin-left: var(--sp-4); vertical-align: -1px; cursor: help; }
.scenario-card-tags { display: flex; flex-wrap: nowrap; gap: var(--sp-4); height: var(--tag-h); overflow: hidden; }
.scenario-card-summary { display: flex; flex-direction: column; gap: var(--sp-8); min-width: 0; flex: 1; }
.scenario-card-hero {
  flex: none;
  box-sizing: border-box;
  height: 62px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--sp-8);
  padding: var(--sp-8) var(--sp-12);
  background: var(--el-color-primary-light-9, var(--primary-bg));
  border: 1px solid var(--border-subtle);
  border-radius: 0;
  max-height: 62px;
}
.scenario-hero-main { min-width: 0; }
.scenario-hero-numline { display: flex; align-items: baseline; gap: var(--sp-4); min-width: 0; }
.scenario-hero-num { font-size: var(--fs-stat); font-weight: 700; line-height: var(--lh-tight); color: var(--primary); font-variant-numeric: tabular-nums; }
.scenario-hero-unit { font-size: var(--fs-note); font-weight: 600; color: var(--text-regular); }
.scenario-hero-cap { font-size: var(--fs-caption); color: var(--text-muted); margin-top: var(--sp-4); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.scenario-hero-side { text-align: right; min-width: 0; flex-shrink: 1; }
.scenario-hero-side-v { font-size: var(--fs-body); font-weight: 600; color: var(--text-primary); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.scenario-hero-side-l { font-size: var(--fs-caption); color: var(--text-muted); margin-top: var(--sp-4); }
.scenario-card-kv-rows { display: flex; flex-direction: column; min-width: 0; flex: none; }
.scenario-kv-row { display: flex; align-items: center; justify-content: space-between; gap: var(--sp-6, var(--sp-8)); height: 23px; border-bottom: 1px solid var(--border-subtle); min-width: 0; }
.scenario-kv-row:last-child { border-bottom: none; }
.scenario-kv-label { color: var(--text-secondary); font-size: var(--fs-caption); flex: none; }
.scenario-kv-value { color: var(--text-primary); font-weight: 500; font-size: var(--fs-note); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; min-width: 0; text-align: right; }
.scenario-card-runtime { display: flex; align-items: center; flex-wrap: nowrap; gap: var(--sp-4) var(--sp-8); height: var(--control-h); flex: none; overflow: hidden; }
.scenario-card-runtime .el-button { margin-left: 0; padding-left: 0; font-variant-numeric: tabular-nums; }
.scenario-card-meta-icon { flex: none; font-size: var(--icon-sm); color: var(--text-muted); }
.scenario-card-act-note {
  display: flex;
  align-items: center;
  gap: var(--sp-6);
  width: 100%;
  min-width: 0;
  padding: var(--sp-4) var(--sp-8);
  background: var(--el-fill-color-lighter, var(--surface-stripe));
  border-left: 2px solid var(--primary);
  font-size: var(--fs-note);
  color: var(--text-regular);
}
.scenario-card-act-note.is-off { background: transparent; border-left-color: var(--border-strong); color: var(--text-muted); }
.scenario-act-dot { width: 6px; height: 6px; flex: none; background: var(--primary); }
.scenario-card-act-note.is-off .scenario-act-dot { background: var(--text-muted); }
.scenario-act-text { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; min-width: 0; }
.scenario-card-actions {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: nowrap;
  height: 32px;
  flex: none;
  gap: var(--sp-4) var(--sp-8);
  border-top: 1px solid var(--border-subtle);
  margin-top: auto;
  padding-top: var(--sp-8);
}
.scenario-card-btn-group { display: flex; align-items: center; gap: var(--sp-8); margin-left: auto; }
.scenario-card-actions .el-button + .el-button { margin-left: 0; }
.scenario-card-global-label { font-size: var(--fs-note); color: var(--text-secondary); }
</style>

.scenario-card-scope-btn { flex: 0 1 auto; min-width: 0; overflow: hidden; }
.scenario-card-scope-btn :deep(span) { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.scenario-card-btn-group { flex: none; margin-left: auto; }
.scenario-card { min-height: 0; }
