<template>
  <el-card class="ds-card scenario-card">
    <!-- 场景卡（DS-SN-2 四轮裁定 2026-12-28）：卡片 = 状态面板 + 入口，不承担表单职责。
         行1 开关 + 场景名（可换行不截断）+ 状态标签；行2 生效档位 · 处置模式（只读，改过显示自定义）；
         行3 配置摘要（含规则摘要，最多两行）；行4 操作按钮常驻：生效站点 / 设置 / 规则。
         拦截/仅观察在设置弹框配置，卡上只显示。所有动作只 emit 给页面。 -->
    <div class="scenario-card-row scenario-card-head">
      <!-- 主开关只改本地意图（DS-SN-3：拨动不直接生效）；只读节点禁用。 -->
      <el-switch :model-value="enabled" :disabled="busy || !canWrite || proLocked" :aria-label="name" @update:model-value="onToggle" />
      <el-tooltip :content="desc" :disabled="desc === ''" :show-after="200" placement="top">
        <span class="scenario-card-name">{{ name }}<el-icon class="scenario-card-info" aria-hidden="true"><InfoFilled /></el-icon></span>
      </el-tooltip>
      <span class="scenario-card-tags">
        <StatusTag :tone="boolTone(state?.enabled)" disable-transitions>{{ state?.enabled ? t('app.security.scenarios.card.statusEnabled') : t('app.security.scenarios.card.statusDisabled') }}</StatusTag>
        <StatusTag v-if="cardTag.kind !== 'none'" :tone="cardTag.tone" disable-transitions>{{ cardTag.text }}</StatusTag>
      </span>
    </div>
    <!-- 档位已并入合并标签；这一行仅显示处置模式（有处置语义时）。 -->
    <div v-if="entry.has_mode" class="scenario-card-row scenario-card-meta">
      <span class="scenario-card-mode">{{ scenarioModeLabel(mode) }}</span>
    </div>
    <!-- 配置摘要 + 规则摘要同源合并（DS-SN-2/10/15）；无内容不渲染；最多两行。 -->
    <div v-if="summaryText !== ''" class="scenario-card-summary">{{ summaryText }}</div>
    <div v-if="proLocked" class="scenario-card-pro-hint">{{ t('app.security.scenarios.settings.proLockedNote') }}</div>
    <!-- 运行状态区：数据由页面经 props 下发，卡片自身不发请求、不轮询。 -->
    <div v-if="entry.key === 'waitingRoom' && queueRuntime" class="scenario-card-runtime">
      <el-button size="small" link type="primary" @click="queueDialogVisible = true">{{ t('app.security.scenarios.card.queueWaiting', { n: queueRuntime.waiting }) }}</el-button>
    </div>
    <div v-else-if="entry.key === 'autoban' && autobanRuntime" class="scenario-card-runtime">
      <el-button size="small" link type="primary" @click="autobanDialogVisible = true">{{ t('app.security.scenarios.card.autobanSummary', { active: autobanRuntime.active, today: autobanRuntime.today }) }}</el-button>
    </div>
    <!-- 操作行常驻：生效站点与设置恒在；规则仅规则类且可用。 -->
    <div class="scenario-card-actions">
      <el-button size="small" link type="primary" :disabled="busy" @click="emit('open-sites')">{{ t('app.security.scenarios.card.sitesWithCount', { n: state?.site_count ?? 0 }) }}</el-button>
      <el-button size="small" link type="primary" :disabled="busy || !canWrite || proLocked" @click="emit('open-settings')">{{ t('app.security.scenarios.card.settings') }}</el-button>
      <el-button v-if="hasRulesEntry" size="small" link type="primary" :disabled="busy || rulesDisabled || proLocked" @click="emit('open-rules')">{{ t('app.security.scenarios.rules.entry') }}</el-button>
    </div>

    <!-- 只读运行明细弹框：不放进任何表单容器，内部零 el-form-item。 -->
    <el-dialog v-model="queueDialogVisible" class="dlg-form scenario-runtime-dialog" width="min(720px, 94vw)" append-to-body>
      <template #header>
        <DialogHeader :icon="List" :title="t('app.security.scenarios.card.queueDialogTitle')" tone="primary" />
      </template>
      <el-table class="ds-table" :data="queueRuntime?.items ?? []" size="small" max-height="360" :empty-text="t('app.security.scenarios.card.queueEmpty')">
        <el-table-column prop="position" :label="t('app.security.scenarios.card.colPosition')" width="112" class-name="is-num" />
        <el-table-column prop="clientIp" :label="t('app.security.scenarios.card.colClientIp')" width="200" show-overflow-tooltip />
        <el-table-column prop="site" :label="t('app.security.scenarios.card.colSite')" min-width="240" show-overflow-tooltip />
      </el-table>
      <template #footer>
        <el-button size="default" @click="queueDialogVisible = false">{{ t('app.security.scenarios.common.close') }}</el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="autobanDialogVisible" class="dlg-form scenario-runtime-dialog" width="min(720px, 94vw)" append-to-body>
      <template #header>
        <DialogHeader :icon="List" :title="t('app.security.scenarios.card.autobanDialogTitle')" tone="primary" />
      </template>
      <el-table class="ds-table" :data="autobanRuntime?.items ?? []" size="small" max-height="360" :empty-text="t('app.security.scenarios.card.autobanEmpty')">
        <el-table-column prop="ip" :label="t('app.security.scenarios.card.colIp')" width="220" show-overflow-tooltip />
        <el-table-column prop="note" :label="t('app.security.scenarios.card.colNote')" min-width="320" show-overflow-tooltip />
      </el-table>
      <template #footer>
        <el-button size="default" @click="autobanDialogVisible = false">{{ t('app.security.scenarios.common.close') }}</el-button>
      </template>
    </el-dialog>
  </el-card>
</template>

<script setup lang="ts">
// 场景卡（DS-SN-2）：状态面板 + 入口。卡上不出现阈值数字，不做模式切换；所有动作只 emit 给页面
// （写 intent / 打开设置或规则弹框）。运行明细由页面拉取后经 props 下发。
import { computed, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { InfoFilled, List } from '@element-plus/icons-vue'
import DialogHeader from '@/components/DialogHeader.vue'
import StatusTag from '@/components/common/StatusTag.vue'
import { boolTone } from '@/utils/statusTone'
import { SCENARIO_RULE_LIBRARY_SCENARIOS, SCENARIO_RULE_PACK_SCENARIO, scenarioModeLabel, scenarioNameLabel, scenarioNextCardTag, scenarioBlockPagePart } from './scenarioVocabulary.ts'
import type { SecurityScenarioCatalogEntry, SecurityScenarioState } from '@/api/securityScenarios'

const props = withDefaults(defineProps<{
  entry: SecurityScenarioCatalogEntry
  state?: SecurityScenarioState
  enabled: boolean
  busy: boolean
  /** 生效强度档（覆盖 ?? 全局；仅 has_strength 的场景显示）。 */
  level: string
  canWrite: boolean
  /** 规则摘要（DS-SN-10）：{组数, 条数}；仅规则库类场景使用。 */
  ruleSummary: { groups: number; rules: number }
  /** 规则库摘要（DS-SN-15）：{总数, 启用数}；null = 没有安装任何规则库（社区版，显示需要专业版）。 */
  rulePackSummary?: { total: number; enabled: number } | null
  /** 专业版授权已激活（虚拟补丁未授权时开关 / 设置 / 规则禁用）。 */
  licensePro: boolean
  /** 生效处置模式 = 覆盖 ?? 全局；只读显示，在设置弹框里改。 */
  mode: string
  /** 配置摘要整行（词汇层纯函数产出）；空串不渲染该行。 */
  configSummary: string
  /** 排队等待室运行状态（仅排队等待室卡片下发）。 */
  queueRuntime?: { waiting: number; items: Array<{ position: number; clientIp: string; site: string }> } | null
  /** 自动封禁运行状态（仅自动封禁卡片下发）。 */
  autobanRuntime?: { active: number; today: number; items: Array<{ ip: string; note: string }> } | null
}>(), { queueRuntime: null, autobanRuntime: null })

const queueDialogVisible = ref(false)
const autobanDialogVisible = ref(false)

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
  // 词条未覆盖的场景键（后端新增而词条未跟上）不渲染裸键，留空说明行。
  return text === key ? '' : text
})

const onToggle = (on: string | number | boolean): void => {
  emit('toggle', on === true)
}

const isRuleLibrary = computed(() => SCENARIO_RULE_LIBRARY_SCENARIOS.includes(props.entry.key))
const isRulePacks = computed(() => props.entry.key === SCENARIO_RULE_PACK_SCENARIO)

const hasRulesEntry = computed(() => isRuleLibrary.value || isRulePacks.value)
const rulesDisabled = computed(() => isRulePacks.value && rulePackRequired.value)
// 需要专业版授权的场景在无授权时锁定：不允许开启和设置（判定=真实授权状态）。
const proLocked = computed(() => props.state?.available === false || (isRulePacks.value && !props.licensePro))
const cardTag = computed(() => scenarioNextCardTag(props.state, props.entry.has_strength, props.level))

// 规则摘要短语（DS-SN-10/15）；与配置摘要合并展示。
const rulesText = computed(() => {
  if (isRuleLibrary.value) return t('app.security.scenarios.rules.summary', { groups: props.ruleSummary.groups, rules: props.ruleSummary.rules })
  if (isRulePacks.value) {
    return rulePackRequired.value
      ? t('app.security.scenarios.rulePacks.requiresPro')
      : t('app.security.scenarios.rulePacks.summary', { enabled: props.rulePackSummary?.enabled ?? 0, total: props.rulePackSummary?.total ?? 0 })
  }
  return ''
})

const summaryText = computed(() => [props.configSummary, rulesText.value, scenarioBlockPagePart(props.state?.block_page)].filter((part) => part !== '').join(' · '))
</script>

<style scoped>
/* 场景卡：状态面板 + 入口（DS-SN-2 四轮）。静默卡 + hover 提亮边框（DS-C：页面卡片基线）。 */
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
.scenario-card-head { align-items: flex-start; }
.scenario-card-head .el-switch { flex: none; margin-top: 2px; }
/* 场景名占满头行余量，长名换行不截断；说明图标跟随名字。 */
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
.scenario-card-meta {
  font-size: var(--fs-note);
  color: var(--text-muted);
}
.scenario-card-level { flex: none; }
.scenario-card-meta-sep { flex: none; }
.scenario-card-mode { flex: none; }
.scenario-card-summary {
  font-size: var(--fs-note);
  color: var(--text-muted);
  line-height: 20px;
  display: -webkit-box;
  -webkit-line-clamp: 2;
  -webkit-box-orient: vertical;
  overflow: hidden;
  overflow-wrap: anywhere;
}
.scenario-card-runtime { display: flex; align-items: center; min-height: var(--control-h); }
.scenario-card-runtime .el-button { margin-left: 0; padding-left: 0; font-variant-numeric: tabular-nums; }
.scenario-card-actions {
  display: flex;
  flex-wrap: wrap;
  gap: var(--sp-4) var(--sp-12);
  margin-top: auto;
  padding-top: var(--sp-8);
  border-top: 1px solid var(--border-subtle);
}
.scenario-card-actions .el-button + .el-button { margin-left: 0; }
.scenario-card-pro-hint { font-size: var(--fs-note); color: var(--text-secondary); }
</style>
