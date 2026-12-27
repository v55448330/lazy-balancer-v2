<template>
  <div class="page">
    <PageHeader :title="t('app.security.scenarios.page.title')" :desc="t('app.security.scenarios.page.desc')">
      <template #icon><el-icon><Lock /></el-icon></template>
      <template #actions>
        <div class="scenario-strength-entry">
          <span class="scenario-strength-current">{{ strengthEntryLabel }}</span>
          <el-button size="default" :disabled="loading" @click="strengthVisible = true">{{ t('app.security.scenarios.page.adjustStrength') }}</el-button>
          <!-- 模式两段选择（DS-SN-1）：只改本地意图，进未应用提示条（DS-SN-3）。 -->
          <el-radio-group v-model="intent.mode" class="scenario-mode-switch" :aria-label="t('app.security.scenarios.page.modeLabel')">
            <el-radio-button v-for="mode in SCENARIO_MODES" :key="mode" :value="mode">{{ scenarioModeLabel(mode) }}</el-radio-button>
          </el-radio-group>
        </div>
      </template>
    </PageHeader>

    <!-- 主数据失败与空态可区分：保留重试入口（同族页 error-banner 范式） -->
    <el-alert v-if="loadError" type="error" :closable="false" show-icon class="polling-error-alert error-banner">
      <template #title>
        <div class="polling-error-title">
          <span>{{ t('app.security.scenarios.page.loadFailed') }}</span>
          <el-button size="default" link type="danger" :loading="loading" @click="fetchData">{{ t('app.security.scenarios.common.retry') }}</el-button>
        </div>
      </template>
    </el-alert>

    <!-- 未应用提示条（DS-SN-3）：页头下方、随滚动保持可见。变更项数 + 预览并应用 + 放弃；
         只改本地意图的变更才出现。 -->
    <div v-if="changeCount > 0" class="scenario-apply-bar">
      <span class="scenario-apply-bar-text">{{ t('app.security.scenarios.bar.text', { n: changeCount }) }}</span>
      <el-tooltip :disabled="!isReadOnly" :show-after="200" :content="readOnlyMessage">
        <div class="scenario-apply-bar-actions">
          <el-button size="default" :disabled="applying" @click="discardChanges">{{ t('app.security.scenarios.bar.discard') }}</el-button>
          <el-button size="default" type="primary" :loading="applying" :disabled="isReadOnly" @click="previewApply">{{ t('app.security.scenarios.bar.preview') }}</el-button>
        </div>
      </el-tooltip>
    </div>

    <!-- 四个页签（DS-SN-1）：前三个整段替换下方卡网格；第四个是站点适配，独占整屏（DS-SN-12）。 -->
    <el-tabs v-model="activeTab" class="scenario-tabs">
      <el-tab-pane v-for="tab in SCENARIO_TAB_IDS" :key="tab" :label="scenarioTabLabel(tab)" :name="tab" />
    </el-tabs>

    <!-- :key 使切换页签时整段重建（不同页签的卡不共用实例，DS-SN-1）。
         卡上的开关/设置/允许自定义只改本地意图（DS-SN-3）。 -->
    <div v-if="activeTab === 'sites'" class="scenario-sites-pane">
      <ScenarioSitesTable
        :sites="view?.sites ?? []"
        :excluded-keys="intent.scope?.excluded ?? []"
        :site-intents="intent.sites"
        :can-write="canWrite"
        @scale="(site, scale) => setSiteScale(site.caddy_id, scale)"
        @scale-auto="(site) => clearSiteScale(site.caddy_id)"
        @scope="(site, on) => toggleSiteScope(site.caddy_id, on)"
        @open-config="openSiteConfig"
      />
    </div>

    <div v-else v-loading="loading" class="scenario-grid" :key="activeTab">
      <ScenarioCard
        v-for="entry in catalogForTab(activeTab)"
        :key="entry.key"
        :entry="entry"
        :state="stateOf(entry.key)"
        :enabled="intent.enabled[entry.key] === true"
        :customize-allowed="intent.customize_allowed[entry.key] === true"
        :busy="applying || resettingKey === entry.key"
        :can-write="canWrite"
        :rule-summary="ruleSummaryOf(entry.key)"
        :rule-pack-summary="rulePackSummaryOf(entry.key)"
        @toggle="(on) => setEnabled(entry.key, on)"
        @open-settings="openSettings(entry)"
        @open-rules="entry.key === SCENARIO_RULE_PACK_SCENARIO ? openRulePacks() : openRules(entry.key)"
        @toggle-customize="toggleCustomize(entry.key)"
        @reset="resetScenario(entry.key)"
      />
    </div>

    <ScenarioSiteConfigDialog
      v-model:visible="siteConfigVisible"
      :site-name="siteConfigSite?.name ?? ''"
      :site-protocol="siteConfigSite?.protocol ?? 'http'"
      :site-intent="siteConfigIntent"
      :global-enabled="intent.enabled"
      :can-write="canWrite"
      @save-config="applySiteConfig"
    />

    <ScenarioRulesDialog v-model:visible="rulesVisible" :scenario-key="rulesKey" :params="rulesParams" @save-rules="applyRules" />
    <ScenarioRulePacksDialog
      v-model:visible="rulePacksVisible"
      :scenario-key="SCENARIO_RULE_PACK_SCENARIO"
      :params="intent.params[SCENARIO_RULE_PACK_SCENARIO]"
      :catalog="rulePacks"
      @save-rules="applyRulePackRules"
    />
    <ScenarioStrengthDialog v-model:visible="strengthVisible" :levels="view?.strength_levels ?? []" :level="intent.strength" :overrides="intent.strength_overrides" @save="applyStrength" />
    <ScenarioSettingsDialog v-model:visible="settingsVisible" v-if="settingsEntry" :entry="settingsEntry" :params="settingsParams" @save="applySettings" />
    <ScenarioApplyDialog v-model:visible="applyVisible" :mode="applyMode" :result="applyResult ?? emptyApplyResult" :sites="view?.sites ?? []" @confirm="confirmApply" />
  </div>
</template>

<script setup lang="ts">
// 场景防护页（DS-SN-1/3）：本地意图 = 响应 intent 的可编辑副本；拨动开关、
// 改设置、调强度都只改本地意图；预览（dry_run=true）→ 确认（dry_run=false）。
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { Lock } from '@element-plus/icons-vue'
import PageHeader from '@/components/common/PageHeader.vue'
import { toast } from '@/utils/feedback'
import { useAuthStore } from '@/stores/auth'
import {
  applySecurityScenarios,
  getSecurityScenarios,
  resetSecurityScenario,
  type SecurityScenarioApplyResult,
  type SecurityScenarioCatalogEntry,
  type SecurityScenarioIntent,
  type SecurityScenarioSite,
  type SecurityScenarioView,
} from '@/api/securityScenarios'
import {
  SCENARIO_MODES,
  SCENARIO_TAB_IDS,
  SCENARIO_RULE_PACK_SCENARIO,
  scenarioRulePackSummary,
  cloneIntent,
  emptyScenarioIntent,
  scenarioChangeCount,
  scenarioModeLabel,
  scenarioTabLabel,
  strengthLevelLabel,
  scenarioRulesSummary,
  type ScenarioRuleParams,
  type ScenarioSiteIntent,
} from './scenarios/scenarioVocabulary.ts'
import { isScenarioDirty, registerScenarioDiscard, setScenarioDirty } from '@/composables/useScenarioLeaveGuard'
import ScenarioCard from './scenarios/ScenarioCard.vue'
import ScenarioStrengthDialog from './scenarios/ScenarioStrengthDialog.vue'
import ScenarioSettingsDialog from './scenarios/ScenarioSettingsDialog.vue'
import ScenarioRulesDialog from './scenarios/ScenarioRulesDialog.vue'
import ScenarioSiteConfigDialog from './scenarios/ScenarioSiteConfigDialog.vue'
import ScenarioApplyDialog from './scenarios/ScenarioApplyDialog.vue'
import { issueCrsIndexSession, useCrsRuleIndex } from '@/composables/useCrsRuleIndex.ts'
import ScenarioRulePacksDialog from './scenarios/ScenarioRulePacksDialog.vue'
import { request } from '@/utils/api'
import type { APIResponse } from '@/types'
import type { LicenseOverview, RulePackInfo } from '@/types/license'
import ScenarioSitesTable from './scenarios/ScenarioSitesTable.vue'

const { t } = useI18n()
const authStore = useAuthStore()

const isReadOnly = computed(() => authStore.readOnlyReason !== null)
const readOnlyMessage = computed(() => authStore.readOnlyMessage)
const canWrite = computed(() => !isReadOnly.value)

const loading = ref(false)
const loadError = ref(false)
const applying = ref(false)
const resettingKey = ref('')
const activeTab = ref<string>('protect')

const view = ref<SecurityScenarioView | null>(null)
const baseline = ref<SecurityScenarioIntent | null>(null)
const intent = ref<SecurityScenarioIntent>(emptyScenarioIntent())

const strengthVisible = ref(false)
const settingsVisible = ref(false)
const settingsEntry = ref<SecurityScenarioCatalogEntry | null>(null)
const rulesVisible = ref(false)
const rulesKey = ref('')
const applyVisible = ref(false)
const applyMode = ref<'preview' | 'result'>('preview')
const applyResult = ref<SecurityScenarioApplyResult | null>(null)

const emptyApplyResult: SecurityScenarioApplyResult = { dry_run: false, applied: false, reloaded: false, actions: [], notices: [] }

const changeCount = computed(() => (baseline.value === null ? 0 : scenarioChangeCount(intent.value, baseline.value)))

watch(changeCount, (count) => {
  setScenarioDirty(count > 0)
})

// 结果弹框关闭后重读：应用已落库，页面回到服务端真相（意图与状态都刷新）。
watch(applyVisible, (open) => {
  if (open || applyMode.value !== 'result') return
  applyMode.value = 'preview'
  void fetchData()
})

const fetchData = async (): Promise<void> => {
  loading.value = true
  try {
    const data = await getSecurityScenarios()
    view.value = data
    baseline.value = cloneIntent(data.intent)
    intent.value = cloneIntent(data.intent)
    loadError.value = false
  } catch {
    loadError.value = true
  } finally {
    loading.value = false
  }
}

const catalogForTab = (tab: string): SecurityScenarioCatalogEntry[] => (view.value?.catalog ?? []).filter((entry) => entry.has_card && entry.tab === tab)

const stateOf = (key: string) => view.value?.scenarios.find((state) => state.key === key)

const strengthEntryLabel = computed(() => {
  const hasOverrides = Object.keys(intent.value.strength_overrides ?? {}).length > 0
  if (hasOverrides) return t('app.security.scenarios.strength.customizedTitle', { level: strengthLevelLabel(intent.value.strength) })
  return strengthLevelLabel(intent.value.strength)
})

const setEnabled = (key: string, on: boolean): void => {
  intent.value.enabled[key] = on
}

const toggleCustomize = (key: string): void => {
  intent.value.customize_allowed[key] = intent.value.customize_allowed[key] !== true
}

const settingsParams = computed(() =>
  settingsEntry.value === null ? {} : (intent.value.params[settingsEntry.value.key] ?? {}),
)

const openSettings = (entry: SecurityScenarioCatalogEntry): void => {
  settingsEntry.value = entry
  settingsVisible.value = true
}

const applySettings = (params: Record<string, unknown>): void => {
  if (settingsEntry.value === null) return
  intent.value.params[settingsEntry.value.key] = params
}

const applyStrength = (level: string, overrides: Record<string, number>): void => {
  intent.value.strength = level
  intent.value.strength_overrides = { ...overrides }
}

const setSiteScale = (siteKey: string, scale: string): void => {
  intent.value.sites[siteKey] = { scale }
}

const clearSiteScale = (siteKey: string): void => {
  delete intent.value.sites[siteKey]
}

// 参与防护（DS-SN-7）：关 = 排除名单加 caddy_id，开 = 移除；scope.all 恒 true，
// 不引入新语义。这是未应用的本地变更（DS-SN-3）。
const toggleSiteScope = (siteKey: string, on: boolean): void => {
  const excluded = intent.value.scope?.excluded ?? []
  const next = on
    ? excluded.filter((key) => key !== siteKey)
    : (excluded.includes(siteKey) ? excluded : [...excluded, siteKey])
  intent.value.scope = { all: true, excluded: next }
}

// 场景关联规则（DS-SN-10）：规则索引是页面级单例，首次进入页面取一次；摘要按每个
// 场景当前的意图参数实时计算。弹框保存只写本地意图（DS-SN-3），进未应用提示条。
const ruleDirectory = useCrsRuleIndex()
const ruleIndex = ruleDirectory.options
const ruleSummaryOf = (key: string): { groups: number; rules: number } =>
  scenarioRulesSummary((intent.value.params[key] ?? {}) as ScenarioRuleParams, ruleIndex.value)
const rulesParams = computed<ScenarioRuleParams>(() => (rulesKey.value === '' ? {} : ((intent.value.params[rulesKey.value] ?? {}) as ScenarioRuleParams)))
const openRules = (key: string): void => {
  rulesKey.value = key
  rulesVisible.value = true
}
const applyRules = (params: ScenarioRuleParams): void => {
  if (rulesKey.value === '') return
  // 只合并规则选择两键，同场景的其它设置项保持原值。
  intent.value.params[rulesKey.value] = { ...(intent.value.params[rulesKey.value] ?? {}), ...params }
}


// 站点级配置（DS-SN-13）：继承全局、可覆盖开关。弹框保存只写本地意图的该站点条目
// （保留同条目里的规模覆盖），进未应用提示条（DS-SN-3）。
const siteConfigVisible = ref(false)
const siteConfigSite = ref<SecurityScenarioSite | null>(null)
const siteConfigIntent = computed<ScenarioSiteIntent>(() => (siteConfigSite.value === null ? {} : (intent.value.sites[siteConfigSite.value.caddy_id] ?? {})))
const openSiteConfig = (site: SecurityScenarioSite): void => {
  siteConfigSite.value = site
  siteConfigVisible.value = true
}
const applySiteConfig = (siteIntent: ScenarioSiteIntent): void => {
  if (siteConfigSite.value === null) return
  const caddyId = siteConfigSite.value.caddy_id
  const merged: ScenarioSiteIntent = { ...(intent.value.sites[caddyId] ?? {}), ...siteIntent }
  // 规模覆盖仍取原条目（弹框不改它）；两样都没有时删掉条目，保持意图干净。
  if (siteIntent.scale === undefined && intent.value.sites[caddyId]?.scale !== undefined) merged.scale = intent.value.sites[caddyId]?.scale
  if (merged.scale === undefined && (merged.enabled === undefined || Object.keys(merged.enabled).length === 0)) {
    delete intent.value.sites[caddyId]
    return
  }
  if (merged.scale === undefined) delete merged.scale
  intent.value.sites[caddyId] = merged
}

// 恢复标准是服务端动作（DS-SN-2）：调用恢复标准接口并重新读取页面数据。
const resetScenario = async (key: string): Promise<void> => {
  resettingKey.value = key
  try {
    await resetSecurityScenario(key)
    toast.success(t('app.security.scenarios.card.restoreDone'))
    await fetchData()
  } catch {
    // 拦截器已按服务端稳定键顶部提示
  } finally {
    resettingKey.value = ''
  }
}

// 虚拟补丁（DS-SN-15）：规则库目录来自 /license 的 rule_packs（与策略页同一来源）；摘要按已安装库
// 与当前意图参数实时计算。没有安装任何库（社区版）时摘要为 null，卡片显示「需要专业版」。
const rulePacks = ref<RulePackInfo[]>([])
const loadRulePackCatalog = async (): Promise<void> => {
  try {
    const res = await request.get<APIResponse<LicenseOverview>>('/license', { silent: true })
    rulePacks.value = res.data?.rule_packs ?? []
  } catch {
    rulePacks.value = []
  }
}
const rulePackSummaryOf = (key: string) =>
  key === SCENARIO_RULE_PACK_SCENARIO ? scenarioRulePackSummary(intent.value.params[key], rulePacks.value) : undefined
const rulePacksVisible = ref(false)
const openRulePacks = (): void => {
  rulePacksVisible.value = true
}
const applyRulePackRules = (params: { disabled_packs: string[]; excluded_rules: Record<string, string[]> }): void => {
  intent.value.params[SCENARIO_RULE_PACK_SCENARIO] = params
}
void loadRulePackCatalog()

// 没有任何变更时不进入预览，直接提示（DS-SN-6）。
const previewApply = async (): Promise<void> => {
  if (changeCount.value === 0) {
    toast.info(t('app.security.scenarios.apply.noChanges'))
    return
  }
  applying.value = true
  try {
    applyResult.value = await applySecurityScenarios(intent.value, true)
    applyMode.value = 'preview'
    applyVisible.value = true
  } catch {
    // 拦截器已按服务端稳定键顶部提示
  } finally {
    applying.value = false
  }
}

const confirmApply = async (): Promise<void> => {
  if (applying.value) return
  applying.value = true
  try {
    applyResult.value = await applySecurityScenarios(intent.value, false)
    applyMode.value = 'result'
  } catch {
    // 拦截器已按服务端稳定键顶部提示
  } finally {
    applying.value = false
  }
}

// 放弃 = 丢弃本地意图并重新读取，不调用任何写接口（DS-SN-3）。
const discardChanges = async (): Promise<void> => {
  await fetchData()
}

// 未保存守卫（DS-SN-3）：侧栏切页走 AppLayout 的统一确认；刷新/关闭走
// beforeunload（全站非路由驱动，同 Settings.vue 口径）。
const handleBeforeUnload = (event: BeforeUnloadEvent): void => {
  if (!isScenarioDirty()) return
  event.preventDefault()
  event.returnValue = ''
}

onMounted(() => {
  window.addEventListener('beforeunload', handleBeforeUnload)
  registerScenarioDiscard(() => {
    void discardChanges()
  })
  void fetchData()
  void ruleDirectory.ensureForDialog(issueCrsIndexSession())
})

onUnmounted(() => {
  window.removeEventListener('beforeunload', handleBeforeUnload)
  registerScenarioDiscard(null)
  setScenarioDirty(false)
})
</script>

<style scoped>
.scenario-strength-entry { display: flex; align-items: center; gap: var(--sp-8); }
.scenario-strength-current { font-size: var(--fs-body); color: var(--text-secondary); }
.scenario-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(360px, 1fr)); gap: var(--page-gap); }
.scenario-sites-pane { min-height: 0; }
/* 吸顶：滚动容器是 el-main，页头不固定，贴容器顶部即可（DS-SN-3）。 */
.scenario-apply-bar {
  position: sticky;
  top: 0;
  z-index: var(--z-sticky);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--sp-16);
  padding: var(--sp-8) var(--sp-16);
  border: 1px solid var(--border);
  background: var(--surface-card);
}
.scenario-apply-bar-text { font-size: var(--fs-body); color: var(--text-primary); }
.scenario-apply-bar-actions { display: flex; align-items: center; gap: var(--sp-8); }
</style>
