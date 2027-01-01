<template>
  <div class="page">
    <PageHeader :title="t('app.security.scenarios.page.title')" :desc="t('app.security.scenarios.page.desc')">
      <template #icon><el-icon><Lock /></el-icon></template>
      <template #actions>
        <!-- 站点范围（DS-SN-1 修订）：站点适配页签撤除，弹框整体复用站点表（DS-SN-12）。 -->
        <el-button size="default" :disabled="loading" @click="sitesDialogVisible = true">{{ t('app.security.scenarios.page.sitesScope') }}</el-button>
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
      <el-tooltip :disabled="changeLines.length === 0" :show-after="200" placement="bottom-start">
        <template #content><span style="white-space: pre-line;">{{ changeLines.join('\n') }}</span></template>
        <span class="scenario-apply-bar-text">{{ t('app.security.scenarios.bar.text', { n: changeCount }) }}</span>
      </el-tooltip>
      <el-tooltip :disabled="!isReadOnly" :show-after="200" :content="readOnlyMessage">
        <div class="scenario-apply-bar-actions">
          <el-button size="default" :disabled="applying" @click="discardChanges">{{ t('app.security.scenarios.bar.discard') }}</el-button>
          <el-button size="default" type="primary" :loading="applying" :disabled="isReadOnly" @click="previewApply">{{ t('app.security.scenarios.bar.preview') }}</el-button>
        </div>
      </el-tooltip>
    </div>

    <!-- 四个页签（DS-SN-1 修订）：全部场景 + 三个分类；站点适配不再占用页签（DS-SN-12）。 -->
    <el-tabs v-model="activeTab" class="scenario-tabs">
      <el-tab-pane v-for="tab in SCENARIO_TAB_IDS" :key="tab" :label="scenarioTabLabel(tab)" :name="tab" />
    </el-tabs>

    <!-- :key 使切换页签时整段重建（不同页签的卡不共用实例，DS-SN-1）。「全部场景」按类型
         分组并带分类子标题；卡上的开关/模式/设置/允许自定义只改本地意图（DS-SN-3）。 -->
    <div v-loading="loading" class="scenario-groups" :key="activeTab">
      <section v-for="group in groupsForTab" :key="group.tab" class="scenario-group">
        <h3 v-if="activeTab === 'all'" class="scenario-group-title">{{ scenarioTabLabel(group.tab) }}</h3>
        <div class="scenario-grid">
          <ScenarioCard
            v-for="entry in group.entries"
            :key="entry.key"
            :entry="entry"
            :state="cardStateOf(entry.key)"
            :enabled="intent.enabled[entry.key] === true"
            :busy="applying"
            :can-write="canWrite"
            :rule-summary="ruleSummaryOf(entry.key)"
            :rule-pack-summary="rulePackSummaryOf(entry.key)"
            :license-pro="proActive"
            :mode="effectiveModeOf(entry.key)"
            :level="effectiveLevelOf(entry.key)"
            :summary-model="cardSummaryModelOf(entry.key)"
            :site-target-count="stateOf(entry.key)?.site_count ?? 0"
            :action-summary="actionSummaryOf(entry.key)"
            :global-scope="isGlobalOnlyScenario(entry.key)"
            :queue-runtime="entry.key === 'waitingRoom' ? queueRuntime : null"
            :autoban-runtime="entry.key === 'autoban' ? autobanRuntime : null"
            @toggle="(on) => setEnabled(entry.key, on)"
            @open-settings="openSettings(entry)"
            @open-rules="entry.key === SCENARIO_RULE_PACK_SCENARIO ? openRulePacks() : openRules(entry.key)"
            @open-sites="openBinding(entry.key)"
          />
        </div>
      </section>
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

    <ScenarioRulesDialog
      v-model:visible="rulesVisible"
      :scenario-key="rulesKey"
      :params="rulesParams"
      :level="rulesKey ? effectiveLevelOf(rulesKey) : 'standard'"
      :level-defaults="rulesKey ? (view?.level_defaults_by_level?.[rulesKey]?.[effectiveLevelOf(rulesKey)] ?? {}) : {}"
      @save-rules="applyRules"
    />
    <ScenarioRulePacksDialog
      v-model:visible="rulePacksVisible"
      :scenario-key="SCENARIO_RULE_PACK_SCENARIO"
      :params="intent.params[SCENARIO_RULE_PACK_SCENARIO]"
      :catalog="rulePacks"
      @save-rules="applyRulePackRules"
    />
    <ScenarioSettingsDialog
      v-model:visible="settingsVisible"
      v-if="settingsEntry"
      :entry="settingsEntry"
      :params="settingsParams"
      :level="settingsEntry ? effectiveLevelOf(settingsEntry.key) : 'standard'"
      :levels="view?.strength_levels ?? []"
      :scales="view?.scales ?? []"
      :scale-effective="settingsEntry ? (stateOf(settingsEntry.key)?.scale_effective ?? []) : []"
      :sites="view?.sites ?? []"
      :headers-effective="settingsEntry ? (stateOf(settingsEntry.key)?.headers_effective ?? { hsts_enabled: false, hsts_max_age: 0, csp_mode: '', csp_template: '', frame_ancestors: '' }) : { hsts_enabled: false, hsts_max_age: 0, csp_mode: '', csp_template: '', frame_ancestors: '' }"
      :mode="settingsEntry ? effectiveModeOf(settingsEntry.key) : 'blocking'"
      :threat-lists="settingsEntry ? (stateOf(settingsEntry.key)?.threat_lists ?? []) : []"
      :blacklist-list-id="settingsEntry ? (stateOf(settingsEntry.key)?.blacklist_list_id ?? 0) : 0"
      :level-defaults="settingsEntry ? (view?.level_defaults_by_level?.[settingsEntry.key] ?? {}) : {}"
      :hsts-options="view?.hsts_max_age_options ?? []"
      :current-params="settingsEntry ? (stateOf(settingsEntry.key)?.current_params ?? {}) : {}"
      :scene-enabled="settingsEntry ? intent.enabled[settingsEntry.key] === true : false"
      :autotune-allowed="view?.autotune_allowed === true"
      :node-count="view?.node_count ?? 1"
      :shared-cc-params="(intent.params.cc ?? {}) as Record<string, unknown>"
      :cc-level-defaults="view?.level_defaults_by_level?.cc ?? {}"
      @save="applySettings"
      @cc-extras="applyCcExtras"
    />
    <ScenarioApplyDialog v-model:visible="applyVisible" :mode="applyMode" :result="applyResult ?? emptyApplyResult" :summary="changeLines" :sites="view?.sites ?? []" @confirm="confirmApply" />

    <!-- 生效站点弹框（DS-SN-12 修订）：整体复用站点表——scope/规模/参与防护/站点级配置保持。 -->
    <el-dialog v-model="sitesDialogVisible" class="dlg-form scenario-sites-dialog" width="min(1180px, 94vw)" :close-on-click-modal="false">
      <template #header>
        <DialogHeader :icon="Share" :title="t('app.security.scenarios.page.effectiveSitesTitle')" tone="primary" />
      </template>
      <ScenarioSitesTable
        :sites="view?.sites ?? []"
        :excluded-keys="intent.scope?.excluded ?? []"
        :site-intents="intent.sites"
        :can-write="canWrite"
        :autotune-allowed="view?.autotune_allowed === true"
        @scope="(site, on) => toggleSiteScope(site.caddy_id, on)"
        @open-config="openSiteConfig"
      />
      <template #footer>
        <el-button size="default" @click="sitesDialogVisible = false">{{ t('app.security.scenarios.common.close') }}</el-button>
      </template>
    </el-dialog>

    <!-- 卡片绑定弹框（DS-SN-17）：每场景站点三态，只改本地意图（DS-SN-3）。 -->
    <ScenarioSiteBindingDialog
      v-model:visible="bindingVisible"
      :scenario-key="bindingKey"
      :sites="view?.sites ?? []"
      :site-intents="intent.sites"
      :global-enabled="intent.enabled"
      :excluded-keys="intent.scope?.excluded ?? []"
      :can-write="canWrite"
      @override="applySiteBinding"
      :bound-count="stateOf(bindingKey)?.site_count ?? 0"
      :applying="applying"
      :has-pending-changes="changeCount > 0"
      @apply-changes="applySiteChangesNow"
    />
  </div>
</template>

<script setup lang="ts">
import { scenarioHeroKvSummary, strengthLevelLabel, type ScenarioCardSummaryModel } from './scenarios/scenarioVocabulary'
// 场景防护页（DS-SN-1/3）：本地意图 = 响应 intent 的可编辑副本；拨动开关、
// 改设置、调强度都只改本地意图；预览（dry_run=true）→ 确认（dry_run=false）。
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { Lock, Share } from '@element-plus/icons-vue'
import { builtinBlockPageLabel } from '@/utils/builtinBlockPages'
import PageHeader from '@/components/common/PageHeader.vue'
import DialogHeader from '@/components/DialogHeader.vue'
import { toast } from '@/utils/feedback'
import { useAuthStore } from '@/stores/auth'
import {
  applySecurityScenarios,
  getSecurityScenarios,
  type SecurityScenarioApplyResult,
  type SecurityScenarioCatalogEntry,
  type SecurityScenarioIntent,
  type SecurityScenarioSite,
  type SecurityScenarioView,
} from '@/api/securityScenarios'
import {
  SCENARIO_TAB_IDS,
  SCENARIO_CARD_TAB_IDS,
  SCENARIO_RULE_PACK_SCENARIO,
  scenarioTabLabel,
  
  scenarioParamsCustomizedLocal,
  scenarioEffectiveMode,
  scenarioEffectiveLevel,
  setScenarioModeOverride,
  setScenarioSiteOverride,
  scenarioRulesSummary,
  scenarioRulePackSummary,
  scenarioChangeCount,
  scenarioChangeLines,
  scenarioThreatDefaultRefs,
  cloneIntent,
  emptyScenarioIntent,
  type ScenarioRuleParams,
  type ScenarioSiteIntent,
  type ScenarioSiteOverrideChoice,
  scenarioModeLabel,
  scenarioWord } from './scenarios/scenarioVocabulary'

import { isScenarioDirty, registerScenarioDiscard, setScenarioDirty } from '@/composables/useScenarioLeaveGuard'
import ScenarioCard from './scenarios/ScenarioCard.vue'
import ScenarioSiteBindingDialog from './scenarios/ScenarioSiteBindingDialog.vue'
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
const activeTab = ref<string>('all')

const view = ref<SecurityScenarioView | null>(null)
const baseline = ref<SecurityScenarioIntent | null>(null)
const intent = ref<SecurityScenarioIntent>(emptyScenarioIntent())

const settingsVisible = ref(false)
const settingsEntry = ref<SecurityScenarioCatalogEntry | null>(null)
const rulesVisible = ref(false)
const rulesKey = ref('')
const applyVisible = ref(false)
const applyMode = ref<'preview' | 'result'>('preview')
const applyResult = ref<SecurityScenarioApplyResult | null>(null)

const emptyApplyResult: SecurityScenarioApplyResult = { dry_run: false, applied: false, reloaded: false, actions: [], notices: [] }

const changeCount = computed(() => (baseline.value === null ? 0 : scenarioChangeCount(intent.value, baseline.value)))
// 变更概要（单源）：待应用条 tooltip 与预览弹框共用。
const changeLines = computed(() => (baseline.value === null ? [] : scenarioChangeLines(intent.value, baseline.value)))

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
    void loadRuntimeCards()
  } catch {
    loadError.value = true
  } finally {
    loading.value = false
  }
}

// 「全部场景」按类型分组（子标题 = 页签词条），其余页签单组（DS-SN-1 修订）。
const groupsForTab = computed<{ tab: string; entries: SecurityScenarioCatalogEntry[] }[]>(() => {
  const catalog = (view.value?.catalog ?? []).filter((entry) => entry.has_card)
  if (activeTab.value !== 'all') return [{ tab: activeTab.value, entries: catalog.filter((entry) => entry.tab === activeTab.value) }]
  return SCENARIO_CARD_TAB_IDS.map((tab) => ({ tab, entries: catalog.filter((entry) => entry.tab === tab) }))
})

const stateOf = (key: string) => view.value?.scenarios.find((state) => state.key === key)
const cardStateOf = (key: string) => {
  const base = stateOf(key)
  if (!base) return undefined
  const cat = view.value?.catalog.find((c) => c.key === key)
  const ld = view.value?.level_defaults_by_level?.[key]?.[effectiveLevelOf(key)] ?? {}
  const localCustom = scenarioParamsCustomizedLocal(
    (intent.value.params[key] ?? {}) as Record<string, unknown>,
    ld as Record<string, unknown>,
    (cat?.default_params ?? {}) as Record<string, unknown>,
    cat?.level_param_keys ?? [],
  )
  return { ...base, params_customized: localCustom }
}

const setEnabled = (key: string, on: boolean): void => {
  intent.value.enabled[key] = on
}

// 每场景档位（DS-SN-2 修订）：显示生效档位 = 覆盖 ?? 全局；改动写覆盖、进未应用提示条。
const effectiveModeOf = (key: string): string => scenarioEffectiveMode(intent.value.mode, intent.value.mode_overrides, key)

// 每场景强度档（契约 2026-12-28）：生效档 = 覆盖 ?? 全局；档位在设置弹框选择。
// CC 流量防护与异常行为限制共享同一个强度档位（两卡卡片标签与生效预览同步）。
const effectiveLevelOf = (key: string): string =>
  scenarioEffectiveLevel(intent.value.strength, intent.value.level_overrides, key)

// 配置摘要（DS-SN-2 修订）：该场景生效档叠上微调后交给词汇层纯函数。
const levelRowOf = (key: string) => ({
  ...((view.value?.strength_levels ?? []).find((level) => level.level === effectiveLevelOf(key)) ?? {}),
  ...intent.value.strength_overrides,
})
const summaryParamsOf = (key: string): Record<string, unknown> => {
  const entry = view.value?.catalog.find((c) => c.key === key)
  const lvKeys = entry?.level_param_keys ?? []
  const defParams = (entry?.default_params ?? {}) as Record<string, unknown>
  const curParams = (stateOf(key)?.current_params ?? {}) as Record<string, unknown>
  const savedParams = (intent.value.params[key] ?? {}) as Record<string, unknown>
  const nonLevelDef: Record<string, unknown> = {}
  const nonLevelCur: Record<string, unknown> = {}
  for (const [k, v] of Object.entries(defParams)) if (!lvKeys.includes(k)) nonLevelDef[k] = v
  for (const [k, v] of Object.entries(curParams)) if (!lvKeys.includes(k)) nonLevelCur[k] = v
  const levelDefRaw = view.value?.level_defaults_by_level?.[key]?.[effectiveLevelOf(key)] ?? {}
  // CC 判据阈值含节点均摊与覆盖投影，卡片摘要真值由 scale_effective（opts.scaleItem）提供；
  // 这里不预填未均摊的档位原始基准值，避免把档位基准误当用户覆盖值优先显示；手动覆盖仍由 savedParams/current_params 带入。
  const levelDef = key === 'cc' ? { cc_multiplier: (levelDefRaw as Record<string, unknown>).cc_multiplier } : levelDefRaw
  const merged: Record<string, unknown> = { ...nonLevelDef, ...levelDef, ...nonLevelCur, ...savedParams }
  if (key === 'threatIntel') merged.list_refs = scenarioThreatDefaultRefs(stateOf(key)?.threat_lists ?? [], savedParams.list_refs)
  if (key === 'falsePositive' && !Array.isArray(merged.categories)) {
    merged.categories = (entry?.false_positive_categories ?? []).filter((c) => c.default).map((c) => c.key)
  }
  if (key === 'sensitiveFiles' && !Array.isArray(merged.categories)) {
    merged.categories = (entry?.sensitive_file_categories ?? []).map((c) => c.key)
  }
  if (key === 'geo' && merged.mode === undefined) merged.mode = 'deny'
  return merged
}
const cardSummaryModelOf = (key: string): ScenarioCardSummaryModel => {
  const summaryParams = summaryParamsOf(key)
  const hstsSec = typeof summaryParams.hsts_max_age === 'number' ? summaryParams.hsts_max_age : 0
  const hstsOpt = (view.value?.hsts_max_age_options ?? []).find((o) => o.seconds === hstsSec)
  const pTrigger = typeof summaryParams.trigger_action === 'string' ? summaryParams.trigger_action : ''
  return scenarioHeroKvSummary(key, summaryParams, levelRowOf(key), {
    enabled: intent.value.enabled[key] === true,
    levelLabel: strengthLevelLabel(effectiveLevelOf(key)),
    modeLabel: scenarioModeLabel(effectiveModeOf(key)),
    triggerActionLabel: pTrigger ? scenarioWord(`app.security.scenarios.settings.action.${pTrigger}`, pTrigger) : '',
    blockPageName: effectiveBlockPageName(key),
    ruleSummary: ruleSummaryOf(key),
    rulePackSummary: rulePackSummaryOf(key),
    hstsDays: hstsOpt?.days,
    trustEntryCount: stateOf(key)?.trust_entry_count,
    hideTokensEffective: summaryParams.hide_server_tokens === true,
    scaleItem: currentScaleEffectiveRow(),
    scaleSourceText: currentScaleSourceText(),
    sharedTriggerAction: sharedCcActionLabel(),
  })
}

import { ccDominantScaleKey } from './scenarios/scenarioSplitCards.ts'
import type { ScenarioSettingsExtra } from './scenarios/scenarioSplitCards.ts'
import { scenarioScaleLabel, isGlobalOnlyScenarioKey } from './scenarios/scenarioVocabulary.ts'

const currentScaleMode = (): 'manual' | 'auto' => {
  const sites = view.value?.sites ?? []
  const autoCount = sites.filter((s) => (s as unknown as Record<string, unknown>).scale_source === 'auto').length
  return autoCount > 0 && view.value?.autotune_allowed === true ? 'auto' : 'manual'
}
const currentScaleEffectiveRow = () => {
  const items = stateOf('cc')?.scale_effective ?? []
  const scales = view.value?.scales?.length ? view.value.scales.map((s) => s.key) : ['personal', 'business', 'heavy', 'api']
  const manualScale = (sitesMostManualScale(view.value?.sites ?? [])) || 'business'
  const dominant = ccDominantScaleKey(view.value?.sites ?? [], manualScale, currentScaleMode())
  const idx = Math.max(0, scales.indexOf(dominant))
  return items[idx] ?? items[1] ?? null
}
const sitesMostManualScale = (sites: ReadonlyArray<{ scale?: string }>): string => {
  for (const s of sites) if (s.scale) return s.scale
  return 'business'
}
const currentScaleSourceText = (): string => {
  if (currentScaleMode() === 'auto') return t('app.security.scenarios.settings.note.scaleModeAuto')
  const sites = view.value?.sites ?? []
  const dom = ccDominantScaleKey(sites, sitesMostManualScale(sites), 'manual')
  return scenarioScaleLabel(dom)
}
const sharedCcActionLabel = (): string => {
  const p = (intent.value.params.cc ?? {}) as Record<string, unknown>
  const action = typeof p.trigger_action === 'string' && p.trigger_action ? p.trigger_action : 'challenge'
  return scenarioWord(`app.security.scenarios.settings.action.${action}`, action)
}

const isGlobalOnlyScenario = (key: string): boolean => isGlobalOnlyScenarioKey(key)

const blockPageCatalog = ref<Array<{ id: number; name: string; name_key?: string; is_default?: boolean }>>([])
const loadBlockPageCatalog = async (): Promise<void> => {
  try {
    const res = await request.get<APIResponse<Array<{ id: number; name: string; name_key?: string; is_default?: boolean }>>>('/security/block-pages', { silent: true })
    blockPageCatalog.value = res.data ?? []
  } catch { blockPageCatalog.value = [] }
}
void loadBlockPageCatalog()

const effectiveBlockPageName = (key: string): string => {
  const savedBp = intent.value.params[key]?.block_page
  const stBp = stateOf(key)?.block_page?.id
  const pageId = typeof savedBp === 'number' && savedBp > 0 ? savedBp : (typeof stBp === 'number' && stBp > 0 ? stBp : 0)
  const all = blockPageCatalog.value
  const found = (pageId > 0 ? all.find((p) => p.id === pageId) : undefined) ?? all.find((p) => p.is_default) ?? all[0]
  return found ? builtinBlockPageLabel(found, 'name', (k) => t(k)) : (stateOf(key)?.block_page?.name ?? '—')
}

const actionSummaryOf = (key: string): string => {
  const p = (intent.value.params[key] ?? {}) as Record<string, unknown>
  const cat = view.value?.catalog.find((c) => c.key === key)
  const parts: string[] = []
  if (key === 'falsePositive') return t('app.security.scenarios.card.fpActionShort')
  if (key === 'responseHeaders') return t('app.security.scenarios.card.respHeaderAction')
  if (key === 'autoban') return t('app.security.scenarios.card.autobanAction')
  if (key === 'adminProtect') return t('app.security.scenarios.card.adminProtectAction')
  if (key === 'trustedProxy') return t('app.security.scenarios.card.trustedProxyAction')
  if (key === 'trustSources' || key === 'trust') return t('app.security.scenarios.card.trustActionShort')
  if (key === 'waitingRoom') return scenarioWord('app.security.scenarios.settings.action.queue', 'queue')
  if (key === 'geo') {
    const gm = p.mode === 'allow' ? 'modeAllow' : 'modeDeny'
    parts.push(t(`app.security.policies.geo.${gm}`))
  } else if (key === 'cc' || key === 'pathRateLimit' || key === 'errorRateLimit') {
    if (key === 'cc' && typeof p.trigger_action === 'string' && p.trigger_action !== '') {
      parts.push(scenarioWord(`app.security.scenarios.settings.action.${p.trigger_action}`, p.trigger_action))
    } else {
      parts.push(t('app.security.scenarios.card.rateLimitAction'))
    }
  } else if (cat?.has_mode) {
    parts.push(scenarioModeLabel(effectiveModeOf(key)))
  } else if (key === 'virtualPatch' && p.detection_only === true) {
    parts.push(scenarioModeLabel('detection'))
  } else if (intent.value.mode_overrides?.[key]) {
    // 目录 has_mode=false 但存在模式覆盖时，按生效覆盖档显示，不硬编码拦截
    parts.push(scenarioModeLabel(effectiveModeOf(key)))
  } else {
    parts.push(scenarioModeLabel('blocking'))
  }
  const hasBlockPageOpt = (cat?.settings.includes('block_page') || key === 'hotlink' || key === 'csrf' || key === 'loginProtect' || key === 'errorRateLimit' || key === 'pathRateLimit') && !isGlobalOnlyScenario(key)
  if (hasBlockPageOpt && effectiveModeOf(key) !== 'detection') {
    const respMode = typeof p.block_response_mode === 'string' ? p.block_response_mode : 'auto'
    parts.push(respMode === 'html'
      ? t('app.security.scenarios.card.respHtmlShort')
      : respMode === 'json'
        ? t('app.security.scenarios.card.respJsonShort')
        : t('app.security.scenarios.card.respAutoShort'))
    parts.push(`${t('app.security.scenarios.settings.label.block_page')}: ${effectiveBlockPageName(key)}`)
  }
  if (parts.length === 0) parts.push(scenarioModeLabel(effectiveModeOf(key)))
  return parts.join(' · ')
}

// 目标适用站数（范围排除与不支持后）：仅作卡片唯一「站点范围」入口的说明，不与服务端已绑定数混称。
const settingsParams = computed(() =>
  settingsEntry.value === null ? {} : (intent.value.params[settingsEntry.value.key] ?? {}),
)

const openSettings = (entry: SecurityScenarioCatalogEntry): void => {
  settingsEntry.value = entry
  settingsVisible.value = true
}

const applyCcExtras = (extra?: ScenarioSettingsExtra): void => {
  if (!extra) return
  const activeKey = settingsEntry.value?.key
  if (activeKey !== 'cc') return
  const level = effectiveLevelOf('cc')
  const overrides = { ...(intent.value.level_overrides ?? {}) }
  for (const k of ['cc']) {
    if (level === intent.value.strength) delete overrides[k]
    else overrides[k] = level
  }
  intent.value.level_overrides = overrides
  if (typeof extra.ccMultiplier === 'number' && Number.isFinite(extra.ccMultiplier)) {
    const ccDef = Number(view.value?.level_defaults_by_level?.cc?.[level]?.cc_multiplier ?? 1)
    const ccParams: Record<string, unknown> = { ...((intent.value.params.cc ?? {}) as Record<string, unknown>) }
    if (Math.abs(extra.ccMultiplier - ccDef) > 0.0001) ccParams.cc_multiplier = extra.ccMultiplier
    else delete ccParams.cc_multiplier
    intent.value.params.cc = ccParams
  }
  if (extra.scaleMode) {
    const ccScaleParams: Record<string, unknown> = { ...((intent.value.params.cc ?? {}) as Record<string, unknown>) }
    ccScaleParams.scale_mode = extra.scaleMode
    intent.value.params.cc = ccScaleParams
  }
  if (extra.siteScale) {
    for (const s of view.value?.sites ?? []) {
      if (s.protocol === 'tcp') continue
      if (extra.siteScale.mode === 'manual') setSiteScale(s.caddy_id, extra.siteScale.manualScale)
      else clearSiteScale(s.caddy_id)
    }
  }
}

const applySettings = (params: Record<string, unknown>, level: string, mode: string): void => {
  if (settingsEntry.value === null) return
  const key = settingsEntry.value.key
  intent.value.params[key] = params
  // 档位 / 处置覆盖只对有该语义的场景写入（能力标志=后端目录，单一事实源）；
  // 否则无档位语义的场景会凭空产生一条伪待应用变更。
  if (settingsEntry.value.has_strength) {
    // 档位覆盖只记与全局不同的项：选回全局档即删键，不产生伪待应用变更。
    const overrides = { ...(intent.value.level_overrides ?? {}) }
    if (level === intent.value.strength) delete overrides[key]
    else overrides[key] = level
    intent.value.level_overrides = overrides
  }
  if (settingsEntry.value.has_mode) {
    // 处置模式同口径（四轮裁定：模式在设置弹框配置）：与全局相同即删键。
    intent.value.mode_overrides = setScenarioModeOverride(intent.value.mode_overrides, key, mode, intent.value.mode)
  }
}

import { withSiteScale } from './scenarios/scenarioVocabulary'

const writeSiteScale = (siteKey: string, scale?: string): void => {
  const next = withSiteScale(intent.value.sites[siteKey], scale)
  if (next === undefined) delete intent.value.sites[siteKey]
  else intent.value.sites[siteKey] = next
}

const setSiteScale = (siteKey: string, scale: string): void => writeSiteScale(siteKey, scale)

const clearSiteScale = (siteKey: string): void => writeSiteScale(siteKey)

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
  scenarioRulesSummary(
    (intent.value.params[key] ?? {}) as ScenarioRuleParams,
    ruleIndex.value,
    view.value?.level_defaults_by_level?.[key]?.[effectiveLevelOf(key)] ?? {},
  )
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

// 卡片绑定弹框（DS-SN-17）：每场景站点三态，emit 逐行写 intent.sites（保留同条目的规模覆盖，
// 两样都没有时删掉条目）。
const bindingVisible = ref(false)
const bindingKey = ref('')
const openBinding = (key: string): void => {
  bindingKey.value = key
  bindingVisible.value = true
}
const applySiteBinding = (site: SecurityScenarioSite, choice: ScenarioSiteOverrideChoice): void => {
  const next = setScenarioSiteOverride(intent.value.sites[site.caddy_id] ?? {}, bindingKey.value, choice)
  if (next.enabled === undefined && next.scale === undefined) delete intent.value.sites[site.caddy_id]
  else intent.value.sites[site.caddy_id] = next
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

// 生效站点弹框（DS-SN-12 修订）：页头按钮打开，表格的事件原样接到页面既有的意图写入函数。
const sitesDialogVisible = ref(false)
// 恢复标准是服务端动作（DS-SN-2）：调用恢复标准接口并重新读取页面数据。

// 虚拟补丁（DS-SN-15）：规则库目录来自 /license 的 rule_packs（与策略页同一来源）；摘要按已安装库
// 与当前意图参数实时计算。没有安装任何库（社区版）时摘要为 null，卡片显示「需要专业版」。
const rulePacks = ref<RulePackInfo[]>([])
// 专业版授权已激活（虚拟补丁参数未授权前禁编辑；与规则库目录同一来源）。
const proActive = ref(false)
const loadRulePackCatalog = async (): Promise<void> => {
  try {
    const res = await request.get<APIResponse<LicenseOverview>>('/license', { silent: true })
    rulePacks.value = res.data?.rule_packs ?? []
    proActive.value = res.data?.status?.edition === 'pro' && res.data?.status?.active === true
  } catch {
    rulePacks.value = []
    proActive.value = false
  }
}
const rulePackSummaryOf = (key: string) =>
  key === SCENARIO_RULE_PACK_SCENARIO ? scenarioRulePackSummary(intent.value.params[key], rulePacks.value) : undefined
const rulePacksVisible = ref(false)
const openRulePacks = (): void => {
  rulePacksVisible.value = true
}
const applyRulePackRules = (params: { disabled_packs: string[]; excluded_rules: Record<string, string[]> }): void => {
  intent.value.params[SCENARIO_RULE_PACK_SCENARIO] = { ...(intent.value.params[SCENARIO_RULE_PACK_SCENARIO] ?? {}), ...params }
}
void loadRulePackCatalog()

// 「生效站点」弹框内「预览并应用」（DS-SN-47）：与页面顶部主按钮走同一套预览并应用确认弹框——
// 先 dry_run=true 拉取预览清单，关闭生效站点弹框并打开统一预览确认框；用户点确认才真实落库
// （confirmApply → dry_run=false），关闭结果弹框由 watch(applyVisible) 统一 fetchData 刷新卡片 site_count。
const applySiteChangesNow = async (): Promise<void> => {
  if (applying.value) return
  if (changeCount.value === 0) {
    toast.info(t('app.security.scenarios.apply.noChanges'))
    return
  }
  applying.value = true
  try {
    applyResult.value = await applySecurityScenarios(intent.value, true)
    applyMode.value = 'preview'
    bindingVisible.value = false
    applyVisible.value = true
  } catch {
    // 拦截器已按服务端稳定键顶部提示
  } finally {
    applying.value = false
  }
}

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

// 场景卡实时运行状态（排队队列 / 自动封禁列表）：只读拉取现成接口，卡片自身不请求。
const SCENARIO_RUNTIME_POLL_MS = 15000
interface QueueRuntimeData { waiting: number; admitted: number; rejected: number; items: Array<{ position: number; clientIp: string; site: string }> }
interface AutobanRuntimeData { active: number; today: number; escalated: number; items: Array<{ ip: string; note: string }> }
const queueRuntime = ref<QueueRuntimeData | null>(null)
const autobanRuntime = ref<AutobanRuntimeData | null>(null)
let runtimeTimer: ReturnType<typeof setInterval> | null = null
let runtimeLoading = false

const loadRuntimeCards = async (): Promise<void> => {
  if (runtimeLoading || !view.value) return
  const wantQueue = stateOf('waitingRoom')?.enabled === true
  const wantAutoban = stateOf('autoban')?.enabled === true
  runtimeLoading = true
  try {
    const tasks: Promise<void>[] = []
    if (wantQueue) {
      tasks.push((async () => {
        try {
          const [res, stRes] = await Promise.all([
            request.get<APIResponse<{ queue?: { waiting?: number; items?: Array<Record<string, unknown>> } }>>('/security/human/live', { params: { scope: 'active' }, silent: true }),
            request.get<APIResponse<{ queue_admitted_total?: number; queue_rejected_total?: number }>>('/security/human/stats', { silent: true }).catch(() => null),
          ])
          const q = res.data?.queue ?? {}
          const rawItems = Array.isArray(q.items) ? q.items : []
          queueRuntime.value = {
            waiting: Number(q.waiting ?? rawItems.length) || 0,
            admitted: Number(stRes?.data?.queue_admitted_total ?? 0) || 0,
            rejected: Number(stRes?.data?.queue_rejected_total ?? 0) || 0,
            items: rawItems.slice(0, 100).map((it, idx) => {
              const cid = String(it.rule_id ?? '')
              const site = view.value?.sites?.find((x) => x.caddy_id === cid)
              return {
                position: Number(it.position ?? idx + 1) || idx + 1,
                clientIp: String(it.client_ip ?? ''),
                site: site ? (site.domain || site.name) : cid,
              }
            }),
          }
        } catch {
          queueRuntime.value = { waiting: 0, admitted: 0, rejected: 0, items: [] }
        }
      })())
    } else {
      queueRuntime.value = null
    }
    if (wantAutoban) {
      tasks.push((async () => {
        try {
          const res = await request.get<APIResponse<{ list_entries?: number; banned_today?: number; escalated_count?: number; list_id?: number }>>('/security/autoban/status', { silent: true })
          const d = res.data ?? {}
          let items: Array<{ ip: string; note: string }> = []
          const listId = Number(d.list_id ?? 0)
          if (listId > 0) {
            try {
              const lr = await request.get<APIResponse<{ entries?: Array<{ value?: string; remark?: string }> | string }>>(`/security/ip-lists/${listId}`, { silent: true })
              const rawE = lr.data?.entries
              const parsed = typeof rawE === 'string' ? JSON.parse(rawE) : (rawE ?? [])
              if (Array.isArray(parsed)) {
                items = parsed.slice(0, 100).map((e) => ({ ip: String(e?.value ?? ''), note: String(e?.remark ?? '') }))
              }
            } catch {
              items = []
            }
          }
          autobanRuntime.value = {
            active: Number(d.list_entries ?? items.length) || 0,
            today: Number(d.banned_today ?? 0) || 0,
            escalated: Number(d.escalated_count ?? 0) || 0,
            items,
          }
        } catch {
          autobanRuntime.value = { active: 0, today: 0, escalated: 0, items: [] }
        }
      })())
    } else {
      autobanRuntime.value = null
    }
    await Promise.all(tasks)
  } finally {
    runtimeLoading = false
  }
}

// 应用生效后刷新卡片运行状态（排队/封禁列表随真实启用态变化）
watch(() => [stateOf('waitingRoom')?.enabled, stateOf('autoban')?.enabled], () => {
  void loadRuntimeCards()
})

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
  void fetchData().then(() => loadRuntimeCards())
  runtimeTimer = setInterval(() => { void loadRuntimeCards() }, SCENARIO_RUNTIME_POLL_MS)
  void ruleDirectory.ensureForDialog(issueCrsIndexSession())
})

onUnmounted(() => {
  if (runtimeTimer !== null) {
    clearInterval(runtimeTimer)
    runtimeTimer = null
  }
  window.removeEventListener('beforeunload', handleBeforeUnload)
  registerScenarioDiscard(null)
  setScenarioDirty(false)
})
</script>

<style scoped>
.scenario-strength-entry { display: flex; align-items: center; gap: var(--sp-8); }
.scenario-strength-current { font-size: var(--fs-body); color: var(--text-secondary); }
.scenario-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(360px, 1fr)); gap: var(--page-gap); align-items: stretch; }
.scenario-grid > * { min-width: 0; display: flex; flex-direction: column; }
.scenario-grid > * > :deep(.scenario-card) { flex: 1; }
/* 全部场景页签的分组：分类子标题 + 组间距（DS-SN-1 修订）。 */
.scenario-group + .scenario-group { margin-top: var(--sp-24); }
.scenario-group { padding-bottom: var(--sp-4); }
.scenario-group-title { margin: 0 0 var(--sp-12); padding-left: var(--sp-8); border-left: 3px solid var(--el-color-primary, transparent); font-size: var(--fs-heading); font-weight: 600; line-height: var(--lh-snug); color: var(--text-primary); }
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
