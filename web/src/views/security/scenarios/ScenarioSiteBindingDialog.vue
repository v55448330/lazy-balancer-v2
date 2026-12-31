<template>
  <el-dialog :model-value="visible" class="dlg-form scenario-binding-dialog" width="min(880px, 94vw)" :close-on-click-modal="false" @update:model-value="emit('update:visible', $event)">
    <template #header>
      <DialogHeader :icon="Connection" :title="t('app.security.scenarios.binding.dialogTitle', { name: scenarioNameLabel(scenarioKey) })" :subtitle="t('app.security.scenarios.binding.dialogSubtitle')" tone="primary" />
    </template>

    <!-- 生效摘要（裁定 2026-12-28）：先回答「多少站点会生效」。
         生效 N = 实际生效的站点数（范围内且该站点最终为开）；范围内 M = 全部站点 − 已排除。 -->
    <div class="binding-summary" role="status">
      <StatusTag v-if="boundCount !== undefined" tone="success" disable-transitions>{{ t('app.security.scenarios.binding.summaryOnline', { n: boundCount }) }}</StatusTag>
      <StatusTag :tone="boolTone(effectiveCount > 0)" disable-transitions>{{ t('app.security.scenarios.binding.summaryEffective', { n: effectiveCount, m: inScopeCount }) }}</StatusTag>
      <StatusTag v-if="excludedKeys.length > 0" tone="info" disable-transitions>{{ t('app.security.scenarios.binding.summaryExcluded', { k: excludedKeys.length }) }}</StatusTag>
      <StatusTag v-if="hasPendingChanges" tone="warning" disable-transitions>{{ t('app.security.scenarios.binding.pendingApplyBadge') }}</StatusTag>
    </div>

    <!-- 站点列表（unifiedScopeFix）：常驻渲染，默认「全部」；范围筛选与协议下拉分离。
         已排除或不支持本场景的站点在覆盖列显示 —，不渲染禁用三态（DS-SN-17）。 -->
    <div class="binding-body">
      <div class="filter-bar">
        <el-input v-model="search" style="width: 320px" clearable :placeholder="t('app.security.scenarios.sites.searchPh')" :aria-label="t('app.security.scenarios.sites.searchPh')" />
        <el-radio-group v-model="listMode" size="small" :aria-label="t('app.security.scenarios.binding.modeAll')">
          <el-radio-button value="all">{{ t('app.security.scenarios.binding.modeAll') }}</el-radio-button>
          <el-radio-button value="exceptions">{{ t('app.security.scenarios.binding.modeExceptions', { n: exceptionSites.length }) }}</el-radio-button>
        </el-radio-group>
        <el-select v-model="protocolFilter" size="small" :aria-label="t('app.security.scenarios.sites.protocolAll')" style="width: var(--form-control-w-short)">
          <el-option value="all" :label="t('app.security.scenarios.sites.protocolAll')" />
          <el-option value="http" :label="t('app.security.scenarios.sites.protocolHttp')" />
          <el-option value="tcp" :label="t('app.security.scenarios.sites.protocolTcp')" />
        </el-select>
      </div>

      <!-- 站点行（名称+域名+协议徽标）、当前状态列、站点覆盖三态（跟随全局/开/关）。
           改动 emit 给页面写 intent.sites（DS-SN-3）。 -->
      <el-table class="ds-table scenario-binding-table" :data="pagedSites" stripe :empty-text="t('app.security.scenarios.sites.empty')" :max-height="TABLE_HEIGHT">
        <el-table-column :label="t('app.security.scenarios.sites.colSite')" min-width="220" show-overflow-tooltip>
          <template #default="{ row }">
            <div class="binding-site-cell">
              <span class="binding-site-line">
                <span class="binding-site-name">{{ row.name }}</span>
                <StatusTag tone="info" disable-transitions>{{ protocolLabel(row as SecurityScenarioSite) }}</StatusTag>
              </span>
              <span class="binding-site-domain">{{ row.domain }}</span>
            </div>
          </template>
        </el-table-column>
        <el-table-column :label="t('app.security.scenarios.binding.colState')" width="110">
          <template #default="{ row }">
            <StatusTag :tone="stateTone(stateToken(row as SecurityScenarioSite))" disable-transitions>{{ stateLabel(row as SecurityScenarioSite) }}</StatusTag>
          </template>
        </el-table-column>
        <el-table-column :label="t('app.security.scenarios.binding.colOverride')" width="280">
          <template #default="{ row }">
            <span v-if="disabledOf(row as SecurityScenarioSite)">—</span>
            <el-radio-group
              v-else
              :model-value="choiceOf(row as SecurityScenarioSite)"
              size="small"
              :disabled="!canWrite"
              :aria-label="`${scenarioNameLabel(scenarioKey)} · ${(row as SecurityScenarioSite).name}`"
              @update:model-value="emit('override', row as SecurityScenarioSite, $event as ScenarioSiteOverrideChoice)"
            >
              <el-radio-button value="follow">{{ t('app.security.scenarios.sites.override.followGlobal') }}</el-radio-button>
              <el-radio-button value="on">{{ t('app.security.scenarios.sites.override.forceOn') }}</el-radio-button>
              <el-radio-button value="off">{{ t('app.security.scenarios.sites.override.forceOff') }}</el-radio-button>
            </el-radio-group>
          </template>
        </el-table-column>
      </el-table>
      <TablePager v-model:current-page="currentPage" v-model:page-size="pageSize" :total="filteredSites.length" small />
    </div>

    <template #footer>
      <el-button size="default" @click="emit('update:visible', false)">{{ t('app.security.scenarios.common.close') }}</el-button>
      <el-button size="default" type="primary" :loading="applying === true" :disabled="!canWrite || applying === true" @click="emit('apply-changes')">{{ t('app.security.scenarios.bar.preview') }}</el-button>
    </template>
  </el-dialog>
</template>

<script setup lang="ts">
// 卡片绑定弹框（DS-SN-17，unifiedScopeFix）：场景是主线，站点挂到场景下面。每站三态只改本地意图
// （emit 给页面写 intent.sites[caddy_id].enabled[key]，DS-SN-3：不调写接口）；
// 当前状态列只展示事实；已排除/不支持站点覆盖列显示 —。列表常驻，范围与协议筛选独立。
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { Connection } from '@element-plus/icons-vue'
import DialogHeader from '@/components/DialogHeader.vue'
import StatusTag from '@/components/common/StatusTag.vue'
import TablePager from '@/components/common/TablePager.vue'
import { useClampedPagination } from '@/composables/useClampedPagination'
import { boolTone, stateTone } from '@/utils/statusTone'
import {
  filterScenarioSites,
  scenarioNameLabel,
  scenarioSiteOverrideState,
  type ScenarioSiteIntent,
  type ScenarioSiteOverrideChoice,
} from './scenarioVocabulary.ts'
import type { SecurityScenarioSite } from '@/api/securityScenarios'

const props = defineProps<{
  visible: boolean
  scenarioKey: string
  sites: SecurityScenarioSite[]
  /** intent.sites（站点级条目，DS-SN-13 同一存储）。 */
  siteIntents: Record<string, ScenarioSiteIntent>
  /** 全局开关（intent.enabled），「跟随全局」的实际生效来源。 */
  globalEnabled: Record<string, boolean>
  /** intent.scope.excluded（caddy_id 列表）：未参与站点禁用三态。 */
  excludedKeys: string[]
  canWrite: boolean
  /** 服务端当前真实已绑定策略站点数（site_count），与本地目标范围区分。 */
  boundCount?: number
  /** 是否正在提交应用。 */
  applying?: boolean
  /** 本地意图相对服务端已应用版本是否有未保存更改。 */
  hasPendingChanges?: boolean
}>()

const emit = defineEmits<{
  'update:visible': [value: boolean]
  override: [site: SecurityScenarioSite, choice: ScenarioSiteOverrideChoice]
  'apply-changes': []
}>()

const { t } = useI18n()

interface ScenarioBindingSortSite { name: string; unsupported: string[] }

function sortScenarioBindingSites<T extends ScenarioBindingSortSite>(sites: readonly T[], scenarioKey: string): T[] {
  return [...sites].sort((a, b) => {
    const aUnsupported = a.unsupported.includes(scenarioKey)
    const bUnsupported = b.unsupported.includes(scenarioKey)
    if (aUnsupported !== bUnsupported) return aUnsupported ? 1 : -1
    return a.name.localeCompare(b.name, 'zh-CN')
  })
}

// 表体限高（DS-TB-10 允许档 360）
const TABLE_HEIGHT = 360

const listMode = ref<'all' | 'exceptions'>('all')
const search = ref('')
const protocolFilter = ref<'all' | 'http' | 'tcp'>('all')

const siteIntentOf = (site: SecurityScenarioSite): ScenarioSiteIntent => props.siteIntents[site.caddy_id] ?? {}
const choiceOf = (site: SecurityScenarioSite): ScenarioSiteOverrideChoice => scenarioSiteOverrideState(siteIntentOf(site), props.scenarioKey)
const disabledOf = (site: SecurityScenarioSite): boolean => props.excludedKeys.includes(site.caddy_id) || site.unsupported.includes(props.scenarioKey)

type BindingState = 'excluded' | 'unsupported' | 'effective'

const stateOf = (site: SecurityScenarioSite): BindingState => {
  if (props.excludedKeys.includes(site.caddy_id)) return 'excluded'
  if (site.unsupported.includes(props.scenarioKey)) return 'unsupported'
  return 'effective'
}

const effectiveOf = (site: SecurityScenarioSite): boolean => {
  const choice = choiceOf(site)
  return choice === 'follow' ? props.globalEnabled[props.scenarioKey] === true : choice === 'on'
}

// 例外站点 = 用户真正改过三态的站点（强制开 / 强制关）；未参与/不支持但未单独设置的不混入。
const exceptionSites = computed(() => props.sites.filter((site) => choiceOf(site) !== 'follow'))

// 生效摘要：范围内 = 全部 − 已排除；生效 = 范围内且最终为开（不支持该场景的站点不计）。
const inScopeCount = computed(() => props.sites.filter((site) => !props.excludedKeys.includes(site.caddy_id)).length)
const effectiveCount = computed(() => props.sites.filter((site) => stateOf(site) === 'effective' && effectiveOf(site)).length)

const filteredSites = computed(() =>
  sortScenarioBindingSites(
    filterScenarioSites(listMode.value === 'all' ? props.sites : exceptionSites.value, search.value, protocolFilter.value, false, []),
    props.scenarioKey,
  ),
)
const currentPage = ref(1)
const pageSize = ref(20)
const { pagedItems: pagedSites } = useClampedPagination(filteredSites, currentPage, pageSize)
// 筛选变化回第 1 页（与站点表同一口径）。
watch([search, protocolFilter, listMode], () => {
  currentPage.value = 1
})
// 重开弹框重置筛选（列表常驻，默认全部）。
watch(() => props.visible, (open) => {
  if (open) {
    listMode.value = 'all'
    search.value = ''
    protocolFilter.value = 'all'
  }
})

const protocolLabel = (site: SecurityScenarioSite): string =>
  site.protocol === 'tcp' ? t('app.security.scenarios.sites.protocolTcp') : t('app.security.scenarios.sites.protocolHttp')

// 线上真实生效事实（site.bound 来自服务端已下发绑定与策略作用域计算）：
// 用户在弹框改三态未应用前，当前状态列不冒充线上状态（差异由顶部「有未应用更改」徽章提示）。
const liveEffectiveOf = (site: SecurityScenarioSite): boolean => site.bound?.[props.scenarioKey] === true

// 色调走 statusTone 的 DS-TG-8 口径表（禁页面内三元/裸色调）：未参与=disabled(info)、
// 不支持=warning、线上生效与否=enabled/disabled。
const stateToken = (site: SecurityScenarioSite): string => {
  const state = stateOf(site)
  if (state === 'excluded') return 'disabled'
  if (state === 'unsupported') return 'warning'
  return liveEffectiveOf(site) ? 'enabled' : 'disabled'
}

const stateLabel = (site: SecurityScenarioSite): string => {
  const state = stateOf(site)
  if (state === 'excluded') return t('app.security.scenarios.binding.stateExcluded')
  if (state === 'unsupported') return t('app.security.scenarios.binding.stateUnsupported')
  return liveEffectiveOf(site) ? t('app.security.scenarios.binding.stateLiveOn') : t('app.security.scenarios.binding.stateLiveOff')
}
</script>

<style scoped>
.binding-summary { display: flex; flex-wrap: wrap; align-items: center; gap: var(--sp-8); margin-bottom: var(--sp-12); }
.binding-site-cell { display: flex; flex-direction: column; gap: var(--sp-2); min-width: 0; }
.binding-site-line { display: flex; align-items: center; gap: var(--sp-8); min-width: 0; }
.binding-site-name { font-size: var(--fs-body); color: var(--text-primary); }
.binding-site-domain { font-size: var(--fs-caption); color: var(--text-secondary); }
</style>
