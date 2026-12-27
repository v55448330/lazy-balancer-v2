<template>
  <el-dialog :model-value="visible" class="dlg-form scenario-binding-dialog" width="min(880px, 94vw)" :close-on-click-modal="false" @update:model-value="emit('update:visible', $event)">
    <template #header>
      <DialogHeader :icon="Connection" :title="t('app.security.scenarios.binding.dialogTitle', { name: scenarioNameLabel(scenarioKey) })" :subtitle="t('app.security.scenarios.binding.dialogSubtitle')" tone="primary" />
    </template>

    <!-- 筛选行（DS-SN-17）：搜索 320 + 协议筛选，只影响显示（DS-SN-12 同形态）。 -->
    <div class="filter-bar">
      <el-input v-model="search" style="width: 320px" clearable :placeholder="t('app.security.scenarios.sites.searchPh')" :aria-label="t('app.security.scenarios.sites.searchPh')" />
      <el-radio-group v-model="protocolFilter" :aria-label="t('app.security.scenarios.sites.protocolAll')">
        <el-radio-button value="all">{{ t('app.security.scenarios.sites.protocolAll') }}</el-radio-button>
        <el-radio-button value="http">{{ t('app.security.scenarios.sites.protocolHttp') }}</el-radio-button>
        <el-radio-button value="tcp">{{ t('app.security.scenarios.sites.protocolTcp') }}</el-radio-button>
      </el-radio-group>
    </div>

    <!-- 站点行（名称+域名+协议徽标）、生效状态列、每站三态（跟随全局/开启/关闭）。
         未参与/不支持的两态三态控件禁用（DS-SN-17）；改动 emit 给页面写 intent.sites（DS-SN-3）。 -->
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
      <el-table-column :label="t('app.security.scenarios.sites.overrideColumn')" width="280">
        <template #default="{ row }">
          <el-radio-group
            :model-value="choiceOf(row as SecurityScenarioSite)"
            size="small"
            :disabled="!canWrite || disabledOf(row as SecurityScenarioSite)"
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
    <TablePager v-model:current-page="currentPage" v-model:page-size="pageSize" :total="filteredSites.length" />

    <template #footer>
      <el-button size="default" @click="emit('update:visible', false)">{{ t('app.security.scenarios.common.close') }}</el-button>
    </template>
  </el-dialog>
</template>

<script setup lang="ts">
// 卡片绑定弹框（DS-SN-17）：场景是主线，站点挂到场景下面。每站三态只改本地意图
// （emit 给页面写 intent.sites[caddy_id].enabled[key]，DS-SN-3：不调写接口）；
// 生效状态列只展示事实（排除/不支持时禁用三态）。
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { Connection } from '@element-plus/icons-vue'
import DialogHeader from '@/components/DialogHeader.vue'
import StatusTag from '@/components/common/StatusTag.vue'
import TablePager from '@/components/common/TablePager.vue'
import { useClampedPagination } from '@/composables/useClampedPagination'
import { stateTone } from '@/utils/statusTone'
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
}>()

const emit = defineEmits<{
  'update:visible': [value: boolean]
  override: [site: SecurityScenarioSite, choice: ScenarioSiteOverrideChoice]
}>()

const { t } = useI18n()

// 表体高度取全站统一档位的最大档（DS-TB-10），与站点表同一常量。
const TABLE_HEIGHT = 480

const search = ref('')
const protocolFilter = ref<'all' | 'http' | 'tcp'>('all')
const filteredSites = computed(() => filterScenarioSites(props.sites, search.value, protocolFilter.value, false, []))
const currentPage = ref(1)
const pageSize = ref(50)
const { pagedItems: pagedSites } = useClampedPagination(filteredSites, currentPage, pageSize)
// 筛选变化回第 1 页（与站点表同一口径）。
watch([search, protocolFilter], () => {
  currentPage.value = 1
})

const protocolLabel = (site: SecurityScenarioSite): string =>
  site.protocol === 'tcp' ? t('app.security.scenarios.sites.protocolTcp') : t('app.security.scenarios.sites.protocolHttp')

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

// 色调走 statusTone 的 DS-TG-8 口径表（禁页面内三元/裸色调）：未参与=disabled(info)、
// 不支持=warning、生效与否=enabled/disabled。
const stateToken = (site: SecurityScenarioSite): string => {
  const state = stateOf(site)
  if (state === 'excluded') return 'disabled'
  if (state === 'unsupported') return 'warning'
  return effectiveOf(site) ? 'enabled' : 'disabled'
}

const stateLabel = (site: SecurityScenarioSite): string => {
  const state = stateOf(site)
  if (state === 'excluded') return t('app.security.scenarios.binding.stateExcluded')
  if (state === 'unsupported') return t('app.security.scenarios.binding.stateUnsupported')
  return effectiveOf(site) ? t('app.security.scenarios.card.statusEnabled') : t('app.security.scenarios.card.statusDisabled')
}
</script>

<style scoped>
.binding-site-cell { display: flex; flex-direction: column; gap: var(--sp-2); min-width: 0; }
.binding-site-line { display: flex; align-items: center; gap: var(--sp-8); min-width: 0; }
.binding-site-name { font-size: var(--fs-body); color: var(--text-primary); }
.binding-site-domain { font-size: var(--fs-caption); color: var(--text-secondary); }
</style>
