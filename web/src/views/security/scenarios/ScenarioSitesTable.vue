<template>
  <div class="scenario-sites-embedded">
    <!-- 筛选行（DS-SN-12 / DS-FT-1）：搜索、协议、仅看未参与；只影响显示，不改意图。 -->
    <div class="filter-bar">
      <el-input v-model="search" style="width: 320px" clearable :placeholder="t('app.security.scenarios.sites.searchPh')" :aria-label="t('app.security.scenarios.sites.searchPh')" />
      <el-radio-group v-model="protocolFilter" :aria-label="t('app.security.scenarios.sites.protocolAll')">
        <el-radio-button value="all">{{ t('app.security.scenarios.sites.protocolAll') }}</el-radio-button>
        <el-radio-button value="http">{{ t('app.security.scenarios.sites.protocolHttp') }}</el-radio-button>
        <el-radio-button value="tcp">{{ t('app.security.scenarios.sites.protocolTcp') }}</el-radio-button>
      </el-radio-group>
      <span class="site-count-summary">{{ countSummary }}</span>
      <el-checkbox v-model="onlyExcluded" :aria-label="t('app.security.scenarios.sites.onlyExcluded')">{{ t('app.security.scenarios.sites.onlyExcluded') }}</el-checkbox>
      <!-- 批量操作：有选中时出现；只对选中行生效，仍是未应用的本地变更（DS-SN-3）。 -->
      <div v-if="selectedSites.length > 0" class="table-toolbar">
        <el-button size="small" :disabled="!canWrite" @click="bulkSetScope(true)">{{ t('app.security.scenarios.sites.bulkInclude') }}</el-button>
        <el-button size="small" :disabled="!canWrite" @click="bulkSetScope(false)">{{ t('app.security.scenarios.sites.bulkExclude') }}</el-button>
      </div>
    </div>
    <!-- 空态：非空 :empty-text 纯文本（DS-TB-6 认可的两形态之一）。
         首列多选（DS-SN-12），其后是参与防护（DS-SN-7 列序）；被排除的站点整行弱化，规模与受保护照常显示事实。 -->
    <!-- 表体固定表头、内部滚动（DS-SN-12）：表体限高，筛选行与分页器始终可见。 -->
    <el-table class="ds-table scenario-sites-table" :data="pagedSites" stripe :empty-text="t('app.security.scenarios.sites.empty')" :row-class-name="rowClass" :max-height="TABLE_HEIGHT" @selection-change="onSelectionChange">
      <el-table-column type="selection" width="48" />
      <el-table-column :label="t('app.security.scenarios.sites.colScope')" width="96">
        <template #default="{ row }">
          <!-- 默认开 = 不在排除名单；关 = 排除名单加 caddy_id（未应用本地变更）。 -->
          <el-switch
            :model-value="isIncluded(row as SecurityScenarioSite)"
            :disabled="!canWrite"
            :aria-label="t('app.security.scenarios.sites.colScope')"
            @update:model-value="emit('scope', row as SecurityScenarioSite, $event === true)"
          />
        </template>
      </el-table-column>
      <el-table-column :label="t('app.security.scenarios.sites.colSite')" min-width="220" show-overflow-tooltip>
        <template #default="{ row }">
          <div class="site-name-cell">
            <span class="site-name-line">
              <span class="site-name">{{ row.name }}</span>
              <!-- 有站点级覆盖时带标记，悬停列出覆盖的场景（DS-SN-13）。 -->
              <el-tooltip v-if="siteHasOverride(siteIntentOf(row as SecurityScenarioSite))" :content="overrideSummary(row as SecurityScenarioSite)" placement="top" :show-after="200">
                <StatusTag tone="warning" disable-transitions>{{ t('app.security.scenarios.sites.overrideBadge') }}</StatusTag>
              </el-tooltip>
            </span>
            <span class="site-domain">{{ row.domain }}</span>
          </div>
        </template>
      </el-table-column>
      <el-table-column :label="t('app.security.scenarios.sites.colScale')" width="340">
        <template #default="{ row }">
          <div class="site-scale-cell">
            <div v-if="editingScaleKey !== row.caddy_id" class="site-scale-main">
              <span class="site-scale-name">{{ scenarioScaleLabel(displayScaleOf(row as SecurityScenarioSite)) }}</span>
              <StatusTag :tone="stateTone(displayScaleSourceOf(row as SecurityScenarioSite))" disable-transitions>{{ sourceLabel(displayScaleSourceOf(row as SecurityScenarioSite)) }}</StatusTag>
              <el-button size="small" link type="primary" :disabled="!canWrite || row.protocol === 'tcp'" @click="startManualScale(row as SecurityScenarioSite)">{{ t('app.security.scenarios.sites.manualScale') }}</el-button>
              <!-- 手动指定后可恢复自动估计（只删意图里的 scale 键，保留开关覆盖）。 -->
              <el-button v-if="hasLocalScale(row as SecurityScenarioSite) || row.scale_source === 'manual'" size="small" link type="primary" :disabled="!canWrite" @click="emit('scale-auto', row as SecurityScenarioSite)">
                {{ t('app.security.scenarios.sites.restoreAuto') }}
              </el-button>
            </div>
            <div v-if="editingScaleKey === row.caddy_id" class="site-scale-edit">
              <el-select
                :model-value="row.scale"
                size="small"
                class="site-scale-select"
                :disabled="!canWrite || row.protocol === 'tcp'"
                :aria-label="t('app.security.scenarios.sites.colScale')"
                @update:model-value="pickManualScale(row as SecurityScenarioSite, String($event))"
              >
                <el-option v-for="scale in SCENARIO_SCALE_KEYS" :key="scale" :value="scale" :label="scenarioScaleLabel(scale)" />
              </el-select>
              <el-button size="small" link @click="cancelManualScale">{{ t('app.security.scenarios.common.cancel') }}</el-button>
            </div>
            <div class="site-scale-traffic">
              <el-tooltip placement="top" :show-after="200" :content="t('app.security.scenarios.sites.trafficTip')">
                <span class="site-scale-traffic-text">{{ trafficSummary(row as SecurityScenarioSite) }}</span>
              </el-tooltip>
            </div>
          </div>
        </template>
      </el-table-column>
      <el-table-column class-name="is-num" :label="t('app.security.scenarios.sites.colProtected')" width="96">
        <template #default="{ row }">{{ row.protected_count }}</template>
      </el-table-column>
      <el-table-column :label="t('app.security.scenarios.sites.colUnsupported')" width="120">
        <template #default="{ row }">
          <span v-if="row.unsupported.length === 0" class="text-secondary">—</span>
          <el-tooltip v-else placement="top" :offset="8" :show-after="200" :show-arrow="false">
            <template #content>
              <div v-for="(key, index) in row.unsupported" :key="index" class="site-unsupported-line">
                {{ scenarioNameLabel(key) }}
              </div>
            </template>
            <StatusTag tone="info" disable-transitions>{{ row.unsupported.length }}</StatusTag>
          </el-tooltip>
        </template>
      </el-table-column>
      <el-table-column :label="t('app.security.scenarios.sites.colActions')" width="96">
        <template #default="{ row }">
          <div class="row-actions">
            <el-button size="small" link type="primary" :disabled="!canWrite" @click="emit('open-config', row as SecurityScenarioSite)">{{ t('app.security.scenarios.sites.configure') }}</el-button>
          </div>
        </template>
      </el-table-column>
    </el-table>
    <TablePager v-model:current-page="currentPage" v-model:page-size="pageSize" :total="filteredSites.length" />
  </div>
</template>

<script setup lang="ts">
// 站点适配表（DS-SN-7）：列 = 站点 / 规模 / 受保护 / 不支持项。规模可就地改为
// 手动指定（四档下拉，写 intent.sites），手动指定后可「恢复自动」；不支持项为空
// 显示「—」，非空显示数量、悬停列出原因。TCP 站点不置灰场景卡，原因只落在本行。
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import StatusTag from '@/components/common/StatusTag.vue'
import TablePager from '@/components/common/TablePager.vue'
import { useClampedPagination } from '@/composables/useClampedPagination'
import { stateTone } from '@/utils/statusTone'
import { formatInt } from '@/utils/formatInt'
import { SCENARIO_SCALE_KEYS, filterScenarioSites, scenarioNameLabel, scenarioScaleLabel, scenarioWord, siteHasOverride, siteOverrideKeys, type ScenarioSiteIntent } from './scenarioVocabulary.ts'
import { siteDisplayScale, siteDisplaySource } from './scenarioVocabulary.ts'
import type { SecurityScenarioSite } from '@/api/securityScenarios'

const props = defineProps<{
  sites: SecurityScenarioSite[]
  /** intent.scope.excluded（caddy_id 列表，DS-SN-7）。 */
  excludedKeys: string[]
  /** intent.sites（站点级条目：规模覆盖 + 开关覆盖，DS-SN-13）。 */
  siteIntents: Record<string, ScenarioSiteIntent>
  canWrite: boolean
}>()

const emit = defineEmits<{
  scope: [site: SecurityScenarioSite, on: boolean]
  scale: [site: SecurityScenarioSite, scale: string]
  'scale-auto': [site: SecurityScenarioSite]
  'open-config': [site: SecurityScenarioSite]
}>()

const { t } = useI18n()

// 表体高度取全站统一档位的最大档（DS-TB-10）：表头固定、表体内部滚动，筛选行与分页器始终可见。
const TABLE_HEIGHT = 480

const sourceLabel = (source: string): string => scenarioWord(`app.security.scenarios.sites.source.${source}`, source)

// 规模列交互：默认纯文本档位，点「手动指定」才原地展开四档下拉。
const editingScaleKey = ref('')
const startManualScale = (site: SecurityScenarioSite): void => {
  editingScaleKey.value = site.caddy_id
}
const pickManualScale = (site: SecurityScenarioSite, scale: string): void => {
  emit('scale', site, scale)
  editingScaleKey.value = ''
}
const cancelManualScale = (): void => {
  editingScaleKey.value = ''
}
const trafficSummary = (row: SecurityScenarioSite): string =>
  t('app.security.scenarios.sites.trafficSummary', {
    total: formatInt(Math.max(0, Math.round(Number(row.requests_7d) || 0))),
    rps: (Number(row.requests_per_second) || 0).toFixed(2),
  })

// 筛选 / 分页 / 多选（DS-SN-12）：全部是显示态，不写意图。
const search = ref('')
const protocolFilter = ref<'all' | 'http' | 'tcp'>('all')
const onlyExcluded = ref(false)
const filteredSites = computed(() => filterScenarioSites(props.sites, search.value, protocolFilter.value, onlyExcluded.value, props.excludedKeys))
const currentPage = ref(1)
const pageSize = ref(20)
const { pagedItems: pagedSites } = useClampedPagination(filteredSites, currentPage, pageSize)
// 筛选变化回第 1 页（否则停在一个可能已不存在的页码上）。
watch([search, protocolFilter, onlyExcluded], () => {
  currentPage.value = 1
})
const selectedSites = ref<SecurityScenarioSite[]>([])
const onSelectionChange = (rows: SecurityScenarioSite[]): void => {
  selectedSites.value = rows
}
// 批量只对选中行逐个复用单行的 scope 事件（页面写意图的同一条路径）。
const bulkSetScope = (on: boolean): void => {
  for (const site of selectedSites.value) emit('scope', site, on)
}
// 站点级覆盖（DS-SN-13）：读该站点的意图条目；悬停列出覆盖的场景与方向。
const siteIntentOf = (site: SecurityScenarioSite): ScenarioSiteIntent => props.siteIntents[site.caddy_id] ?? {}
const displayScaleOf = (site: SecurityScenarioSite): string => siteDisplayScale(siteIntentOf(site).scale, site.scale)
const displayScaleSourceOf = (site: SecurityScenarioSite): string => siteDisplaySource(siteIntentOf(site).scale, site.scale_source)
const hasLocalScale = (site: SecurityScenarioSite): boolean => Boolean(siteIntentOf(site).scale)
const overrideSummary = (site: SecurityScenarioSite): string => {
  const intent = siteIntentOf(site)
  const parts: string[] = []
  if (intent.scale) parts.push(t('app.security.scenarios.sites.overrideScale', { scale: scenarioScaleLabel(intent.scale) }))
  for (const key of siteOverrideKeys(intent)) {
    parts.push(`${scenarioNameLabel(key)}：${scenarioWord(`app.security.scenarios.sites.override.${intent.enabled?.[key] ? 'forceOn' : 'forceOff'}`, '')}`)
  }
  return parts.join('；')
}
const countSummary = computed(() =>
  t('app.security.scenarios.sites.countSummary', { total: props.sites.length, shown: filteredSites.value.length }),
)

const isIncluded = (site: SecurityScenarioSite): boolean => !props.excludedKeys.includes(site.caddy_id)

const rowClass = ({ row }: { row: unknown }): string =>
  props.excludedKeys.includes((row as SecurityScenarioSite).caddy_id) ? 'is-scope-excluded' : ''
</script>

<style scoped>
.site-count-summary { font-size: var(--fs-note); color: var(--text-secondary); }
.site-name-cell { display: flex; flex-direction: column; gap: var(--sp-2); min-width: 0; }
.site-name-line { display: flex; align-items: center; gap: var(--sp-8); min-width: 0; }
.site-name { font-size: var(--fs-body); color: var(--text-primary); }
.site-domain { font-size: var(--fs-caption); color: var(--text-secondary); }
.site-scale-cell { display: flex; flex-direction: column; align-items: flex-start; gap: var(--sp-2); min-width: 0; }
.site-scale-main, .site-scale-edit { display: flex; align-items: center; flex-wrap: wrap; gap: var(--sp-8); min-width: 0; }
.site-scale-name { font-weight: 500; color: var(--text-primary); }
.site-scale-traffic { line-height: 1.4; }
.site-scale-traffic-text { font-size: var(--fs-note); color: var(--text-secondary); cursor: default; }
/* 被排除的站点整行弱化（事实列仍可读）。 */
.scenario-sites-table :deep(tr.is-scope-excluded) { opacity: 0.55; }
.site-scale-select { width: 120px; }
.site-unsupported-line { line-height: 1.5; }
</style>
