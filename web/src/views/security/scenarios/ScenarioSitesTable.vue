<template>
  <SectionCard :title="t('app.security.scenarios.sites.title')" :subtitle="t('app.security.scenarios.sites.subtitle')">
    <!-- 空态：非空 :empty-text 纯文本（DS-TB-6 认可的两形态之一）。
         参与防护是第一列（DS-SN-7 列序）；被排除的站点整行弱化，规模与受保护照常显示事实。 -->
    <el-table class="ds-table scenario-sites-table" :data="sites" stripe :empty-text="t('app.security.scenarios.sites.empty')" :row-class-name="rowClass">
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
            <span class="site-name">{{ row.name }}</span>
            <span class="site-domain">{{ row.domain }}</span>
          </div>
        </template>
      </el-table-column>
      <el-table-column :label="t('app.security.scenarios.sites.colScale')" width="300">
        <template #default="{ row }">
          <div class="site-scale-cell">
            <el-select
              :model-value="row.scale"
              size="small"
              class="site-scale-select"
              :disabled="!canWrite"
              :aria-label="t('app.security.scenarios.sites.colScale')"
              @update:model-value="emit('scale', row as SecurityScenarioSite, String($event))"
            >
              <el-option v-for="scale in SCENARIO_SCALE_KEYS" :key="scale" :value="scale" :label="scenarioScaleLabel(scale)" />
            </el-select>
            <StatusTag :tone="stateTone(row.scale_source)" disable-transitions>{{ sourceLabel(row.scale_source) }}</StatusTag>
            <!-- 手动指定后可恢复自动估计（删除意图里的该键）。 -->
            <el-button v-if="row.scale_source === 'manual'" size="small" link type="primary" :disabled="!canWrite" @click="emit('scale-auto', row as SecurityScenarioSite)">
              {{ t('app.security.scenarios.sites.restoreAuto') }}
            </el-button>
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
    </el-table>
  </SectionCard>
</template>

<script setup lang="ts">
// 站点适配表（DS-SN-7）：列 = 站点 / 规模 / 受保护 / 不支持项。规模可就地改为
// 手动指定（四档下拉，写 intent.sites），手动指定后可「恢复自动」；不支持项为空
// 显示「—」，非空显示数量、悬停列出原因。TCP 站点不置灰场景卡，原因只落在本行。
import { useI18n } from 'vue-i18n'
import SectionCard from '@/components/common/SectionCard.vue'
import StatusTag from '@/components/common/StatusTag.vue'
import { stateTone } from '@/utils/statusTone'
import { SCENARIO_SCALE_KEYS, scenarioNameLabel, scenarioScaleLabel, scenarioWord } from './scenarioVocabulary.ts'
import type { SecurityScenarioSite } from '@/api/securityScenarios'

const props = defineProps<{
  sites: SecurityScenarioSite[]
  /** intent.scope.excluded（caddy_id 列表，DS-SN-7）。 */
  excludedKeys: string[]
  canWrite: boolean
}>()

const emit = defineEmits<{
  scope: [site: SecurityScenarioSite, on: boolean]
  scale: [site: SecurityScenarioSite, scale: string]
  'scale-auto': [site: SecurityScenarioSite]
}>()

const { t } = useI18n()

const sourceLabel = (source: string): string => scenarioWord(`app.security.scenarios.sites.source.${source}`, source)

const isIncluded = (site: SecurityScenarioSite): boolean => !props.excludedKeys.includes(site.caddy_id)

const rowClass = ({ row }: { row: unknown }): string =>
  props.excludedKeys.includes((row as SecurityScenarioSite).caddy_id) ? 'is-scope-excluded' : ''
</script>

<style scoped>
.site-name-cell { display: flex; flex-direction: column; gap: var(--sp-2); min-width: 0; }
.site-name { font-size: var(--fs-body); color: var(--text-primary); }
.site-domain { font-size: var(--fs-caption); color: var(--text-secondary); }
.site-scale-cell { display: flex; align-items: center; gap: var(--sp-8); min-width: 0; }
/* 被排除的站点整行弱化（事实列仍可读）。 */
.scenario-sites-table :deep(tr.is-scope-excluded) { opacity: 0.55; }
.site-scale-select { width: 120px; }
.site-unsupported-line { line-height: 1.5; }
</style>
