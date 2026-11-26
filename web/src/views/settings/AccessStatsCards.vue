<template>
  <div class="page-stack">
    <!-- 统计卡（Dashboard 同构：el-card + card-header + stat-item 网格） -->
    <SectionCard class="access-stats-card" :title="t('app.notification.keysAccess.statsCardTitle')">
      <template #icon><el-icon><DataAnalysis /></el-icon></template>
      <template #actions>
        <span class="card-subtitle">{{ t('app.notification.keysAccess.statsAsof') }}</span>
      </template>
      <el-row :gutter="16">
        <el-col :xs="12" :sm="8" :md="4">
          <div class="stat-item">
            <div class="stat-icon stat-blue"><el-icon><Pointer /></el-icon></div>
            <div class="stat-content">
              <div class="stat-value">{{ restStats?.today_calls ?? 0 }}</div>
              <div class="stat-label">{{ t('app.notification.keysUsage.statTodayCalls') }} (REST)</div>
            </div>
          </div>
        </el-col>
        <el-col :xs="12" :sm="8" :md="4">
          <div class="stat-item">
            <div class="stat-icon stat-purple"><el-icon><Connection /></el-icon></div>
            <div class="stat-content">
              <div class="stat-value">{{ mcpStats?.today_calls ?? 0 }}</div>
              <div class="stat-label">{{ t('app.notification.keysUsage.statTodayCalls') }} (MCP)</div>
            </div>
          </div>
        </el-col>
        <el-col :xs="12" :sm="8" :md="4">
          <div class="stat-item">
            <div class="stat-icon stat-blue"><el-icon><Key /></el-icon></div>
            <div class="stat-content">
              <div class="stat-value">{{ apiKeyStats.active7d }}</div>
              <div class="stat-label">{{ t('app.notification.keysAccess.statActive7d') }}</div>
            </div>
          </div>
        </el-col>
        <el-col :xs="12" :sm="8" :md="4">
          <div class="stat-item">
            <div class="stat-icon stat-purple"><el-icon><Monitor /></el-icon></div>
            <div class="stat-content">
              <div class="stat-value">{{ mcpStats?.active_sessions ?? 0 }}</div>
              <div class="stat-label">{{ t('app.notification.keysUsage.statActiveSessions') }}</div>
            </div>
          </div>
        </el-col>
        <el-col :xs="12" :sm="8" :md="4">
          <div class="stat-item">
            <div class="stat-icon" :class="(restStats?.error_rate ?? 0) > 0.05 ? 'stat-red' : 'stat-green'"><el-icon><CircleCheck /></el-icon></div>
            <div class="stat-content">
              <div class="stat-value">{{ fmtRate(restStats?.error_rate ?? 0) }}</div>
              <div class="stat-label">{{ t('app.notification.keysUsage.statErrorRate') }} (REST)</div>
            </div>
          </div>
        </el-col>
        <el-col :xs="12" :sm="8" :md="4">
          <div class="stat-item">
            <div class="stat-icon" :class="(mcpStats?.error_rate ?? 0) > 0.05 ? 'stat-red' : 'stat-green'"><el-icon><Warning /></el-icon></div>
            <div class="stat-content">
              <div class="stat-value">{{ fmtRate(mcpStats?.error_rate ?? 0) }}</div>
              <div class="stat-label">{{ t('app.notification.keysUsage.statErrorRate') }} (MCP)</div>
            </div>
          </div>
        </el-col>
      </el-row>
    </SectionCard>

    <!-- 趋势双图（REST/MCP 7 天调用，Dashboard chart-card 同构） -->
    <el-row :gutter="16" class="access-charts">
      <el-col :xs="24" :md="12">
        <SectionCard class="chart-card" :title="t('app.notification.keysAccess.restTrendTitle')">
          <template #icon><el-icon><TrendCharts /></el-icon></template>
          <div class="chart-body chart-body--sm">
            <v-chart v-if="restTrend.length" :option="restTrendOption" autoresize />
            <EmptyState v-else :description="t('app.notification.keysAccess.trendEmpty')" :image-size="60" />
          </div>
        </SectionCard>
      </el-col>
      <el-col :xs="24" :md="12">
        <SectionCard class="chart-card" :title="t('app.notification.keysAccess.mcpTrendTitle')">
          <template #icon><el-icon><TrendCharts /></el-icon></template>
          <div class="chart-body chart-body--sm">
            <v-chart v-if="mcpTrend.length" :option="mcpTrendOption" autoresize />
            <EmptyState v-else :description="t('app.notification.keysAccess.trendEmpty')" :image-size="60" />
          </div>
        </SectionCard>
      </el-col>
    </el-row>

    <!-- 明细并排：REST 最近调用 | MCP TOP 工具 -->
    <el-row :gutter="16">
      <el-col :xs="24" :md="14">
        <SectionCard :title="t('app.notification.keysAccess.recentCallsTitle')">
          <template #icon><el-icon><List /></el-icon></template>
          <el-table class="ds-table" v-if="restStats?.recent_calls?.length" :data="restStats.recent_calls" size="small" max-height="240" stripe>
            <!-- 时钟列（HH:mm:ss，非完整时间戳）：禁截断，宽度按 8 位 + 内边距预算。 -->
            <el-table-column prop="time" class-name="is-time" :label="t('app.notification.deliveries.colTime')" min-width="105" />
            <el-table-column prop="key_name" :label="t('app.notification.keysSessions.colKey')" min-width="100" show-overflow-tooltip />
            <el-table-column prop="method" :label="t('common.app.views.keys.colMethod')" width="76" />
            <el-table-column prop="path" :label="t('common.app.views.keys.colPath')" min-width="160" show-overflow-tooltip />
            <el-table-column prop="ip" :label="t('common.app.views.keys.colSourceIp')" width="120" show-overflow-tooltip />
            <el-table-column class-name="is-num" :label="t('common.app.views.keys.colStatusCode')" width="70">
              <template #default="scope">
                <StatusTag :tone="codeTone(scope.row.status)" effect="light">{{ scope.row.status }}</StatusTag>
              </template>
            </el-table-column>
          </el-table>
          <EmptyState v-else :description="t('app.notification.keysAccess.recentCallsEmpty')" :image-size="60" />
        </SectionCard>
      </el-col>
      <el-col :xs="24" :md="10">
        <SectionCard :title="t('app.notification.keysAccess.topToolsTitle')">
          <template #icon><el-icon><Histogram /></el-icon></template>
          <el-table class="ds-table" v-if="mcpStats?.top_tools?.length" :data="mcpStats.top_tools" size="small" max-height="240" stripe>
            <el-table-column type="index" width="40" />
            <el-table-column prop="tool" :label="t('app.notification.keysUsage.colTool')" min-width="160" show-overflow-tooltip />
            <el-table-column class-name="is-num" prop="calls" :label="t('app.notification.keysUsage.colCalls')" width="80" />
          </el-table>
          <EmptyState v-else :description="t('app.notification.keysAccess.topToolsEmpty')" :image-size="60" />
        </SectionCard>
      </el-col>
    </el-row>
  </div>
</template>

<script setup lang="ts">
import EmptyState from '@/components/common/EmptyState.vue'
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { CircleCheck, Connection, DataAnalysis, Histogram, Key, List, Monitor, Pointer, TrendCharts, Warning } from '@element-plus/icons-vue'
import type { EChartsOption } from 'echarts'
import VChart from 'vue-echarts'
import '@/utils/echarts' // 统一注册（副作用，全站单点）
import { axisChartBase, lineSeries, chartColors } from '@/utils/chartBase'
import type { McpStats } from '@/types/notifications.ts'
import SectionCard from '@/components/common/SectionCard.vue'
import StatusTag from '@/components/common/StatusTag.vue'
import { codeTone } from '@/utils/statusTone'

const props = defineProps<{
  apiKeyStats: { total: number; enabled: number; active7d: number }
  mcpStats: McpStats | null
  restStats: { today_calls: number; error_rate: number; recent_calls: { time: string; key_name: string; method: string; path: string; ip: string; status: number }[]; trend: { date: string; calls: number }[] } | null
}>()

const { t } = useI18n()

const restTrend = computed(() => props.restStats?.trend ?? [])
const mcpTrend = computed(() => props.mcpStats?.trend ?? [])
const fmtRate = (rate: number): string => `${(rate * 100).toFixed(1)}%`

const trendOption = (rows: { date: string; calls: number }[], color: string): EChartsOption => {
  const name = t('app.notification.keysAccess.trendCalls')
  return axisChartBase([name], rows.map(p => p.date.slice(5)), [
    lineSeries(name, color, rows.map(p => p.calls), { showSymbol: rows.length < 2 }),
  ], { yExtra: { minInterval: 1 } })
}
const restTrendOption = computed<EChartsOption>(() => trendOption(restTrend.value, chartColors.blue))
const mcpTrendOption = computed<EChartsOption>(() => trendOption(mcpTrend.value, chartColors.purple))
</script>

<style scoped>
/* Dashboard 卡片规范同构（DESIGN_SPEC.md §2：边框 var(--border)） */
.el-card { --el-card-border-color: var(--border); }
.chart-icon { color: var(--warning); }
.pie-icon { color: var(--accent); }
.card-subtitle { font-size: 12px; color: var(--text-secondary); font-weight: 400; }
.stat-item { display: flex; align-items: center; gap: 16px; padding: 16px; background: var(--surface-head); border-radius: 8px; }
.stat-icon { width: 40px; height: 40px; border-radius: 8px; display: flex; align-items: center; justify-content: center; font-size: 18px; flex: none; }
.stat-blue { background: var(--primary-bg); color: var(--primary); }
.stat-purple { background: var(--accent-bg); color: var(--accent); }
.stat-green { background: var(--success-bg); color: var(--success); }
.stat-red { background: var(--danger-bg); color: var(--danger); }
.stat-value { font-size: 20px; font-weight: 600; color: var(--text-primary); line-height: 1.2; }
.stat-label { font-size: 12px; color: var(--text-secondary); margin-top: 2px; }
.chart-card :deep(.el-card__body) { padding: 16px; box-sizing: border-box; }
</style>