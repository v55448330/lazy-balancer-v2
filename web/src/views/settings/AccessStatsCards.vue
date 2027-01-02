<template>
  <div class="page-stack">
    <!-- 统计卡（统一走 StatCard，设计规范 §27.31 DS-SC） -->
    <SectionCard class="access-stats-card" :title="t('app.notification.keysAccess.statsCardTitle')">
      <template #icon><el-icon><DataAnalysis /></el-icon></template>
      <template #actions>
        <span class="card-subtitle">{{ t('app.notification.keysAccess.statsAsof') }}</span>
      </template>
      <el-row :gutter="16">
        <el-col :xs="12" :sm="8" :md="4">
          <StatCard
            :icon="Pointer"
            tone="blue"
            :value="restStats?.today_calls ?? 0"
            :label="t('app.notification.keysUsage.statTodayCalls') + ' (REST)'"
          />
        </el-col>
        <el-col :xs="12" :sm="8" :md="4">
          <StatCard
            :icon="Connection"
            tone="purple"
            :value="mcpStats?.today_calls ?? 0"
            :label="t('app.notification.keysUsage.statTodayCalls') + ' (MCP)'"
          />
        </el-col>
        <el-col :xs="12" :sm="8" :md="4">
          <StatCard
            :icon="Key"
            tone="blue"
            :value="apiKeyStats.active7d"
            :label="t('app.notification.keysAccess.statActive7d')"
          />
        </el-col>
        <el-col :xs="12" :sm="8" :md="4">
          <StatCard
            :icon="Monitor"
            tone="purple"
            :value="mcpStats?.active_sessions ?? 0"
            :label="t('app.notification.keysUsage.statActiveSessions')"
          />
        </el-col>
        <el-col :xs="12" :sm="8" :md="4">
          <StatCard
            :icon="CircleCheck"
            :tone="(restStats?.error_rate ?? 0) > 0.05 ? 'red' : 'green'"
            :value="fmtRate(restStats?.error_rate ?? 0)"
            :label="t('app.notification.keysUsage.statErrorRate') + ' (REST)'"
          />
        </el-col>
        <el-col :xs="12" :sm="8" :md="4">
          <StatCard
            :icon="Warning"
            :tone="(mcpStats?.error_rate ?? 0) > 0.05 ? 'red' : 'green'"
            :value="fmtRate(mcpStats?.error_rate ?? 0)"
            :label="t('app.notification.keysUsage.statErrorRate') + ' (MCP)'"
          />
        </el-col>
      </el-row>
    </SectionCard>

    <!-- 趋势双图（REST/MCP 7 天调用，Dashboard chart-card 同构） -->
    <el-row :gutter="16" class="access-charts">
      <el-col :xs="24" :md="12">
        <SectionCard class="chart-card" :title="t('app.notification.keysAccess.restTrendTitle')">
          <template #icon><el-icon><TrendCharts /></el-icon></template>
          <div class="chart-body chart-body--sm">
            <v-chart v-if="restHasTrendCalls" :option="restTrendOption" autoresize />
            <EmptyState v-else :description="t('app.notification.keysAccess.trendEmpty')" :image-size="60" />
          </div>
        </SectionCard>
      </el-col>
      <el-col :xs="24" :md="12">
        <SectionCard class="chart-card" :title="t('app.notification.keysAccess.mcpTrendTitle')">
          <template #icon><el-icon><TrendCharts /></el-icon></template>
          <div class="chart-body chart-body--sm">
            <v-chart v-if="mcpHasTrendCalls" :option="mcpTrendOption" autoresize />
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
            <el-table-column prop="time" class-name="is-time" :label="t('app.notification.deliveries.colTime')" width="105" />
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
import StatCard from '@/components/common/StatCard.vue'
import { codeTone } from '@/utils/statusTone'

const props = defineProps<{
  apiKeyStats: { total: number; enabled: number; active7d: number }
  mcpStats: McpStats | null
  restStats: { today_calls: number; error_rate: number; trend_note?: string; recent_calls: { time: string; key_name: string; method: string; path: string; ip: string; status: number }[]; trend: { date: string; calls: number }[] } | null
}>()

const { t } = useI18n()

const restTrend = computed(() => props.restStats?.trend ?? [])
const mcpTrend = computed(() => props.mcpStats?.trend ?? [])
// 趋势后端固定补零输出 7 个日期桶：仅当窗口内至少一天有真实调用才画图，全 0 显示空态。
const restHasTrendCalls = computed(() => restTrend.value.some((p) => p.calls > 0))
const mcpHasTrendCalls = computed(() => mcpTrend.value.some((p) => p.calls > 0))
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
/* Dashboard 卡片规范同构（设计规范 §2：边框 var(--border)） */
.el-card { --el-card-border-color: var(--border); }
.chart-icon { color: var(--warning); }
.pie-icon { color: var(--accent); }
.card-subtitle { font-size: var(--fs-note); color: var(--text-secondary); font-weight: 400; }
.chart-card :deep(.el-card__body) { padding: 16px; box-sizing: border-box; }
</style>