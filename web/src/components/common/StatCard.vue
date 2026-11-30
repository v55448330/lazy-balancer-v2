<script setup lang="ts">
// KPI 指标卡唯一实现（DESIGN_SPEC §27.31 DS-SC-1…4，2026-11-26 用户裁定）。
//
// 三层字号/字重差是硬契约（用户实测「数值与说明同字号同粗细」；2026-11-30 再裁定
// 「描述不应和数字一样大，喧宾夺主」）：
//   数值 20/600 + 等宽数字；单位 13/600；指标名 12/400 灰字；辅助说明 12 muted。
// 消费面：仪表盘服务状态 7 卡 / 系统资源 4 行（带进度）、API 接入统计 6 卡、
// 任务监控 4 KPI。页面禁止再自写 .stat-value / .stat-label / .tm-kpi-num
// （守卫 tests/statCard.spec.ts 扫描）。
import type { Component } from 'vue'

withDefaults(defineProps<{
  label: string
  value: string | number
  /** 单位（ms / % / 次…）随数值 13px，与数值同行。 */
  unit?: string
  /** 辅助说明（口径/范围），12px muted。 */
  hint?: string
  hintTitle?: string
  icon?: Component
  /** 图标底色族（沿用既有 stat-* 语义色）。 */
  tone?: 'blue' | 'purple' | 'green' | 'red' | 'cyan' | 'amber'
  /** 数值着色（系统资源按阈值变色）。 */
  valueTone?: 'blue' | 'purple' | 'green' | 'red' | 'cyan' | 'amber'
  /** 标签与数值同行两端对齐（系统资源行）；默认数值在上、标签在下。 */
  split?: boolean
  /** 数字居中（任务监控 KPI）。 */
  centered?: boolean
  /** 无底色/内边距（嵌在卡片内的资源行）。 */
  plain?: boolean
}>(), {
  unit: '',
  hint: '',
  hintTitle: '',
  icon: undefined,
  tone: 'blue',
  valueTone: undefined,
  split: false,
  centered: false,
  plain: false,
})
</script>

<template>
  <div class="stat-card" :class="{ 'is-split': split, 'is-centered': centered, 'is-plain': plain }">
    <div v-if="icon" class="sc-icon" :class="`is-${tone}`">
      <el-icon><component :is="icon" /></el-icon>
    </div>
    <div class="sc-body">
      <div class="sc-line">
        <span v-if="split" class="sc-label"><slot name="label">{{ label }}</slot></span>
        <span class="sc-value" :class="valueTone ? `is-${valueTone}` : ''">
          {{ value }}<span v-if="unit" class="sc-unit">{{ unit }}</span><slot name="value-extra" />
        </span>
      </div>
      <div v-if="!split" class="sc-label"><slot name="label">{{ label }}</slot></div>
      <div v-if="hint" class="sc-hint" :title="hintTitle">{{ hint }}</div>
      <slot />
    </div>
  </div>
</template>

<style scoped>
.stat-card {
  display: flex;
  align-items: center;
  gap: 16px;
  padding: 16px;
  background: var(--surface-head);
  border-radius: 0;
  min-width: 0;
}
.stat-card.is-centered { justify-content: center; text-align: center; }
.stat-card.is-plain { padding: 4px 0; background: transparent; }
.sc-icon {
  width: 40px;
  height: 40px;
  border-radius: 0;
  display: flex;
  align-items: center;
  justify-content: center;
  font-size: 18px;
  flex: none;
}
.sc-icon.is-blue { background: var(--primary-bg); color: var(--primary); }
.sc-icon.is-purple { background: var(--accent-bg); color: var(--accent); }
.sc-icon.is-green { background: var(--success-bg); color: var(--success); }
.sc-icon.is-red { background: var(--danger-bg); color: var(--danger); }
.sc-icon.is-cyan { background: var(--primary-bg); color: var(--cyan); }
.sc-icon.is-amber { background: var(--warning-bg); color: var(--warning); }
.sc-body { min-width: 0; flex: 1 1 auto; }
.sc-line { display: flex; align-items: baseline; justify-content: space-between; gap: 8px; min-width: 0; }
.stat-card.is-split .sc-line { flex-wrap: wrap; justify-content: space-between; }
/* 三层字号/字重（DS-SC-1）：数值 20/600 + 等宽数字；单位 13/600。 */
.sc-value {
  font-size: 20px;
  font-weight: 600;
  line-height: 1.2;
  color: var(--text-primary);
  font-variant-numeric: tabular-nums;
  white-space: nowrap;
}
.sc-value.is-blue { color: var(--primary); }
.sc-value.is-purple { color: var(--accent); }
.sc-value.is-green { color: var(--el-color-success-dark-2); }
.sc-value.is-red { color: var(--el-color-danger-dark-2); }
.sc-value.is-cyan { color: var(--cyan); }
.sc-value.is-amber { color: var(--el-color-warning-dark-2); }
.sc-unit { font-size: 13px; font-weight: 600; margin-left: 2px; }
/* 附值（如 / 总量、百分比）：12 号弱化，不参与三层主层级。 */
:deep(.sc-total) { font-size: 12px; font-weight: 400; color: var(--text-muted); margin-left: 4px; }
/* 指标名 12/400 灰字（从属于数值）；辅助说明 12 muted。 */
.sc-label {
  font-size: 12px;
  font-weight: 400;
  line-height: 1.35;
  color: var(--text-muted);
  margin-top: 2px;
  min-width: 0;
}
.stat-card.is-split .sc-label { margin-top: 0; white-space: nowrap; }
/* 数值行与进度条之间 8（DESIGN_SPEC §27.32 第三条，2026-11-26 用户裁定：
   实测 0 间距「文字与进度条贴在一起」）。进度条与下一项之间的间隔由消费方栅格
   （.resource-grid gap 24）承担，组件不再叠加外边距。 */
.stat-card.is-split :deep(.el-progress) { margin-top: 8px; }
.stat-card.is-centered .sc-value { font-size: 20px; }
.sc-hint { font-size: 12px; line-height: 1.35; color: var(--text-muted); margin-top: 2px; }
</style>
