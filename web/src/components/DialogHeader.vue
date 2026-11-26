<template>
  <div class="dh-header">
    <div class="dh-icon" :class="iconClass">
      <el-icon style="font-size: var(--icon-md)"><component :is="icon" /></el-icon>
    </div>
    <div class="dh-copy">
      <!-- 标题前统一彩色竖条（与分区标题 .dsh-mark 同形态：3×16，tone 取色）——
           2026-11-26 用户裁定：所有弹框标题前必须有这条竖条，不再有无标识的裸标题。 -->
      <div class="dh-title-row">
        <span class="dh-mark" :class="tone ? `is-${tone}` : ''" aria-hidden="true"></span>
        <div class="dh-title">{{ title }}</div>
      </div>
      <div v-if="subtitle" class="dh-sub">{{ subtitle }}</div>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, type Component } from 'vue'

const props = defineProps<{
  icon: Component
  title: string
  subtitle?: string
  tone?: 'primary' | 'success' | 'warning' | 'danger'
  /** 自定义图标底色类（超出四 tone 的专属色族——消费侧经 :deep() 定义，如 lib-icon--crs） */
  toneClass?: string
}>()

const iconClass = computed(() => [props.tone ? `dh-icon--${props.tone}` : '', props.toneClass || ''])
</script>

<style scoped>
/* 弹框头统一组件视觉：图标 + 标题 + 副标题（tone 四色 + toneClass 自定义底色） */
.dh-header { display: flex; align-items: center; gap: 12px; }
.dh-icon {
  width: 38px; height: 38px; border-radius: 0;
  display: flex; align-items: center; justify-content: center;
  background: var(--el-color-primary-light-8); color: var(--el-color-primary-dark-2); border: 1px solid var(--el-color-primary-light-7);
  font-size: 18px; flex-shrink: 0;
}
.dh-icon--success { background: var(--el-color-success-light-8); color: var(--el-color-success-dark-2); border: 1px solid var(--el-color-success-light-7); }
.dh-icon--warning { background: var(--el-color-warning-light-8); color: var(--el-color-warning-dark-2); border: 1px solid var(--el-color-warning-light-7); }
.dh-icon--danger { background: var(--el-color-danger-light-8); color: var(--el-color-danger-dark-2); border: 1px solid var(--el-color-danger-light-7); }
.dh-copy { min-width: 0; }
.dh-title-row { display: flex; align-items: center; gap: 8px; }
.dh-mark { width: 3px; height: 16px; flex: none; background: var(--el-color-primary, var(--primary)); }
.dh-mark.is-success { background: var(--el-color-success); }
.dh-mark.is-warning { background: var(--el-color-warning); }
.dh-mark.is-danger { background: var(--el-color-danger); }
/* 弹框标题标准（§26 修订版，2026-11-26）：标题 18/600、副标题 13 muted，间距 4。 */
.dh-title { font-size: 18px; font-weight: 600; color: var(--el-text-color-primary); line-height: 1.3; }
.dh-sub { font-size: 13px; color: var(--text-muted); margin-top: 4px; }
</style>
