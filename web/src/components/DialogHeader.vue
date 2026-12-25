<template>
  <div class="dh-header">
    <div class="dh-icon" :class="iconClass">
      <el-icon style="font-size: var(--icon-md)"><component :is="icon" /></el-icon>
    </div>
    <div class="dh-copy">
      <!-- 弹框标题不带竖条（DESIGN_SPEC §27.32，2026-11-26 用户裁定）：彩色竖条只属于
           正文分区标题（DialogSectionHeader 的 3×16 .dsh-mark），弹框头由图标块+标题承担。
           曾在标题前加 3×16 竖条——用户实测指出「竖条加错位置」，已撤销。 -->
      <div class="dh-title">{{ title }}</div>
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
  flex-shrink: 0;
}
.dh-icon--success { background: var(--el-color-success-light-8); color: var(--el-color-success-dark-2); border: 1px solid var(--el-color-success-light-7); }
.dh-icon--warning { background: var(--el-color-warning-light-8); color: var(--el-color-warning-dark-2); border: 1px solid var(--el-color-warning-light-7); }
.dh-icon--danger { background: var(--el-color-danger-light-8); color: var(--el-color-danger-dark-2); border: 1px solid var(--el-color-danger-light-7); }
.dh-copy { min-width: 0; }
/* 弹框标题标准（§26 修订版，2026-11-26）：标题 18/600、副标题 13 muted，间距 4。 */
.dh-title { font-size: var(--fs-page); font-weight: 600; color: var(--el-text-color-primary); line-height: 1.3; }
.dh-sub { font-size: var(--fs-body); color: var(--text-muted); margin-top: 4px; }
</style>
