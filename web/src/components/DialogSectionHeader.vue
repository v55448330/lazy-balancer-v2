<template>
  <div class="dsh-head">
    <span class="dsh-mark" :class="`is-${tone}`" aria-hidden="true"></span>
    <div class="dsh-copy">
      <h3>{{ title }}</h3>
      <p v-if="description">{{ description }}</p>
    </div>
  </div>
</template>

<script setup lang="ts">
withDefaults(defineProps<{
  title: string
  description?: string
  tone?: 'primary' | 'danger' | 'success' | 'warning'
}>(), { tone: 'primary' })
</script>

<style scoped>
/* 分区标题标准（§27.32，2026-11-26 用户裁定）：竖条 3×16、标题 14/600；竖条左边缘与
   字段/卡片内容左边缘对齐（外层留白由 main.css「弹框三段式」24px / 页面卡片内边距
   统一提供，不再依赖 .dlg-form 类）。彩色竖条**只**属于这里——弹框头 DialogHeader
   不带竖条（曾被加在标题前，用户实测指出位置错）。 */
.dsh-head { display: flex; align-items: center; gap: 8px; margin: 0 0 var(--form-note-gap, 8px); }
.dsh-head + * { margin-top: 0; }
.dsh-mark { width: 3px; height: 16px; flex: none; background: var(--el-color-primary, var(--primary)); }
.dsh-mark.is-danger { background: var(--el-color-danger, var(--danger)); }
.dsh-mark.is-success { background: var(--el-color-success, var(--el-color-success-dark-2)); }
.dsh-mark.is-warning { background: var(--el-color-warning, var(--warning)); }
.dsh-copy { min-width: 0; }
.dsh-copy h3 { margin: 0; color: var(--el-text-color-primary, var(--text-primary)); font-size: 14px; font-weight: 600; line-height: 1.35; }
.dsh-copy p { margin: 2px 0 0; color: var(--el-text-color-secondary, var(--text-secondary)); font-size: 11px; line-height: 1.45; }
</style>
