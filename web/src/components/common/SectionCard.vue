<template>
  <el-card class="ds-card" :class="{ 'ds-card--flush': flush }" shadow="always">
    <template #header>
      <div class="ds-card-head">
        <div class="ds-card-title">
          <span v-if="$slots.icon" class="ds-card-icon" :class="`is-${iconTone}`" aria-hidden="true"><slot name="icon" /></span>
          <span v-if="title" class="ds-card-text">{{ title }}</span>
          <span v-if="subtitle" class="ds-card-sub">{{ subtitle }}</span>
          <slot name="title-extra" />
        </div>
        <div v-if="$slots.actions" class="ds-card-actions"><slot name="actions" /></div>
      </div>
    </template>
    <slot />
    <template v-if="$slots.footer" #footer><slot name="footer" /></template>
  </el-card>
</template>

import { tokens } from '@/designTokens'
import { tokens } from '@/designTokens'
<script setup lang="ts">
// 页面/弹框卡片唯一形态（DESIGN_SPEC §27 / DS-C-1~5）。取代 28 处 .card-header +
// 19 处 .card-title + 10 处 .title-icon 局部定义。
// 卡头契约：高 48（中线对齐）、标题 14/600、图标 16、操作区右置 24px 按钮、
// 底线 --border-subtle、边框 --border、直角、阴影恒 always（禁 never/none）。
// 文案 prop 接收**已翻译字符串**（调用方 t(...)）；组件内不取 t()。
// 间距/字号/颜色只来自 main.css 令牌；本组件是 .ds-card-* 类名的唯一声明处。
// 守卫：tests/dsPageSkeleton.spec.ts。
withDefaults(
  defineProps<{
    /** 卡头标题（已翻译；纯图标/自定义卡头可省略） */
    title?: string
    /** 卡头副标题（已翻译，12px muted） */
    subtitle?: string
    /** 图标色调（语义色；accent 仅分布/图表卡） */
    iconTone?: 'primary' | 'success' | 'warning' | 'danger' | 'info' | 'accent'
    /** 正文 0 内边距（表格/列表贴边卡） */
    flush?: boolean
  }>(),
  { title: '', subtitle: '', iconTone: 'primary', flush: false },
)
</script>

<style scoped>
/* 卡片底色/边框/阴影/正文留白在 main.css 的 .ds-card（无卡头卡片共用同一段）；
 * 本文件只声明卡头内部形态（DS-C-1 单源）。 */
.ds-card :deep(.el-card__header) {
  min-height: 48px;
  padding: 0 var(--card-pad); /* 与正文同一左右留白：卡头标题、标签、说明同一条左缘（§27.35） */
  display: flex;
  align-items: center;
  border-bottom: 1px solid var(--border-subtle);
}

.ds-card-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: var(--sp-16);
  flex-wrap: wrap;
  row-gap: var(--sp-8);
  width: 100%;
}

.ds-card-title {
  display: flex;
  align-items: center;
  gap: var(--sp-8);
  min-width: 0;
  font-size: var(--fs-base);
  font-weight: 600;
  line-height: var(--lh-snug);
  color: var(--text-primary);
}

.ds-card-icon {
  display: inline-flex;
  align-items: center;
  font-size: var(--fs-heading);
  line-height: 1;
  flex: none;
}

.ds-card-icon.is-primary { color: var(--primary); }
.ds-card-icon.is-success { color: var(--success); }
.ds-card-icon.is-warning { color: var(--warning); }
.ds-card-icon.is-danger { color: var(--danger); }
.ds-card-icon.is-info { color: var(--info); }
.ds-card-icon.is-accent { color: var(--accent); }

.ds-card-sub {
  font-size: var(--fs-note);
  font-weight: 400;
  color: var(--text-secondary);
}

.ds-card-actions {
  display: flex;
  align-items: center;
  gap: var(--sp-8);
  flex-wrap: wrap;
  row-gap: var(--sp-8);
  /* 与标题同行时靠右；窄卡放不下换到第二行时同样靠右（space-between 对独占一行的
     操作区会把它顶到左缘，标题下一排按钮贴左、与其它卡头右对齐的操作区不一致）。 */
  margin-left: auto;
}

/* Element Plus 的相邻按钮默认 margin 会与 flex gap 叠加（DS-C-9）。 */
.ds-card-actions :deep(.el-button + .el-button) {
  margin-left: 0;
}

/* 卡头操作按钮统一 24px（DS-B-1；§16 卡头保存/取消口径） */
.ds-card-actions :deep(.el-button:not(.is-link)) {
  height: var(--btn-h-sm);
  padding: 0 var(--sp-12);
}

/* 窄屏卡头换行、操作区左对齐（DS-R-2） */
@media (max-width: 768px) {
  .ds-card-head {
    flex-direction: column;
    align-items: flex-start;
  }
  .ds-card-actions {
    margin-left: 0; /* 窄屏卡头纵向排列时操作区回到左对齐（DS-R-2） */
  }
}
</style>
