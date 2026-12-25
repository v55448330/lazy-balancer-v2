<template>
  <header class="ds-page-head" :class="{ 'has-icon': $slots.icon }">
    <div class="ds-page-head-main">
      <span v-if="$slots.icon" class="ds-page-icon" aria-hidden="true"><slot name="icon" /></span>
      <div class="ds-page-copy">
        <h2 class="ds-page-title">{{ title }}</h2>
        <p v-if="desc" class="ds-page-desc">{{ desc }}</p>
      </div>
    </div>
    <div v-if="$slots.actions" class="ds-page-actions"><slot name="actions" /></div>
  </header>
</template>

import { tokens } from '@/designTokens'
import { tokens } from '@/designTokens'
<script setup lang="ts">
// 页面头部唯一形态（DESIGN_SPEC §27 / DS-P-2）。取代 12 份手写 page-header 结构。
// 文案 prop 接收**已翻译字符串**（调用方 t(...)）；组件内不取 t()。
// 间距全部来自 main.css 令牌（--sp-*、--fs-*）；页头下间距由 .page 的 gap 提供，
// 本组件不写 margin（DS-P-4）。守卫：tests/dsPageSkeleton.spec.ts。
defineProps<{
  /** 页面标题（必填，已翻译） */
  title: string
  /** 页面描述（可选，已翻译） */
  desc?: string
}>()
</script>

<style scoped>
.ds-page-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: var(--sp-16);
}

.ds-page-head-main {
  display: flex;
  align-items: flex-start;
  gap: var(--sp-8);
  min-width: 0;
}

.ds-page-icon {
  display: inline-flex;
  align-items: center;
  color: var(--primary);
  font-size: var(--icon-md);
  line-height: 26px;
  flex: none;
}

.ds-page-title {
  display: flex;
  align-items: center;
  gap: var(--sp-8);
  margin: 0;
  font-size: var(--fs-page);
  font-weight: 600;
  line-height: 26px;
  color: var(--text-primary);
}

.ds-page-desc {
  margin: var(--sp-4) 0 0;
  font-size: var(--fs-body);
  line-height: var(--lh-snug);
  color: var(--text-secondary);
}

/* 副标题左缘 = 标题文字左缘（同一 .ds-page-copy 内，天然同缘）。
   旧实现给带图标的页面再加 margin-left:24 —— 在「图标 20 + gap 8」之外又推一次，
   实测副标题比标题右移 24px（用户看到的「多一个左缩进」）。§27.32 DS-P-9：不得叠缩进。 */

.ds-page-actions {
  display: flex;
  align-items: center;
  gap: var(--sp-12);
  flex: none;
}

/* 窄屏：页头纵向，操作区左对齐（DS-R-2） */
@media (max-width: 768px) {
  .ds-page-head {
    flex-direction: column;
    align-items: stretch;
  }

  .ds-page-actions {
    justify-content: flex-start;
  }
}
</style>
