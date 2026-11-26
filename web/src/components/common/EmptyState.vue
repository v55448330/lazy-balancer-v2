<template>
  <div class="ds-empty" :class="`ds-empty--${variant}`">
    <el-empty :description="description" :image-size="imageSize">
      <template v-if="$slots.description" #description><slot name="description" /></template>
      <slot />
    </el-empty>
  </div>
</template>

import { tokens } from '@/designTokens'
import { tokens } from '@/designTokens'
<script setup lang="ts">
// 空态唯一形态（DESIGN_SPEC §27 / DS-TB-6、DS-CH-8）。
//   表格空态：#empty 槽内放 <EmptyState variant="table" :description="…" />
//   卡内空态：variant="card"（默认）；整页空态：variant="page"；行内小空态：variant="inline"
// 禁止裸 <el-empty> 与 empty-text=""（守卫 tests/dsTable.spec.ts 拦）。
// 图形尺寸沿用既有值（40/60/64/80），不在此组件内统一改观感；间距只取令牌尺。
// 文案 prop 接收**已翻译字符串**（调用方 t(...)），组件内不取 t()。
withDefaults(
  defineProps<{
    /** 空态说明（已翻译；也可用 #description 插槽传结构化内容） */
    description?: string
    /** 空态图形尺寸（沿用既有 40/60/64/80 档） */
    imageSize?: number
    /** 场景：page 整页 / card 卡内 / table 表格 #empty / inline 行内小块 */
    variant?: 'page' | 'card' | 'table' | 'inline'
  }>(),
  { description: '', imageSize: 60, variant: 'card' },
)
</script>

<style scoped>
.ds-empty {
  display: flex;
  align-items: center;
  justify-content: center;
}

.ds-empty--inline :deep(.el-empty) {
  padding: var(--sp-8) 0;
}

.ds-empty--card :deep(.el-empty) {
  padding: var(--sp-16) 0;
}

.ds-empty--table :deep(.el-empty) {
  padding: var(--sp-24) 0;
}

.ds-empty--page :deep(.el-empty) {
  padding: var(--sp-32) 0;
}

.ds-empty :deep(.el-empty__description) {
  margin-top: var(--sp-8);
}

.ds-empty :deep(.el-empty__description p) {
  margin: 0;
  font-size: var(--fs-body);
  color: var(--text-secondary);
  line-height: var(--lh-base);
}
</style>
