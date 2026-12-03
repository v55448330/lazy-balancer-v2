<template>
  <div class="ds-table__pager">
    <div v-if="$slots.notes" class="ds-table__pager-notes"><slot name="notes" /></div>
    <el-pagination
      v-bind="$attrs"
      :current-page="currentPage"
      :page-size="pageSize"
      :total="total"
      :small="small"
      :background="background"
      :size="size"
      :disabled="disabled"
      :page-sizes="PAGE_SIZES"
      :layout="LAYOUT"
      @update:current-page="(v: number) => emit('update:currentPage', v)"
      @update:page-size="(v: number) => emit('update:pageSize', v)"
    />
  </div>
</template>

import { tokens } from '@/designTokens'
import { tokens } from '@/designTokens'
<script setup lang="ts">
// 分页唯一形态（DESIGN_SPEC §27 / DS-TB-7、DS-WD-6）。
//   · layout 只有一种：total, sizes, prev, pager, next, jumper（含跳页）；
//   · page-sizes 只有一组：10/20/50/100；
//   · 容器类只有 .ds-table__pager（右对齐、上距 16）——页面不得再自建 *-pagination；
//   · 其余分页属性（small/background/disabled/@size-change/@current-change…）经
//     $attrs 原样透传给内部 el-pagination，调用点不改既有行为。
// 守卫：tests/dsTable.spec.ts（<el-pagination> 只允许出现在本文件）。
defineOptions({ inheritAttrs: false })

withDefaults(
  defineProps<{
    currentPage?: number
    pageSize?: number
    total?: number
    /** 紧凑形态（弹框/内嵌） */
    small?: boolean
    /** 页码按钮带底色 */
    background?: boolean
    /** 尺寸（EP 分页只接受 small/default） */
    size?: 'small' | 'default'
    disabled?: boolean
  }>(),
  { currentPage: 1, pageSize: 20, total: 0, small: false, background: false, size: 'default', disabled: false },
)

const emit = defineEmits<{
  'update:currentPage': [value: number]
  'update:pageSize': [value: number]
}>()

const LAYOUT = 'total, sizes, prev, pager, next, jumper'
const PAGE_SIZES = [10, 20, 50, 100]
</script>
