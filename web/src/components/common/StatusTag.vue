<script setup lang="ts">
// 状态标签唯一实现（DESIGN_SPEC §27 DS-TG-1/2/4/5）。
//
//   · tone 只接受 5 个语义值（primary/success/warning/danger/info），由
//     utils/statusTone 的函数产出；组件**不接受**调用方传 type/color。
//   · size 固定 small、高度由全局 .el-tag 契约（--tag-h 22）保证，组件不写高度。
//   · effect 默认 plain；light 仅用于统计/汇总块（守卫 dsTag.spec.ts 白名单）。
import type { Tone } from '@/utils/statusTone'

withDefaults(
  defineProps<{
    tone: Tone
    effect?: 'plain' | 'light'
    closable?: boolean
    disableTransitions?: boolean
  }>(),
  { effect: 'plain', closable: false, disableTransitions: true },
)
</script>

<template>
  <el-tag
    :type="tone"
    :effect="effect"
    size="small"
    :closable="closable"
    :disable-transitions="disableTransitions"
    class="ds-tag"
  >
    <slot />
  </el-tag>
</template>
