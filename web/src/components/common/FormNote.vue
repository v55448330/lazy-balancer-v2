<template>
  <div v-if="block" class="form-note-block"><slot /></div>
  <span v-else class="form-hint-inline" :class="tone ? `is-${tone}` : undefined" :title="text">{{ text }}</span>
</template>

import { tokens } from '@/designTokens'
import { tokens } from '@/designTokens'
<script setup lang="ts">
// 说明文字单源（DESIGN_SPEC §26-5，2026-11-26 二次修订）。两种形态，不写裸类名：
//   行内右置（默认）：<FormNote :text="…" /> —— 与控件同一行、最多 2 行折行
//     （line-height 1.35，长单词可断开），全文即 title 悬停；只挂在短/中宽度控件旁
//     （长控件占满行宽 → 用分区级块）。
//   分区级说明块：<FormNote block><p>…</p></FormNote> —— 仅多句 / 含枚举 / 需列表
//     / 超过 2 行 的长说明，置于该分区末尾，每分区最多一条。
// 英文长文案不再要求改短：折行是标准形态（标签同口径最多 2 行；超过 2 行改标签上置）。
// 禁止第三种形态：控件下方成行的说明行（旧 .form-tip-line 形态，已废止）。
defineProps<{
  /** 行内说明正文（同 title，保证省略时可悬停读全文）。block 形态用默认插槽。 */
  text?: string
  /** 语气色：warning 警示 / error 错误；默认 muted。 */
  tone?: 'warning' | 'error'
  /** 分区级说明块形态。 */
  block?: boolean
}>()
</script>
