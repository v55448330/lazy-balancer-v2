<template>
  <div v-if="block" class="form-note-block" :class="scopeClass">
    <p v-if="text" class="form-note-text">{{ text }}</p>
    <slot />
  </div>
  <span v-else-if="hintLayout === 'below'" class="form-hint-below" :class="tone ? `is-${tone}` : undefined">{{ text }}</span>
  <span v-else class="form-hint-inline" :class="tone ? `is-${tone}` : undefined" :title="text">{{ text }}</span>
</template>

<script setup lang="ts">
// 说明文字单源（DESIGN_SPEC §26-5，2026-11-26 三次修订）。三种形态，不写裸类名：
//   ① 行内右置（默认）：<FormNote :text="…" /> —— 短/中宽度控件（160/320）旁，
//      控件右侧 8px、12px、单行或 ≤2 行折行，全文在 title。
//   ② 下置（满宽控件）：由 FormRow 在控件档 = full 时自动选用（间距 4px、左缘与
//      控件左缘对齐、12/1.35）；不要在满宽控件旁手写行内形态。
//   ③ 说明块两种作用域（block）：
//      scope="section"（默认）—— 描述整个分区/分组，放在分区标题下、字段组前/后，
//        整宽、左缘 = 分区标题左缘（正文 24 内边距），文字最大行宽 70ch；
//        **禁止放进 el-form-item__content**（守卫 tests/dsFormScope.spec.ts）。
//      scope="field" —— 只解释某个字段，放在该字段 el-form-item 内容列内，
//        左缘 = 控件列左缘、宽度 = 控件列宽。
// 归属判定（用户裁定）：主语是「本分区 / 整组规则」→ section；主语是单个字段取值 → field。
import { computed } from 'vue'

const props = withDefaults(
  defineProps<{
    /** 说明正文。行内形态必填（同 title）；block 形态可选（也可用默认插槽写多段 <p>）。 */
    text?: string
    /** 语气色：warning 警示 / error 错误；默认 muted。 */
    tone?: 'warning' | 'error'
    /** 说明块形态。 */
    block?: boolean
    /** 说明块作用域：section=分区级整宽 / field=字段级跟随控件列。 */
    scope?: 'section' | 'field'
    /** 行内形态的位置：inline=控件右侧（短/中档控件）/ below=控件下方（满宽控件）。
     *  由控件宽度档决定（用户裁定），FormRow 自动选用。 */
    hintLayout?: 'inline' | 'below'
  }>(),
  { text: '', tone: undefined, block: false, scope: 'section', hintLayout: 'inline' },
)

const scopeClass = computed(() => `is-${props.scope}`)
</script>
