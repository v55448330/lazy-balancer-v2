<template>
  <div class="form-row" :class="{ 'is-multiline': multiline }">
    <div class="fr-label" :style="{ width: labelWidth }">
      <span class="fr-label-text">
        <span v-if="required" class="fr-required" aria-hidden="true">*</span>{{ label }}
      </span>
    </div>
    <div class="fr-field">
      <div class="fr-line">
        <div class="fr-control" :class="`is-${width}`">
          <slot />
        </div>
        <span v-if="$slots.unit" class="fr-unit"><slot name="unit" /></span>
        <FormNote v-if="showInlineHint" class="fr-hint-inline" :text="hint" :tone="hintTone" />
        <slot name="inline" />
      </div>
      <FormNote v-if="showBelowHint" class="fr-hint-below" block scope="field" :text="hint" :tone="hintTone" />
      <slot name="below" />
    </div>
  </div>
</template>

<script setup lang="ts">
// 自绘表单行的唯一形态（DESIGN_SPEC §26-6 三次修订，2026-11-26 用户裁定）。
// 用于「设置页/弹框里非 el-form-item 的行」：label + 控件 + 单位/说明。
//
// 几何保证（组件承担，调用方不再写 align/height）：
//   · 标签 112|144 右对齐；标签盒 32 高、文字 flex 居中 → 与首行控件中线恒等；
//   · 首行 32px 高带 align-items:center → 20px 开关 / 24px 按钮 / 28px 紧凑控件 /
//     32px 默认控件全部在带内居中（旧实现 label height:28 让开关偏上 4px）；
//   · 多行控件（multiline 或内含 textarea）→ 标签顶对齐，文字中心落在首行 32 带；
//   · 单位文本（#unit）与控件中线对齐：同行 flex、12px、不参与折行挤压。
//
// 说明位置由控件宽度档自动决定（用户裁定：同档同位置，禁止每弹框自选）：
//   width = short(160) / mid(320) → 行内右置（8px、≤2 行折行）；
//   width = full（满宽）          → 下置（紧贴控件下方 4px、左缘=控件左缘、12/1.35）。
//   多句/整段规则说明仍走分区级 <FormNote block>（整宽、左缘=分区标题），不塞进本组件。
import { computed } from 'vue'
import FormNote from '@/components/common/FormNote.vue'

const props = withDefaults(
  defineProps<{
    label: string
    /** 标签宽档：'112px'（短标签）| '144px'（长标签），与 el-form 同档。 */
    labelWidth?: string
    /** 控件宽档：short=160 / mid=320 / full=满宽。决定说明位置。 */
    width?: 'short' | 'mid' | 'full'
    /** 字段级说明（行内或下置，由 width 决定）。 */
    hint?: string
    hintTone?: 'warning' | 'error'
    /** 强制说明位置（默认按 width 档自动）。 */
    hintPosition?: 'inline' | 'below'
    /** 多行控件：标签顶对齐。 */
    multiline?: boolean
    required?: boolean
  }>(),
  { labelWidth: '112px', width: 'mid', hint: '', hintTone: undefined, hintPosition: undefined, multiline: false, required: false },
)

const position = computed(() => props.hintPosition ?? (props.width === 'full' ? 'below' : 'inline'))
const showInlineHint = computed(() => !!props.hint && position.value === 'inline')
const showBelowHint = computed(() => !!props.hint && position.value === 'below')
</script>

<style scoped>
/* 行距与全局表单行同源（--form-row-gap），不写第二套节奏。 */
.form-row { display: flex; align-items: flex-start; margin-bottom: var(--form-row-gap, 12px); }
.form-row:last-child { margin-bottom: 0; }

.fr-label {
  flex: none;
  display: flex;
  justify-content: flex-end;
  align-items: center;
  min-height: 32px;
  padding-right: var(--form-label-pad, 12px);
  font-size: 13px;
  line-height: 1.25;
  text-align: right;
  color: var(--text-regular);
  overflow-wrap: anywhere;
}
.fr-label-text { max-width: 100%; }
.fr-required { margin-right: 2px; color: var(--danger); }

.form-row.is-multiline .fr-label { align-items: flex-start; padding-top: 6px; }

.fr-field { flex: 1; min-width: 0; display: flex; flex-direction: column; }
/* 首行 32px 带：标签中心 = 带中心 = 任何高度首控件中心。 */
.fr-line { display: flex; align-items: center; gap: 4px; min-height: 32px; flex-wrap: wrap; row-gap: 4px; }

.fr-control { display: flex; align-items: center; gap: 8px; min-width: 0; }
.fr-control.is-short { --fr-w: var(--form-control-w-short, 160px); }
.fr-control.is-mid { --fr-w: var(--form-control-w-mid, 320px); }
.fr-control.is-full { width: 100%; }
.fr-control.is-short :deep(.el-input),
.fr-control.is-short :deep(.el-select),
.fr-control.is-short :deep(.el-input-number),
.fr-control.is-short :deep(.el-cascader),
.fr-control.is-mid :deep(.el-input),
.fr-control.is-mid :deep(.el-select),
.fr-control.is-mid :deep(.el-input-number),
.fr-control.is-mid :deep(.el-cascader) { width: var(--fr-w); }
.fr-control.is-full :deep(.el-input),
.fr-control.is-full :deep(.el-select),
.fr-control.is-full :deep(.el-input-number),
.fr-control.is-full :deep(.el-cascader) { width: 100%; }

/* 单位文本：与控件中线对齐（同行 flex center），字号 12、不挤压控件。 */
.fr-unit {
  flex: none;
  display: inline-flex;
  align-items: center;
  font-size: 12px;
  line-height: 1;
  color: var(--text-muted);
}

/* 下置说明：紧贴控件下方 4px、左缘=控件左缘（.fr-field 左缘即控件列左缘）。 */
.fr-hint-below { margin: 4px 0 0; }
</style>
