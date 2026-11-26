<template>
  <el-button
    class="ds-icon-btn"
    :type="type"
    :plain="plain"
    :link="link"
    :disabled="disabled"
    :loading="loading"
    :aria-label="label"
    :title="label"
    v-bind="$attrs"
  >
    <el-icon aria-hidden="true"><component :is="icon" /></el-icon>
  </el-button>
</template>

<script setup lang="ts">
// 纯图标按钮唯一形态（DESIGN_SPEC §27 / DS-IC-4、DS-IC-8、DS-BT-3）。
//   · 28×28 正方形（--icon-btn），图标 16（--icon-sm）；
//   · label 必填 → aria-label + title（无可见文字时的可访问名）；
//   · hover 底 --surface-hover，focus 环走全局 :focus-visible，disabled 无 hover；
//   · loading/disabled 不换尺寸（定宽）；
//   · 用于卡头 / 表格行内 / 工具栏；callee 不再写 text/circle 属性的纯图标按钮。
// 文案 prop 接收**已翻译字符串**（调用方 t(...)）。
import type { Component } from 'vue'

withDefaults(
  defineProps<{
    /** 图标组件（@element-plus/icons-vue 或自有图标） */
    icon: Component
    /** 可访问名（必填，已翻译） */
    label: string
    /** 语义色（与 el-button type 一致；默认中性） */
    type?: '' | 'primary' | 'success' | 'warning' | 'danger' | 'info'
    /** 是否描边（plain） */
    plain?: boolean
    /** 文字链路形态（link） */
    link?: boolean
    disabled?: boolean
    loading?: boolean
  }>(),
  { type: '', plain: false, link: false, disabled: false, loading: false },
)

defineOptions({ inheritAttrs: false })
</script>

<style scoped>
.ds-icon-btn {
  width: var(--icon-btn);
  height: var(--icon-btn);
  min-width: var(--icon-btn);
  padding: 0;
}

.ds-icon-btn:not(:disabled):hover {
  background: var(--surface-hover);
}

.ds-icon-btn :deep(.el-icon) {
  margin: 0;
  font-size: var(--icon-sm);
}
</style>
