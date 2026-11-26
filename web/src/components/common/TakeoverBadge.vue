<template>
  <span class="takeover-badge"><slot>{{ label ?? t('common.app.views.common.takeoverBadgeNtlm') }}</slot></span>
</template>

<script setup lang="ts">
import { useI18n } from 'vue-i18n'

// 统一「配置接管」标记（2026-11-26 用户裁定：控件右侧注释，不是 addon）。
// 形态：控件后 8px、12px、muted 纯文本——无边框/底色/内边距（旧徽标看起来像输入框后缀，
// 且 6px 贴边）。全部消费方（代理超时接管/Keepalive/主动健康检查/强制 HTTP/1.1）迁移自此。
// i18n 兜底放模板而非 prop default：defineProps 会被提升出 setup()，默认值引用
// setup 内的 t() 无法编译（vue/compiler-sfc hoisting 约束）。
const { t } = useI18n()
defineProps<{
  readonly label?: string
}>()
</script>

<style scoped>
/* 控件右侧注释（2026-11-26 用户裁定）：与控件 gap 8、12px、muted、无盒。
 * 在 .active-check-control（flex gap 8）内不叠第二份间距。 */
.takeover-badge {
  display: inline-block;
  margin-left: 8px;
  padding: 0;
  border: 0;
  background: none;
  color: var(--text-muted);
  font-size: 12px;
  line-height: 1.35;
  white-space: nowrap;
}
</style>
