<template>
  <StatusTag class="takeover-badge" tone="info"><slot>{{ label ?? t('common.app.views.common.takeoverBadgeNtlm') }}</slot></StatusTag>
</template>

<script setup lang="ts">
import { useI18n } from 'vue-i18n'
import StatusTag from '@/components/common/StatusTag.vue'

// 统一「配置接管」标记（2026-11-26 用户裁定，取代 COR-4 的纯文本注释）：
// 改为 StatusTag 样式标签（22 高、有边框），放在控件右缘 gap 8。
// 消费方：代理超时接管（刷新间隔）/ 强制 HTTP/1.1 / 重试窗口 / 重试间隔 /
// Keepalive / 主动健康检查。同一字段只保留一处解释——标签说明「被接管」，
// 说明行只写该字段的取值口径（重复的「NTLM 模式锁定」句已随本轮删除）。
// i18n 兜底放模板而非 prop default：defineProps 会被提升出 setup()，默认值引用
// setup 内的 t() 无法编译（vue/compiler-sfc hoisting 约束）。
const { t } = useI18n()
defineProps<{
  readonly label?: string
}>()
</script>

<style scoped>
.takeover-badge { margin-left: 8px; }
</style>
