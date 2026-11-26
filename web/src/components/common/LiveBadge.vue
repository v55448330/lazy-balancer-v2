<script setup lang="ts">
// 实时/暂停指示（DESIGN_SPEC §27.29.7，2026-11-26 用户批准文案）。
// 凡自动刷新面（列表工具条 / 日志工具条）统一一个 12px 状态位：LIVE 绿点 / 暂停灰点。
// 只表达状态，不承载刷新频率；手动刷新按钮与开关保持现状。
import { useI18n } from 'vue-i18n'
import StatusTag from '@/components/common/StatusTag.vue'
import { liveTone } from '@/utils/statusTone'

withDefaults(defineProps<{ paused?: boolean }>(), { paused: false })
const { t } = useI18n()
</script>

<template>
  <StatusTag :tone="liveTone(!!paused)" class="live-badge" :class="{ 'is-paused': paused }">
    <i class="live-dot" aria-hidden="true" />
    {{ paused ? t('common.app.views.live.statePaused') : t('common.app.views.live.stateLive') }}
  </StatusTag>
</template>

<style scoped>
.live-badge { gap: 4px; }
.live-badge :deep(.el-tag__content) { display: inline-flex; align-items: center; gap: 4px; }
.live-dot { width: 6px; height: 6px; border-radius: 50%; background: currentColor; flex: none; }
.live-badge:not(.is-paused) .live-dot { animation: live-pulse 2s ease-in-out infinite; }
@keyframes live-pulse { 0%, 100% { opacity: 1; } 50% { opacity: 0.35; } }
</style>
