<script setup lang="ts">
// 日志查看器工具条动作（DESIGN_SPEC §27.29.7，2026-11-26 用户批准文案）：
//   复制（成功后短暂显示「已复制」）/ 暂停 / 继续。
// 暂停只停轮询，保留当前内容与滚动位置（各页面把 paused 接到自己的自动刷新开关/定时器）；
// 继续 = 恢复轮询（各页面开关实现负责立即拉一轮）。
import { ref, onUnmounted } from 'vue'
import { useI18n } from 'vue-i18n'
import { CopyDocument, VideoPause, VideoPlay } from '@element-plus/icons-vue'
import { copyText } from '@/utils/copy'

const props = withDefaults(defineProps<{ text: string; paused?: boolean; disabled?: boolean }>(), {
  paused: false,
  disabled: false,
})
const emit = defineEmits<{ (e: 'update:paused', value: boolean): void }>()
const { t } = useI18n()

const copied = ref(false)
let copiedTimer: ReturnType<typeof setTimeout> | null = null
const onCopy = async (): Promise<void> => {
  if (!props.text || props.disabled) return
  const ok = await copyText(props.text)
  if (!ok) return
  copied.value = true
  if (copiedTimer) clearTimeout(copiedTimer)
  copiedTimer = setTimeout(() => { copied.value = false }, 1600)
}
onUnmounted(() => { if (copiedTimer) clearTimeout(copiedTimer) })
</script>

<template>
  <span class="log-toolbar-actions">
    <el-button size="small" :icon="CopyDocument" :disabled="disabled || !text" @click="onCopy">
      {{ copied ? t('common.app.views.logViewer.copied') : t('common.app.views.logViewer.copy') }}
    </el-button>
    <el-button size="small" :icon="paused ? VideoPlay : VideoPause" :disabled="disabled" @click="emit('update:paused', !paused)">
      {{ paused ? t('common.app.views.logViewer.resume') : t('common.app.views.logViewer.pause') }}
    </el-button>
  </span>
</template>

<style scoped>
.log-toolbar-actions { display: inline-flex; align-items: center; gap: 8px; }
.log-toolbar-actions :deep(.el-button + .el-button) { margin-left: 0; }
</style>
