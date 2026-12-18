<template>
  <div class="inline-error-state" role="alert">
    <el-text type="danger" size="small" class="inline-error-state__text">
      {{ message }}<template v-if="reason">: {{ reason }}</template>
    </el-text>
    <el-button size="small" link type="danger" :loading="retrying" @click="emit('retry')">
      {{ retryLabel }}
    </el-button>
  </div>
</template>

<script setup lang="ts">
// DS-NT-13：读取/同步失败的唯一紧凑反馈形态；message/reason/retryLabel 均由调用方翻译。
withDefaults(defineProps<{
  message: string
  reason?: string
  retryLabel: string
  retrying?: boolean
}>(), { reason: '', retrying: false })

const emit = defineEmits<{ (e: 'retry'): void }>()
</script>

<style scoped>
.inline-error-state {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: var(--sp-8);
  min-width: 0;
  line-height: var(--lh-base);
}

.inline-error-state__text {
  min-width: 0;
  overflow-wrap: anywhere;
}

.inline-error-state .el-button {
  flex: none;
  margin-left: 0;
}
</style>
