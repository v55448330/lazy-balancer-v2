<template>
  <!-- 云服务隐私确认：正文由共享的 PrivacyConsentDialog 按词条域渲染；组件只发确认事件，不写开关。 -->
  <PrivacyConsentDialog
    :visible="visible"
    :view="view"
    :busy="busy"
    :text-version="textVersion"
    :updated="updated"
    scope="app.settings.cloudConsent"
    @update:visible="(value: boolean) => emit('update:visible', value)"
    @confirm="emit('confirm')"
  />
</template>

<script setup lang="ts">
import PrivacyConsentDialog from '@/components/settings/PrivacyConsentDialog.vue'

defineOptions({ name: 'CloudConsentDialog' })

withDefaults(defineProps<{
  visible: boolean
  /** view = 只读查看隐私文本，不渲染确认框与开启按钮。 */
  view?: boolean
  busy?: boolean
  /** 当前隐私文本版本（取自 GET /license 的 consent_text_version）。 */
  textVersion: string
  /** 文本已实质性更新、本节点的确认记录落后：换用「隐私说明已更新」的说明，重新确认后云服务恢复。 */
  updated?: boolean
}>(), {
  view: false,
  busy: false,
  updated: false,
})

const emit = defineEmits<{
  (e: 'update:visible', value: boolean): void
  (e: 'confirm'): void
}>()
</script>
