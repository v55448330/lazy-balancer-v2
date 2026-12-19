<template>
  <!-- 云服务隐私确认：正文由共享的 PrivacyConsentDialog 按词条域渲染；组件只发确认事件，不写开关。 -->
  <PrivacyConsentDialog
    :visible="visible"
    :view="view"
    :busy="busy"
    :text-version="textVersion"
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
  /** GET /license/cloud-consent 的 text_version。 */
  textVersion: string
}>(), {
  view: false,
  busy: false,
})

const emit = defineEmits<{
  (e: 'update:visible', value: boolean): void
  (e: 'confirm'): void
}>()
</script>
