<template>
  <!-- 威胁数据共享授权：正文由共享的 PrivacyConsentDialog 按词条域渲染；组件只发确认事件，不写开关。 -->
  <PrivacyConsentDialog
    :visible="visible"
    :view="view"
    :busy="busy"
    :text-version="textVersion"
    scope="app.settings.crowdConsent"
    :item-params="{ recipient: { region: regionLabel } }"
    @update:visible="(value: boolean) => emit('update:visible', value)"
    @confirm="emit('confirm')"
  />
</template>

<script setup lang="ts">
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import PrivacyConsentDialog from '@/components/settings/PrivacyConsentDialog.vue'
import { hasOwn } from '@/utils/hasOwn'

defineOptions({ name: 'CrowdConsentDialog' })

const props = withDefaults(defineProps<{
  visible: boolean
  /** view = 「查看授权文本」只读入口：不渲染勾选与主按钮。 */
  view?: boolean
  busy?: boolean
  /** 当前授权文本版本（GET /license/crowd-consent 的 text_version）。 */
  textVersion: string
  /** 云端区域稳定码（同接口的 region；词条未覆盖时原样显示）。 */
  region: string
}>(), {
  view: false,
  busy: false,
})

const emit = defineEmits<{
  (e: 'update:visible', value: boolean): void
  (e: 'confirm'): void
}>()

const { tm } = useI18n()

// 区域稳定码按界面语言显示；词条表未登记的码 fail-visible 原样返回（读取过 hasOwn 契约）。
// 派生映射不用 computed<Record<…>> 注解（避免入词表扫描面），读取仍走 hasOwn 契约。
const regionNames = computed(() => (tm('app.settings.crowdConsent.regions') || {}) as Record<string, string>)
const regionLabel = computed<string>(() => (hasOwn(regionNames.value, props.region) ? regionNames.value[props.region] : props.region))
</script>
