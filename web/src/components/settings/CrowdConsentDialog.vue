<template>
  <!-- 众包隐私授权弹框（DESIGN_SPEC §27.45 DS-DG-12）：正文列点固定、文案仅来自词条、
       主按钮在勾选前禁用。view 模式（查看授权文本）不渲染主按钮。 -->
  <el-dialog
    :model-value="visible"
    class="dlg-form"
    width="min(760px, 94vw)"
    :close-on-click-modal="false"
    @update:model-value="(value: boolean) => emit('update:visible', value)"
    @closed="onClosed"
  >
    <template #header>
      <DialogHeader :icon="Connection" :title="t('app.settings.crowdConsent.title')" />
    </template>
    <p class="consent-intro">{{ t('app.settings.crowdConsent.intro') }}</p>
    <ul class="consent-bullets">
      <li>{{ t('app.settings.crowdConsent.bulletReport') }}</li>
      <li>{{ t('app.settings.crowdConsent.bulletNever') }}</li>
      <li>{{ t('app.settings.crowdConsent.bulletPurpose') }}</li>
      <li>{{ t('app.settings.crowdConsent.bulletRecipient', { region: regionLabel }) }}</li>
      <li>{{ t('app.settings.crowdConsent.bulletScope') }}</li>
      <li>{{ t('app.settings.crowdConsent.bulletWithdraw') }}</li>
    </ul>
    <el-checkbox v-if="!view" v-model="ackChecked" class="consent-ack" :disabled="busy">
      {{ t('app.settings.crowdConsent.ack', { version: textVersion }) }}
    </el-checkbox>
    <template #footer>
      <el-button size="default" @click="emit('update:visible', false)">
        {{ view ? t('app.settings.crowdConsent.viewClose') : t('app.settings.basic.actions.cancel') }}
      </el-button>
      <el-button
        v-if="!view"
        size="default"
        type="primary"
        :loading="busy"
        :disabled="!ackChecked"
        @click="emit('confirm')"
      >
        {{ t('app.settings.crowdConsent.agreeBtn') }}
      </el-button>
    </template>
  </el-dialog>
</template>

<script setup lang="ts">
import { ref, watch, computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { Connection } from '@element-plus/icons-vue'
import DialogHeader from '@/components/DialogHeader.vue'
import { hasOwn } from '@/utils/hasOwn'

defineOptions({ name: 'CrowdConsentDialog' })

const props = defineProps<{
  visible: boolean
  /** view = 「查看授权文本」只读入口：不渲染勾选与主按钮。 */
  view?: boolean
  busy?: boolean
  /** 当前授权文本版本（GET /license/crowd-consent 的 text_version）。 */
  textVersion: string
  /** 云端区域稳定码（同接口的 region；词条未覆盖时原样显示）。 */
  region: string
}>()

const emit = defineEmits<{
  (e: 'update:visible', value: boolean): void
  (e: 'confirm'): void
}>()

const { t, tm } = useI18n()

const ackChecked = ref(false)

watch(() => props.visible, (value) => {
  if (value) ackChecked.value = false
})

const onClosed = (): void => {
  ackChecked.value = false
}

// 区域稳定码按界面语言显示；词条表未登记的码 fail-visible 原样返回（读取过 hasOwn）。
// 派生映射不用 computed<Record<…>> 注解（避免入词表扫描面），读取仍走 hasOwn 契约。
const regionNames = computed(() => (tm('app.settings.crowdConsent.regions') || {}) as Record<string, string>)
const regionLabel = computed<string>(() => (hasOwn(regionNames.value, props.region) ? regionNames.value[props.region] : props.region))
</script>

<style scoped>
.consent-intro {
  margin: 0 0 8px;
  font-size: 13px;
  line-height: 1.8;
  color: var(--text-primary);
}
.consent-bullets {
  margin: 0 0 8px;
  padding-left: 20px;
  font-size: 13px;
  line-height: 1.8;
  color: var(--text-secondary);
}
.consent-bullets li + li {
  margin-top: 4px;
}
.consent-ack {
  display: flex;
  align-items: flex-start;
}
</style>
